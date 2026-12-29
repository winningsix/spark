/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.spark.shuffle.streaming

import java.io.IOException
import java.net.{ConnectException, InetAddress, Socket}
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets.UTF_8
import java.security.PrivilegedExceptionAction
import java.util.Properties
import java.util.concurrent.{ConcurrentLinkedQueue, CountDownLatch, Semaphore, TimeoutException, TimeUnit}
import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger, AtomicLong, AtomicReference}
import java.util.zip.CRC32C

import scala.concurrent.Future
import scala.jdk.CollectionConverters._
import scala.reflect.ClassTag

import io.netty.buffer.{AbstractByteBufAllocator, ByteBuf, CompositeByteBuf, Unpooled,
  UnpooledByteBufAllocator}
import io.netty.channel.{Channel, ChannelConfig, ChannelFuture, ChannelOption}
import io.netty.util.concurrent.GenericFutureListener
import org.apache.hadoop.security.UserGroupInformation
import org.mockito.ArgumentMatchers.{any, eq => eqTo}
import org.mockito.Mockito.{doReturn, never, spy, verify, when}
import org.scalatest.concurrent.Eventually.eventually
import org.scalatest.concurrent.PatienceConfiguration.Timeout
import org.scalatest.matchers.should.Matchers
import org.scalatest.time.SpanSugar._
import org.scalatestplus.mockito.MockitoSugar

import org.apache.spark._
import org.apache.spark.LocalSparkContext.withSpark
import org.apache.spark.internal.config.{
  AUTH_SECRET,
  NETWORK_AUTH_ENABLED,
  SHUFFLE_COMPRESS,
  SHUFFLE_MANAGER_INCREMENTAL,
  STREAMING_SHUFFLE_CHECKSUM_ENABLED,
  STREAMING_SHUFFLE_NETWORK_BUFFER_MAX_WAIT_TIME_MS,
  STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE,
  STREAMING_SHUFFLE_WRITER_CONNECTION_TIMEOUT_MS,
  STREAMING_SHUFFLE_WRITER_LINGER_AFTER_TERMINATION_MS,
  STREAMING_SHUFFLE_WRITER_MAX_MEMORY,
  STREAMING_SHUFFLE_WRITER_REPLAY_MAX_MEMORY,
  STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS}
import org.apache.spark.memory.{TaskMemoryManager, TestMemoryManager}
import org.apache.spark.metrics.MetricsSystem
import org.apache.spark.network.TransportContext
import org.apache.spark.network.client.TransportClient
import org.apache.spark.network.netty.SparkTransportConf
import org.apache.spark.network.server.NoOpRpcHandler
import org.apache.spark.network.shuffle.streaming.{CreditControlMessage, DataMessage,
  StreamingShuffleMessage, StreamingShuffleMessageType, TerminationAckMessage,
  TerminationControlMessage}
import org.apache.spark.network.ssl.SslSampleConfigs
import org.apache.spark.rpc.{RpcAddress, RpcEndpointRef, RpcTimeout}
import org.apache.spark.shuffle.streaming.StreamingShuffleManager.QUERY_ID_PROPERTY_KEY
import org.apache.spark.util.ErrorNotifier

/**
 * Writer-side unit tests that do not require a shuffle reader. End-to-end writer <-> reader
 * behavior is covered by `StreamingShuffleSuite` in the tests PR of this stack.
 */
class StreamingShuffleWriterSuite
  extends SparkFunSuite
  with LocalSparkContext
  with Matchers
  with MockitoSugar {

  private def newConf(): SparkConf =
    // StreamingShuffleManager is pipelined, so it belongs in the incremental slot (the default
    // spark.shuffle.manager must be a BlockingShuffleManager). This is what initializes the
    // streaming output tracker that the writer constructor asserts.
    new SparkConf().set(SHUFFLE_MANAGER_INCREMENTAL, classOf[StreamingShuffleManager].getName)

  private def createTaskContext(conf: SparkConf, partitionId: Int): TaskContextImpl = {
    val properties = new Properties()
    properties.setProperty(QUERY_ID_PROPERTY_KEY, "test-query-id")
    val taskMemoryManager = new TaskMemoryManager(new TestMemoryManager(conf), 0)
    new TaskContextImpl(
      stageId = 0,
      stageAttemptNumber = 0,
      partitionId,
      taskAttemptId = 0,
      attemptNumber = 0,
      numPartitions = 1,
      taskMemoryManager = taskMemoryManager,
      localProperties = properties,
      metricsSystem = mock[MetricsSystem],
      cpuAmount = 1)
  }

  test("shared control sockets retain transport buffer settings") {
    withSpark(new SparkContext("local", "shared-control-sockets", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val server = new StreamingShuffleExecutorServer()
      val writer = newWriter(sc, context, sharedServer = Some(server))
      try {
        val writerClient = bindMockClient(writer, 0)(_ => ())
        verify(writerClient.getChannel.config, never()).setOption(
          eqTo(ChannelOption.SO_RCVBUF), any[Integer])

        val readerClient = mock[TransportClient]
        val channel = mock[Channel]
        val config = mock[ChannelConfig]
        when(readerClient.getChannel).thenReturn(channel)
        when(channel.config).thenReturn(config)
        val reader = new StreamingShuffleClientHandler(
          0, 0, new java.util.concurrent.LinkedBlockingQueue[StreamingShuffleMessage](),
          0, 1024L, null, new ErrorNotifier())
        reader.prepareMultiplexedInitialCredit(readerClient, configureSocket = true)
        verify(config, never()).setOption(eqTo(ChannelOption.SO_SNDBUF), any[Integer])
      } finally {
        context.markTaskCompleted(None)
        server.close()
      }
    }
  }

  test("executor replay reservation follows the last outbound reference across task cleanup") {
    val conf = newConf().set(SHUFFLE_COMPRESS, false)
      .set(STREAMING_SHUFFLE_WRITER_REPLAY_MAX_MEMORY, 0L)
    withSpark(new SparkContext("local", "executor-replay-ownership", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val server = new StreamingShuffleExecutorServer()
      val writer = newWriter(sc, context, sharedServer = Some(server))
      val manager = SparkEnv.get.memoryManager
      val retained = new AtomicReference[ByteBuf]()
      try {
        val client = bindMockClient(writer, 0) { sent =>
          assert(retained.compareAndSet(null, sent.retain()))
        }
        writer.transportServerHandler.handleMessage(
          client, new CreditControlMessage(0, 0, 0, -(1 << 20)))
        val data = writer.TimestampedBuffer(Unpooled.directBuffer(128))
        data.serializationStream.get.writeKey(1).writeValue(2).flush()
        writer.shards(0).send(data)
        eventually(Timeout(10.seconds)) {
          assert(retained.get() != null)
          assert(manager.executionMemoryUsed > 0L)
        }
        new TaskMemoryManager(manager, 42L).cleanUpAllAllocatedMemory()
        val reserved = manager.executionMemoryUsed
        assert(reserved > 0L)
        context.markTaskFailed(new RuntimeException("injected producer failure"))
        context.markTaskCompleted(None)
        // Cleanup drops replay and producer owners, but the transport still owns its slice.
        assert(manager.executionMemoryUsed == reserved)
        retained.getAndSet(null).release()
        eventually(Timeout(10.seconds)) {
          assert(manager.executionMemoryUsed == 0L)
        }
      } finally {
        context.markTaskCompleted(None)
        Option(retained.getAndSet(null)).foreach(_.release())
        server.close()
      }
    }
  }

  test("exhausted executor budget spills replay even when the per-writer cap is disabled") {
    val conf = newConf().set(STREAMING_SHUFFLE_WRITER_REPLAY_MAX_MEMORY, 0L)
    withSpark(new SparkContext("local", "executor-replay-spill", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val server = new StreamingShuffleExecutorServer()
      val writer = newWriter(sc, context, sharedServer = Some(server))
      val manager = SparkEnv.get.memoryManager
      // The default execution pool starts at half the managed heap, and executor retention
      // can reserve half that pool. Hold that allowance to model other completed producers.
      val reservation = manager.tryAcquireExecutionMemoryForExecutor(
        manager.maxOnHeapStorageMemory / 4, manager.tungstenMemoryMode).get
      val buffer = Unpooled.wrappedBuffer(Array.fill[Byte](128)(3))
      val message = new DataMessage(0, 0, 128, buffer, 0L)
      buffer.release()
      try {
        // No reader is connected, so the payload must be retained for a later reader or spilled.
        writer.shards(0).send(message)
        assert(buffer.refCnt() == 0)
        assert(manager.executionMemoryUsed == reservation.size)
      } finally {
        context.markTaskCompleted(None)
        reservation.close()
        server.close()
      }
      assert(manager.executionMemoryUsed == 0L)
    }
  }

  test("relaxed writer returns task memory before deferred transport cleanup") {
    val conf = newConf().set(STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
    withSpark(new SparkContext("local", "relaxed-writer-task-memory", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val server = new StreamingShuffleExecutorServer()
      val writer = newWriter(sc, context, sharedServer = Some(server))
      val terminal = new AtomicLong(-1L)
      val client = bindMockClient(writer, 0) { sent =>
        terminal.set(sent.getLong(sent.readerIndex() + 4))
      }
      try {
        writer.write(Iterator.empty)
        context.markTaskCompleted(None)
        // TaskRunner clears the task ledger after completion listeners, while the terminal ACK
        // may arrive later. The delayed cleanup must not attempt to free this task's memory again.
        assert(context.taskMemoryManager.cleanUpAllAllocatedMemory() == 0L)
        eventually(Timeout(10.seconds)) {
          assert(terminal.get() >= 0L)
        }
        val ack = new TerminationAckMessage(0, 0, 0)
        ack.setSeqNum(terminal.get())
        writer.transportServerHandler.handleMessage(client, ack)
        assert(writer.errorNotifier.getError().isEmpty)
      } finally {
        context.markTaskCompleted(None)
        server.close()
      }
    }
  }

  test("cumulative route credit repairs are bounded and idempotent") {
    withSpark(new SparkContext("local", "cumulative-credit-repair", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      var wakeups = 0
      var replayRequest = Option.empty[Long]
      val handler = new StreamingShuffleServerHandler(
        (_, _) => (),
        shuffleId = 0,
        numReaders = 1,
        context = context,
        errorNotifier = new ErrorNotifier(),
        onCreditAvailable = (_, _) => wakeups += 1,
        onReplayRequested = (_, _, sequence) => replayRequest = Some(sequence))
      val client = mock[TransportClient]
      try {
        handler.handleMessage(client, new CreditControlMessage(0, 0, 0, -100))
        handler.availableDataCredit(0, client) shouldBe 100L

        handler.consumeDataCredit(0, client, 40L)
        handler.availableDataCredit(0, client) shouldBe 60L
        val released40 = new CreditControlMessage(0, 0, 0, 0)
        released40.setSeqNum(40L)
        handler.handleMessage(client, released40)
        handler.availableDataCredit(0, client) shouldBe 100L

        // A repeated or older absolute watermark wakes a stranded dispatcher without granting
        // the same bytes twice or exceeding the original receive window.
        handler.consumeDataCredit(0, client, 30L)
        handler.handleMessage(client, released40)
        handler.availableDataCredit(0, client) shouldBe 70L
        val released70 = new CreditControlMessage(0, 0, 0, 0)
        released70.setSeqNum(70L)
        handler.handleMessage(client, released70)
        handler.availableDataCredit(0, client) shouldBe 100L
        wakeups shouldBe 4

        // Local submission can consume the complete route window even when no frame becomes
        // reader-visible. A sequence repair must restore one bounded window or the requested
        // replay remains queued forever behind the lost frame's zero-credit state.
        handler.consumeDataCredit(0, client, 100L)
        handler.availableDataCredit(0, client) shouldBe 0L
        val replay = new CreditControlMessage(0, 0, 0, Int.MinValue)
        replay.setSeqNum(17L)
        handler.handleMessage(client, replay)
        replayRequest shouldBe Some(17L)
        handler.availableDataCredit(0, client) shouldBe 100L

        handler.handleMessage(client, replay)
        handler.availableDataCredit(0, client) shouldBe 100L
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  Seq(0L, 1L).foreach { replayLimit =>
    test(s"uncompressed raw owner retires before task cleanup (replayLimit=$replayLimit)") {
      val conf = newConf().set(SHUFFLE_COMPRESS, false)
        .set(STREAMING_SHUFFLE_WRITER_REPLAY_MAX_MEMORY, replayLimit)
      withSpark(new SparkContext("local", "raw-buffer-retirement", conf)) { sc =>
        val context = createTaskContext(sc.conf, 0)
        val writer = newWriter(sc, context)
        val raw = Unpooled.directBuffer(sc.conf.get(STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE))
        try {
          val client = bindMockClient(writer, 0)(_ => ())
          writer.transportServerHandler.handleMessage(
            client, new CreditControlMessage(0, 0, 0, 1))
          val data = writer.TimestampedBuffer(raw)
          data.serializationStream.get.writeKey(1).writeValue(2).flush()
          writer.shards(0).send(data)
          eventually(Timeout(10.seconds)) {
            // The owner must retire after both replay and transport release, without waiting
            // for task completion. Depending on remaining transient slices it is pooled or freed.
            assert(raw.refCnt() == 0 || writer.bufferPool.asScala.exists(_ eq raw))
          }
        } finally {
          context.markTaskCompleted(None)
        }
      }
    }
  }

  Seq(0L, 1L).foreach { replayLimit =>
    test(s"compressed input returns its buffer permits once (replayLimit=$replayLimit)") {
      val conf = newConf().set(SHUFFLE_COMPRESS, true)
        .set(STREAMING_SHUFFLE_WRITER_REPLAY_MAX_MEMORY, replayLimit)
      withSpark(new SparkContext("local", "compressed-buffer-permits", conf)) { sc =>
        val context = createTaskContext(sc.conf, 0)
        val writer = newWriter(sc, context)
        // Observe the real admission counter, including the early compression release and
        // the later transport/spill completion, without allocating gigabytes to overflow it.
        def writerField[T](name: String): T = {
          val field = writer.getClass.getDeclaredFields.find { field =>
            field.getName == name || field.getName.endsWith("$$" + name)
          }.get
          field.setAccessible(true)
          field.get(writer).asInstanceOf[T]
        }
        val permits = writerField[Semaphore]("allocatedBufferBytesSemaphore")
        val pending = writerField[AtomicLong]("pendingSends")
        val initialPermits = permits.availablePermits()
        val bufferSize = sc.conf.get(STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE)
        val sends = new AtomicInteger()
        try {
          val client = bindMockClient(writer, 0)(_ => { sends.incrementAndGet(); () })
          writer.transportServerHandler.handleMessage(
            client, new CreditControlMessage(0, 0, 0, 1))
          // Model newBuffer's reservation and supply a compressible serialized payload.
          permits.acquire(bufferSize)
          val data = writer.TimestampedBuffer(Unpooled.directBuffer(bufferSize))
          (0 until 256).foreach { _ =>
            data.serializationStream.get.writeKey(1).writeValue(2)
          }
          data.serializationStream.get.flush()
          writer.shards(0).send(data)
          eventually(Timeout(10.seconds)) {
            sends.get() should be > 0
            pending.get() shouldBe 0L
          }
          permits.availablePermits() shouldBe initialPermits
          writer.errorNotifier.getError() shouldBe empty
        } finally {
          context.markTaskCompleted(None)
        }
      }
    }
  }

  test("cross-route transport capacity does not park outbound submitters") {
    val notifier = new ErrorNotifier()
    val batcher = new StreamingShuffleTransportBatcher(
      UnpooledByteBufAllocator.DEFAULT,
      maxBytes = 1,
      maxWaitTimeMs = 0L,
      maxInFlightBytes = 1L << 20,
      notifier)
    val firstOwner = new Object()
    val secondOwner = new Object()
    val firstClient = mock[TransportClient]
    val secondClient = mock[TransportClient]
    val firstFuture = mock[ChannelFuture]
    val secondFuture = mock[ChannelFuture]
    val firstListener = new AtomicReference[GenericFutureListener[ChannelFuture]]()
    val secondListener = new AtomicReference[GenericFutureListener[ChannelFuture]]()
    val secondSends = new AtomicInteger()
    val completions = new AtomicInteger()
    when(firstFuture.isSuccess).thenReturn(true)
    when(secondFuture.isSuccess).thenReturn(true)
    when(firstFuture.addListener(any[GenericFutureListener[ChannelFuture]]))
      .thenAnswer { invocation =>
        firstListener.set(invocation.getArgument[GenericFutureListener[ChannelFuture]](0))
        firstFuture
      }
    when(secondFuture.addListener(any[GenericFutureListener[ChannelFuture]]))
      .thenAnswer { invocation =>
        secondListener.set(invocation.getArgument[GenericFutureListener[ChannelFuture]](0))
        secondFuture
      }
    when(firstClient.send(any[ByteBuf])).thenReturn(firstFuture)
    when(secondClient.send(any[ByteBuf])).thenAnswer { _ =>
      secondSends.incrementAndGet()
      secondFuture
    }

    val firstBody = Unpooled.buffer(16).writeLong(1L)
    val secondBody = Unpooled.buffer(16).writeLong(2L)
    val submitter = new Thread(() =>
      batcher.submit(secondClient, secondBody, () => { completions.incrementAndGet(); () },
        secondOwner, notifier))
    try {
      batcher.submit(firstClient, firstBody, () => { completions.incrementAndGet(); () },
        firstOwner, notifier)
      eventually(Timeout(10.seconds)) { firstListener.get() should not be null }

      submitter.start()
      submitter.join(10000)
      assert(!submitter.isAlive,
        s"second submitter parked:\n${submitter.getStackTrace.mkString("\n")}")
      secondSends.get() shouldBe 1
      secondListener.get() should not be null
      batcher.hasQueued(secondOwner) shouldBe false

      firstBody.release()
      firstListener.get().operationComplete(firstFuture)
      secondBody.release()
      secondListener.get().operationComplete(secondFuture)
      eventually(Timeout(10.seconds)) { completions.get() shouldBe 2 }
    } finally {
      if (submitter.isAlive) {
        submitter.interrupt()
        submitter.join(10000)
      }
      if (firstBody.refCnt() > 0) firstBody.release(firstBody.refCnt())
      if (secondBody.refCnt() > 0) secondBody.release(secondBody.refCnt())
      batcher.discard()
    }
  }

  for (independentPeers <- Seq(true, false)) {
    val description = if (independentPeers) "does not serialize independent peers" else {
      "preserves same-peer order under concurrent submissions"
    }
    test(s"cross-route batch publication $description") {
      val notifier = new ErrorNotifier()
      val batcher = new StreamingShuffleTransportBatcher(
        UnpooledByteBufAllocator.DEFAULT, 1, 0L, notifier)
      val firstClient = mock[TransportClient]
      val secondClient = if (independentPeers) mock[TransportClient] else firstClient
      val entered = new CountDownLatch(1)
      val release = new CountDownLatch(1)
      val secondAttempted = new CountDownLatch(1)
      val secondSent = new CountDownLatch(1)
      val sent = new ConcurrentLinkedQueue[Long]()
      val completions = new AtomicInteger()
      val future = mock[ChannelFuture]
      when(future.isSuccess).thenReturn(true)
      when(future.addListener(any[GenericFutureListener[ChannelFuture]]))
        .thenAnswer { invocation =>
          invocation.getArgument[GenericFutureListener[ChannelFuture]](0).operationComplete(future)
          future
        }
      def send(body: ByteBuf): ChannelFuture = {
        val value = body.getLong(0)
        if (value == 1L) {
          entered.countDown()
          assert(release.await(10, TimeUnit.SECONDS))
        }
        sent.add(value)
        body.release()
        if (value == 2L) secondSent.countDown()
        future
      }
      when(firstClient.send(any[ByteBuf])).thenAnswer { invocation =>
        send(invocation.getArgument[ByteBuf](0))
      }
      if (independentPeers) {
        when(secondClient.send(any[ByteBuf])).thenAnswer { invocation =>
          send(invocation.getArgument[ByteBuf](0))
        }
      }
      val firstBody = Unpooled.buffer(8).writeLong(1L)
      val secondBody = Unpooled.buffer(8).writeLong(2L)
      val first = new Thread(() => batcher.submit(
        firstClient, firstBody, () => { completions.incrementAndGet(); () }))
      val second = new Thread(() => {
        secondAttempted.countDown()
        batcher.submit(secondClient, secondBody, () => { completions.incrementAndGet(); () })
      })
      try {
        first.start()
        assert(entered.await(10, TimeUnit.SECONDS))
        second.start()
        assert(secondAttempted.await(10, TimeUnit.SECONDS))
        if (independentPeers) {
          assert(secondSent.await(2, TimeUnit.SECONDS),
            "An independent peer waited for the first peer's publication")
        } else {
          assert(!secondSent.await(200, TimeUnit.MILLISECONDS))
        }
      } finally {
        release.countDown()
        first.join(10000)
        second.join(10000)
        batcher.discard()
        if (firstBody.refCnt() > 0) firstBody.release(firstBody.refCnt())
        if (secondBody.refCnt() > 0) secondBody.release(secondBody.refCnt())
      }
      assert(!first.isAlive && !second.isAlive)
      sent.asScala.toSeq shouldBe (if (independentPeers) Seq(2L, 1L) else Seq(1L, 2L))
      completions.get() shouldBe 2
      notifier.throwErrorIfExists()
    }
  }

  test("cross-route batching consolidates its payload prefix only once") {
    val notifier = new ErrorNotifier()
    val allocations = new ConcurrentLinkedQueue[Int]()
    val allocator = new AbstractByteBufAllocator(true) {
      override def isDirectBufferPooled: Boolean = false
      override protected def newDirectBuffer(initialCapacity: Int, maxCapacity: Int): ByteBuf = {
        allocations.add(initialCapacity)
        Unpooled.directBuffer(initialCapacity, maxCapacity)
      }
      override protected def newHeapBuffer(initialCapacity: Int, maxCapacity: Int): ByteBuf = {
        allocations.add(initialCapacity)
        Unpooled.buffer(initialCapacity, maxCapacity)
      }
    }
    val batcher = new StreamingShuffleTransportBatcher(
      allocator, 1024, 0L, notifier)
    val client = mock[TransportClient]
    val future = mock[ChannelFuture]
    val listener = new AtomicReference[GenericFutureListener[ChannelFuture]]()
    val sent = new AtomicReference[ByteBuf]()
    val completions = new AtomicInteger()
    when(future.isSuccess).thenReturn(true)
    when(future.addListener(any[GenericFutureListener[ChannelFuture]]))
      .thenAnswer { invocation =>
        listener.set(invocation.getArgument[GenericFutureListener[ChannelFuture]](0))
        future
      }
    when(client.send(any[ByteBuf])).thenAnswer { invocation =>
      sent.set(invocation.getArgument[ByteBuf](0))
      future
    }
    val components = (0 until 8).map(i => Unpooled.directBuffer(8).writeLong(i.toLong))
    val bodies = components.grouped(4).map { parts =>
      val body = Unpooled.compositeBuffer(parts.size)
      parts.foreach(part => body.addComponent(true, part))
      body
    }.toSeq
    try {
      bodies.foreach { body =>
        batcher.submit(client, body, () => { completions.incrementAndGet(); () })
      }
      batcher.flush(client)
      val outbound = sent.get().asInstanceOf[CompositeByteBuf]
      outbound.readableBytes() shouldBe 64
      (0 until 8).map(i => outbound.getLong(i * 8)) shouldBe (0L until 8L)
      outbound.numComponents() shouldBe bodies.size
      // Incremental consolidation would copy prefixes of 24, 40 and 56 bytes. The same final
      // layout needs only the last copy; its trailing component remains transport-owned.
      allocations.asScala.toSeq shouldBe Seq(56)
      components.dropRight(1).foreach(_.refCnt() shouldBe 0)
      components.last.refCnt() shouldBe 1
      completions.get() shouldBe 0
      outbound.release()
      listener.get().operationComplete(future)
      components.foreach(_.refCnt() shouldBe 0)
      completions.get() shouldBe bodies.size
      notifier.throwErrorIfExists()
    } finally {
      batcher.discard()
      Option(sent.get()).filter(_.refCnt() > 0).foreach(_.release())
      bodies.filter(_.refCnt() > 0).foreach(_.release())
    }
  }

  for (numBodies <- Seq(1, 2)) {
    test(s"cross-route synchronous failure releases $numBodies bodies exactly once") {
      val notifier = new ErrorNotifier()
      val batcher = new StreamingShuffleTransportBatcher(
        UnpooledByteBufAllocator.DEFAULT, 1024, 0L, notifier)
      val client = mock[TransportClient]
      val channel = mock[Channel]
      val failure = new IllegalStateException("send failed")
      when(client.getChannel).thenReturn(channel)
      when(channel.isActive).thenReturn(true)
      when(client.send(any[ByteBuf])).thenThrow(failure)
      val bodies = (0 until numBodies).map(i => Unpooled.buffer(8).writeLong(i.toLong))
      val completions = new AtomicInteger()
      try {
        bodies.foreach(body => batcher.submit(
          client, body, () => { completions.incrementAndGet(); () }))
        batcher.flush(client)
        bodies.foreach(_.refCnt() shouldBe 0)
        completions.get() shouldBe numBodies
        notifier.getError() shouldBe Some(failure)
      } finally {
        batcher.discard()
        bodies.filter(_.refCnt() > 0).foreach(_.release())
      }
    }
  }

  test("same-lane submissions preserve call order without completion fencing") {
    val notifier = new ErrorNotifier()
    val batcher = new StreamingShuffleTransportBatcher(
      UnpooledByteBufAllocator.DEFAULT,
      maxBytes = 1,
      maxWaitTimeMs = 0L,
      maxInFlightBytes = 2L << 20,
      notifier)
    val owner = new Object()
    val client = mock[TransportClient]
    val firstFuture = mock[ChannelFuture]
    val secondFuture = mock[ChannelFuture]
    val firstListener = new AtomicReference[GenericFutureListener[ChannelFuture]]()
    val secondListener = new AtomicReference[GenericFutureListener[ChannelFuture]]()
    val sends = new ConcurrentLinkedQueue[Int]()
    when(firstFuture.isSuccess).thenReturn(true)
    when(secondFuture.isSuccess).thenReturn(true)
    when(firstFuture.addListener(any[GenericFutureListener[ChannelFuture]]))
      .thenAnswer { invocation =>
        firstListener.set(invocation.getArgument[GenericFutureListener[ChannelFuture]](0))
        firstFuture
      }
    when(secondFuture.addListener(any[GenericFutureListener[ChannelFuture]]))
      .thenAnswer { invocation =>
        secondListener.set(invocation.getArgument[GenericFutureListener[ChannelFuture]](0))
        secondFuture
      }
    when(client.send(any[ByteBuf])).thenAnswer { _ =>
      if (sends.isEmpty) {
        sends.add(1)
        firstFuture
      } else {
        sends.add(2)
        secondFuture
      }
    }

    val firstBody = Unpooled.buffer(16).writeLong(1L)
    val secondBody = Unpooled.buffer(16).writeLong(2L)
    try {
      batcher.submit(client, firstBody, () => (), owner, notifier)
      batcher.submit(client, secondBody, () => (), owner, notifier)
      sends.asScala.toSeq shouldBe Seq(1, 2)
      firstListener.get() should not be null
      secondListener.get() should not be null
      batcher.hasQueued(owner) shouldBe false

      firstBody.release()
      firstListener.get().operationComplete(firstFuture)
      secondBody.release()
      secondListener.get().operationComplete(secondFuture)
    } finally {
      if (firstBody.refCnt() > 0) firstBody.release(firstBody.refCnt())
      if (secondBody.refCnt() > 0) secondBody.release(secondBody.refCnt())
      batcher.discard()
    }
  }

  test("timed buffer detachment cannot overtake the close admission fence") {
    withSpark(new SparkContext("local", "timed-close-fence", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val writer = newWriter(sc, context)
      val frames = new ConcurrentLinkedQueue[StreamingShuffleMessageType]()
      bindMockClient(writer, 0) { sent =>
        val view = sent.duplicate()
        while (view.isReadable) {
          frames.add(StreamingShuffleMessageType.decode(view.getInt(view.readerIndex())))
          view.skipBytes(StreamingShuffleUtils.frameLength(view))
        }
      }
      val shard = writer.shards(0)
      val started = new CountDownLatch(1)
      val timer = new Thread(() => {
        started.countDown()
        shard.send()
      })
      try {
        val data = writer.TimestampedBuffer(Unpooled.directBuffer(128))
        data.serializationStream.get.writeKey(1).writeValue(2).flush()
        shard.putBuffer(data)
        shard.synchronized {
          timer.start()
          assert(started.await(10, TimeUnit.SECONDS))
          eventually(Timeout(10.seconds)) {
            assert(timer.getState == Thread.State.BLOCKED)
          }
          shard.close()
        }
        timer.join(10000)
        assert(!timer.isAlive)
        eventually(Timeout(10.seconds)) {
          frames.asScala.toSeq shouldBe Seq(
            StreamingShuffleMessageType.DATA_MESSAGE_UNSAFE_ROW,
            StreamingShuffleMessageType.TERMINATION_CONTROL_MESSAGE)
        }
      } finally {
        timer.join(10000)
        context.markTaskCompleted(None)
      }
    }
  }

  test("replay does not charge queued data a second time") {
    val conf = newConf().set(SHUFFLE_COMPRESS, false)
      .set(STREAMING_SHUFFLE_WRITER_LINGER_AFTER_TERMINATION_MS, 50L)
    withSpark(new SparkContext("local", "replay-credit-accounting", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val writer = newWriter(sc, context)
      val sequences = new ConcurrentLinkedQueue[Long]()
      val sentBytes = new java.util.concurrent.atomic.AtomicLong()
      val client = bindMockClient(writer, 0) { sent =>
        val view = sent.duplicate()
        while (view.isReadable) {
          val size = StreamingShuffleUtils.frameLength(view)
          if (StreamingShuffleMessageType.decode(view.getInt(view.readerIndex())) ==
              StreamingShuffleMessageType.DATA_MESSAGE_UNSAFE_ROW) {
            sentBytes.addAndGet(size)
          }
          sequences.add(view.getLong(view.readerIndex() + 4))
          view.skipBytes(size)
        }
      }
      def send(value: Int): Unit = {
        val data = writer.TimestampedBuffer(Unpooled.directBuffer(128))
        data.serializationStream.get.writeKey(value).writeValue(value).flush()
        writer.shards(0).send(data)
      }
      try {
        writer.transportServerHandler.handleMessage(
          client, new CreditControlMessage(0, 0, 0, -(1 << 20)))
        send(0)
        eventually(Timeout(10.seconds)) {
          sequences.asScala.toVector shouldBe Vector(0L)
        }
        writer.shards(0).synchronized {
          (1 to 3).foreach(send)
          // The repair overtakes data already queued for dispatch. Those original actions must
          // release their resources without charging bytes that replay has already delivered.
          writer.shards(0).replayFromObserved(client, 0L)
          writer.shards(0).close()
        }
        eventually(Timeout(10.seconds)) {
          sequences.asScala.toVector shouldBe Vector(0L, 1L, 2L, 3L, 4L)
          writer.transportServerHandler.availableDataCredit(0, client) shouldBe
            ((1 << 20).toLong - sentBytes.get())
        }
        writer.errorNotifier.getError() shouldBe empty
      } finally {
        val ack = new TerminationAckMessage(0, 0, 0)
        ack.setSeqNum(4L)
        writer.transportServerHandler.handleMessage(client, ack)
        context.markTaskCompleted(None)
      }
    }
  }

  test("repeated idle repair does not rewind an active replay") {
    val conf = newConf().set(SHUFFLE_COMPRESS, false)
      .set(STREAMING_SHUFFLE_WRITER_LINGER_AFTER_TERMINATION_MS, 50L)
    withSpark(new SparkContext("local", "active-replay-progress", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val writer = newWriter(sc, context)
      val sequences = new ConcurrentLinkedQueue[Long]()
      val repairing = new AtomicBoolean(false)
      val duplicateRepairs = new AtomicInteger()
      val clientRef = new AtomicReference[TransportClient]()
      val client = bindMockClient(writer, 0) { sent =>
        val view = sent.duplicate()
        while (view.isReadable) {
          sequences.add(view.getLong(view.readerIndex() + 4))
          view.skipBytes(StreamingShuffleUtils.frameLength(view))
        }
        // An idle request can arrive after replay advanced its submission cursor but before
        // those frames reached the reader. Repeated requests must not restart the same prefix.
        if (repairing.get() && duplicateRepairs.incrementAndGet() <= 8) {
          writer.shards(0).replayFromObserved(clientRef.get(), -1L)
        }
      }
      clientRef.set(client)
      try {
        writer.shards(0).synchronized {
          writer.transportServerHandler.handleMessage(
            client, new CreditControlMessage(0, 0, 0, -(1 << 20)))
          (0 until 3).foreach { value =>
            val data = writer.TimestampedBuffer(Unpooled.directBuffer(128))
            data.serializationStream.get.writeKey(value).writeValue(value).flush()
            writer.shards(0).send(data)
          }
          writer.shards(0).close()
        }
        eventually(Timeout(10.seconds)) {
          sequences.asScala.toVector shouldBe Vector(0L, 1L, 2L, 3L)
        }
        sequences.clear()
        repairing.set(true)
        eventually(Timeout(10.seconds)) {
          if (!sequences.asScala.exists(_ == 3L)) {
            writer.shards(0).replayFromObserved(client, -1L)
          }
          sequences.asScala should contain(3L)
        }
        sequences.asScala.toVector shouldBe Vector(0L, 1L, 2L, 3L)
        writer.errorNotifier.getError() shouldBe empty
      } finally {
        val ack = new TerminationAckMessage(0, 0, 0)
        ack.setSeqNum(3L)
        writer.transportServerHandler.handleMessage(client, ack)
        context.markTaskCompleted(None)
      }
    }
  }

  Seq(false, true).foreach { coalesced =>
    test(s"idle sequence repair replays a locally submitted terminal (coalesced=$coalesced)") {
      withSpark(new SparkContext("local", "reader-visible-sequence-repair", newConf())) { sc =>
        val context = createTaskContext(sc.conf, 0)
        try {
          val writer = newWriter(sc, context)
          val writes = new ConcurrentLinkedQueue[Vector[(StreamingShuffleMessageType, Long)]]()
          val client = bindMockClient(writer, 0) { sent =>
            val view = sent.duplicate()
            val frames = Vector.newBuilder[(StreamingShuffleMessageType, Long)]
            while (view.isReadable) {
              val offset = view.readerIndex()
              frames += StreamingShuffleMessageType.decode(view.getInt(offset)) ->
                view.getLong(offset + 4)
              view.skipBytes(StreamingShuffleUtils.frameLength(view))
            }
            writes.add(frames.result())
          }
          val dataFrame = StreamingShuffleMessageType.DATA_MESSAGE_UNSAFE_ROW -> 0L
          val terminalFrame = StreamingShuffleMessageType.TERMINATION_CONTROL_MESSAGE -> 1L
          val data = writer.TimestampedBuffer(Unpooled.directBuffer(128))
          data.serializationStream.get.writeKey(1).writeValue(1).flush()
          writer.shards(0).synchronized {
            writer.transportServerHandler.handleMessage(
              client, new CreditControlMessage(0, 0, 0, 1))
            writer.shards(0).send(data)
            // Hold off the initial replay walk until both frames can share one transport body.
            if (coalesced) writer.shards(0).close()
          }
          if (!coalesced) {
            eventually(Timeout(10.seconds)) {
              writes.asScala.toVector shouldBe Vector(Vector(dataFrame))
            }
            writer.shards(0).close()
          }
          val initial = if (coalesced) {
            Vector(Vector(dataFrame, terminalFrame))
          } else {
            Vector(Vector(dataFrame), Vector(terminalFrame))
          }
          eventually(Timeout(10.seconds)) { writes.asScala.toVector shouldBe initial }

          // The writer submitted sequence 1, while the reader only observed data sequence 0.
          writer.shards(0).replayFromObserved(client, 0L)
          eventually(Timeout(10.seconds)) {
            writes.asScala.toVector shouldBe (initial :+ Vector(terminalFrame))
          }
        } finally {
          context.markTaskCompleted(None)
        }
      }
    }
  }

  test("sequence repair reopens a physical lane acknowledged by an earlier reader") {
    withSpark(new SparkContext("local", "reused-reader-lane-repair", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        val sends = new java.util.concurrent.atomic.AtomicInteger()
        val client = bindMockClient(writer, 0) { _ => sends.incrementAndGet() }
        writer.transportServerHandler.handleMessage(
          client, new CreditControlMessage(0, 0, 0, 1))
        writer.shards(0).close()
        eventually(Timeout(10.seconds)) { sends.get() shouldBe 1 }

        val firstAck = new TerminationAckMessage(0, 0, 0)
        firstAck.setSeqNum(0L)
        writer.transportServerHandler.handleMessage(client, firstAck)
        writer.shards(0).allRegisteredClientsAcked shouldBe true

        writer.shards(0).replayFromObserved(client, -1L)
        eventually(Timeout(10.seconds)) { sends.get() shouldBe 2 }
        writer.shards(0).allRegisteredClientsAcked shouldBe false
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("writer linger waits for a replacement reader to acknowledge termination") {
    val conf = newConf()
      .set(STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
      .set(STREAMING_SHUFFLE_WRITER_LINGER_AFTER_TERMINATION_MS, 50L)
    withSpark(new SparkContext("local", "replacement-reader-linger", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        val sends = new java.util.concurrent.atomic.AtomicInteger()
        val first = bindMockClient(writer, 0) { _ => sends.incrementAndGet() }
        writer.transportServerHandler.handleMessage(
          first, new CreditControlMessage(0, 0, 0, 1))
        writer.write(Iterator.empty)
        eventually(Timeout(10.seconds)) { sends.get() shouldBe 1 }

        val firstAck = new TerminationAckMessage(0, 0, 0)
        firstAck.setSeqNum(0L)
        writer.transportServerHandler.handleMessage(first, firstAck)
        context.markTaskCompleted(None)

        // Register a replacement before the first route's quiet period expires. Its missing ACK
        // must postpone cleanup beyond the original fixed deadline.
        val replacement = bindMockClient(writer, 0) { _ => sends.incrementAndGet() }
        writer.transportServerHandler.handleMessage(
          replacement, new CreditControlMessage(0, 0, 0, 1))
        eventually(Timeout(10.seconds)) { sends.get() shouldBe 2 }
        Thread.sleep(150L)

        writer.shards(0).replayFromObserved(replacement, -1L)
        eventually(Timeout(10.seconds)) { sends.get() shouldBe 3 }

        val replacementAck = new TerminationAckMessage(0, 0, 0)
        replacementAck.setSeqNum(0L)
        writer.transportServerHandler.handleMessage(replacement, replacementAck)
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("getWriter returns a StreamingShuffleWriter") {
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", newConf())) { sc =>
      SparkEnv.get.streamingShuffleOutputTracker.get
        .asInstanceOf[StreamingShuffleOutputTrackerMaster]
        .registerShuffle(shuffleId = 0, numMaps = 1, numReduces = 1, jobId = 0)
      val rdd = sc.parallelize(1 to 4).map(x => (x, x))
      val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(1))
      val handle = new StreamingShuffleHandle(0, dep)
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = new StreamingShuffleManager()
          .getWriter[Int, Int](handle, 0, context, null)
        writer shouldBe a[StreamingShuffleWriter[_, _]]
      } finally {
        // Constructing the writer starts a Netty server; the task-completion listener
        // (cleanupResources) tears it down.
        context.markTaskCompleted(None)
      }
    }
  }

  test("writer rejects a memory budget that overflows the Int range") {
    // With a large network buffer size, numPartitions * BUFFER_SIZE * 2 exceeds Int.MaxValue
    // for even a handful of readers. The writer must reject this up front rather than let the
    // 32-bit product wrap negative and hang on a semaphore that can never grant permits. The
    // guard fires in the constructor before the Netty server is started, so nothing to clean up.
    val conf = newConf().set(STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE, 256 * 1024 * 1024)
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", conf)) { sc =>
      SparkEnv.get.streamingShuffleOutputTracker.get
        .asInstanceOf[StreamingShuffleOutputTrackerMaster]
        .registerShuffle(shuffleId = 0, numMaps = 1, numReduces = 16, jobId = 0)
      val rdd = sc.parallelize(1 to 4).map(x => (x, x))
      val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(16))
      val handle = new StreamingShuffleHandle(0, dep)
      val context = createTaskContext(sc.conf, 0)
      val e = intercept[IllegalArgumentException] {
        new StreamingShuffleWriter[Int, Int](handle, 0, context)
      }
      assert(e.getMessage.contains("memory budget"))
    }
  }

  test("SPARK-62911: writer closes its transport context when its constructor fails") {
    def reloaderThreads(): Int = Thread.getAllStackTraces.keySet.asScala
      .count(_.getName == "Truststore reloader thread")
    val conf = newConf()
      .set("spark.ssl.rpc.enabled", "true")
      .set("spark.ssl.rpc.keyStore", SslSampleConfigs.keyStorePath)
      .set("spark.ssl.rpc.keyStorePassword", "password")
      .set("spark.ssl.rpc.keyPassword", "password")
      .set("spark.ssl.rpc.trustStore", SslSampleConfigs.trustStorePath)
      .set("spark.ssl.rpc.trustStorePassword", "password")
      .set("spark.ssl.rpc.trustStoreReloadingEnabled", "true")
      .set("spark.streaming-shuffle-writer-0-0.io.mode", "invalid")
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", conf)) { sc =>
      val numThreads = reloaderThreads()
      val e = intercept[IllegalArgumentException] {
        newWriter(sc, createTaskContext(sc.conf, 0))
      }
      assert(e.getMessage.contains("IOMode"))
      reloaderThreads() should be(numThreads)
    }
  }

  test("SPARK-62911: writer closes its server when it fails to register the server") {
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", newConf())) { sc =>
      // On an executor, the writer registers its server with the driver's tracker over RPC. This
      // fake driver endpoint fails that RPC, which the writer sends after binding the server.
      var port = -1
      val tracker = new StreamingShuffleOutputTrackerWorker(sc.conf)
      tracker.trackerEndpoint = new RpcEndpointRef(sc.conf) {
        override def address: RpcAddress = null
        override def name: String = StreamingShuffleOutputTracker.ENDPOINT_NAME
        override def send(message: Any): Unit = {}
        override def ask[T: ClassTag](message: Any, timeout: RpcTimeout): Future[T] = {
          port = message.asInstanceOf[UpdateStreamingShuffleTaskLocation].location.port
          Future.failed(new TimeoutException("Registration timed out"))
        }
      }
      // A spy of the driver's SparkEnv that returns this tracker stands in for an executor's.
      val env = SparkEnv.get
      val executorEnv = spy(env)
      doReturn(Some(tracker), Seq.empty: _*).when(executorEnv).streamingShuffleOutputTracker
      val rdd = sc.parallelize(1 to 4).map(x => (x, x))
      val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(1))
      SparkEnv.set(executorEnv)
      val e = try {
        intercept[SparkException] {
          new StreamingShuffleWriter[Int, Int](
            new StreamingShuffleHandle(0, dep), 0, createTaskContext(sc.conf, 0))
        }
      } finally {
        SparkEnv.set(env)
      }
      assert(e.getMessage.contains("Error communicating with StreamingShuffleOutputTracker"))
      assert(port > 0)
      intercept[ConnectException] {
        new Socket(InetAddress.getLoopbackAddress, port).close()
      }
    }
  }

  test("SPARK-62911: writer cancels its shards' connection futures when its server fails " +
    "to start") {
    val conf = newConf().set("spark.streaming-shuffle-writer-0-0.io.mode", "invalid")
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", conf)) { sc =>
      val rdd = sc.parallelize(1 to 4).map(x => (x, x))
      val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(1))
      val context = createTaskContext(sc.conf, 0)
      // The constructor fails, so pass the handler to see the future the shard waits on.
      val handler = new StreamingShuffleServerHandler(
        (_: Int, _: Long) => (), 0, 1, context, new ErrorNotifier())
      intercept[IllegalArgumentException] {
        new StreamingShuffleWriter[Int, Int](
          new StreamingShuffleHandle(0, dep), 0, context, Some(handler))
      }
      assert(handler.futureClients(0).isCompletedExceptionally)
    }
  }

  test("untimed hash writer releases partial routes before waiting for the only shared slab") {
    val conf = newConf().set(STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE, 4096)
      .set(STREAMING_SHUFFLE_NETWORK_BUFFER_MAX_WAIT_TIME_MS, 0L)
      .set(STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
      .set("spark.shuffle.streaming.rawBufferPoolMaxMemory", "4096")
    withSpark(new SparkContext("local", "untimed-writer-pressure", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val server = new StreamingShuffleExecutorServer()
      val writer = newWriter(sc, context, sharedServer = Some(server), numPartitions = 2)
      val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
      try {
        val received = Array.fill(2)(new AtomicInteger())
        for (id <- 0 until 2) {
          val client = bindMockClient(writer, id) { sent =>
            val view = sent.duplicate()
            while (view.isReadable) {
              if (StreamingShuffleMessageType.decode(view.getInt(view.readerIndex())) ==
                  StreamingShuffleMessageType.DATA_MESSAGE_UNSAFE_ROW) {
                received(id).incrementAndGet()
              }
              view.skipBytes(StreamingShuffleUtils.frameLength(view))
            }
          }
          writer.transportServerHandler.handleMessage(
            client, new CreditControlMessage(0, 0, id, -(1 << 20)))
        }
        val finished = worker.submit(new Runnable {
          override def run(): Unit = writer.write(Iterator((0, 10), (1, 11), (0, 12)))
        })
        finished.get(10, TimeUnit.SECONDS)
        eventually(Timeout(10.seconds)) { assert(received.forall(_.get() > 0)) }
      } finally {
        worker.shutdownNow()
        context.markTaskCompleted(None)
        server.close()
      }
    }
  }

  // Builds a writer against a freshly registered shuffle. The caller must run
  // this inside a withSpark block and must eventually call context.markTaskCompleted(None) to
  // tear down the Netty server the writer starts in its constructor.
  private def newWriter(
      sc: SparkContext,
      context: TaskContext,
      errorNotifier: ErrorNotifier = new ErrorNotifier(),
      sharedServer: Option[StreamingShuffleExecutorServer] = None,
      numPartitions: Int = 1)
      : StreamingShuffleWriter[Int, Int] = {
    SparkEnv.get.streamingShuffleOutputTracker.get
      .asInstanceOf[StreamingShuffleOutputTrackerMaster]
      .registerShuffle(shuffleId = 0, numMaps = 1, numReduces = numPartitions, jobId = 0)
    val rdd = sc.parallelize(1 to 4).map(x => (x, x))
    val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(numPartitions))
    val handle = new StreamingShuffleHandle(0, dep)
    new StreamingShuffleWriter[Int, Int](
      handle, 0, context, sharedExecutorServer = sharedServer, errorNotifier = errorNotifier)
  }

  // A mock TransportClient whose send(ByteBuf) invokes `onSend` and then completes the write
  // successfully (its returned ChannelFuture reports isSuccess = true so the writer's normal
  // done()/buffer-recycling path runs). Binding it into a shard's futureClients makes the shard
  // send directly to this mock instead of over the network.
  private def bindMockClient(
      writer: StreamingShuffleWriter[Int, Int],
      shardId: Int,
      completeWrites: Boolean = true)(onSend: ByteBuf => Unit): TransportClient = {
    val client = mock[TransportClient]
    val channel = mock[Channel]
    val channelConfig = mock[ChannelConfig]
    when(client.getChannel).thenReturn(channel)
    when(channel.config).thenReturn(channelConfig)
    val succeededFuture = mock[ChannelFuture]
    when(succeededFuture.isSuccess).thenReturn(true)
    when(succeededFuture.addListener(any[GenericFutureListener[ChannelFuture]]))
      .thenAnswer { invocation =>
        if (completeWrites) {
          invocation.getArgument[GenericFutureListener[ChannelFuture]](0)
            .operationComplete(succeededFuture)
        }
        succeededFuture
      }
    when(client.send(any[ByteBuf])).thenAnswer { invocation =>
      val sent = invocation.getArgument[ByteBuf](0)
      onSend(sent)
      // Emulate the transport's ownership transfer: the real send(ByteBuf) releases the buffer
      // once the write completes, dropping the composite's retainedSlice on the data buffer so
      // rawBuffer.refCnt() is back to 1 at the done() callback (the normal recycling path).
      sent.release()
      succeededFuture
    }
    writer.transportServerHandler.futureClients(shardId).complete(client)
    client
  }

  test("termination repair closes stale replay and write-completion fences") {
    withSpark(new SparkContext("local", "ordered-terminal-repair", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        val sends = new java.util.concurrent.atomic.AtomicInteger()
        val client = bindMockClient(writer, 0, completeWrites = false) {
          _ => sends.incrementAndGet()
        }
        writer.transportServerHandler.handleMessage(
          client, new CreditControlMessage(0, 0, 0, 1))

        writer.shards(0).send(new TerminationControlMessage(0, 0))
        eventually(Timeout(10.seconds)) { sends.get() shouldBe 1 }

        // Model a replay callback that installed its fence but lost the corresponding action.
        // The repair must use the shard queue to preserve ordering and clear that stale fence.
        writer.shards(0).beginReplay(client)
        writer.shards(0).retryUnackedTermination() shouldBe 1
        eventually(Timeout(10.seconds)) { sends.get() shouldBe 2 }

        // Finishing the replay action must clear its retry fence even without a write callback.
        eventually(Timeout(10.seconds)) {
          writer.shards(0).retryUnackedTermination() shouldBe 1
        }
        eventually(Timeout(10.seconds)) { sends.get() shouldBe 3 }
        writer.shards(0).markTerminationAck(client)
        writer.shards(0).retryUnackedTermination() shouldBe 0
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("a synchronous transport failure is surfaced through the ErrorNotifier") {
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val errorNotifier = new ErrorNotifier()
      try {
        val writer = newWriter(sc, context, errorNotifier)
        // Bind a client whose send throws synchronously; the shard's send must record the failure
        // via the ErrorNotifier and rethrow.
        val client = mock[TransportClient]
        val channel = mock[Channel]
        val channelConfig = mock[ChannelConfig]
        when(client.getChannel).thenReturn(channel)
        when(channel.config).thenReturn(channelConfig)
        when(client.send(any[ByteBuf])).thenThrow(new RuntimeException("send failed"))
        writer.transportServerHandler.futureClients(0).complete(client)

        writer.shards(0).send(new TerminationControlMessage(0, 0))
        eventually(Timeout(10.seconds)) {
          writer.errorNotifier.getError() shouldBe defined
          writer.errorNotifier.getError().get.getMessage should include("send failed")
        }
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("an asynchronous write failure is surfaced through the ErrorNotifier") {
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val errorNotifier = new ErrorNotifier()
      try {
        val writer = newWriter(sc, context, errorNotifier)
        // Bind a client whose send is accepted but whose write completes unsuccessfully (the
        // common network-failure case). The shard's send-completion listener must record the
        // future's cause via the ErrorNotifier.
        val client = mock[TransportClient]
        val channel = mock[Channel]
        val channelConfig = mock[ChannelConfig]
        when(client.getChannel).thenReturn(channel)
        when(channel.config).thenReturn(channelConfig)
        val failedFuture = mock[ChannelFuture]
        when(failedFuture.isSuccess).thenReturn(false)
        when(failedFuture.cause()).thenReturn(new RuntimeException("write failed"))
        when(failedFuture.addListener(any[GenericFutureListener[ChannelFuture]]))
          .thenAnswer { invocation =>
            invocation.getArgument[GenericFutureListener[ChannelFuture]](0)
              .operationComplete(failedFuture)
            failedFuture
          }
        when(client.send(any[ByteBuf])).thenAnswer { invocation =>
          // The transport frees the buffer on completion, including on a failed write.
          invocation.getArgument[ByteBuf](0).release()
          failedFuture
        }
        writer.transportServerHandler.futureClients(0).complete(client)

        writer.shards(0).send(new TerminationControlMessage(0, 0))

        eventually(Timeout(10.seconds)) {
          writer.errorNotifier.getError() shouldBe defined
          writer.errorNotifier.getError().get.getMessage should include("write failed")
        }
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("SPARK-62720: an exception on a connection that is not a registered reader " +
    "does not fail the writer") {
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        // The reader of partition 0 is already registered on its own connection.
        bindMockClient(writer, 0)(_ => ())
        // A client of another service that reaches this port after the OS reused it sends bytes
        // that are not a Spark frame, so the frame decoder fails on that connection.
        val socket = new Socket(InetAddress.getLoopbackAddress, writer.server.getPort)
        try {
          socket.setSoTimeout(10000)
          socket.getOutputStream.write("GET / HTTP/1.1\r\n\r\n".getBytes(UTF_8))
          // The server closes the connection after the handler sees the exception.
          socket.getInputStream.read() should be(-1)
        } finally {
          socket.close()
        }
        writer.errorNotifier.getError() shouldBe empty
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("SPARK-62720: an exception on a registered reader's connection is surfaced " +
    "through the ErrorNotifier") {
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        bindMockClient(writer, 0)(_ => ())
        val client = writer.transportServerHandler.futureClients(0).join()

        writer.transportServerHandler.exceptionCaught(new IOException("Connection reset"), client)

        writer.errorNotifier.getError() shouldBe defined
        writer.errorNotifier.getError().get.getMessage should include("Connection reset")
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  // Runs `f` with a new connection to the writer that runs no client bootstrap, as a client that
  // does not know the authentication secret would.
  private def withConnection(writer: StreamingShuffleWriter[Int, Int])(
      f: TransportClient => Unit): Unit = {
    val transportContext = new TransportContext(
      SparkTransportConf.fromSparkConf(new SparkConf(), "test"), new NoOpRpcHandler())
    val clientFactory = transportContext.createClientFactory()
    try {
      f(clientFactory.createClient(
        InetAddress.getLoopbackAddress.getHostAddress, writer.server.getPort))
    } finally {
      clientFactory.close()
      transportContext.close()
    }
  }

  private def encode(message: StreamingShuffleMessage): ByteBuf = {
    val buf = Unpooled.compositeBuffer().capacity(message.headerLength())
    message.encode(buf)
    buf
  }

  private def terminationAck(seqNum: Long): TerminationAckMessage = {
    val ack = new TerminationAckMessage(0, 0)
    ack.setSeqNum(seqNum)
    ack
  }

  test("SPARK-62760: with spark.authenticate, a client without the secret can neither " +
    "register as a reader nor fail the writer") {
    val conf = newConf().set(NETWORK_AUTH_ENABLED, true).set(AUTH_SECRET, "secret")
    // A local SparkContext stores its auth secret in the current user's credentials, which
    // outlive this test, so run it as a test user.
    val connectWithoutSecret: PrivilegedExceptionAction[Unit] = () =>
      withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", conf)) { sc =>
        val context = createTaskContext(sc.conf, 0)
        try {
          val writer = newWriter(sc, context)
          withConnection(writer) { client =>
            client.send(encode(new CreditControlMessage(0, 0, 1))).sync()
            client.send(encode(terminationAck(12345L))).sync()
            // The writer handles the messages of a connection in order, so once it fails this
            // request, it has handled the messages above.
            intercept[RuntimeException](client.sendRpcSync(ByteBuffer.allocate(1), 10000))
          }
          writer.transportServerHandler.futureClients(0).isDone shouldBe false
          writer.errorNotifier.getError() shouldBe empty
        } finally {
          context.markTaskCompleted(None)
        }
      }
    UserGroupInformation.createUserForTesting("authTest", Array()).doAs(connectWithoutSecret)
  }

  test("SPARK-62760: without spark.authenticate, a reader registers without a handshake") {
    val conf = newConf().set(NETWORK_AUTH_ENABLED, false)
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        withConnection(writer) { client =>
          client.send(encode(new CreditControlMessage(0, 0, 1))).sync()
          eventually(Timeout(10.seconds)) {
            writer.transportServerHandler.futureClients(0).isDone shouldBe true
          }
        }
        writer.transportServerHandler.futureClients(0).isCompletedExceptionally shouldBe false
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  // Sends `payload` on a connection that is not the one registered as the reader of partition 0,
  // and checks that the writer closes that connection without failing or acting for the reader.
  private def checkRejectedFromAnotherConnection(payload: => ByteBuf): Unit = {
    val conf = newConf().set(NETWORK_AUTH_ENABLED, false)
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        bindMockClient(writer, 0)(_ => ())
        val reader = writer.transportServerHandler.futureClients(0).join()
        withConnection(writer) { client =>
          client.send(payload).sync()
          eventually(Timeout(10.seconds)) {
            client.isActive shouldBe false
          }
        }
        writer.transportServerHandler.futureClients(0).join() should be theSameInstanceAs reader
        writer.allAcksReceived.getCount shouldBe 1
        writer.errorNotifier.getError() shouldBe empty
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("SPARK-62760: a connection that is not the reader's cannot ack termination for it") {
    // The sequence number matches what the writer has sent to the reader so far.
    checkRejectedFromAnotherConnection(encode(terminationAck(-1L)))
  }

  test("SPARK-62760: a connection cannot register as a reader that is already registered") {
    checkRejectedFromAnotherConnection(encode(new CreditControlMessage(0, 0, 1)))
  }

  test("SPARK-62760: a registration with an out-of-range reader id does not fail the writer") {
    checkRejectedFromAnotherConnection(encode(new CreditControlMessage(0, 1, 1)))
  }

  test("SPARK-62760: an undecodable message from a connection that is not a reader's " +
    "does not fail the writer") {
    checkRejectedFromAnotherConnection(Unpooled.copyInt(0))
  }

  test("writer fails when a reader does not connect before timeout") {
    val conf = newConf()
      .set(STREAMING_SHUFFLE_WRITER_CONNECTION_TIMEOUT_MS, 100L)
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        val error = intercept[SparkRuntimeException] {
          writer.write(Iterator.empty)
        }
        checkError(
          exception = error,
          condition = "STREAMING_SHUFFLE_WRITER_CONNECTION_TIMEOUT",
          sqlState = "XXKST",
          parameters = Map(
            "shuffleId" -> "0",
            "writerId" -> "0",
            "readerId" -> "0",
            "timeoutMs" -> "100"))
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("writer surfaces a reader connection timeout from the flush thread") {
    val timeoutMs = 100L
    val flushIntervalMs = 200L
    val conf = newConf()
      .set(STREAMING_SHUFFLE_WRITER_CONNECTION_TIMEOUT_MS, timeoutMs)
      .set(STREAMING_SHUFFLE_NETWORK_BUFFER_MAX_WAIT_TIME_MS, flushIntervalMs)
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        val records = Iterator((1, 1), (2, 2)).map { record =>
          if (record._1 == 2) {
            // Block before yielding the second record until the flush thread observes the
            // connection timeout while sending the first record.
            eventually(Timeout(10.seconds)) {
              writer.errorNotifier.getError() shouldBe defined
            }
          }
          record
        }
        val error = intercept[SparkRuntimeException] {
          writer.write(records)
        }
        checkError(
          exception = error,
          condition = "STREAMING_SHUFFLE_WRITER_CONNECTION_TIMEOUT",
          sqlState = "XXKST",
          parameters = Map(
            "shuffleId" -> "0",
            "writerId" -> "0",
            "readerId" -> "0",
            "timeoutMs" -> timeoutMs.toString))
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("raw buffer retirement removes the exact owner, not an equal cleared sibling") {
    val pool = new java.util.concurrent.LinkedBlockingDeque[ByteBuf]()
    val first = Unpooled.directBuffer(16)
    val sibling = Unpooled.directBuffer(16)
    try {
      first should equal(sibling)
      pool.offerLast(first)
      pool.offerLast(sibling)
      StreamingShuffleRawBufferPool.removeByIdentity(pool, first) shouldBe true
      (pool.pollLast() eq sibling) shouldBe true
      pool shouldBe empty

      // A concurrent drain may already have transferred the original buffer to another writer.
      // Its former owner must not remove an equal sibling and release that transferred buffer.
      pool.offerLast(sibling)
      StreamingShuffleRawBufferPool.removeByIdentity(pool, first) shouldBe false
      (pool.pollLast() eq sibling) shouldBe true
      first.refCnt() shouldBe 1
    } finally {
      first.release()
      sibling.release()
    }
  }

  test("cleanupResources releases queued pooled buffers") {
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val writer = newWriter(sc, context)
      val buf = Unpooled.buffer(16)
      writer.bufferPool.offerLast(buf)
      buf.refCnt() should be(1)
      writer.bufferPool.size() should be(1)

      // cleanupResources is idempotent; call it directly so we can observe the buffer's refcount.
      writer.cleanupResources()

      writer.bufferPool.size() should be(0)
      buf.refCnt() should be(0)
      // The task-completion listener will call cleanupResources again (a no-op now).
      context.markTaskCompleted(None)
    }
  }

  test("a retained raw buffer is not returned to the writer pool") {
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val writer = newWriter(sc, context)
      val buffer = Unpooled.directBuffer(
        sc.conf.get(STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE))
      val retained = buffer.retainedDuplicate()
      try {
        writer.shards(0).releaseRawBuffer(buffer)
        writer.bufferPool shouldBe empty
        retained.refCnt() shouldBe 1
      } finally {
        retained.release()
        context.markTaskCompleted(None)
      }
    }
  }

  test("checksum is computed and embedded in the DataMessage sent on the wire") {
    // Keep the wire bytes identical to the uncompressed record bytes whose checksum is stored in
    // DataMessage. Compression/decompression correctness is covered by the end-to-end suite.
    val conf = newConf()
      .set(STREAMING_SHUFFLE_CHECKSUM_ENABLED, true)
      .set(SHUFFLE_COMPRESS, false)
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        val sentBuffers = new java.util.concurrent.CopyOnWriteArrayList[ByteBuf]()
        // Capture a copy of every buffer the writer sends (the original is released by the
        // transport layer after the write completes). The send completes synchronously since the
        // client future is already resolved.
        bindMockClient(writer, 0) { buf => sentBuffers.add(buf.copy()) }

        // Serialize a record through the writer's own buffer/checksum path and send it.
        val tsBuffer = writer.TimestampedBuffer(Unpooled.directBuffer(1024))
        val serializationStream = tsBuffer.serializationStream.get
        (0 until 1000).foreach { value =>
          serializationStream.writeKey(value.asInstanceOf[Any])
          serializationStream.writeValue((value * 2).asInstanceOf[Any])
        }
        serializationStream.flush()
        writer.shards(0).send(tsBuffer)

        eventually(Timeout(10.seconds)) {
          sentBuffers.size() should be(1)
        }
        val decoded = StreamingShuffleMessage.decode(sentBuffers.get(0))
        decoded shouldBe a[DataMessage]
        val dataMessage = decoded.asInstanceOf[DataMessage]

        // The checksum embedded on the wire must match an independent CRC32C over the payload.
        // Compute the expected value with java.util.zip.CRC32C directly (not ShuffleChecksum) so
        // this stays independent of the production checksum wrapper.
        val payload = dataMessage.getRecordData()
        val expectedCrc = new CRC32C()
        expectedCrc.update(payload.nioBuffer(payload.readerIndex(), payload.readableBytes()))
        dataMessage.checksum should be(expectedCrc.getValue)
        dataMessage.checksum should not be 0L
        // The mock released the sent buffer (as the transport would), so the writer's normal
        // recycling path ran (rawBuffer.refCnt() == 1) and recorded no error.
        writer.errorNotifier.getError() shouldBe empty

        dataMessage.release()
        sentBuffers.forEach(_.release())
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("writer exits backpressure wait when task is interrupted") {
    val conf = newConf().set(STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE, 1024)
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        // Bind a client whose writes stay in flight (never firing the completion listener that
        // releases semaphore permits), so the writer blocks on backpressure in newBuffer().
        val client = mock[TransportClient]
        val channel = mock[Channel]
        val channelConfig = mock[ChannelConfig]
        val pendingFuture = mock[ChannelFuture]
        val inFlight = new java.util.concurrent.CopyOnWriteArrayList[ByteBuf]()
        val buffersSent = new java.util.concurrent.CountDownLatch(2)
        when(client.getChannel).thenReturn(channel)
        when(channel.config).thenReturn(channelConfig)
        when(pendingFuture.addListener(any[GenericFutureListener[ChannelFuture]]))
          .thenReturn(pendingFuture)
        when(client.send(any[ByteBuf])).thenAnswer { invocation =>
          inFlight.add(invocation.getArgument[ByteBuf](0))
          buffersSent.countDown()
          pendingFuture
        }
        writer.transportServerHandler.futureClients(0).complete(client)

        val interruptor = new Thread(() => {
          buffersSent.await(10, java.util.concurrent.TimeUnit.SECONDS)
          Thread.sleep(50)
          context.markInterrupted("job group cancelled")
        })
        interruptor.setDaemon(true)
        interruptor.start()
        try {
          val error = intercept[TaskKilledException] {
            writer.write((1 to 5000).iterator.map(i => (i, i)))
          }
          assert(error.reason == "job group cancelled")
        } finally {
          inFlight.forEach(_.release())
        }
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("shared task replay budget keeps 32 MiB in memory across 1024 partitions without spill") {
    val replayCapBytes = 64L << 20
    val frameSize = 128 << 10
    val numPartitions = 1024
    val activePartitions = 256 // 256 * 128 KiB = 32 MiB payload (< 64 MiB task replay cap)
    val conf = newConf()
      .set(SHUFFLE_COMPRESS, false)
      .set(STREAMING_SHUFFLE_WRITER_REPLAY_MAX_MEMORY, replayCapBytes)
      .set(STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE, frameSize)
      .set(STREAMING_SHUFFLE_WRITER_MAX_MEMORY, 512 << 20)
      .set(STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
    withSpark(new SparkContext("local[2]", "shared-task-replay-budget-1024", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val server = new StreamingShuffleExecutorServer()
      val writer = newWriter(
        sc, context, sharedServer = Some(server), numPartitions = numPartitions)
      val template = Array.tabulate[Byte](frameSize)(i => (i & 0x7f).toByte)
      try {
        (0 until activePartitions).foreach { p =>
          val buf = Unpooled.directBuffer(frameSize, frameSize)
          buf.writeBytes(template)
          val msg = new DataMessage(0, 0, p, frameSize, buf, 0L)
          buf.release()
          writer.shards(p).send(msg)
        }

        writer.replaySpilledBytesCount shouldBe 0L
        writer.taskReplayMemoryUsed.get() should be >= (activePartitions.toLong * frameSize)
        writer.taskReplayMemoryUsed.get() should be <= replayCapBytes

        // Late readers connect and receive all 256 frames from in-memory replay history.
        val receivedFrames = new AtomicInteger(0)
        (0 until activePartitions).foreach { p =>
          val client = bindMockClient(writer, p) { sent =>
            val decoded = StreamingShuffleMessage.decode(sent.duplicate())
            decoded shouldBe a[DataMessage]
            val dm = decoded.asInstanceOf[DataMessage]
            dm.dataSize shouldBe frameSize
            dm.getRecordData().getByte(0) shouldBe 0.toByte
            dm.getRecordData().getByte(127) shouldBe 127.toByte
            dm.release()
            receivedFrames.incrementAndGet()
          }
          writer.transportServerHandler.handleMessage(
            client, new CreditControlMessage(0, 0, p, -(1 << 20)))
        }
        eventually(Timeout(15.seconds)) {
          receivedFrames.get() shouldBe activePartitions
        }
      } finally {
        // Relaxed writers keep replay history alive after normal task completion until either all
        // expected routes ACK or the writer is cancelled/cleaned up.
        context.markTaskFailed(new RuntimeException("test cleanup"))
        context.markTaskCompleted(None)
        server.close()
      }
      eventually(Timeout(10.seconds)) {
        writer.taskReplayMemoryUsed.get() shouldBe 0L
      }
    }
  }

  test("writer exits termination-ack wait when task is interrupted") {
    withSpark(new SparkContext("local", "StreamingShuffleWriterSuite", newConf())) { sc =>
      val context = createTaskContext(sc.conf, 0)
      try {
        val writer = newWriter(sc, context)
        val termSent = new java.util.concurrent.CountDownLatch(1)
        bindMockClient(writer, 0) { buf =>
          val decoded = StreamingShuffleMessage.decode(buf.copy())
          try {
            if (decoded.isInstanceOf[TerminationControlMessage]) {
              termSent.countDown()
            }
          } finally {
            decoded.release()
          }
        }
        val interruptor = new Thread(() => {
          termSent.await(10, java.util.concurrent.TimeUnit.SECONDS)
          Thread.sleep(50)
          context.markInterrupted("job group cancelled")
        })
        interruptor.setDaemon(true)
        interruptor.start()
        val error = intercept[TaskKilledException] {
          writer.write(Iterator.single((1, 2)))
        }
        assert(error.reason == "job group cancelled")
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("shared task replay budget spills excess above cap and reclaims bytes on trim and close") {
    val frameSize = 64 << 10
    val replayCapBytes = 256L << 10 // ~4 frames across the entire 32-partition writer task
    val numPartitions = 32
    val conf = newConf()
      .set(SHUFFLE_COMPRESS, false)
      .set(STREAMING_SHUFFLE_WRITER_REPLAY_MAX_MEMORY, replayCapBytes)
      .set(STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE, frameSize)
      .set(STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, true)
      .set(STREAMING_SHUFFLE_WRITER_LINGER_AFTER_TERMINATION_MS, 0L)
    withSpark(new SparkContext("local[2]", "shared-task-replay-evict-and-trim", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val writer = newWriter(sc, context, numPartitions = numPartitions)
      val template = Array.tabulate[Byte](frameSize)(i => ((i * 3) & 0x7f).toByte)
      try {
        // Emit 3 frames on different shards: fits inside 256 KiB task budget with 0 spill.
        (0 until 3).foreach { p =>
          val buf = Unpooled.directBuffer(frameSize, frameSize)
          buf.writeBytes(template)
          val msg = new DataMessage(0, 0, p, frameSize, buf, 0L)
          buf.release()
          writer.shards(p).send(msg)
        }
        writer.replaySpilledBytesCount shouldBe 0L
        writer.taskReplayMemoryUsed.get() should be > (3L * frameSize)
        writer.taskReplayMemoryUsed.get() should be <= replayCapBytes

        // Emit 5 more frames across shards 3..7: exceeds 256 KiB cap and spills excess to disk.
        (3 until 8).foreach { p =>
          val buf = Unpooled.directBuffer(frameSize, frameSize)
          buf.writeBytes(template)
          val msg = new DataMessage(0, 0, p, frameSize, buf, 0L)
          buf.release()
          writer.shards(p).send(msg)
        }
        writer.replaySpilledBytesCount should be > (4L * frameSize)
        writer.taskReplayMemoryUsed.get() should be <= replayCapBytes

        // Verify all 8 shards (both in-memory and spilled) replay intact to late readers.
        val replayed = new AtomicInteger(0)
        (0 until numPartitions).foreach { p =>
          val client = bindMockClient(writer, p) { sent =>
            val view = sent.duplicate()
            while (view.isReadable) {
              val frameLen = StreamingShuffleUtils.frameLength(view)
              val decoded = StreamingShuffleMessage.decode(view.readSlice(frameLen))
              decoded match {
                case dm: DataMessage =>
                  dm.dataSize shouldBe frameSize
                  dm.getRecordData().getByte(10) shouldBe template(10)
                  replayed.incrementAndGet()
                case _ =>
              }
              decoded.release()
            }
          }
          writer.transportServerHandler.handleMessage(
            client, new CreditControlMessage(0, 0, p, 1))
        }
        eventually(Timeout(10.seconds)) {
          replayed.get() shouldBe 8
        }
        // Once all 32 expected readers are connected, closing shards 0..7 flushes and trims all
        // replayed 64 KiB data frames, leaving only the 24-byte unacked terminal control frames,
        // and freeing that reclaimed budget for other shards before task completion resets to 0.
        (0 until 8).foreach(p => writer.shards(p).close())
        eventually(Timeout(10.seconds)) {
          writer.taskReplayMemoryUsed.get() should be < 1024L
        }
      } finally {
        context.markTaskCompleted(None)
      }
      writer.taskReplayMemoryUsed.get() shouldBe 0L
    }
  }

  test("disabled writer replay memory limit (0) keeps frames in memory without spilling") {
    val frameSize = 64 << 10
    val conf = newConf()
      .set(SHUFFLE_COMPRESS, false)
      .set(STREAMING_SHUFFLE_WRITER_REPLAY_MAX_MEMORY, 0L)
      .set(STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE, frameSize)
    withSpark(new SparkContext("local", "disabled-replay-cap", conf)) { sc =>
      val context = createTaskContext(sc.conf, 0)
      val writer = newWriter(sc, context, numPartitions = 16)
      try {
        (0 until 4).foreach { p =>
          val buf = Unpooled.directBuffer(frameSize, frameSize)
          buf.writeZero(frameSize)
          val msg = new DataMessage(0, 0, p, frameSize, buf, 0L)
          buf.release()
          writer.shards(p).send(msg)
        }
        writer.replaySpilledBytesCount shouldBe 0L
        writer.taskReplayMemoryUsed.get() should be > (4L * frameSize)
      } finally {
        context.markTaskCompleted(None)
      }
      writer.taskReplayMemoryUsed.get() shouldBe 0L
    }
  }
}
