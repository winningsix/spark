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

import java.io.RandomAccessFile
import java.util.Properties
import java.util.concurrent.{Callable, CompletableFuture, CompletionException, CountDownLatch, ExecutionException, Executors, LinkedBlockingQueue, TimeoutException, TimeUnit}
import java.util.concurrent.atomic.AtomicInteger

import scala.concurrent.{ExecutionContext, Future, Promise}
import scala.concurrent.duration._
import scala.reflect.ClassTag

import io.netty.buffer.Unpooled
import org.apache.logging.log4j.Level
import org.apache.logging.log4j.core.LogEvent
import org.apache.logging.log4j.core.appender.AbstractAppender
import org.apache.logging.log4j.core.config.Property
import org.mockito.Mockito.when
import org.scalatest.concurrent.Eventually.{eventually, interval, timeout}
import org.scalatest.matchers.should.Matchers
import org.scalatestplus.mockito.MockitoSugar

import org.apache.spark._
import org.apache.spark.LocalSparkContext.withSpark
import org.apache.spark.internal.config.{SHUFFLE_MANAGER_INCREMENTAL,
  STREAMING_SHUFFLE_READER_MAX_MEMORY,
  STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED,
  STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED,
  STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS}
import org.apache.spark.memory.{TaskMemoryManager, TestMemoryManager, UnifiedMemoryManager}
import org.apache.spark.metrics.MetricsSystem
import org.apache.spark.network.client.TransportClient
import org.apache.spark.network.shuffle.streaming.{DataMessage, StreamingShuffleMessage, TerminationControlMessage}
import org.apache.spark.rpc.{RpcAddress, RpcEndpointRef, RpcTimeout}
import org.apache.spark.shuffle.ShuffleHandle
import org.apache.spark.shuffle.streaming.StreamingShuffleManager.QUERY_ID_PROPERTY_KEY
import org.apache.spark.util.{ErrorNotifier, ThreadUtils}

/**
 * Reader-side unit tests that do not require a shuffle writer. End-to-end writer <-> reader
 * behavior is covered by `StreamingShuffleSuite` in the tests PR of this stack.
 */
class StreamingShuffleReaderSuite
  extends SparkFunSuite
  with LocalSparkContext
  with Matchers
  with MockitoSugar {

  private def newConf(): SparkConf =
    // StreamingShuffleManager is pipelined, so it belongs in the incremental slot (the default
    // spark.shuffle.manager must be a BlockingShuffleManager). This is what initializes the
    // streaming output tracker that the reader constructor asserts.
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

  // A minimal DataMessage that is only used to exercise the iterator factory's type dispatch;
  // its contents are never decoded here because handleDataMessage is stubbed in these tests.
  private def emptyDataMessage(): DataMessage =
    new DataMessage(0, 0, 0, Unpooled.EMPTY_BUFFER, 0L)

  // The iterator factory drives four collaborators; these tests supply in-memory fakes for all of
  // them so the reader's consumer-loop control flow can be verified without Netty or a SparkEnv.
  private val factory = new StreamingShuffleReaderIteratorFactory()

  // Counts the log events at `level` whose message contains `substring`. Unlike LogAppender it
  // keeps no events and has no cap, so it can count a high-rate stream of identical messages.
  private class CountingAppender(substring: String, level: Level)
      extends AbstractAppender("countingAppender", null, null, true, Property.EMPTY_ARRAY) {
    val count = new AtomicInteger(0)
    override def append(event: LogEvent): Unit = {
      if (event.getLevel == level && event.getMessage.getFormattedMessage.contains(substring)) {
        count.incrementAndGet()
      }
    }
  }

  // Constructs a reader for `shuffleId`, starts its task-discovery thread, runs `f`, then
  // completes the task so the discovery thread is shut down.
  private def withReader(sc: SparkContext, shuffleId: Int)(f: => Unit): Unit = {
    val rdd = sc.parallelize(1 to 4).map(x => (x, x))
    val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(2))
    val handle = new StreamingShuffleHandle(shuffleId, dep)
    val context = createTaskContext(sc.conf, 0)
    try {
      new StreamingShuffleManager().getReader[Int, Int](handle, 0, 1, 0, 1, context, null)
        .asInstanceOf[StreamingShuffleReader[Int, Int]]
        .ensureStarted()
      f
    } finally {
      context.markTaskCompleted(None)
    }
  }

  // Waits for the first event counted by `appender`, then returns how many more it counts
  // within `window`. Used to check that a periodic log is not emitted on every poll.
  private def countAfterFirst(appender: CountingAppender, window: FiniteDuration): Int = {
    eventually(timeout(10.seconds), interval(10.milliseconds)) {
      assert(appender.count.get() > 0)
    }
    val start = appender.count.get()
    Thread.sleep(window.toMillis)
    appender.count.get() - start
  }

  private def location(mapIndex: Int): StreamingShuffleTaskLocation =
    StreamingShuffleTaskLocation("executor-1", "writer-host", 7337, mapIndex)

  test("spilled queue data frees payload but defers producer credit until consumption") {
    withTempDir { spillDir =>
      val queue = new StreamingShuffleMessageQueue(1L, Some(spillDir))
      val payloadReleases = new AtomicInteger(0)
      val creditReleases = new AtomicInteger(0)
      val bytes = Array.fill[Byte](128)(1)
      val buffer = Unpooled.wrappedBuffer(bytes)
      val data = new DataMessage(0, 0, bytes.length, buffer, 0L)
      buffer.release()
      data.setResourceReleaseCallback(() => payloadReleases.incrementAndGet())
      data.setReleaseCallback(() => creditReleases.incrementAndGet())

      try {
        queue.put(data)
        queue.spilledBytesCount shouldBe bytes.length.toLong
        payloadReleases.get() shouldBe 1
        creditReleases.get() shouldBe 0

        queue.take().release()
        creditReleases.get() shouldBe 1
      } finally {
        StreamingShuffleReceiveService.closeQueue(queue)
      }
    }
  }

  test("prepared inboxes share executor memory until consumption, independent of task cleanup") {
    withTempDir { spillDir =>
      val manager = new UnifiedMemoryManager(new SparkConf(false), 1024L, 0L, 1)
      val first = new StreamingShuffleMessageQueue(1024L, Some(spillDir), Some(manager))
      val second = new StreamingShuffleMessageQueue(1024L, Some(spillDir), Some(manager))
      val credits = new AtomicInteger(0)
      val resources = new AtomicInteger(0)
      def message(): DataMessage = {
        val buffer = Unpooled.wrappedBuffer(Array.fill[Byte](400)(7))
        val data = new DataMessage(0, 0, 400, buffer, 0L)
        buffer.release()
        data.setResourceReleaseCallback(() => resources.incrementAndGet())
        data.setReleaseCallback(() => credits.incrementAndGet())
        data
      }
      try {
        first.put(message())
        second.put(message())
        manager.executionMemoryUsed shouldBe 400L
        first.spilledBytesCount shouldBe 0L
        second.spilledBytesCount shouldBe 400L
        resources.get() shouldBe 1
        credits.get() shouldBe 0
        new TaskMemoryManager(manager, 1L).cleanUpAllAllocatedMemory()
        manager.executionMemoryUsed shouldBe 400L
        val input = first.take()
        try {
          first.queuedMemoryBytesCount shouldBe 0L
          manager.executionMemoryUsed shouldBe 400L
        } finally {
          input.release()
        }
        manager.executionMemoryUsed shouldBe 0L
        resources.get() shouldBe 2
        val spilled = second.take().asInstanceOf[DataMessage]
        try {
          spilled.data.getByte(spilled.data.readerIndex()) shouldBe 7.toByte
          credits.get() shouldBe 1
        } finally {
          spilled.release()
        }
        credits.get() shouldBe 2
        // A later task wave can reuse the same budget.
        second.put(message())
        manager.executionMemoryUsed shouldBe 400L
      } finally {
        StreamingShuffleReceiveService.closeQueue(first)
        StreamingShuffleReceiveService.closeQueue(second)
      }
      manager.executionMemoryUsed shouldBe 0L
      credits.get() shouldBe 3
    }
  }

  test("cancelling a spilled inbox releases credit without reading its spill file") {
    withTempDir { spillDir =>
      val queue = new StreamingShuffleMessageQueue(1L, Some(spillDir))
      val credits = new AtomicInteger(0)
      (1 to 3).foreach { _ =>
        val buffer = Unpooled.wrappedBuffer(Array.fill[Byte](128)(1))
        val data = new DataMessage(0, 0, 128, buffer, 0L)
        buffer.release()
        data.setReleaseCallback(() => credits.incrementAndGet())
        queue.put(data)
      }
      // Cleanup must not deserialize or even read these now-unused records.
      spillDir.listFiles().foreach { file =>
        val truncated = new RandomAccessFile(file, "rw")
        try truncated.setLength(0L) finally truncated.close()
      }
      StreamingShuffleReceiveService.closeQueue(queue)
      credits.get() shouldBe 3
      queue.size() shouldBe 0
      queue.queuedMemoryBytesCount shouldBe 0L
      spillDir.listFiles() shouldBe empty
      StreamingShuffleReceiveService.closeQueue(queue)
      credits.get() shouldBe 3
    }
  }

  test("inbox cancellation fences concurrent and late network publication") {
    withTempDir { spillDir =>
      val manager = new UnifiedMemoryManager(new SparkConf(false), 1024L, 0L, 1)
      val queue = new StreamingShuffleMessageQueue(1024L, Some(spillDir), Some(manager))
      val credits = new AtomicInteger(0)
      val pool = Executors.newSingleThreadExecutor()
      val started = new CountDownLatch(1)
      def publish(): Unit = {
        val buffer = Unpooled.wrappedBuffer(Array.fill[Byte](400)(1))
        val message = new DataMessage(0, 0, 400, buffer, 0L)
        buffer.release()
        message.setReleaseCallback(() => credits.incrementAndGet())
        queue.put(message)
      }
      try {
        val producer = pool.submit(new Runnable {
          override def run(): Unit = {
            started.countDown()
            (1 to 100).foreach(_ => publish())
          }
        })
        assert(started.await(10, TimeUnit.SECONDS))
        StreamingShuffleReceiveService.closeQueue(queue)
        producer.get(10, TimeUnit.SECONDS)
        publish()
        manager.executionMemoryUsed shouldBe 0L
        queue.size() shouldBe 0
        credits.get() shouldBe 101
        spillDir.listFiles() shouldBe empty
      } finally {
        pool.shutdownNow()
        StreamingShuffleReceiveService.closeQueue(queue)
      }
    }
  }

  test("inbox cleanup releases every reservation even if credit callbacks fail") {
    withTempDir { spillDir =>
      val manager = new UnifiedMemoryManager(new SparkConf(false), 1024L, 0L, 1)
      val queue = new StreamingShuffleMessageQueue(1024L, Some(spillDir), Some(manager))
      val failure = new IllegalStateException("injected credit callback failure")
      val credits = new AtomicInteger(0)
      (1 to 3).foreach { _ =>
        val buffer = Unpooled.wrappedBuffer(Array.fill[Byte](400)(1))
        val message = new DataMessage(0, 0, 400, buffer, 0L)
        buffer.release()
        message.setReleaseCallback(() => {
          credits.incrementAndGet()
          throw failure
        })
        queue.put(message)
      }
      val thrown = intercept[IllegalStateException] {
        StreamingShuffleReceiveService.closeQueue(queue)
      }
      assert(thrown eq failure)
      credits.get() shouldBe 3
      manager.executionMemoryUsed shouldBe 0L
      queue.size() shouldBe 0
      spillDir.listFiles() shouldBe empty
      StreamingShuffleReceiveService.closeQueue(queue)
    }
  }

  test("receive session discovers each logical writer once across incremental snapshots") {
    var initialized = 0
    var discoveriesFinished = 0
    var connected = Set.empty[Long]
    val session = new StreamingShuffleReceiveSession(
      7, new ErrorNotifier(), (_, _, _) => (), () => discoveriesFinished += 1)
    def discover(locations: Map[Long, StreamingShuffleTaskLocation]): Unit = {
      session.onWriterSnapshot(ShuffleLocationResponse(locations, 2), _ => initialized += 1) {
        fresh => fresh.map { case (writerId, _) =>
          connected += writerId
          session.registerRoute(
            writerId, mock[TransportClient], mock[StreamingShuffleClientHandler])
          writerId -> CompletableFuture.completedFuture[Void](null)
        }
      }
    }
    try {
      discover(Map(1L -> location(0)))
      session.isDiscoveryFinished shouldBe false
      discoveriesFinished shouldBe 0
      discover(Map(2L -> location(0), 3L -> location(1)))
      connected shouldBe Set(1L, 3L)
      initialized shouldBe 1
      discoveriesFinished shouldBe 1
      session.isDiscoveryFinished shouldBe true
      session.awaitConnections()
      discover(Map(4L -> location(1)))
      connected shouldBe Set(1L, 3L)
    } finally {
      session.close()
    }
    discoveriesFinished shouldBe 1
  }

  test("receive session rejects changed writer counts and excess logical writers") {
    val session = new StreamingShuffleReceiveSession(7, new ErrorNotifier(), (_, _, _) => ())
    try {
      session.onWriterSnapshot(ShuffleLocationResponse(Map.empty, 2), _ => ())(_ => Map.empty)
      intercept[IllegalArgumentException] {
        session.onWriterSnapshot(ShuffleLocationResponse(Map.empty, 3), _ => ())(_ => Map.empty)
      }.getMessage should include("Writer count changed")
      intercept[IllegalArgumentException] {
        session.onWriterSnapshot(ShuffleLocationResponse(
          Map(1L -> location(0), 2L -> location(1), 3L -> location(2)), 2), _ => ()) { _ =>
          fail("Excess writer locations must be rejected before opening connections")
        }
      }.getMessage should include("too many writer locations")
    } finally {
      session.close()
    }
  }

  test("receive session requires all terminal ACKs before signaling drain readiness") {
    var ready = 0
    val session = new StreamingShuffleReceiveSession(
      7, new ErrorNotifier(), (_, _, _) => (), onDrainReady = () => ready += 1)
    try {
      session.onWriterSnapshot(ShuffleLocationResponse(Map.empty, 2), _ => ())(_ => Map.empty)
      session.onTerminationAck(1)
      session.onTerminationAck(1)
      ready shouldBe 0
      session.allTermAcksSentNotice.tryAcquire() shouldBe false
      session.onTerminationAck(2)
      ready shouldBe 1
      session.allTermAcksSentNotice.tryAcquire() shouldBe true
      session.onTerminationAck(2)
      session.allTermAcksSentNotice.tryAcquire() shouldBe false
      ready shouldBe 1
    } finally {
      session.close()
    }
  }

  test("receive session makes empty input drain-ready without terminal messages") {
    var ready = 0
    val session = new StreamingShuffleReceiveSession(
      7, new ErrorNotifier(), (_, _, _) => (), onDrainReady = () => ready += 1)
    try {
      val empty = ShuffleLocationResponse(Map.empty, 0)
      session.onWriterSnapshot(empty, _ => ())(_ => Map.empty)
      session.onWriterSnapshot(empty, _ => ())(_ => Map.empty)
      session.isDiscoveryFinished shouldBe true
      session.awaitConnections()
      ready shouldBe 1
    } finally {
      session.close()
    }
  }

  test("receive session releases both installed and late routes exactly once on close") {
    var released = Vector.empty[Long]
    val session = new StreamingShuffleReceiveSession(
      7, new ErrorNotifier(), (writerId, _, _) => released :+= writerId)
    session.registerRoute(1L, mock[TransportClient], mock[StreamingShuffleClientHandler])
    session.close()
    session.registerRoute(2L, mock[TransportClient], mock[StreamingShuffleClientHandler])
    session.close()
    released shouldBe Vector(1L, 2L)
    session.clients.isEmpty shouldBe true
    session.routes shouldBe empty
  }

  Seq(false, true).foreach { closed =>
    test(s"receive session handles connection failure after discovery (closed=$closed)") {
      var ready = 0
      val notifier = new ErrorNotifier()
      val session = new StreamingShuffleReceiveSession(
        7, notifier, (_, _, _) => (), onDrainReady = () => ready += 1)
      val connection = new CompletableFuture[Void]()
      val error = new IllegalStateException("connection failed")
      try {
        session.onWriterSnapshot(
          ShuffleLocationResponse(Map(1L -> location(0)), 1), _ => ()) { _ =>
          Map(1L -> connection)
        }
        session.isDiscoveryFinished shouldBe true
        ready shouldBe 0
        if (closed) session.close()
        connection.completeExceptionally(error)
        notifier.getError() shouldBe (if (closed) None else Some(error))
        ready shouldBe (if (closed) 0 else 1)
      } finally {
        session.close()
      }
    }
  }

  test("receive session publishes connection failure before releasing connection waiters") {
    val publicationStarted = new CountDownLatch(1)
    val allowPublication = new CountDownLatch(1)
    val publications = new AtomicInteger()
    val error = new SparkException("connection failed", new IllegalStateException("root cause"))
    val notifier = new ErrorNotifier() {
      override def markError(failure: Throwable): Unit = {
        publications.incrementAndGet()
        publicationStarted.countDown()
        assert(allowPublication.await(10, TimeUnit.SECONDS))
        super.markError(failure)
      }
    }
    val session = new StreamingShuffleReceiveSession(7, notifier, (_, _, _) => ())
    val connection = new CompletableFuture[Void]()
    val executor = Executors.newFixedThreadPool(2)
    try {
      // Prepared discovery can share one connection future across multiple writers.
      session.onWriterSnapshot(
          ShuffleLocationResponse(Map(1L -> location(0), 2L -> location(1)), 2), _ => ()) {
        _ => Map(1L -> connection, 2L -> connection)
      }
      val completion = executor.submit(new Runnable {
        override def run(): Unit = {
          connection.completeExceptionally(new CompletionException(error))
        }
      })
      assert(publicationStarted.await(10, TimeUnit.SECONDS))
      val waiter = executor.submit(new Callable[ExecutionException] {
        override def call(): ExecutionException = {
          intercept[ExecutionException] { session.awaitConnections() }
        }
      })
      // A failed raw future is not enough: its original error must be visible first.
      intercept[TimeoutException] { waiter.get(1, TimeUnit.SECONDS) }
      notifier.getError() shouldBe None
      allowPublication.countDown()
      val wrapper = waiter.get(10, TimeUnit.SECONDS)
      completion.get(10, TimeUnit.SECONDS)
      publications.get() shouldBe 1
      notifier.getError() shouldBe Some(error)
      session.failDiscovery(wrapper)
      notifier.getError() shouldBe Some(error)
      error.getSuppressed shouldBe empty
    } finally {
      allowPublication.countDown()
      executor.shutdownNow()
      assert(executor.awaitTermination(10, TimeUnit.SECONDS))
      session.close()
    }
  }

  test("receive session unwraps only future exceptions and preserves the domain error") {
    val error = new SparkException("connection failed", new IllegalStateException("root cause"))
    val causeLessWrapper = new CompletionException(null: Throwable)
    Seq(
      error -> error,
      new CompletionException(error) -> error,
      new ExecutionException(new CompletionException(error)) -> error,
      causeLessWrapper -> causeLessWrapper).foreach { case (failure, expected) =>
      val notifier = new ErrorNotifier()
      val session = new StreamingShuffleReceiveSession(7, notifier, (_, _, _) => ())
      try {
        session.failDiscovery(failure)
        notifier.getError() shouldBe Some(expected)
      } finally {
        session.close()
      }
    }
  }

  test("decompression input reuses direct scratch for a scattered transport frame") {
    val input = new StreamingShuffleDecompressionInput
    val contiguous = Unpooled.directBuffer(3).writeBytes(Array[Byte](11, 12, 13))
    try {
      input.prepare(contiguous, contiguous.readableBytes()).isDirect shouldBe true
      input.scratchCapacity shouldBe 0
    } finally {
      contiguous.release()
    }

    val first = Unpooled.directBuffer(3).writeBytes(Array[Byte](1, 2, 3))
    val second = Unpooled.directBuffer(3).writeBytes(Array[Byte](4, 5, 6))
    val scattered = Unpooled.compositeBuffer()
      .addComponent(true, first)
      .addComponent(true, second)
    try {
      val prepared = input.prepare(scattered, scattered.readableBytes())
      prepared.isDirect shouldBe true
      val bytes = new Array[Byte](prepared.remaining())
      prepared.get(bytes)
      bytes should contain theSameElementsInOrderAs Array[Byte](1, 2, 3, 4, 5, 6)
      input.scratchCapacity shouldBe 6

      val smallerFirst = Unpooled.directBuffer(2).writeBytes(Array[Byte](7, 8))
      val smallerSecond = Unpooled.directBuffer(2).writeBytes(Array[Byte](9, 10))
      val smaller = Unpooled.compositeBuffer()
        .addComponent(true, smallerFirst)
        .addComponent(true, smallerSecond)
      try {
        input.prepare(smaller, smaller.readableBytes()).isDirect shouldBe true
        input.scratchCapacity shouldBe 6
      } finally {
        smaller.release()
      }
    } finally {
      input.close()
      input.close()
      scattered.release()
    }
    input.scratchCapacity shouldBe 0
  }

  test("iterator emits all rows from data messages then stops on termination") {
    val queue = new LinkedBlockingQueue[StreamingShuffleMessage]()
    queue.put(emptyDataMessage())
    queue.put(emptyDataMessage())
    queue.put(new TerminationControlMessage(0, 0))

    // Each data message yields a fixed pair of rows; the single termination message ends the read.
    val rowsPerMessage = Seq(Iterator((1, 1), (2, 2)), Iterator((3, 3), (4, 4)))
    val nextRows = rowsPerMessage.iterator
    val it = factory.create[Int, Int](
      queue,
      handleTerminationMessage = _ => true,
      handleDataMessage = _ => nextRows.next(),
      checkTaskFailure = () => ())

    it.toSeq should contain theSameElementsInOrderAs Seq((1, 1), (2, 2), (3, 3), (4, 4))
  }

  test("iterator does not stop until handleTerminationMessage returns true") {
    val queue = new LinkedBlockingQueue[StreamingShuffleMessage]()
    // Two writers: the first termination message must not end the read, only the second.
    queue.put(new TerminationControlMessage(0, 0))
    queue.put(emptyDataMessage())
    queue.put(new TerminationControlMessage(1, 0))

    var terminationsSeen = 0
    val it = factory.create[Int, Int](
      queue,
      handleTerminationMessage = _ => {
        terminationsSeen += 1
        terminationsSeen == 2 // only the second termination completes the read
      },
      handleDataMessage = _ => Iterator((1, 1)),
      checkTaskFailure = () => ())

    it.toSeq should contain theSameElementsInOrderAs Seq((1, 1))
    terminationsSeen should be(2)
  }

  test("iterator surfaces a background error before dequeuing the next message") {
    val queue = new LinkedBlockingQueue[StreamingShuffleMessage]()
    // A message is available in the queue, but a background error has already been recorded
    // (e.g. the channelInactive premature-disconnect path). Because checkTaskFailure runs before
    // every dequeue, the iterator must throw before this message is dequeued and handled, rather
    // than emitting stale data and only failing later.
    queue.put(emptyDataMessage())

    var dataHandled = false
    val it = factory.create[Int, Int](
      queue,
      handleTerminationMessage = _ => true,
      handleDataMessage = _ => {
        dataHandled = true
        Iterator((1, 1))
      },
      checkTaskFailure = () => throw new SparkException("background failure"))

    val e = intercept[SparkException] {
      it.hasNext
    }
    e.getMessage should include("background failure")
    // The pending message must not have been processed: the error was surfaced first. This is
    // what would keep the reader from emitting rows after a writer has already failed.
    dataHandled should be(false)
  }

  test("iterator terminates when discovery reports a zero-writer shuffle") {
    val queue = new LinkedBlockingQueue[StreamingShuffleMessage]()
    var checked = 0
    var firstPullCalls = 0
    val it = factory.createWithStartup[Int, Int](
      queue,
      handleTerminationMessage = _ => false,
      handleDataMessage = _ => Iterator.empty,
      checkTaskFailure = () => checked += 1,
      inputExhausted = () => true,
      repairIdleCreditWindows = () => (),
      recordQueueWaitNanos = _ => (),
      onFirstPull = () => firstPullCalls += 1)

    firstPullCalls shouldBe 0
    it.hasNext shouldBe false
    firstPullCalls shouldBe 1
    it.hasNext shouldBe false
    firstPullCalls shouldBe 1
    checked shouldBe 1
    queue shouldBe empty
  }

  Seq("exhausted", "cancelled", "failed").foreach { completion =>
    test(s"reader publishes final shuffle metrics when $completion without a heartbeat") {
      withSpark(new SparkContext("local", "final-reader-metrics", newConf())) { sc =>
        val numMaps = if (completion == "exhausted") 0 else 1
        SparkEnv.get.streamingShuffleOutputTracker.get
          .asInstanceOf[StreamingShuffleOutputTrackerMaster]
          .registerShuffle(shuffleId = 0, numMaps = numMaps, numReduces = 1, jobId = 0)
        val rdd = sc.parallelize(Seq.empty[(Int, Int)], numSlices = 1)
        val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(1))
        val context = createTaskContext(sc.conf, 0)
        val metrics = context.taskMetrics
        val readMetrics = metrics.createTempShuffleReadMetrics()
        val siblingMetrics = metrics.createTempShuffleReadMetrics()
        val manager = new StreamingShuffleManager()
        try {
          val reader = manager.getReader[Int, Int](
            new StreamingShuffleHandle(0, dep), 0, numMaps, 0, 1, context, readMetrics)
          val it = reader.read()
          // A heartbeat captured only the early wait. Both dependencies continue afterwards.
          readMetrics.incFetchWaitTime(5L)
          metrics.mergeShuffleReadMetrics()
          readMetrics.incFetchWaitTime(7L)
          siblingMetrics.incFetchWaitTime(13L)
          metrics.shuffleReadMetrics.fetchWaitTime shouldBe 5L

          completion match {
            case "exhausted" =>
              it.hasNext shouldBe false
              metrics.shuffleReadMetrics.fetchWaitTime shouldBe 25L
              context.markTaskCompleted(None)
            case "cancelled" =>
              context.markInterrupted("cancelled before consuming the input")
              context.markTaskCompleted(None)
            case "failed" =>
              val error = new IllegalStateException("failed before consuming the input")
              context.markTaskFailed(error)
              context.markTaskCompleted(Some(error))
          }
          // Completion must publish all final values without double counting an exhausted reader.
          metrics.shuffleReadMetrics.fetchWaitTime shouldBe 25L
        } finally {
          context.markTaskCompleted(None)
          manager.stop()
        }
      }
    }
  }

  test("getReader routes to a StreamingShuffleReader wired with the given context and reduce " +
      "partition") {
    // A construction/routing smoke test: the manager must dispatch to the streaming reader (not a
    // fallback shuffle reader), the reader must construct successfully (its constructor asserts the
    // output tracker, starts the task-discovery and client-creation executors, and registers the
    // task-completion listener), and it must be wired with the context we passed in. The task runs
    // at partition 2 but reads reduce partition 1, as in a Union stage whose shuffled child is not
    // its first child, so the reader must take its reduce partition from getReader.
    withSpark(new SparkContext("local", "StreamingShuffleReaderSuite", newConf())) { sc =>
      SparkEnv.get.streamingShuffleOutputTracker.get
        .asInstanceOf[StreamingShuffleOutputTrackerMaster]
        .registerShuffle(shuffleId = 0, numMaps = 1, numReduces = 2, jobId = 0)
      val rdd = sc.parallelize(1 to 4).map(x => (x, x))
      val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(2))
      val handle = new StreamingShuffleHandle(0, dep)
      val context = createTaskContext(sc.conf, 2)
      try {
        val reader = new StreamingShuffleManager()
          .getReader[Int, Int](handle, 0, 1, 1, 2, context, null)
        reader shouldBe a[StreamingShuffleReader[_, _]]
        val streamingReader = reader.asInstanceOf[StreamingShuffleReader[_, _]]
        streamingReader.context should be theSameInstanceAs context
        streamingReader.reducePartitionId should be(1)
      } finally {
        // Constructing the reader starts a background task-discovery thread; the task-completion
        // listener (cleanupResources) shuts it down.
        context.markTaskCompleted(None)
      }
    }
  }

  test("getReader rejects a range of more than one reduce partition") {
    // A reader connects to the writers as a single reduce partition, so it cannot serve a range.
    // The check runs before the reader is constructed, so no SparkEnv is needed.
    val handle = new ShuffleHandle(0) {}
    val e = intercept[SparkException] {
      new StreamingShuffleManager().getReader[Int, Int](handle, 0, 1, 0, 2, null, null)
    }
    checkError(
      e,
      condition = "INTERNAL_ERROR",
      parameters = Map("message" -> ("Streaming shuffle 0 must be read one reduce partition at a " +
        "time, but got reduce partitions [0, 2)")))
  }

  test("task discovery backs off while the shuffle is unknown to the tracker") {
    // The tracker returns None for a shuffle it does not know, e.g. one that was unregistered
    // (ContextCleaner / RDD.cleanShuffleDependencies) while a reader task of a cancelled job is
    // still running. Task discovery must not re-poll the tracker in a tight loop then: on an
    // executor every poll is an RPC to the driver, and the driver logs a warning per poll.
    withSpark(new SparkContext("local", "StreamingShuffleReaderSuite", newConf())) { sc =>
      val trackerWarnings = new CountingAppender("that hasn't been registered", Level.WARN)
      val readerWarnings = new CountingAppender(
        "is not registered with the streaming shuffle output tracker", Level.WARN)
      withLogAppender(trackerWarnings,
          loggerNames = Seq(classOf[StreamingShuffleOutputTrackerMaster].getName),
          level = Some(Level.WARN)) {
        withLogAppender(readerWarnings,
            loggerNames = Seq(classOf[StreamingShuffleReader[_, _]].getName),
            level = Some(Level.WARN)) {
          withReader(sc, shuffleId = 42) {
            // Each tracker poll logs one warning on the driver. With a 10 ms back-off there are
            // about 50 polls in 500 ms; the bounds allow for scheduling jitter. A tight loop polls
            // over a million times here, and a reader that stopped polling would poll 0 times.
            val polls = countAfterFirst(trackerWarnings, 500.milliseconds)
            assert(polls >= 10 && polls <= 100, s"$polls tracker polls in 500 ms")
            // The reader warns once every 100 polls, i.e. about once a second.
            val warnings = countAfterFirst(readerWarnings, 1500.milliseconds)
            assert(warnings <= 3, s"$warnings reader warnings in 1.5 s")
          }
        }
      }
    }
  }

  test("task discovery logs progress while waiting for shuffle writers") {
    // The shuffle is registered with one writer that never shows up, so discovery keeps
    // waiting and must periodically report that it is still doing so, once every 100 polls
    // (about once a second) rather than on every poll.
    withSpark(new SparkContext("local", "StreamingShuffleReaderSuite", newConf())) { sc =>
      SparkEnv.get.streamingShuffleOutputTracker.get
        .asInstanceOf[StreamingShuffleOutputTrackerMaster]
        .registerShuffle(shuffleId = 0, numMaps = 1, numReduces = 1, jobId = 0)
      val progress = new CountingAppender("Got the location of", Level.INFO)
      withLogAppender(progress, loggerNames = Seq(classOf[StreamingShuffleReader[_, _]].getName)) {
        withReader(sc, shuffleId = 0) {
          val logs = countAfterFirst(progress, 1500.milliseconds)
          assert(logs <= 3, s"$logs progress logs in 1.5 s")
        }
      }
    }
  }

  test("SPARK-62724: task discovery stopped while waiting for a shuffle writer does not report " +
      "an error") {
    withSpark(new SparkContext("local", "StreamingShuffleReaderSuite", newConf())) { sc =>
      // The only shuffle writer never registers, so task discovery keeps waiting for it.
      SparkEnv.get.streamingShuffleOutputTracker.get
        .asInstanceOf[StreamingShuffleOutputTrackerMaster]
        .registerShuffle(shuffleId = 0, numMaps = 1, numReduces = 1, jobId = 0)
      val rdd = sc.parallelize(1 to 4).map(x => (x, x))
      val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(1))
      val context = createTaskContext(sc.conf, 0)
      val appender = new LogAppender("task discovery")
      withLogAppender(appender, loggerNames = Seq(classOf[StreamingShuffleReader[_, _]].getName)) {
        val reader = new StreamingShuffleReader[Int, Int](
          new StreamingShuffleHandle(0, dep), context, reducePartitionId = 0)
        try {
          reader.ensureStarted()
          // Discovery reserves the reader's memory once it learns the number of writers, right
          // before it starts waiting for the missing one.
          eventually(timeout(10.seconds), interval(10.milliseconds)) {
            assert(context.taskMemoryManager.getMemoryConsumptionForThisTask > 0)
          }
        } finally {
          // Completing the task stops discovery, which interrupts it while it waits.
          context.markTaskCompleted(None)
        }
        assert(reader.taskDiscoveryExecutor.isTerminated)
        assert(!appender.loggingEvents.exists(
          _.getMessage.getFormattedMessage.contains("Task discovery thread failed.")))
        assert(reader.errorNotifier.getError().isEmpty)
      }
    }
  }

  test("SPARK-62724: task discovery stopped while waiting for the tracker on an executor does " +
      "not report an error") {
    val conf = newConf()
    // On an executor, task discovery asks the driver's tracker over RPC. This fake driver
    // endpoint never replies, so discovery keeps waiting in the RPC.
    val asked = new CountDownLatch(1)
    val tracker = new StreamingShuffleOutputTrackerWorker(conf)
    tracker.trackerEndpoint = new RpcEndpointRef(conf) {
      override def address: RpcAddress = null
      override def name: String = StreamingShuffleOutputTracker.ENDPOINT_NAME
      override def send(message: Any): Unit = {}
      override def ask[T: ClassTag](message: Any, timeout: RpcTimeout): Future[T] = {
        asked.countDown()
        Promise[T]().future
      }
    }
    // The reader takes only its conf, security manager and tracker from SparkEnv, so a mock with
    // those three stands in for an executor's SparkEnv. The shuffle dependency is a mock because
    // the reader does not use it until it reads.
    val env = mock[SparkEnv]
    when(env.conf).thenReturn(conf)
    when(env.securityManager).thenReturn(new SecurityManager(conf))
    when(env.streamingShuffleOutputTracker).thenReturn(Some(tracker))
    val handle = new StreamingShuffleHandle(0, mock[ShuffleDependency[Int, Int, Int]])
    val context = createTaskContext(conf, 0)
    val appender = new LogAppender("task discovery")
    withLogAppender(appender, loggerNames = Seq(classOf[StreamingShuffleReader[_, _]].getName)) {
      SparkEnv.set(env)
      val reader = try {
        val r = new StreamingShuffleReader[Int, Int](handle, context, reducePartitionId = 0)
        r.ensureStarted()
        r
      } finally {
        SparkEnv.set(null)
      }
      try {
        assert(asked.await(10, TimeUnit.SECONDS))
      } finally {
        // Completing the task stops discovery, which interrupts the RPC. The tracker wraps the
        // InterruptedException in a SparkException.
        context.markTaskCompleted(None)
      }
      assert(reader.taskDiscoveryExecutor.isTerminated)
      assert(!appender.loggingEvents.exists(
        _.getMessage.getFormattedMessage.contains("Task discovery thread failed.")))
      assert(reader.errorNotifier.getError().isEmpty)
    }
  }

  test("SPARK-62724: client creation stopped while connecting to a shuffle writer does not " +
      "report an error") {
    withSpark(new SparkContext("local", "StreamingShuffleReaderSuite", newConf())) { sc =>
      // The only shuffle writer has registered, so task discovery creates a client for it.
      val tracker = SparkEnv.get.streamingShuffleOutputTracker.get
        .asInstanceOf[StreamingShuffleOutputTrackerMaster]
      tracker.registerShuffle(shuffleId = 0, numMaps = 1, numReduces = 1, jobId = 0)
      val location = StreamingShuffleTaskLocation("exec-1", "localhost", 1)
      tracker.registerShuffleWriterTask(shuffleId = 0, mapId = 0, location = location)
      val rdd = sc.parallelize(1 to 4).map(x => (x, x))
      val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(1))
      val context = createTaskContext(sc.conf, 0)
      val connecting = new CountDownLatch(1)
      val appender = new LogAppender("client creation")
      withLogAppender(appender) {
        val reader = new StreamingShuffleReader[Int, Int](
            new StreamingShuffleHandle(0, dep), context, reducePartitionId = 0) {
          // Stands in for a connection to the shuffle writer that is still being set up.
          override protected def createClient(
              mapId: Int,
              remoteHost: String,
              remotePort: Int): TransportClient = {
            connecting.countDown()
            Thread.sleep(60000)
            throw new IllegalStateException("The client creation was not interrupted.")
          }
        }
        try {
          reader.ensureStarted()
          assert(connecting.await(10, TimeUnit.SECONDS))
        } finally {
          // Completing the task stops discovery and then interrupts the client creation.
          context.markTaskCompleted(None)
        }
        assert(reader.clientCreationExecutor.isTerminated)
        assert(!appender.loggingEvents.exists(
          _.getMessage.getFormattedMessage.contains("Error creating transport client")))
        assert(reader.errorNotifier.getError().isEmpty)
      }
    }
  }

  test("SPARK-62779: reader of a shuffle with no writers returns no records") {
    withSpark(new SparkContext("local", "StreamingShuffleReaderSuite", newConf())) { sc =>
      SparkEnv.get.streamingShuffleOutputTracker.get
        .asInstanceOf[StreamingShuffleOutputTrackerMaster]
        .registerShuffle(shuffleId = 0, numMaps = 0, numReduces = 1, jobId = 0)
      val dep =
        new ShuffleDependency[Int, Int, Int](sc.emptyRDD[(Int, Int)], new HashPartitioner(1))
      val context = createTaskContext(sc.conf, 0)
      try {
        val reader = new StreamingShuffleReader[Int, Int](
          new StreamingShuffleHandle(0, dep), context, reducePartitionId = 0)
        val records = Future(reader.read().toSeq)(ExecutionContext.global)
        ThreadUtils.awaitResult(records, 10.seconds) shouldBe empty
        reader.isDiscoveryStarted shouldBe true
        reader.isTaskDiscoveryExecutorInitialized shouldBe false
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  test("reader defers discovery, memory reservation, and connections until first hasNext") {
    val conf = newConf()
      .set(STREAMING_SHUFFLE_READER_MAX_MEMORY, 128 << 20)
      .set(STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, true)
      .set(STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, true)
      .set(STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
    withSpark(new SparkContext("local[2]", "lazy-reader-startup", conf)) { sc =>
      val numReduces = 64
      val tracker = SparkEnv.get.streamingShuffleOutputTracker.get
        .asInstanceOf[StreamingShuffleOutputTrackerMaster]
      tracker.registerShuffle(shuffleId = 41, numMaps = 1, numReduces = numReduces, jobId = 0)
      val rdd = sc.parallelize(Seq.empty[(Int, Int)], numSlices = 1)
      val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(numReduces))
      val handle = new StreamingShuffleHandle(41, dep)
      val manager = SparkEnv.get.pipelinedShuffleManager.asInstanceOf[StreamingShuffleManager]
      val writerCtx = createTaskContext(sc.conf, 0)
      val writer = manager.getWriter[Int, Int](handle, 0L, writerCtx, null)
        .asInstanceOf[StreamingShuffleWriter[Int, Int]]

      val readerContexts = Array.tabulate(numReduces)(i => createTaskContext(sc.conf, i))
      try {
        writer.write(Iterator((0, 100), (1, 200)))

        // Construct all 64 readers and call read() (as ShuffledRowRDD.compute does) without
        // pulling hasNext() (as happens under LIMIT 0 or empty-build short-circuit).
        val readersAndIterators = Array.tabulate(numReduces) { i =>
          val r = manager.getReader[Int, Int](handle, 0, 1, i, i + 1, readerContexts(i), null)
            .asInstanceOf[StreamingShuffleReader[Int, Int]]
          val it = r.read()
          (r, it)
        }

        // Zero discovery threads, zero execution memory, and zero client connections while unread!
        readersAndIterators.foreach { case (r, _) =>
          r.isDiscoveryStarted shouldBe false
          r.isTaskDiscoveryExecutorInitialized shouldBe false
          r.isClientCreationExecutorInitialized shouldBe false
          r.memoryUsedBytes shouldBe 0L
          r.clientMap.size() shouldBe 0
        }

        // Pulling partition 0 and partition 1 lazily starts only those two readers and reads data.
        val rows0 = readersAndIterators(0)._2.map(p => (p._1, p._2)).toSeq
        val rows1 = readersAndIterators(1)._2.map(p => (p._1, p._2)).toSeq
        rows0 shouldBe Seq((0, 100))
        rows1 shouldBe Seq((1, 200))
        readersAndIterators(0)._1.isDiscoveryStarted shouldBe true
        readersAndIterators(0)._1.memoryUsedBytes shouldBe (128L << 20)
        readersAndIterators(0)._1.clientMap.size() shouldBe 1

        // All remaining 62 short-circuited partitions stay at 0 memory and 0 connections, and
        // clean up idempotently on task completion.
        (2 until numReduces).foreach { i =>
          val r = readersAndIterators(i)._1
          r.isDiscoveryStarted shouldBe false
          r.isTaskDiscoveryExecutorInitialized shouldBe false
          r.memoryUsedBytes shouldBe 0L
          r.clientMap.size() shouldBe 0
          readerContexts(i).markTaskCompleted(None)
          r.cleanupResources()
          r.isTaskDiscoveryExecutorInitialized shouldBe false
          r.memoryUsedBytes shouldBe 0L
        }
      } finally {
        readerContexts.foreach(_.markTaskCompleted(None))
        writerCtx.markTaskCompleted(None)
      }
    }
  }

  test("SPARK-62779: reader does not finish while the number of writers is unknown") {
    withSpark(new SparkContext("local", "StreamingShuffleReaderSuite", newConf())) { sc =>
      val dep =
        new ShuffleDependency[Int, Int, Int](sc.emptyRDD[(Int, Int)], new HashPartitioner(1))
      val context = createTaskContext(sc.conf, 0)
      try {
        val reader = new StreamingShuffleReader[Int, Int](
          new StreamingShuffleHandle(0, dep), context, reducePartitionId = 0)
        val records = Future(reader.read().toSeq)(ExecutionContext.global)
        intercept[TimeoutException](ThreadUtils.awaitResult(records, 500.milliseconds))
        SparkEnv.get.streamingShuffleOutputTracker.get
          .asInstanceOf[StreamingShuffleOutputTrackerMaster]
          .registerShuffle(shuffleId = 0, numMaps = 0, numReduces = 1, jobId = 0)
        ThreadUtils.awaitResult(records, 10.seconds) shouldBe empty
      } finally {
        context.markTaskCompleted(None)
      }
    }
  }

  Seq("healthy", "interrupted", "failed", "completed", "sessionClosed", "stopped").foreach {
    state =>
    test(s"ensureStarted respects reader lifecycle state ($state)") {
      val conf = newConf().set(STREAMING_SHUFFLE_READER_MAX_MEMORY, 64 << 20)
      withSpark(new SparkContext("local", s"pre-read-$state", conf)) { sc =>
        val tracker = SparkEnv.get.streamingShuffleOutputTracker.get
          .asInstanceOf[StreamingShuffleOutputTrackerMaster]
        tracker.registerShuffle(shuffleId = 42, numMaps = 1, numReduces = 1, jobId = 0)
        val rdd = sc.parallelize(Seq.empty[(Int, Int)], numSlices = 1)
        val dep = new ShuffleDependency[Int, Int, Int](rdd, new HashPartitioner(1))
        val handle = new StreamingShuffleHandle(42, dep)
        val writerCtx = createTaskContext(sc.conf, 0)
        val writer = new StreamingShuffleWriter[Int, Int](handle, 0L, writerCtx)
        val baseReaderCtx = createTaskContext(sc.conf, 0)
        var markCompletedEarly = false
        val readerCtx: TaskContext = if (state == "completed") {
          new TaskContextImpl(
            stageId = 0,
            stageAttemptNumber = 0,
            partitionId = 0,
            taskAttemptId = 99L,
            attemptNumber = 0,
            numPartitions = 1,
            taskMemoryManager = baseReaderCtx.taskMemoryManager,
            localProperties = {
              val p = new Properties()
              p.setProperty(QUERY_ID_PROPERTY_KEY, "test-query-id")
              p
            },
            metricsSystem = mock[MetricsSystem],
            cpuAmount = 1) {
            override def isCompleted(): Boolean = markCompletedEarly || super.isCompleted()
          }
        } else {
          baseReaderCtx
        }

        try {
          val reader = new StreamingShuffleReader[Int, Int](handle, readerCtx, 0)
          val it = reader.read()
          state match {
            case "healthy" =>
            case "interrupted" =>
              baseReaderCtx.markInterrupted("cancelled before first pull")
            case "failed" =>
              baseReaderCtx.markTaskFailed(new SparkException("failed before first pull"))
            case "completed" =>
              markCompletedEarly = true
            case "sessionClosed" =>
              val sessionField = classOf[StreamingShuffleReader[_, _]].getDeclaredFields
                .find(f => f.getName == "receiveSession" || f.getName.endsWith("$$receiveSession"))
                .get
              sessionField.setAccessible(true)
              sessionField.get(reader).asInstanceOf[StreamingShuffleReceiveSession].close()
            case "stopped" =>
              val stopField = classOf[StreamingShuffleReader[_, _]].getDeclaredFields.find { f =>
                f.getName == "taskDiscoveryShouldStop" ||
                  f.getName.endsWith("$$taskDiscoveryShouldStop")
              }.get
              stopField.setAccessible(true)
              stopField.setBoolean(reader, true)
          }

          reader.ensureStarted()
          if (state == "healthy") {
            reader.isDiscoveryStarted shouldBe true
            reader.memoryUsedBytes shouldBe (64L << 20)
          } else {
            if (state == "interrupted" || state == "failed") {
              intercept[Exception] { it.hasNext }
            }
            reader.isDiscoveryStarted shouldBe false
            reader.isTaskDiscoveryExecutorInitialized shouldBe false
            reader.isClientCreationExecutorInitialized shouldBe false
            reader.memoryUsedBytes shouldBe 0L
            reader.clientMap.size() shouldBe 0
            writer.shards(0).hasClient shouldBe false
          }
        } finally {
          baseReaderCtx.markTaskCompleted(None)
          readerCtx match {
            case impl: TaskContextImpl if impl ne baseReaderCtx => impl.markTaskCompleted(None)
            case _ =>
          }
          writerCtx.markTaskFailed(new RuntimeException("cleanup"))
          writerCtx.markTaskCompleted(None)
        }
      }
    }
  }
}
