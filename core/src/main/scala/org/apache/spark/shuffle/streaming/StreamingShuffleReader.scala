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

import java.nio.ByteBuffer
import java.util.concurrent.{BlockingQueue, CompletableFuture, ConcurrentLinkedQueue, TimeUnit}
import java.util.concurrent.atomic.AtomicBoolean

import scala.jdk.CollectionConverters._

import io.netty.buffer.{ByteBuf, ByteBufInputStream}

import org.apache.spark.{SparkContext, SparkEnv, SparkRuntimeException, TaskContext}
import org.apache.spark.internal.LogKeys
import org.apache.spark.internal.config.{EXECUTOR_ID,
  STREAMING_SHUFFLE_CHECKSUM_ENABLED, STREAMING_SHUFFLE_READER_MAX_MEMORY,
  STREAMING_SHUFFLE_READER_WAIT_FOR_TERMINATION_ACKS}
import org.apache.spark.memory.{MemoryConsumer, MemoryMode}
import org.apache.spark.network.TransportContext
import org.apache.spark.network.client.{TransportClient, TransportClientBootstrap, TransportClientFactory}
import org.apache.spark.network.crypto.AuthClientBootstrap
import org.apache.spark.network.netty.SparkTransportConf
import org.apache.spark.network.shuffle.streaming.{DataMessage, ShuffleChecksum, StreamingShuffleMessage, TerminationControlMessage}
import org.apache.spark.shuffle.{ShuffleHandle, ShuffleReader, ShuffleReadMetricsReporter}
import org.apache.spark.util.{CompletionIterator, ErrorNotifier, NextIterator, ThreadUtils, Utils}

/**
 * Default factory used by `StreamingShuffleReader` to create its output iterator.
 */
class StreamingShuffleReaderIteratorFactory {
  def create[K, C](
      messageQueue: BlockingQueue[StreamingShuffleMessage],
      handleTerminationMessage: TerminationControlMessage => Boolean,
      handleDataMessage: DataMessage => Iterator[(K, C)],
      checkTaskFailure: () => Unit,
      inputExhausted: () => Boolean = () => false,
      repairIdleCreditWindows: () => Unit = () => (),
      recordQueueWaitNanos: Long => Unit = _ => ()
    ): Iterator[Product2[K, C]] = {
    createWithStartup(
      messageQueue,
      handleTerminationMessage,
      handleDataMessage,
      checkTaskFailure,
      inputExhausted,
      repairIdleCreditWindows,
      recordQueueWaitNanos,
      onFirstPull = () => ())
  }

  private[streaming] def createWithStartup[K, C](
      messageQueue: BlockingQueue[StreamingShuffleMessage],
      handleTerminationMessage: TerminationControlMessage => Boolean,
      handleDataMessage: DataMessage => Iterator[(K, C)],
      checkTaskFailure: () => Unit,
      inputExhausted: () => Boolean,
      repairIdleCreditWindows: () => Unit,
      recordQueueWaitNanos: Long => Unit,
      onFirstPull: () => Unit): Iterator[Product2[K, C]] = {
    new NextIterator[Product2[K, C]] {
      // Iterator that iterates through multiple rows in data message buffer. When the iterator
      // does not have any more rows, we should fetch another message from message queue.
      private var rowIterator: Iterator[(K, C)] = Iterator.empty
      private var firstPullStarted = false
      private var idleSinceNanos = 0L
      private var lastRepairNanos = 0L
      private val repairIntervalNanos = TimeUnit.MILLISECONDS.toNanos(500L)

      def getNext(): Product2[K, C] = {
        if (!firstPullStarted) {
          firstPullStarted = true
          onFirstPull()
        }
        while (!rowIterator.hasNext) {
          checkTaskFailure()
          // A shuffle with zero map partitions never publishes a data or termination frame.
          // Discovery is therefore the only end-of-input signal for this case.
          if (inputExhausted()) {
            finished = true
            return null.asInstanceOf[Product2[K, C]]
          }
          val immediate = messageQueue.poll()
          val message = if (immediate != null) {
            immediate
          } else {
            val waitStartNanos = System.nanoTime()
            val poolOpt = Option(SparkEnv.get).flatMap(_.streamingTaskPermitPool)
            def waitForMessage(): StreamingShuffleMessage = {
              var msg: StreamingShuffleMessage = null
              while (msg == null && !inputExhausted()) {
                checkTaskFailure()
                msg = messageQueue.poll(10, TimeUnit.MILLISECONDS)
                if (msg == null) {
                  val now = System.nanoTime()
                  if (idleSinceNanos == 0L) idleSinceNanos = now
                  if (now - idleSinceNanos >= repairIntervalNanos &&
                      now - lastRepairNanos >= repairIntervalNanos) {
                    repairIdleCreditWindows()
                    lastRepairNanos = now
                  }
                }
              }
              msg
            }
            val awaited = poolOpt match {
              case Some(pool) =>
                pool.transportWait(StreamingCpuGate.blocking(waitForMessage()))
              case None =>
                StreamingCpuGate.blocking(waitForMessage())
            }
            recordQueueWaitNanos(System.nanoTime() - waitStartNanos)
            awaited
          }
          message match {
            case msg: TerminationControlMessage =>
              idleSinceNanos = 0L
              if (handleTerminationMessage(msg)) {
                finished = true
                return null.asInstanceOf[Product2[K, C]]
              }
            case dataMessage: DataMessage =>
              idleSinceNanos = 0L
              rowIterator = handleDataMessage(dataMessage)
            case null =>
              val now = System.nanoTime()
              if (idleSinceNanos == 0L) idleSinceNanos = now
              if (now - idleSinceNanos >= repairIntervalNanos &&
                  now - lastRepairNanos >= repairIntervalNanos) {
                repairIdleCreditWindows()
                lastRepairNanos = now
              }
            case other =>
              throw new IllegalArgumentException(
                s"Unexpected message type in reader queue: ${other.getClass.getName}")
          }
        }
        rowIterator.next()
      }

      override def close(): Unit = {
        // no-op. handleTerminationMessage will take care of final cleanup.
      }
    }
  }
}

/**
 * Presents a possibly scattered compressed frame as one NIO buffer for LZ4.
 *
 * Cross-route transport batching deliberately preserves Netty components to avoid a copy on the
 * network thread. Calling `nioBuffer()` on a frame that spans several of those components makes
 * `CompositeByteBuf` allocate and fill a new heap byte array for every message. Keep that copy on
 * the consuming task and reuse one pooled direct scratch buffer instead. The common one-component
 * case remains zero-copy.
 */
private[streaming] final class StreamingShuffleDecompressionInput {
  private var scratch: ByteBuf = _

  def prepare(source: ByteBuf, length: Int): ByteBuffer = {
    val components = source.nioBuffers(source.readerIndex(), length)
    if (components.length == 1) {
      components(0)
    } else {
      if (scratch == null || scratch.capacity() < length) {
        if (scratch != null) scratch.release()
        scratch = source.alloc().directBuffer(length, length)
      }
      scratch.clear()
      scratch.writeBytes(source, source.readerIndex(), length)
      scratch.nioBuffer(0, length)
    }
  }

  private[streaming] def scratchCapacity: Int = if (scratch == null) 0 else scratch.capacity()

  def close(): Unit = {
    if (scratch != null) {
      scratch.release()
      scratch = null
    }
  }
}

class StreamingShuffleReader[K, C](
    handle: ShuffleHandle,
    val context: TaskContext,
    // The reduce partition this reader reads, which writers use to route data to it. It differs
    // from the task's partition when the reduce stage computes other partitions before this
    // shuffle's, e.g. a Union whose shuffled child is not its first child.
    private[streaming] val reducePartitionId: Int,
    clientHandler: Option[StreamingShuffleClientHandler] = None,
    private[streaming] val errorNotifier: ErrorNotifier = new ErrorNotifier(),
    sharedClientFactory: Option[TransportClientFactory] = None,
    sharedExecutorClient: Option[StreamingShuffleExecutorClient] = None,
    receiveInbox: Option[StreamingShuffleReceiveInboxLease] = None,
    readMetrics: Option[ShuffleReadMetricsReporter] = None)
    extends ShuffleReader[K, C] with TaskContextAwareLogging {
  assert(SparkEnv.get.streamingShuffleOutputTracker.isDefined)
  private val conf = SparkEnv.get.conf

  private val streamingShuffleHandle = handle.asInstanceOf[StreamingShuffleHandle[K, _, C]]
  setShuffleIdForLogging(streamingShuffleHandle.shuffleId)
  private[spark] def clientMap = receiveSession.clients
  // Standalone readers used by low-level tests own their factories. Readers constructed by the
  // shuffle manager use its executor-scoped shared factory instead, so this queue stays empty.
  private val clientFactories = new ConcurrentLinkedQueue[TransportClientFactory]()
  private val clientContexts = new ConcurrentLinkedQueue[TransportContext]()
  private val tracker = SparkEnv.get.streamingShuffleOutputTracker.get

  private val role = conf.get(EXECUTOR_ID).map { id =>
    if (SparkContext.isDriver(id)) "driver" else "executor"
  }

  private val securityManager = SparkEnv.get.securityManager

  private lazy val clientConf = SparkTransportConf.fromSparkConf(
    conf,
    s"streaming-shuffle-reader-${streamingShuffleHandle.shuffleId}-$reducePartitionId",
    1, // a client should only need to use 1 thread
    role,
    Some(securityManager.getRpcSSLOptions()))

  private lazy val clientBootstraps: Seq[TransportClientBootstrap] =
    if (securityManager.isAuthenticationEnabled()) {
      Seq(new AuthClientBootstrap(clientConf, securityManager.getSaslUser(), securityManager))
    } else {
      Nil
    }

  private val discoveryLifecycleLock = new Object
  private val discoveryStarted = new AtomicBoolean(false)
  @volatile private var taskDiscoveryExecutorInitialized = false
  @volatile private var clientCreationExecutorInitialized = false

  private[spark] lazy val taskDiscoveryExecutor = discoveryLifecycleLock.synchronized {
    taskDiscoveryExecutorInitialized = true
    val executor = ThreadUtils.newDaemonSingleThreadExecutor(
      s"streaming-shuffle-task-discovery-thread-" +
        s"${streamingShuffleHandle.shuffleId}-$reducePartitionId")
    if (taskDiscoveryShouldStop || receiveSession.isClosed) {
      executor.shutdownNow()
    }
    executor
  }

  private val preparedSession = receiveInbox.flatMap(_.preparedSession)
  private def activeErrorNotifier = receiveSession.errorNotifier
  private def totalNumShuffleWriters = receiveSession.totalNumShuffleWriters
  private var perWriterByteLimit: Long = 1

  // We might need to revisit if the size limit is enough. If not, there should be a way to tie it
  // to the per-task memory limit from the task context.
  private val MAX_MEMORY = conf.get(STREAMING_SHUFFLE_READER_MAX_MEMORY)
  // Data and termination messages from all writers are put into this queue.
  private[spark] val messageQueue: BlockingQueue[StreamingShuffleMessage] =
    receiveInbox.map(_.queue).getOrElse(StreamingShuffleReceiveService.createQueue(conf))

  private val memoryConsumer =
    new MemoryConsumer(context.taskMemoryManager(), MemoryMode.OFF_HEAP) {
      override def spill(size: Long, trigger: MemoryConsumer): Long = 0
    }

  private val shuffleChecksum = if (conf.get(STREAMING_SHUFFLE_CHECKSUM_ENABLED)) {
    new ShuffleChecksum()
  } else {
    null
  }
  // Compression is detected per message (uncompressedSize != dataSize), and writers may use
  // spark.shuffle.streaming.compress independently of spark.shuffle.compress. Keep a decoder
  // available regardless of the local setting; the JNI codec loads lazily on first use.
  private val compressionCodec = Some(StreamingShuffleCompression.decompressor)
  private val decompressionInput = new StreamingShuffleDecompressionInput

  private[spark] def terminationAckControlMessageSet =
    receiveSession.terminationAckControlMessageSet
  private def allTermAcksSentNotice = receiveSession.allTermAcksSentNotice

  // thread pool used to perform client creation in parallel
  private[spark] lazy val clientCreationExecutor = discoveryLifecycleLock.synchronized {
    clientCreationExecutorInitialized = true
    val executor = ThreadUtils.newDaemonFixedThreadPool(
      1,
      s"streaming-shuffle-async-client-creation-$reducePartitionId")
    if (taskDiscoveryShouldStop || receiveSession.isClosed) {
      executor.shutdownNow()
    }
    executor
  }

  private val receiveSession = preparedSession.map(_.receiveSession).getOrElse {
    new StreamingShuffleReceiveSession(
      streamingShuffleHandle.shuffleId,
      errorNotifier,
      (writerId, client, handler) => sharedExecutorClient match {
        case Some(executorClient) => executorClient.unregister(
          streamingShuffleHandle.shuffleId, Math.toIntExact(writerId), reducePartitionId,
          handler)
        case None => client.close()
      })
  }

  @volatile private var taskDiscoveryShouldStop = false

  private var currentDataMessage: StreamingShuffleMessage = _
  private var queueWaitNanosRemainder = 0L

  private def recordQueueWaitNanos(waitNanos: Long): Unit = {
    val totalNanos = queueWaitNanosRemainder + waitNanos
    val waitMillis = TimeUnit.NANOSECONDS.toMillis(totalNanos)
    queueWaitNanosRemainder = totalNanos - TimeUnit.MILLISECONDS.toNanos(waitMillis)
    if (waitMillis > 0L) {
      readMetrics.foreach(_.incFetchWaitTime(waitMillis))
    }
  }

  private def shutdownExecutorService(
      executor: java.util.concurrent.ExecutorService,
      name: String): Unit = {
    executor.shutdownNow()
    try {
      if (!executor.awaitTermination(5, TimeUnit.SECONDS)) {
        logWarning(log"${MDC(LogKeys.NAME, name)} did not shut down within the timeout.")
      } else {
        logDebug(log"${MDC(LogKeys.NAME, name)} shut down successfully.")
      }
    } catch {
      case _: InterruptedException =>
        // make sure we clean up even if the task thread is interrupted during shutdown
        shutdownExecutorService(executor, name)
        // Restore the interrupt flag so downstream code knows we were interrupted
        Thread.currentThread().interrupt()
    }
  }

  /**
   * Cleans up all reader resources. This method should be idempotent and
   * can be called multiple times without issue.
   */
  private[streaming] def cleanupResources(): Unit = {
    val cleanupStartTime = System.currentTimeMillis()

    if (preparedSession.isEmpty) {
      // Close the session before waiting for background work: a late connection must be released,
      // not installed after the reader's queue has been drained.
      Utils.tryLogNonFatalError { receiveSession.close() }
      Utils.tryLogNonFatalError { stopTaskDiscovery() }
      Utils.tryLogNonFatalError {
        val clientExec = discoveryLifecycleLock.synchronized {
          if (clientCreationExecutorInitialized) Some(clientCreationExecutor) else None
        }
        clientExec.foreach(shutdownExecutorService(_, "Client Creation Executor"))
      }
      Utils.tryLogNonFatalError { clientFactories.forEach(_.close()) }
    }
    Utils.tryLogNonFatalError {
      clientContexts.forEach(_.close())
    }
    Utils.tryLogNonFatalError {
      if (currentDataMessage != null) {
        currentDataMessage.release()
        currentDataMessage = null
      }
    }
    Utils.tryLogNonFatalError {
      decompressionInput.close()
    }
    val inboxStats = receiveInbox.map(_.close()).getOrElse {
      StreamingShuffleReceiveService.closeQueue(messageQueue)
    }
    logDebug(
      log"Streaming reader queue spilled ${MDC(LogKeys.NUM_BYTES, inboxStats.spilledBytes)} " +
        log"bytes in ${MDC(LogKeys.COUNT, inboxStats.spilledMessages)} messages")
    Utils.tryLogNonFatalError {
      val used = memoryConsumer.getUsed()
      if (used > 0L) {
        memoryConsumer.freeMemory(used)
      }
    }
    logDebug(log"Resource cleanup took ${MDC(LogKeys.DURATION,
      System.currentTimeMillis() - cleanupStartTime)} ms")
  }

  // Register a task completion listener to make sure we clean up resources
  // when the task is completed.  Without this, threads, client connections/factories,
  // message buffers, and memory allocations could be leaked.
  context.addTaskCompletionListener[Unit] { _ =>
    try {
      cleanupResources()
    } finally {
      // Early termination and failures may leave the iterator unexhausted. Publish the final
      // temporary metrics even when no executor heartbeat follows the last queue wait.
      context.taskMetrics().mergeShuffleReadMetrics()
    }
  }

  private[streaming] def memoryUsedBytes: Long = memoryConsumer.getUsed()

  private[streaming] def isDiscoveryStarted: Boolean = discoveryStarted.get()

  private[streaming] def isTaskDiscoveryExecutorInitialized: Boolean =
    taskDiscoveryExecutorInitialized

  private[streaming] def isClientCreationExecutorInitialized: Boolean =
    clientCreationExecutorInitialized

  private def shouldStopDiscovery: Boolean =
    taskDiscoveryShouldStop || receiveSession.isClosed ||
      context.isCompleted() || context.isFailed() || context.isInterrupted()

  private def pollWriterLocationsOnce(): Boolean = {
    val snapshotOpt =
      tracker.getAvailableShuffleWriterTaskLocations(streamingShuffleHandle.shuffleId)
    snapshotOpt.foreach { snapshot =>
      if (!shouldStopDiscovery) {
        receiveSession.onWriterSnapshot(snapshot, numWriters => {
          perWriterByteLimit = math.max(MAX_MEMORY / math.max(1, numWriters), 1L)
          if (numWriters > 0) {
            memoryConsumer.acquireMemory(MAX_MEMORY)
          }
        }) { locations =>
          locations.map { case (writerId, location) =>
            writerId -> CompletableFuture.runAsync(() => {
              try {
                createClient(writerId.toInt, location.host, location.port)
                ()
              } catch {
                case th: Throwable if shouldStopDiscovery &&
                    Utils.getRootCause(th).isInstanceOf[InterruptedException] =>
                  logInfo(log"Client creation was interrupted to stop.")
              }
            }, clientCreationExecutor)
          }
        }
      }
    }
    snapshotOpt.isDefined
  }

  /**
   * Lazily starts writer-location discovery, execution memory reservation, and client connections
   * on the first pull from `read()`. Short-circuited or cancelled tasks that never pull a row
   * therefore allocate zero discovery threads, zero execution memory, and zero network routes.
   */
  private[streaming] def ensureStarted(): Unit = {
    if (preparedSession.isDefined || discoveryStarted.get()) {
      return
    }
    val startedNow = discoveryLifecycleLock.synchronized {
      if (!discoveryStarted.get() && !shouldStopDiscovery) {
        discoveryStarted.set(true)
        true
      } else {
        false
      }
    }
    if (startedNow) {
      if (tracker.isInstanceOf[org.apache.spark.StreamingShuffleOutputTrackerMaster]) {
        try {
          pollWriterLocationsOnce()
        } catch {
          case th: Throwable if shouldStopDiscovery &&
              Utils.getRootCause(th).isInstanceOf[InterruptedException] =>
            logInfo(log"Task discovery thread was interrupted to stop.")
            return
          case error: Throwable =>
            receiveSession.failDiscovery(error)
            return
        }
        if (receiveSession.isDiscoveryFinished && totalNumShuffleWriters.get() == 0) {
          return
        }
      }
      discoveryLifecycleLock.synchronized {
        if (!shouldStopDiscovery) {
          startTaskDiscovery()
        }
      }
    }
  }

  private def startTaskDiscovery(): Unit = {
    taskDiscoveryExecutor.execute(() => {
      var retryCount = 0
      try {
        while (!receiveSession.isDiscoveryFinished && !shouldStopDiscovery) {
          val registered = pollWriterLocationsOnce()
          if (!registered) {
            if (!shouldStopDiscovery) {
              Thread.sleep(10)
              retryCount += 1
              if (retryCount % 100 == 0) {
                logWarning(
                  log"Shuffle reader ${MDC(LogKeys.SHUFFLE_READER_ID, reducePartitionId)}" +
                    log" is still waiting: the shuffle is not registered with the streaming" +
                    log" shuffle output tracker.")
              }
            }
          } else if (!receiveSession.isDiscoveryFinished && !shouldStopDiscovery) {
            tracker.awaitLocationUpdate(streamingShuffleHandle.shuffleId, 10L)
            retryCount += 1
            if (retryCount % 100 == 0) {
              logInfo(log"Still attempting to get shuffle writer locations." +
                log" Got the location of ${MDC(LogKeys.NUM_LOCATED_SHUFFLE_WRITERS,
                  clientMap.size)} / ${MDC(LogKeys.NUM_SHUFFLE_WRITERS,
                  totalNumShuffleWriters.get())} shuffle writers")
            }
          }
        }
        if (!shouldStopDiscovery) receiveSession.awaitConnections()
      } catch {
        case th: Throwable if shouldStopDiscovery &&
            Utils.getRootCause(th).isInstanceOf[InterruptedException] =>
          logInfo(log"Task discovery thread was interrupted to stop.")
        case error: Throwable => receiveSession.failDiscovery(error)
      } finally {
        val clientExec = discoveryLifecycleLock.synchronized {
          if (clientCreationExecutorInitialized) Some(clientCreationExecutor) else None
        }
        clientExec.foreach(_.shutdown())
      }
    })
  }

  private def stopTaskDiscovery(): Unit = {
    val executor = discoveryLifecycleLock.synchronized {
      taskDiscoveryShouldStop = true
      if (taskDiscoveryExecutorInitialized) Some(taskDiscoveryExecutor) else None
    }
    executor.foreach(shutdownExecutorService(_, "Task Discovery Executor"))
  }

  /**
   * Verifies the checksum of a DataMessage if checksum is enabled.
   * @throws SparkRuntimeException if checksum verification fails
   */
  private def verifyDataMessageChecksum(dataMessage: DataMessage, data: io.netty.buffer.ByteBuf)
      : Unit = {
    if (shuffleChecksum != null) {
      shuffleChecksum.reset()
      shuffleChecksum.updateChecksum(data, data.readerIndex(), data.readableBytes())
      val calculatedChecksum = shuffleChecksum.getValue()
      if (dataMessage.checksum != calculatedChecksum) {
        throw new SparkRuntimeException(
          errorClass = "STREAMING_SHUFFLE_CHECKSUM_VERIFICATION_FAILED",
          messageParameters = Map(
            "writerId" -> dataMessage.shuffleWriterId.toString,
            "expectedChecksum" -> dataMessage.checksum.toString,
            "calculatedChecksum" -> calculatedChecksum.toString,
            "dataLength" -> data.readableBytes().toString
          )
        )
      }
    }
  }

  // visible for test
  protected def createClient(mapId: Int, remoteHost: String, remotePort: Int): TransportClient = {
    val handler = clientHandler.getOrElse(new StreamingShuffleClientHandler(
      mapId,
      reducePartitionId,
      messageQueue,
      streamingShuffleHandle.shuffleId,
      perWriterByteLimit,
      context,
      activeErrorNotifier
    ))
    handler.setOnTermAckResponseHandler(receiveSession.onTerminationAck)
    val client = sharedExecutorClient match {
      case Some(executorClient) =>
        executorClient.register(
          streamingShuffleHandle.shuffleId,
          mapId,
          reducePartitionId,
          remoteHost,
          remotePort,
          handler)
      case None =>
        val created = sharedClientFactory match {
          case Some(factory) =>
            factory.createUnmanagedClient(remoteHost, remotePort, handler)
          case None =>
            val clientContext = new TransportContext(clientConf, handler)
            clientContexts.add(clientContext)
            val factory = clientContext.createClientFactory(clientBootstraps.asJava)
            clientFactories.add(factory)
            factory.createClient(remoteHost, remotePort)
        }
        handler.register(created)
        created
    }
    receiveSession.registerRoute(mapId.toLong, client, handler)
    client
  }

  private def checkTaskFailure(): Unit = {
    context.getTaskFailure.foreach(throw _)
    // Surface any background error on the task thread so that markTaskFailed and
    // markTaskCompleted are called from this thread, so that the failure and completion
    // listeners (including cleanupResources) run here without waiting for another thread.
    activeErrorNotifier.throwErrorIfExists()
    if (context.isInterrupted()) {
      throw new InterruptedException("Task interrupted. Exiting read loop.")
    }
  }

  override def read(): Iterator[Product2[K, C]] = {
    val serializerInstance = streamingShuffleHandle.dependency.serializer.newInstance()
    val byteBufSerializer = serializerInstance match {
      case serializer: StreamingShuffleSerializerInstance => Some(serializer)
      case _ => None
    }
    // Termination messages are added to a set that contains the shuffle writer ids that have sent
    // termination messages. When the set size reaches the number of shuffle writers, we know
    // that we will not receive any future messages, and the reader can be closed. When a data
    // message is read, the actual data (UnsafeRow) is extracted and emitted through the iterator.
    val terminationControlMessageSet = collection.mutable.Set[Long]()
    var lastIdleDiagnosticsNanos = 0L

    /**
     * Returns true if the reader should stop after handling the termination message, which means
     * we have received termination messages from all shuffle writers.
     */
    def handleTerminationMessage(msg: TerminationControlMessage): Boolean = {
      val finishedId = msg.shuffleWriterId
      terminationControlMessageSet += finishedId
      val logMsg = if (totalNumShuffleWriters.get() > 0) {
        log"Got termination message from ${MDC(LogKeys.SHUFFLE_WRITER_ID, finishedId)}." +
          log" ${MDC(LogKeys.NUM_TERMINATION_ACKS, terminationControlMessageSet.size)} / ${
            MDC(LogKeys.NUM_SHUFFLE_WRITERS, totalNumShuffleWriters.get())}" +
          log" termination messages received."
      } else {
        log"Got termination message from ${MDC(LogKeys.SHUFFLE_WRITER_ID, finishedId)}." +
          log" ${MDC(LogKeys.NUM_TERMINATION_ACKS, terminationControlMessageSet.size)}" +
          log" termination messages received."
      }
      logDebug(logMsg)
      if (totalNumShuffleWriters.get() > 0
        && totalNumShuffleWriters.get() == terminationControlMessageSet.size) {
        logDebug(log"Got termination messages from all shuffle writers. Shutting down.")

        // The writer-side ACK callbacks are asynchronous. Waiting for every callback here can
        // deadlock a chained pipelined shuffle: the downstream reader is waiting for upstream
        // termination while the upstream writer is waiting for this reader's ACK. Keep the
        // strict behavior as the default for compatibility, but allow the chained path to finish
        // after all ACKs have been submitted.
        if (conf.get(STREAMING_SHUFFLE_READER_WAIT_FOR_TERMINATION_ACKS)) {
          while (!allTermAcksSentNotice.tryAcquire(100, TimeUnit.MILLISECONDS)) {
            checkTaskFailure()
          }
        }
        true
      } else {
        false
      }
    }

    def handleDataMessage(dataMessage: DataMessage): Iterator[(K, C)] = {
      currentDataMessage = dataMessage
      var decompressedBuffer: io.netty.buffer.ByteBuf = null
      val recordData = if (dataMessage.uncompressedSize == dataMessage.dataSize) {
        dataMessage.getRecordData()
      } else {
        val decompressor = compressionCodec.getOrElse(throw new IllegalStateException(
          "Received a compressed streaming shuffle message while spark.shuffle.compress=false"))
        decompressedBuffer = dataMessage.data.alloc().directBuffer(
          dataMessage.uncompressedSize, dataMessage.uncompressedSize)
        try {
          val compressed = dataMessage.getRecordData()
          val source = decompressionInput.prepare(compressed, dataMessage.dataSize)
          val destination = decompressedBuffer.nioBuffer(0, dataMessage.uncompressedSize)
          val uncompressedBytes = decompressor.decompress(
            source, source.position(), dataMessage.dataSize,
            destination, destination.position(), dataMessage.uncompressedSize)
          if (uncompressedBytes != dataMessage.uncompressedSize) {
            throw new IllegalArgumentException(
              s"Compressed streaming shuffle message produced $uncompressedBytes bytes, " +
                s"expected ${dataMessage.uncompressedSize}")
          }
          decompressedBuffer.writerIndex(dataMessage.uncompressedSize)
          decompressedBuffer
        } catch {
          case t: Throwable =>
            decompressedBuffer.release()
            decompressedBuffer = null
            throw t
        }
      }
      verifyDataMessageChecksum(dataMessage, recordData)
      val deserializedIterator = byteBufSerializer match {
        case Some(serializer) =>
          serializer.keyValueIteratorFromByteBuf(recordData).asInstanceOf[Iterator[(K, C)]]
        case None =>
          serializerInstance
            .deserializeStream(new ByteBufInputStream(recordData))
            .asKeyValueIterator
            .asInstanceOf[Iterator[(K, C)]]
      }
      assert(
        deserializedIterator.hasNext,
        formatMessage(
          s"data message that had no data to deserialize:" +
            s" ${dataMessage.data}. Readable bytes: " +
            s"${dataMessage.data.readableBytes()}"
        )
      )
      new NextIterator[(K, C)] {
        override def getNext(): (K, C) = {
          if (!deserializedIterator.hasNext) {
            finished = true
            null.asInstanceOf[(K, C)]
          } else {
            deserializedIterator.next()
          }
        }
        override def close(): Unit = {
          if (decompressedBuffer != null) {
            decompressedBuffer.release()
            decompressedBuffer = null
          }
          dataMessage.release()
          currentDataMessage = null
        }
      }
    }

    val iterator = new StreamingShuffleReaderIteratorFactory().createWithStartup(
      messageQueue,
      handleTerminationMessage,
      handleDataMessage,
      checkTaskFailure,
      () => totalNumShuffleWriters.get() == 0,
      () => preparedSession match {
        case Some(session) =>
          session.repairIdleCreditWindows()
          val now = System.nanoTime()
          if (now - lastIdleDiagnosticsNanos >= TimeUnit.SECONDS.toNanos(30L)) {
            val diag = session.idleDiagnostics(terminationControlMessageSet.toSet)
            logWarning(log"Streaming shuffle reader remains idle: ${MDC(LogKeys.MESSAGE, diag)}")
            lastIdleDiagnosticsNanos = now
          }
        case None =>
          if (sharedExecutorClient.isDefined) {
            receiveSession.routes.foreach { case (client, handler) =>
              handler.repairCreditWindow(client)
            }
          }
      },
      recordQueueWaitNanos,
      onFirstPull = () => ensureStarted()
    )
    CompletionIterator[Product2[K, C], Iterator[Product2[K, C]]](
      iterator, context.taskMetrics().mergeShuffleReadMetrics())
  }
}
