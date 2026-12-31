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

import java.util.concurrent.{BlockingQueue, CompletableFuture, ConcurrentHashMap,
  CopyOnWriteArrayList, ExecutorService, ScheduledExecutorService, TimeUnit}
import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger, AtomicLong}

import scala.jdk.CollectionConverters._
import scala.util.control.NonFatal

import org.apache.spark.{ShuffleLocationResponse, SparkConf, SparkEnv,
  StreamingShuffleOutputTrackerWorker, TaskContext}
import org.apache.spark.internal.Logging
import org.apache.spark.internal.config.{EXECUTOR_CORES,
  STREAMING_SHUFFLE_ELASTIC_PRODUCER_MAX_TASKS_PER_STAGE,
  STREAMING_SHUFFLE_LOCATION_PUSH_ENABLED,
  STREAMING_SHUFFLE_LOCATION_REFRESH_INTERVAL,
  STREAMING_SHUFFLE_PREPARED_INBOX_READY_BYTES,
  STREAMING_SHUFFLE_READER_MAX_MEMORY,
  STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY}
import org.apache.spark.network.shuffle.streaming.StreamingShuffleMessage
import org.apache.spark.rpc.{RpcCallContext, RpcEndpoint, RpcEnv}
import org.apache.spark.util.{ErrorNotifier, ThreadUtils, Utils}

private[spark] case class StreamingShuffleReceiveInboxId(
    shuffleId: Int,
    stageId: Int,
    stageAttemptNumber: Int,
    partitionId: Int,
    taskAttemptId: Long,
    readerOrdinal: Int = 0)

private[spark] case class PrepareStreamingShuffleReceiveInbox(
    id: StreamingShuffleReceiveInboxId)

private[spark] case class PrepareStreamingShuffleReceiveInboxes(
    ids: Seq[StreamingShuffleReceiveInboxId])

private[spark] case class ReleaseStreamingShuffleReceiveInbox(
    id: StreamingShuffleReceiveInboxId)

/** Driver-pushed writer-location snapshot for one shuffle (see locationPush.enabled). */
private[spark] case class StreamingShuffleWriterLocationsUpdate(
    shuffleId: Int,
    response: ShuffleLocationResponse)

private[streaming] case class StreamingShuffleReceiveInboxStats(
    spilledBytes: Long,
    spilledMessages: Long)

private[streaming] object StreamingShuffleReceiveService {
  val ENDPOINT_NAME = "StreamingShuffleReceiveService"

  def createQueue(conf: SparkConf): BlockingQueue[StreamingShuffleMessage] = {
    new StreamingShuffleMessageQueue(
      conf.get(STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY),
      Option(SparkEnv.get).flatMap(env => Option(env.memoryManager)))
  }

  def closeQueue(
      queue: BlockingQueue[StreamingShuffleMessage]): StreamingShuffleReceiveInboxStats = {
    queue match {
      case inMemory: StreamingShuffleMessageQueue =>
        inMemory.close()
        StreamingShuffleReceiveInboxStats(0L, 0L)
      case _ =>
        val messages = new java.util.ArrayList[StreamingShuffleMessage]()
        queue.drainTo(messages)
        messages.forEach(_.release())
        StreamingShuffleReceiveInboxStats(0L, 0L)
    }
  }
}

/**
 * Executor-scoped owner for streaming-shuffle receive queues.
 *
 * An attached inbox is keyed by task attempt and reader ordinal, preserving retry/speculation
 * semantics while allowing one task to read a reused shuffle more than once. The prepare protocol
 * creates those ordinal inboxes before compute and transfers each through a lease without moving
 * queue cleanup back into the task.
 */
private[streaming] class StreamingShuffleReceiveService(
    conf: SparkConf,
    sharedClient: () => Option[StreamingShuffleExecutorClient] = () => None,
    onDrainReady: StreamingShuffleReceiveInboxId => Unit = _ => ()) extends Logging {
  private val inboxes =
    new ConcurrentHashMap[StreamingShuffleReceiveInboxId, StreamingShuffleReceiveInbox]()
  private var closed = false
  private case class TaskShuffleKey(
      shuffleId: Int,
      stageId: Int,
      stageAttemptNumber: Int,
      partitionId: Int,
      taskAttemptId: Long)
  private val nextReaderOrdinal = new ConcurrentHashMap[TaskShuffleKey, AtomicInteger]()
  private case class PreparedResources(
      discovery: StreamingShufflePreparedReceiveDiscovery,
      clientCreationExecutor: ExecutorService) {
    def close(): Unit = {
      discovery.close()
      clientCreationExecutor.shutdownNow()
    }
  }
  @volatile private var preparedResources: PreparedResources = _

  private def getPreparedResources: PreparedResources = {
    var resources = preparedResources
    if (resources == null) synchronized {
      resources = preparedResources
      if (resources == null) {
        resources = PreparedResources(
          new StreamingShufflePreparedReceiveDiscovery(conf),
          ThreadUtils.newDaemonFixedThreadPool(
            math.max(1, conf.get(EXECUTOR_CORES)),
            "streaming-shuffle-prepared-client"))
        preparedResources = resources
      }
    }
    resources
  }

  def acquire(
      shuffleId: Int,
      context: TaskContext): StreamingShuffleReceiveInboxLease = synchronized {
    require(!closed, "Streaming shuffle receive service is closed")
    val taskShuffleKey = TaskShuffleKey(
      shuffleId,
      context.stageId(),
      context.stageAttemptNumber(),
      context.partitionId(),
      context.taskAttemptId())
    val ordinalCounter = nextReaderOrdinal.computeIfAbsent(
      taskShuffleKey, _ => new AtomicInteger(0))
    val readerOrdinal = ordinalCounter.getAndIncrement()
    context.addTaskCompletionListener[Unit] { _ =>
      nextReaderOrdinal.remove(taskShuffleKey, ordinalCounter)
    }
    val preparedId = StreamingShuffleReceiveInboxId(
      shuffleId,
      context.stageId(),
      context.stageAttemptNumber(),
      context.partitionId(),
      -1L,
      readerOrdinal)
    val prepared = inboxes.get(preparedId)
    if (prepared != null && prepared.attach(context.taskAttemptId())) {
      return new StreamingShuffleReceiveInboxLease(prepared, () => releaseLease(prepared))
    }
    val id = preparedId.copy(taskAttemptId = context.taskAttemptId())
    val inbox = new StreamingShuffleReceiveInbox(
      id, StreamingShuffleReceiveService.createQueue(conf))
    require(inbox.attach(context.taskAttemptId()), s"Could not attach receive inbox $id")
    val existing = inboxes.putIfAbsent(id, inbox)
    require(existing == null, s"Streaming shuffle receive inbox $id is already active")
    new StreamingShuffleReceiveInboxLease(inbox, () => releaseLease(inbox))
  }

  def prepare(id: StreamingShuffleReceiveInboxId): Boolean = synchronized {
    require(!closed, "Streaming shuffle receive service is closed")
    require(id.taskAttemptId == -1L, s"Prepared inbox must use taskAttemptId=-1: $id")
    val inbox = new StreamingShuffleReceiveInbox(
      id, StreamingShuffleReceiveService.createQueue(conf))
    val existing = inboxes.putIfAbsent(id, inbox)
    val selected = if (existing == null) inbox else existing
    if (existing == null) {
      try {
        val executorClient = sharedClient().getOrElse(throw new IllegalStateException(
          "Prepared receive inbox requires the shared executor client"))
        val resources = getPreparedResources
        selected.startPreparedSession(new StreamingShufflePreparedReceiveSession(
          selected,
          executorClient,
          conf,
          resources.discovery,
          resources.clientCreationExecutor,
          () => onDrainReady(id)))
        logDebug(s"Prepared streaming shuffle receive inbox $id")
      } catch {
        case t: Throwable =>
          inboxes.remove(id, selected)
          selected.close()
          throw t
      }
    }
    selected.session.isDefined
  }

  def prepareAll(ids: Seq[StreamingShuffleReceiveInboxId]): Boolean = synchronized {
    // The batch owns only the inboxes it creates, not existing inputs of another live reader.
    // Hold the service monitor across preparation and rollback, including against cleanup.
    val existing = ids.filter(inboxes.containsKey).toSet
    def rollback(): Unit = ids.filterNot(existing.contains).foreach { id =>
      Utils.tryLogNonFatalError { releasePrepared(id) }
    }
    try {
      val prepared = ids.forall(prepare)
      if (!prepared) rollback()
      prepared
    } catch {
      case NonFatal(error) =>
        rollback()
        throw error
    }
  }

  def onWriterLocationsPushed(shuffleId: Int, response: ShuffleLocationResponse): Unit = {
    val resources = preparedResources
    if (resources != null) resources.discovery.acceptPushedSnapshot(shuffleId, response)
  }

  def releasePrepared(id: StreamingShuffleReceiveInboxId): Boolean = synchronized {
    val inbox = inboxes.get(id)
    inbox != null && inboxes.remove(id, inbox) && {
      inbox.close()
      true
    }
  }

  def unregisterShuffle(shuffleId: Int): Unit = synchronized {
    nextReaderOrdinal.keySet().removeIf(_.shuffleId == shuffleId)
    inboxes.entrySet().asScala.foreach { entry =>
      if (entry.getKey.shuffleId == shuffleId && inboxes.remove(entry.getKey, entry.getValue)) {
        entry.getValue.close()
      }
    }
  }

  def close(): Unit = synchronized {
    closed = true
    nextReaderOrdinal.clear()
    inboxes.entrySet().asScala.foreach { entry =>
      if (inboxes.remove(entry.getKey, entry.getValue)) {
        entry.getValue.close()
      }
    }
    val resources = preparedResources
    if (resources != null) {
      resources.close()
      preparedResources = null
    }
  }

  private[streaming] def activeInboxCount: Int = inboxes.size()

  private def releaseLease(
      inbox: StreamingShuffleReceiveInbox): StreamingShuffleReceiveInboxStats = synchronized {
    inboxes.remove(inbox.id, inbox)
    inbox.close()
  }


}

private[streaming] class StreamingShuffleReceiveInbox(
    val id: StreamingShuffleReceiveInboxId,
    val queue: BlockingQueue[StreamingShuffleMessage]) {
  private val closed = new AtomicBoolean(false)
  private val attached = new AtomicBoolean(false)
  @volatile private var preparedSession: StreamingShufflePreparedReceiveSession = _

  def attach(taskAttemptId: Long): Boolean = attached.compareAndSet(false, true)

  def startPreparedSession(session: StreamingShufflePreparedReceiveSession): Unit = synchronized {
    require(preparedSession == null, s"Prepared session already exists for $id")
    preparedSession = session
    session.start()
  }

  def session: Option[StreamingShufflePreparedReceiveSession] = Option(preparedSession)

  def close(): StreamingShuffleReceiveInboxStats = {
    if (!closed.compareAndSet(false, true)) {
      return StreamingShuffleReceiveInboxStats(0L, 0L)
    }
    if (preparedSession != null) {
      preparedSession.close()
    }
    StreamingShuffleReceiveService.closeQueue(queue)
  }
}

private[streaming] class StreamingShuffleReceiveInboxLease(
    private val inbox: StreamingShuffleReceiveInbox,
    release: () => StreamingShuffleReceiveInboxStats) {
  private val closed = new AtomicBoolean(false)

  val id: StreamingShuffleReceiveInboxId = inbox.id
  val queue: BlockingQueue[StreamingShuffleMessage] = inbox.queue
  private[streaming] val preparedSession: Option[StreamingShufflePreparedReceiveSession] =
    inbox.session

  def close(): StreamingShuffleReceiveInboxStats = {
    if (closed.compareAndSet(false, true)) {
      release()
    } else {
      StreamingShuffleReceiveInboxStats(0L, 0L)
    }
  }
}

private[streaming] class StreamingShuffleReceiveServiceEndpoint(
    override val rpcEnv: RpcEnv,
    service: StreamingShuffleReceiveService) extends RpcEndpoint {
  override def receive: PartialFunction[Any, Unit] = {
    case ReleaseStreamingShuffleReceiveInbox(id) => service.releasePrepared(id)
    case StreamingShuffleWriterLocationsUpdate(shuffleId, response) =>
      Option(SparkEnv.get).flatMap(_.streamingShuffleOutputTracker).foreach {
        case worker: StreamingShuffleOutputTrackerWorker =>
          worker.acceptPushedLocations(shuffleId, response)
        case _ =>
      }
      service.onWriterLocationsPushed(shuffleId, response)
  }

  override def receiveAndReply(context: RpcCallContext): PartialFunction[Any, Unit] = {
    case PrepareStreamingShuffleReceiveInbox(id) => context.reply(service.prepare(id))
    case PrepareStreamingShuffleReceiveInboxes(ids) => context.reply(service.prepareAll(ids))
    case ReleaseStreamingShuffleReceiveInbox(id) =>
      context.reply(service.releasePrepared(id))
  }
}

/**
 * Executor-scoped writer-location discovery for prepared receive inboxes.
 *
 * All resident inboxes for one shuffle consume the same tracker snapshot. This changes the
 * control-plane cost from one polling thread per reducer inbox to one bounded polling loop per
 * executor. Inbox queues and transport handlers remain independent; only immutable location
 * discovery and the client-creation pool are shared.
 */
private[streaming] class StreamingShufflePreparedReceiveDiscovery(
    conf: SparkConf,
    snapshotProvider: Int => Option[ShuffleLocationResponse] = shuffleId =>
      SparkEnv.get.streamingShuffleOutputTracker.get
        .getAvailableShuffleWriterTaskLocations(shuffleId)) extends Logging {
  private val closed = new AtomicBoolean(false)
  private val sessions =
    new ConcurrentHashMap[Int, CopyOnWriteArrayList[StreamingShufflePreparedReceiveSession]]()
  private val activeSessions = new AtomicInteger(0)
  private val peakActiveSessions = new AtomicInteger(0)
  private val snapshotRequests = new AtomicLong(0L)
  private val snapshotDeliveries = new AtomicLong(0L)
  private val refreshIntervalMs = conf.get(STREAMING_SHUFFLE_LOCATION_REFRESH_INTERVAL)
  private val pushEnabled = conf.get(STREAMING_SHUFFLE_LOCATION_PUSH_ENABLED)
  private val pendingImmediateRefresh = ConcurrentHashMap.newKeySet[Int]()
  private val pushedDeliveries = new AtomicLong(0L)
  private val executor: ScheduledExecutorService =
    ThreadUtils.newDaemonSingleThreadScheduledExecutor(
      "streaming-shuffle-prepared-discovery")

  executor.scheduleWithFixedDelay(
    () => poll(), 0L, refreshIntervalMs, TimeUnit.MILLISECONDS)

  def register(session: StreamingShufflePreparedReceiveSession): Unit = {
    require(!closed.get(), "Prepared receive discovery is closed")
    val added = sessions.computeIfAbsent(
      session.shuffleId, _ => new CopyOnWriteArrayList[StreamingShufflePreparedReceiveSession]())
      .add(session)
    require(added, s"Prepared receive session ${session.shuffleId} is already registered")
    val current = activeSessions.incrementAndGet()
    peakActiveSessions.accumulateAndGet(current, Math.max)
    // A new inbox would otherwise wait for the next periodic poll (up to refreshIntervalMs) even
    // when a pushed snapshot is already in the executor cache. Serve it from that cache (asking
    // the driver only if the cache is stale); one such delivery per shuffle is queued at a time.
    // Never force a driver ask here: it would install a fresh, still-empty snapshot that hides
    // writers from cache readers for a whole refresh interval.
    if (pushEnabled && pendingImmediateRefresh.add(session.shuffleId)) {
      try {
        executor.execute(() => {
          pendingImmediateRefresh.remove(session.shuffleId)
          deliver(session.shuffleId, () => {
            val r = snapshotProvider(session.shuffleId)
            logDebug(s"LocationPush refresh shuffle=${session.shuffleId} " +
              s"writers=${r.map(_.shuffleTaskLocations.size).getOrElse(-1)}")
            r
          })
        })
      } catch {
        case NonFatal(_) => pendingImmediateRefresh.remove(session.shuffleId)
      }
    }
  }

  /** Deliver a driver-pushed snapshot on the discovery thread (sessions are not thread-safe). */
  def acceptPushedSnapshot(shuffleId: Int, snapshot: ShuffleLocationResponse): Unit = {
    if (closed.get()) return
    try {
      executor.execute(() => {
        pushedDeliveries.incrementAndGet()
        val n = Option(sessions.get(shuffleId)).map(_.size()).getOrElse(0)
        logDebug(s"LocationPush recv shuffle=$shuffleId " +
          s"writers=${snapshot.shuffleTaskLocations.size}/${snapshot.numShuffleWriterTasks} " +
          s"sessions=$n")
        deliver(shuffleId, () => Some(snapshot))
      })
    } catch {
      case NonFatal(_) => // closed concurrently; the periodic poll is gone too
    }
  }

  def unregister(session: StreamingShufflePreparedReceiveSession): Unit = {
    val shuffleSessions = sessions.get(session.shuffleId)
    if (shuffleSessions != null) {
      if (shuffleSessions.remove(session)) activeSessions.decrementAndGet()
      if (shuffleSessions.isEmpty) sessions.remove(session.shuffleId, shuffleSessions)
    }
  }

  private def poll(): Unit = {
    sessions.keySet().asScala.foreach { shuffleId =>
      deliver(shuffleId, () => snapshotProvider(shuffleId))
    }
  }

  private def deliver(
      shuffleId: Int,
      provider: () => Option[ShuffleLocationResponse]): Unit = {
    Option(sessions.get(shuffleId)).foreach { shuffleSessions =>
      val active = shuffleSessions.asScala.filterNot(_.isClosed).toSeq
      if (active.nonEmpty) {
        try {
          snapshotRequests.incrementAndGet()
          provider().foreach { snapshot =>
            snapshotDeliveries.addAndGet(active.size)
            active.foreach { session =>
              try {
                session.onWriterSnapshot(snapshot)
                session.repairBeforeTaskLaunch()
              } catch {
                case error: Throwable => session.failDiscovery(error)
              }
            }
          }
        } catch {
          case error: Throwable => active.foreach(_.failDiscovery(error))
        }
      }
    }
  }

  private[streaming] def stats: (Int, Int, Long, Long) =
    (activeSessions.get(), peakActiveSessions.get(),
      snapshotRequests.get(), snapshotDeliveries.get())

  def close(): Unit = {
    if (closed.compareAndSet(false, true)) {
      executor.shutdownNow()
      logDebug(
        s"Closing prepared shuffle discovery: activeSessions=${activeSessions.get()} " +
          s"peakActiveSessions=${peakActiveSessions.get()} " +
          s"snapshotRequests=${snapshotRequests.get()} " +
          s"snapshotDeliveries=${snapshotDeliveries.get()} " +
          s"pushedDeliveries=${pushedDeliveries.get()}")
      sessions.clear()
      activeSessions.set(0)
    }
  }
}

/** Network-only reader lifecycle that starts before the compute task is launched. */
private[streaming] class StreamingShufflePreparedReceiveSession(
    inbox: StreamingShuffleReceiveInbox,
    sharedClient: StreamingShuffleExecutorClient,
    conf: SparkConf,
    discovery: StreamingShufflePreparedReceiveDiscovery,
    clientCreationExecutor: ExecutorService,
    signalDrainReady: () => Unit) extends Logging {
  private val drainReady = new AtomicBoolean(false)
  // Under ready-start group admission, wait for a 1 MiB batch (or producer stage completion /
  // inbox spill) before launching reader compute tasks unless readyBytes is explicitly configured,
  // avoiding first-frame wakeups that leave lightweight readers parked across producer waves.
  private val drainReadyBytes =
    if (conf.contains(STREAMING_SHUFFLE_PREPARED_INBOX_READY_BYTES.key)) {
      conf.get(STREAMING_SHUFFLE_PREPARED_INBOX_READY_BYTES)
    } else if (conf.getBoolean(
        "spark.shuffle.streaming.groupAdmission.readyStart.enabled", false)) {
      1048576L
    } else {
      conf.get(STREAMING_SHUFFLE_PREPARED_INBOX_READY_BYTES)
    }
  private var lastPreTaskRepairNanos = System.nanoTime()
  private var perWriterByteLimit = 1L
  @volatile private var liveCreditReadyCap = Long.MaxValue
  val shuffleId: Int = inbox.id.shuffleId
  val receiveSession = new StreamingShuffleReceiveSession(
    shuffleId,
    new ErrorNotifier() {
      override def markError(error: Throwable): Unit = {
        // A prepared reader has no task polling this notifier yet. Publish the error before
        // waking its task, including failures before the first successfully decoded frame.
        super.markError(error)
        markDrainReady()
      }
    },
    (writerId, _, handler) => sharedClient.unregister(
      shuffleId, Math.toIntExact(writerId), inbox.id.partitionId, handler),
    () => {
      // Location discovery can finish before any frame arrives. Keep polling until readiness
      // so an idle prepared route can recover even though its compute task has not launched.
      if (drainReady.get()) discovery.unregister(this)
    },
    () => markDrainReady())

  private def markDrainReady(): Unit = {
    if (drainReady.compareAndSet(false, true)) {
      logDebug(s"Streaming shuffle receive inbox ${inbox.id} is drain-ready")
      signalDrainReady()
      if (receiveSession.isDiscoveryFinished) discovery.unregister(this)
    }
  }

  private def effectiveDrainReadyBytes: Long =
    if (drainReadyBytes <= 0L) 0L else math.min(drainReadyBytes, liveCreditReadyCap)

  private def maybeMarkDrainReady(): Unit = inbox.queue match {
    case queue: StreamingShuffleMessageQueue
        if effectiveDrainReadyBytes == 0L ||
          queue.queuedMemoryBytesCount >= effectiveDrainReadyBytes =>
      // Wake the consumer before live producers exhaust their route credit window even when
      // an optional ready-bytes batching threshold is larger than the configured credit cap.
      markDrainReady()
    case queue if effectiveDrainReadyBytes == 0L && !queue.isEmpty =>
      markDrainReady()
    case _ =>
  }

  def start(): Unit = discovery.register(this)
  def isClosed: Boolean = receiveSession.isClosed
  def failDiscovery(error: Throwable): Unit = receiveSession.failDiscovery(error)
  def close(): Unit = {
    try receiveSession.close()
    finally discovery.unregister(this)
  }

  def repairIdleCreditWindows(): Unit = sharedClient.repairCreditWindows(receiveSession.routes)

  private[streaming] def repairBeforeTaskLaunch(): Unit = {
    val now = System.nanoTime()
    if (!drainReady.get() && inbox.queue.isEmpty &&
        now - lastPreTaskRepairNanos >= TimeUnit.MILLISECONDS.toNanos(500L)) {
      // A missing first frame cannot be repaired by the task's idle loop: that task is still
      // waiting for this inbox to become ready. Discovery owns recovery until the first frame.
      lastPreTaskRepairNanos = now
      repairIdleCreditWindows()
    }
  }

  def idleDiagnostics(readerTerminations: Set[Long]): String =
    s"inbox=${inbox.id}, ${receiveSession.idleDiagnostics(readerTerminations)}"

  def onWriterSnapshot(snapshot: ShuffleLocationResponse): Unit = {
    receiveSession.onWriterSnapshot(snapshot, numWriters => {
      // Prepared routes budget for the live producer frontier, not all lifetime map tasks.
      val liveWriterWindow = conf.get(STREAMING_SHUFFLE_ELASTIC_PRODUCER_MAX_TASKS_PER_STAGE)
        .map(math.min(numWriters, _)).getOrElse(numWriters)
      perWriterByteLimit = math.max(
        conf.get(STREAMING_SHUFFLE_READER_MAX_MEMORY) / math.max(1, liveWriterWindow), 1L)
      liveCreditReadyCap =
        math.max(1L, (perWriterByteLimit * math.max(1, liveWriterWindow)) / 2L)
    }) { fresh =>
      // One initial-credit body per physical executor, using the executor-owned creation pool.
      fresh.groupBy { case (_, location) => (location.host, location.port) }
        .flatMap { case ((host, port), locations) =>
          val future = CompletableFuture.runAsync(
            () => registerRoutes(host, port, locations.keys.toSeq), clientCreationExecutor)
          locations.keys.map(_ -> future)
        }
    }
  }

  private def registerRoutes(host: String, port: Int, writerIds: Seq[Long]): Unit = {
    val handlers = writerIds.map { writerId =>
      val handler = new StreamingShuffleClientHandler(
        writerId.toInt, inbox.id.partitionId, inbox.queue, shuffleId, perWriterByteLimit,
        null, receiveSession.errorNotifier, () => maybeMarkDrainReady())
      handler.setOnTermAckResponseHandler(receiveSession.onTerminationAck)
      writerId -> handler
    }
    val clients = sharedClient.registerBatch(
      shuffleId, inbox.id.partitionId, host, port,
      handlers.map { case (writerId, handler) => writerId.toInt -> handler })
    handlers.foreach { case (writerId, handler) =>
      receiveSession.registerRoute(writerId, clients(writerId.toInt), handler)
    }
  }
}
