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
import java.util.concurrent.{ConcurrentHashMap, Executor, LinkedBlockingDeque, Semaphore}
import java.util.concurrent.atomic.AtomicLong

import scala.jdk.CollectionConverters._
import scala.util.control.NonFatal

import io.netty.buffer.{ByteBuf, Unpooled}

import org.apache.spark.{SparkContext, SparkEnv}
import org.apache.spark.internal.{Logging, LogKeys}
import org.apache.spark.internal.config.{EXECUTOR_CORES, EXECUTOR_ID,
  STREAMING_SHUFFLE_CROSS_ROUTE_BATCH_MAX_WAIT_TIME_MS,
  STREAMING_SHUFFLE_CROSS_ROUTE_BATCH_SIZE,
  STREAMING_SHUFFLE_CROSS_ROUTE_MAX_IN_FLIGHT_BYTES,
  STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE, STREAMING_SHUFFLE_RAW_BUFFER_POOL_MAX_MEMORY,
  STREAMING_SHUFFLE_SHARED_WRITER_SERVER_THREADS}
import org.apache.spark.network.TransportContext
import org.apache.spark.network.client.{RpcResponseCallback, TransportClient}
import org.apache.spark.network.crypto.AuthServerBootstrap
import org.apache.spark.network.netty.SparkTransportConf
import org.apache.spark.network.server.{OneForOneStreamManager, RpcHandler, StreamManager,
  TransportServer, TransportServerBootstrap}
import org.apache.spark.network.shuffle.streaming.{CreditControlMessage, StreamingShuffleMessage,
  TerminationAckMessage}
import org.apache.spark.util.{ErrorNotifier, ThreadUtils, Utils}

/** Executor-scoped transport listener that multiplexes reader control messages to map writers. */
private[streaming] class StreamingShuffleExecutorServer extends Logging {
  private val handlers = new ConcurrentHashMap[Long, StreamingShuffleServerHandler]()
  private case class PendingCreditRoute(client: TransportClient, readerId: Int)
  private val pendingCredits = new ConcurrentHashMap[
    Long, ConcurrentHashMap[PendingCreditRoute, CreditControlMessage]]()
  private val knownWriterRoutes = ConcurrentHashMap.newKeySet[Long]()

  private def key(shuffleId: Int, writerId: Int): Long =
    (shuffleId.toLong << 32) | (writerId.toLong & 0xffffffffL)

  private[streaming] def handleControlBody(client: TransportClient, buf: ByteBuf): Unit = {
    // One transport body may contain discovery frames for many logical map -> reduce routes.
    // Decoding only the first frame silently strands every later route in a batched body.
    while (buf.isReadable) {
      val decoded = StreamingShuffleMessage.decode(buf)
      val route = decoded match {
        case credit: CreditControlMessage => (credit.shuffleId, credit.shuffleWriterId)
        case ack: TerminationAckMessage => (ack.shuffleId, ack.shuffleWriterId)
        case other =>
          throw new IllegalArgumentException(
            s"Unexpected message type in shared shuffle server: ${other.messageType()}")
      }
      val routeKey = key(route._1, route._2)
      val handler = handlers.synchronized {
        val current = handlers.get(routeKey)
        decoded match {
          case credit: CreditControlMessage
              if current == null && !knownWriterRoutes.contains(routeKey) &&
                credit.numMessages != 0 && credit.numMessages != Int.MinValue =>
            // Prepared readers may publish their initial credit while the map task is between
            // advertising its shared endpoint and registering this logical writer route. Keep
            // the latest discovery credit per physical reader route and apply it at register().
            // Release watermarks and sequence repairs cannot refer to data sent by an unregistered
            // writer. In particular, a sequence repair must not replace discovery: handling it
            // alone does not attach the client or open its initial byte window.
            pendingCredits.computeIfAbsent(
              routeKey,
              _ => new ConcurrentHashMap[PendingCreditRoute, CreditControlMessage]())
              .put(PendingCreditRoute(client, credit.shuffleReaderId), credit)
          case _ =>
        }
        current
      }
      if (handler == null) {
        // A shared physical reader connection may flush a final credit or termination ACK after
        // the corresponding map task has already unregistered its writer. This is a normal
        // late-message race during relaxed cleanup.
        logDebug(
          s"Ignoring late streaming shuffle control message for shuffle ${route._1}, " +
            s"writer ${route._2}")
      } else {
        handler.handleMessage(client, decoded)
      }
    }
  }

  private val streamManager = new OneForOneStreamManager()

  private def isKnownClient(client: TransportClient): Boolean = {
    handlers.values().asScala.exists(_.isRegisteredReader(client)) ||
      pendingCredits.values().asScala.exists(_.keySet().asScala.exists(_.client eq client))
  }

  private val rpcHandler = new RpcHandler {
    override def receive(
        client: TransportClient,
        message: ByteBuffer,
        callback: RpcResponseCallback): Unit = {
      var buf: ByteBuf = null
      try {
        buf = Unpooled.wrappedBuffer(message)
        handleControlBody(client, buf)
      } catch {
        case e: Throwable if isKnownClient(client) =>
          logError(log"Shared streaming shuffle server failed to route message", e)
        case e: Throwable =>
          logWarning(log"Shared streaming shuffle server closes connection from " +
            log"${MDC(LogKeys.SOCKET_ADDRESS, client.getSocketAddress)}, which is not a " +
            log"registered shuffle reader, after a message failed: ${MDC(LogKeys.ERROR, e)}")
          client.getChannel.close()
      } finally {
        if (buf != null) buf.release()
      }
    }

    override def getStreamManager: StreamManager = streamManager
  }

  private val conf = SparkEnv.get.conf
  private val securityManager = SparkEnv.get.securityManager
  private val role = conf.get(EXECUTOR_ID).map { id =>
    if (SparkContext.isDriver(id)) "driver" else "executor"
  }
  private val transportConf = SparkTransportConf.fromSparkConf(
    conf,
    "streaming-shuffle-writer-shared",
    conf.get(STREAMING_SHUFFLE_SHARED_WRITER_SERVER_THREADS),
    role,
    Option(securityManager).map(_.getRpcSSLOptions()))
  private val transportContext = new TransportContext(transportConf, rpcHandler)
  private[streaming] val server: TransportServer = try {
    val bootstraps: Seq[TransportServerBootstrap] =
      if (securityManager != null && securityManager.isAuthenticationEnabled()) {
        Seq(new AuthServerBootstrap(transportConf, securityManager))
      } else {
        Nil
      }
    transportContext.createServer(bootstraps.asJava)
  } catch {
    case NonFatal(e) =>
      Utils.tryLogNonFatalError { transportContext.close() }
      throw e
  }

  private val outboundThreads = math.max(1, math.min(
    conf.get(EXECUTOR_CORES),
    conf.get(STREAMING_SHUFFLE_SHARED_WRITER_SERVER_THREADS)))
  private val (outboundPool, crossRouteBatcherRef, rawBufferPoolRef) = try {
    val pool = ThreadUtils.newDaemonFixedThreadPool(
      outboundThreads, "streaming-shuffle-outbound-dispatcher")
    try {
      val batcher = new StreamingShuffleTransportBatcher(
        server.getPooledByteBufAllocator,
        conf.get(STREAMING_SHUFFLE_CROSS_ROUTE_BATCH_SIZE),
        conf.get(STREAMING_SHUFFLE_CROSS_ROUTE_BATCH_MAX_WAIT_TIME_MS),
        conf.get(STREAMING_SHUFFLE_CROSS_ROUTE_MAX_IN_FLIGHT_BYTES),
        new ErrorNotifier())
      val rawPool = new StreamingShuffleRawBufferPool(
        conf.get(STREAMING_SHUFFLE_NETWORK_BUFFER_SIZE),
        conf.get(STREAMING_SHUFFLE_RAW_BUFFER_POOL_MAX_MEMORY))
      (pool, batcher, rawPool)
    } catch {
      case NonFatal(e) =>
        Utils.tryLogNonFatalError { pool.shutdownNow() }
        throw e
    }
  } catch {
    case NonFatal(e) =>
      Utils.tryLogNonFatalError { server.close() }
      Utils.tryLogNonFatalError { transportContext.close() }
      throw e
  }
  private val outboundSubmitted = new AtomicLong(0L)
  private val outboundCompleted = new AtomicLong(0L)
  private val outboundPeakQueued = new AtomicLong(0L)

  private[streaming] val outboundExecutor: Executor = (command: Runnable) => {
    outboundSubmitted.incrementAndGet()
    val queued = outboundPool.getQueue.size().toLong + 1L
    outboundPeakQueued.accumulateAndGet(queued, Math.max)
    outboundPool.execute(() => {
      try command.run()
      finally outboundCompleted.incrementAndGet()
    })
  }

  private[streaming] def outboundDispatcherStats: (Int, Long, Long, Long) = {
    (outboundThreads, outboundSubmitted.get(), outboundCompleted.get(), outboundPeakQueued.get())
  }

  private[streaming] val crossRouteBatcher = crossRouteBatcherRef
  private[streaming] val rawBufferPool = rawBufferPoolRef

  val port: Int = server.getPort

  def register(
      shuffleId: Int,
      writerId: Int,
      handler: StreamingShuffleServerHandler): Unit = {
    val routeKey = key(shuffleId, writerId)
    val pending = handlers.synchronized {
      val existing = handlers.putIfAbsent(routeKey, handler)
      require(existing == null,
        s"Streaming shuffle $shuffleId writer $writerId is already active")
      knownWriterRoutes.add(routeKey)
      Option(pendingCredits.remove(routeKey)).toSeq.flatMap(_.entrySet().asScala).map { entry =>
        entry.getKey.client -> entry.getValue
      }
    }
    pending.foreach { case (client, credit) => handler.handleMessage(client, credit) }
  }

  def unregister(
      shuffleId: Int,
      writerId: Int,
      handler: StreamingShuffleServerHandler): Unit = {
    handlers.remove(key(shuffleId, writerId), handler)
  }

  private[streaming] def pendingCreditRouteCount: Int = {
    pendingCredits.values().asScala.map(_.size()).sum
  }

  def close(): Unit = {
    val (_, submitted, completed, peakQueued) = outboundDispatcherStats
    logDebug(
      s"Closing executor streaming-shuffle outbound dispatcher: threads=$outboundThreads " +
        s"submitted=$submitted completed=$completed peakQueued=$peakQueued")
    Utils.tryLogNonFatalError { outboundPool.shutdownNow() }
    Utils.tryLogNonFatalError { crossRouteBatcher.discard() }
    pendingCredits.clear()
    knownWriterRoutes.clear()
    Utils.tryLogNonFatalError { rawBufferPool.close() }
    Utils.tryLogNonFatalError { server.close() }
    Utils.tryLogNonFatalError { transportContext.close() }
  }
}

/** Executor-wide reusable direct buffers for relaxed streaming writers. */
private[streaming] final class StreamingShuffleRawBufferPool(
    bufferSize: Int,
    maxMemoryBytes: Long) {
  require(bufferSize > 0, "bufferSize must be positive")
  require(maxMemoryBytes >= bufferSize,
    "raw buffer pool must admit at least one serialization buffer")

  private val maxBuffers = math.min(
    Int.MaxValue.toLong, math.max(1L, maxMemoryBytes / bufferSize)).toInt
  private val reclaimers = ConcurrentHashMap.newKeySet[() => Boolean]()
  // A permit represents an allocation slot not yet materialized. Once allocated, the slot moves
  // between borrowers and the available deque until the pool closes or rejects an oversized buf.
  private val unallocated = new Semaphore(maxBuffers)
  private val available = new LinkedBlockingDeque[ByteBuf]()
  @volatile private var closed = false

  def registerReclaimer(reclaimer: () => Boolean): Unit = {
    reclaimers.add(reclaimer)
  }

  def unregisterReclaimer(reclaimer: () => Boolean): Unit = {
    reclaimers.remove(reclaimer)
  }

  def reclaimOne(): Boolean = {
    val it = reclaimers.iterator()
    while (it.hasNext) {
      if (it.next()()) return true
    }
    false
  }

  def tryBorrow(): ByteBuf = {
    val cached = available.pollLast()
    if (cached != null) {
      cached.clear()
      cached
    } else if (!closed && unallocated.tryAcquire()) {
      try Unpooled.directBuffer(bufferSize)
      catch {
        case error: Throwable =>
          unallocated.release()
          throw error
      }
    } else {
      null
    }
  }

  def awaitBorrow(waitMillis: Long): ByteBuf = {
    val cached = available.pollLast(waitMillis, java.util.concurrent.TimeUnit.MILLISECONDS)
    if (cached != null) cached.clear()
    cached
  }

  def recycle(buffer: ByteBuf): Unit = {
    buffer.clear()
    if (!closed && buffer.capacity() == bufferSize) {
      available.offerLast(buffer)
      // Close the race where close() drains immediately before this offer.
      if (closed && StreamingShuffleRawBufferPool.removeByIdentity(available, buffer)) {
        destroy(buffer)
      }
    } else {
      destroy(buffer)
    }
  }

  /**
   * Permanently retire a borrowed buffer instead of returning it to the free list.
   *
   * A writer uses this path when it is being torn down and can no longer safely reuse the
   * producer-owned reference. The allocation permit must be returned as well: otherwise the
   * direct buffer can reach refCnt zero while the pool still accounts its slot as allocated,
   * eventually leaving every writer blocked with an empty free list and zero permits.
   */
  def discard(buffer: ByteBuf): Unit = {
    buffer.release()
    unallocated.release()
  }

  private def destroy(buffer: ByteBuf): Unit = {
    buffer.release()
    unallocated.release()
  }

  def close(): Unit = {
    closed = true
    val buffers = new java.util.ArrayList[ByteBuf]()
    available.drainTo(buffers)
    buffers.forEach(buffer => { destroy(buffer); () })
  }
}

private[streaming] object StreamingShuffleRawBufferPool {
  /** Withdraw exactly the owner published before a concurrent finish or pool close. */
  def removeByIdentity(pool: LinkedBlockingDeque[ByteBuf], buffer: ByteBuf): Boolean = {
    // ByteBuf.equals compares readable content: all cleared buffers compare equal. Removing an
    // equal sibling would leave this buffer in the deque while its owner recycles or destroys it,
    // allowing a subsequent borrower to receive the same allocation twice or after release.
    pool.removeIf(candidate => candidate eq buffer)
  }
}
