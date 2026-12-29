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

import java.io.{File, IOException, RandomAccessFile}
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.util.{AbstractQueue, ArrayList, Collection, Iterator => JIterator}
import java.util.concurrent.{BlockingQueue, ConcurrentLinkedQueue, CountDownLatch, Executor,
  LinkedBlockingQueue, Semaphore, TimeUnit}
import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger, AtomicLong}
import java.util.concurrent.locks.ReentrantReadWriteLock

import scala.jdk.CollectionConverters._
import scala.util.control.{ControlThrowable, NonFatal}

import io.netty.buffer.{ByteBuf, PooledByteBufAllocator, Unpooled}

import org.apache.spark.memory.MemoryManager
import org.apache.spark.network.shuffle.streaming.DataMessage
import org.apache.spark.network.shuffle.streaming.StreamingShuffleMessage
import org.apache.spark.util.ThreadUtils

private[streaming] object StreamingShuffleMessageQueue {
  val DEFAULT_SPILL_SLAB_BYTES: Int = 256 * 1024
  val DEFAULT_MAX_IN_FLIGHT_SPILL_BYTES: Long = 64L << 20
  val MAX_REUSABLE_READ_BYTES: Int = 2 << 20
  private val MAX_CACHED_SLABS: Int =
    (DEFAULT_MAX_IN_FLIGHT_SPILL_BYTES / DEFAULT_SPILL_SLAB_BYTES).toInt

  private val spillIoThreads: Int =
    math.max(2, math.min(8, Runtime.getRuntime.availableProcessors()))

  // Executor-shared bounded daemon pool so spill writes never run on Netty NioEventLoop threads.
  private[streaming] val spillWriteExecutor: Executor =
    ThreadUtils.newDaemonFixedThreadPool(spillIoThreads, "streaming-shuffle-queue-spill-io")

  // Executor-wide cap on unpersisted in-flight spill bytes waiting in the async spill I/O pool.
  private[streaming] val defaultInFlightSpillSemaphore: Semaphore =
    new Semaphore(DEFAULT_MAX_IN_FLIGHT_SPILL_BYTES.toInt)

  private val slabPool = new ConcurrentLinkedQueue[ByteBuffer]()
  private val cachedSlabCount = new AtomicInteger(0)

  private[streaming] sealed trait WriteBufferLease extends AutoCloseable {
    def buffer: ByteBuffer
    override def close(): Unit
  }

  private final class SlabWriteBufferLease(val buffer: ByteBuffer) extends WriteBufferLease {
    private val closed = new AtomicBoolean(false)
    override def close(): Unit = {
      if (closed.compareAndSet(false, true)) {
        buffer.clear()
        if (cachedSlabCount.incrementAndGet() <= MAX_CACHED_SLABS) {
          slabPool.offer(buffer)
        } else {
          cachedSlabCount.decrementAndGet()
        }
      }
    }
  }

  private final class PooledNettyWriteBufferLease(
      backing: ByteBuf,
      val buffer: ByteBuffer) extends WriteBufferLease {
    private val closed = new AtomicBoolean(false)
    override def close(): Unit = {
      if (closed.compareAndSet(false, true)) {
        backing.release()
      }
    }
  }

  private[streaming] def borrowWriteBuffer(size: Int): WriteBufferLease = {
    if (size <= DEFAULT_SPILL_SLAB_BYTES) {
      val cached = slabPool.poll()
      val buf = if (cached != null) {
        cachedSlabCount.decrementAndGet()
        cached
      } else {
        ByteBuffer.allocateDirect(DEFAULT_SPILL_SLAB_BYTES)
      }
      buf.clear().limit(size)
      new SlabWriteBufferLease(buf)
    } else {
      val backing = PooledByteBufAllocator.DEFAULT.directBuffer(size, size)
      val nio = backing.nioBuffer(0, size)
      nio.position(0).limit(size)
      new PooledNettyWriteBufferLease(backing, nio)
    }
  }

  private[streaming] trait SpillChannelHooks {
    def write(channel: FileChannel, src: ByteBuffer, position: Long): Int =
      channel.write(src, position)
    def read(channel: FileChannel, dst: ByteBuffer, position: Long): Int =
      channel.read(dst, position)
  }

  private[streaming] object DefaultSpillChannelHooks extends SpillChannelHooks

  private final class QueueClosedDuringSpillException extends ControlThrowable
}

/**
 * A reader queue that preserves message order while amortizing queue operations over one
 * transport body. The network handler decodes all frames in a body and enqueues them with
 * [[putBatch]]. The reader still observes one StreamingShuffleMessage at a time, so no wire or
 * deserialization semantics change.
 *
 * Only one consumer (the shuffle reader task) is expected, but producers may be concurrent because
 * each writer connection can have its own Netty event loop.
 */
private[streaming] final class StreamingShuffleMessageQueue(
    maxInMemoryBytes: Long = 0L,
    spillDirectory: Option[File] = None,
    memoryManager: Option[MemoryManager] = None)
    extends AbstractQueue[StreamingShuffleMessage] with BlockingQueue[StreamingShuffleMessage] {

  require(maxInMemoryBytes >= 0, "maxInMemoryBytes must be non-negative")

  private var spillExecutor: Executor = StreamingShuffleMessageQueue.spillWriteExecutor
  private var inFlightSpillSemaphore: Semaphore =
    StreamingShuffleMessageQueue.defaultInFlightSpillSemaphore
  private var maxInFlightSpillPermits: Int =
    StreamingShuffleMessageQueue.DEFAULT_MAX_IN_FLIGHT_SPILL_BYTES.toInt
  private var channelHooks: StreamingShuffleMessageQueue.SpillChannelHooks =
    StreamingShuffleMessageQueue.DefaultSpillChannelHooks

  private[streaming] def withTestSpillConfig(
      maxInFlightBytes: Long = StreamingShuffleMessageQueue.DEFAULT_MAX_IN_FLIGHT_SPILL_BYTES,
      executor: Executor = StreamingShuffleMessageQueue.spillWriteExecutor,
      hooks: StreamingShuffleMessageQueue.SpillChannelHooks =
        StreamingShuffleMessageQueue.DefaultSpillChannelHooks): this.type = {
    require(maxInFlightBytes > 0 && maxInFlightBytes <= Int.MaxValue,
      s"maxInFlightBytes must be in (0, Int.MaxValue], got $maxInFlightBytes")
    this.maxInFlightSpillPermits = maxInFlightBytes.toInt
    this.inFlightSpillSemaphore =
      if (maxInFlightBytes == StreamingShuffleMessageQueue.DEFAULT_MAX_IN_FLIGHT_SPILL_BYTES) {
        StreamingShuffleMessageQueue.defaultInFlightSpillSemaphore
      } else {
        new Semaphore(maxInFlightBytes.toInt)
      }
    this.spillExecutor = executor
    this.channelHooks = hooks
    this
  }

  private sealed trait QueueEntry {
    def materialize(): StreamingShuffleMessage
    def release(): Unit
    def inMemoryBytes: Long
  }

  private final class InMemoryEntry(val value: StreamingShuffleMessage) extends QueueEntry {
    override def materialize(): StreamingShuffleMessage = value
    override def release(): Unit = value.release()
    override def inMemoryBytes: Long = value match {
      case data: DataMessage => data.dataSize.toLong
      case _ => 0L
    }
  }

  private final class SpilledDataEntry(
      val shuffleId: Int,
      val shuffleWriterId: Int,
      val shuffleReaderId: Int,
      val dataSize: Int,
      val uncompressedSize: Int,
      val checksum: Long,
      val seqNum: Long,
      val offset: Long,
      private var consumerReleaseCallback: Runnable,
      alreadyWritten: Boolean) extends QueueEntry {
    private var value: DataMessage = _
    private val cancelled = new AtomicBoolean(false)
    @volatile private var writeCompleted: Boolean = alreadyWritten
    private val writeLatch: CountDownLatch = if (alreadyWritten) null else new CountDownLatch(1)
    @volatile private var writeFailure: Throwable = _

    def isCancelled: Boolean = cancelled.get()

    def failWrite(error: Throwable): Unit = {
      if (writeFailure == null) {
        writeFailure = error
      }
    }

    def markWriteFinished(): Unit = {
      writeCompleted = true
      if (writeLatch != null) {
        writeLatch.countDown()
      }
    }

    private def awaitWriteComplete(): Unit = {
      if (!writeCompleted && writeLatch != null) {
        writeLatch.await()
      }
      val error = writeFailure
      if (error != null) {
        throw new IOException("Failed to spill streaming shuffle message to disk", error)
      }
    }

    override def materialize(): StreamingShuffleMessage = synchronized {
      if (value == null) {
        awaitWriteComplete()
        val (buffer, releaseReadScratch) = acquireReadBuffer(dataSize, offset)
        try {
          value = new DataMessage(
            shuffleId, shuffleWriterId, shuffleReaderId, dataSize, uncompressedSize,
            buffer, checksum)
          value.setSeqNum(seqNum)
          if (releaseReadScratch != null) {
            value.setResourceReleaseCallback(releaseReadScratch)
          }
          value.setReleaseCallback(consumerReleaseCallback)
          consumerReleaseCallback = null
        } catch {
          case t: Throwable =>
            if (releaseReadScratch != null) releaseReadScratch.run()
            throw t
        } finally {
          // DataMessage retains the buffer once for its own lifetime.
          buffer.release()
        }
      }
      value
    }

    override def release(): Unit = synchronized {
      cancelled.set(true)
      if (value != null) {
        value.release()
        value = null
      } else if (consumerReleaseCallback != null) {
        val callback = consumerReleaseCallback
        consumerReleaseCallback = null
        callback.run()
      }
    }

    override def inMemoryBytes: Long = 0L
  }

  private val batches = new LinkedBlockingQueue[Array[QueueEntry]]()
  // The consumer owns the active batch. Keeping an index avoids copying every entry from the
  // network batch into a second per-message queue before it can be consumed.
  private var currentBatch: Array[QueueEntry] = null
  private var currentIndex = 0
  private val stateLock = new Object
  // Serialize publication with close, including payload reservation.
  // A network callback already in progress must not publish a new owner after cancellation.
  private val publicationLock = new Object
  @volatile private var closed = false
  private var closeCompleted = false
  private val messageCount = new AtomicInteger(0)
  private val queuedMemoryBytes = new AtomicLong(0L)

  // Shared read-lock guards active positional pwrite/pread operations against channel close;
  // write-lock is acquired only once during close() so pwrite and pread never block each other.
  private val ioLock = new ReentrantReadWriteLock()
  private val spillInitLock = new Object
  @volatile private var ioClosed = false
  @volatile private var spillFile: File = _
  @volatile private var spillRaf: RandomAccessFile = _
  @volatile private var spillChannel: FileChannel = _
  private val nextSpillOffset = new AtomicLong(0L)
  private val spilledBytes = new AtomicLong(0L)
  private val spilledMessages = new AtomicLong(0L)

  // Per-queue reusable direct scratch buffer for the common sequential single-consumer read path.
  // Falls back to PooledByteBufAllocator direct buffers if multiple messages are live at once.
  private var reusableReadBuffer: ByteBuffer = _
  private val reusableReadBufferInUse = new AtomicBoolean(false)

  private def canSpill: Boolean = maxInMemoryBytes > 0 && spillDirectory.exists(_.isDirectory)

  private def reserveInMemory(bytes: Long): Boolean = {
    if (bytes <= 0) {
      true
    } else if (!canSpill) {
      queuedMemoryBytes.addAndGet(bytes)
      true
    } else {
      var currentBytes = queuedMemoryBytes.get()
      var reserved = false
      while (!reserved && currentBytes + bytes <= maxInMemoryBytes) {
        reserved = queuedMemoryBytes.compareAndSet(currentBytes, currentBytes + bytes)
        if (!reserved) currentBytes = queuedMemoryBytes.get()
      }
      reserved
    }
  }

  // Must be called under ioLock.readLock() while !ioClosed.
  private def ensureSpillChannel(): FileChannel = {
    var ch = spillChannel
    if (ch == null) {
      spillInitLock.synchronized {
        ch = spillChannel
        if (ch == null) {
          val file = File.createTempFile(
            "streaming-shuffle-reader-", ".spill", spillDirectory.get)
          val raf = new RandomAccessFile(file, "rw")
          ch = raf.getChannel
          spillFile = file
          spillRaf = raf
          spillChannel = ch
        }
      }
    }
    ch
  }

  private def acquireInFlightSpillPermits(size: Int, semaphore: Semaphore): Int = {
    val permits = math.min(size.toLong, maxInFlightSpillPermits.toLong).toInt
    if (!semaphore.tryAcquire(permits)) {
      while (!semaphore.tryAcquire(permits, 5, TimeUnit.MILLISECONDS)) {
        if (closed) {
          throw new StreamingShuffleMessageQueue.QueueClosedDuringSpillException
        }
      }
    }
    if (closed) {
      semaphore.release(permits)
      throw new StreamingShuffleMessageQueue.QueueClosedDuringSpillException
    }
    permits
  }

  private def runAsyncSpillWrite(
      entry: SpilledDataEntry,
      lease: StreamingShuffleMessageQueue.WriteBufferLease,
      permits: Int,
      semaphore: Semaphore): Unit = {
    try {
      if (!entry.isCancelled && !closed) {
        ioLock.readLock().lock()
        try {
          if (!ioClosed && !entry.isCancelled) {
            val channel = ensureSpillChannel()
            val buf = lease.buffer
            var position = entry.offset
            while (buf.hasRemaining) {
              val written = channelHooks.write(channel, buf, position)
              if (written <= 0) {
                throw new IOException("Streaming shuffle spill file made no write progress")
              }
              position += written
            }
          }
        } finally {
          ioLock.readLock().unlock()
        }
      }
    } catch {
      case t: Throwable =>
        entry.failWrite(t)
    } finally {
      try {
        lease.close()
      } finally {
        semaphore.release(permits)
        entry.markWriteFinished()
      }
    }
  }

  private def readFully(dst: ByteBuffer, offset: Long): Unit = {
    ioLock.readLock().lock()
    try {
      val channel = spillChannel
      if (ioClosed || channel == null) {
        throw new IllegalStateException("Streaming shuffle spill file is closed")
      }
      var position = offset
      while (dst.hasRemaining) {
        val read = channelHooks.read(channel, dst, position)
        if (read < 0) {
          throw new IllegalStateException("Unexpected EOF in streaming shuffle spill")
        }
        if (read == 0) {
          throw new IOException("Streaming shuffle spill file made no read progress")
        }
        position += read
      }
    } finally {
      ioLock.readLock().unlock()
    }
  }

  private def acquireReadBuffer(dataSize: Int, offset: Long): (ByteBuf, Runnable) = {
    if (dataSize == 0) {
      return (Unpooled.EMPTY_BUFFER, null)
    }
    if (dataSize <= StreamingShuffleMessageQueue.MAX_REUSABLE_READ_BYTES &&
        reusableReadBufferInUse.compareAndSet(false, true)) {
      try {
        if (reusableReadBuffer == null || reusableReadBuffer.capacity() < dataSize) {
          reusableReadBuffer = ByteBuffer.allocateDirect(
            math.max(dataSize, StreamingShuffleMessageQueue.DEFAULT_SPILL_SLAB_BYTES))
        }
        val slice = reusableReadBuffer.duplicate()
        slice.position(0).limit(dataSize)
        readFully(slice, offset)
        slice.position(0).limit(dataSize)
        val wrapped = Unpooled.wrappedBuffer(slice)
        val returned = new AtomicBoolean(false)
        val releaseScratch: Runnable = () => {
          if (returned.compareAndSet(false, true)) {
            reusableReadBufferInUse.set(false)
          }
        }
        (wrapped, releaseScratch)
      } catch {
        case t: Throwable =>
          reusableReadBufferInUse.set(false)
          throw t
      }
    } else {
      val pooled = PooledByteBufAllocator.DEFAULT.directBuffer(dataSize, dataSize)
      try {
        readFully(pooled.nioBuffer(0, dataSize), offset)
        pooled.writerIndex(dataSize)
        (pooled, null)
      } catch {
        case t: Throwable =>
          pooled.release()
          throw t
      }
    }
  }

  private def reserveMessage(data: DataMessage): Boolean = {
    if (!reserveInMemory(data.dataSize.toLong)) return false
    // The executor reservation follows the message through dequeue and reader consumption.
    // Queue occupancy alone would return the budget while the reader still holds the payload.
    if (canSpill && memoryManager.isDefined) {
      val manager = memoryManager.get
      // Charge the configured execution pool even when off-heap execution is disabled. This is
      // a retained-payload budget, not a measurement of Netty's physical allocation or RSS.
      val reservation = manager.tryAcquireExecutionMemoryForExecutor(
        data.dataSize, manager.tungstenMemoryMode)
      reservation match {
        case Some(reservation) =>
          val callback = data.takeReleaseCallback()
          data.setReleaseCallback(() => {
            try reservation.close()
            finally if (callback != null) callback.run()
          })
        case None =>
          queuedMemoryBytes.addAndGet(-data.dataSize.toLong)
          return false
      }
    }
    true
  }

  private def spillDataMessageAsync(data: DataMessage): SpilledDataEntry = {
    val size = data.dataSize
    if (size == 0) {
      var consumerReleaseCallback = data.takeReleaseCallback()
      try {
        data.releaseOwnedResources()
      } catch {
        case t: Throwable =>
          if (consumerReleaseCallback != null) consumerReleaseCallback.run()
          consumerReleaseCallback = null
          throw t
      }
      spilledMessages.incrementAndGet()
      return new SpilledDataEntry(
        data.shuffleId, data.shuffleWriterId, data.shuffleReaderId, size,
        data.uncompressedSize, data.checksum, data.getSeqNum, 0L,
        consumerReleaseCallback, alreadyWritten = true)
    }

    val semaphore = inFlightSpillSemaphore
    val permits = acquireInFlightSpillPermits(size, semaphore)
    var lease: StreamingShuffleMessageQueue.WriteBufferLease = null
    try {
      lease = StreamingShuffleMessageQueue.borrowWriteBuffer(size)
      data.data.getBytes(data.data.readerIndex(), lease.buffer)
      lease.buffer.flip()
    } catch {
      case t: Throwable =>
        if (lease != null) {
          try lease.close() finally semaphore.release(permits)
        } else {
          semaphore.release(permits)
        }
        throw t
    }

    var consumerReleaseCallback = data.takeReleaseCallback()
    try {
      // Free the incoming Netty payload immediately after off-heap copy, while keeping receive
      // credit outstanding until the downstream task consumes or cancels this spilled entry.
      data.releaseOwnedResources()
    } catch {
      case t: Throwable =>
        try lease.close() finally semaphore.release(permits)
        if (consumerReleaseCallback != null) consumerReleaseCallback.run()
        consumerReleaseCallback = null
        throw t
    }

    val offset = nextSpillOffset.getAndAdd(size.toLong)
    spilledBytes.addAndGet(size.toLong)
    spilledMessages.incrementAndGet()
    val entry = new SpilledDataEntry(
      data.shuffleId, data.shuffleWriterId, data.shuffleReaderId, size,
      data.uncompressedSize, data.checksum, data.getSeqNum, offset,
      consumerReleaseCallback, alreadyWritten = false)
    try {
      spillExecutor.execute(() => runAsyncSpillWrite(entry, lease, permits, semaphore))
    } catch {
      case t: Throwable =>
        try lease.close() finally semaphore.release(permits)
        entry.failWrite(t)
        entry.markWriteFinished()
        entry.release()
        throw t
    }
    entry
  }

  private def toEntry(message: StreamingShuffleMessage): QueueEntry = message match {
    case data: DataMessage if !reserveMessage(data) =>
      spillDataMessageAsync(data)
    case data: DataMessage =>
      new InMemoryEntry(data)
    case other =>
      new InMemoryEntry(other)
  }

  private def dequeueCurrentEntryLocked(): QueueEntry = {
    if (currentBatch == null || currentIndex >= currentBatch.length) {
      currentBatch = null
      currentIndex = 0
      null
    } else {
      val entry = currentBatch(currentIndex)
      currentIndex += 1
      val memoryBytes = entry.inMemoryBytes
      if (memoryBytes > 0) queuedMemoryBytes.addAndGet(-memoryBytes)
      messageCount.decrementAndGet()
      entry
    }
  }

  private def installAndDequeueBatchLocked(batch: Array[QueueEntry]): QueueEntry = {
    currentBatch = batch
    currentIndex = 0
    dequeueCurrentEntryLocked()
  }

  /** Enqueues all messages atomically with respect to the reader's batch boundary. */
  def putBatch(messages: Array[StreamingShuffleMessage]): Unit = {
    if (closed) {
      releaseAll(messages.iterator.map(message => () => message.release()))
      return
    }
    if (messages.isEmpty) return

    val entries = new Array[QueueEntry](messages.length)
    var converted = 0
    def rollbackReleases: Iterator[() => Unit] = {
      val convertedReleases = entries.iterator.take(converted).map { entry =>
        () => {
          queuedMemoryBytes.addAndGet(-entry.inMemoryBytes)
          entry.release()
        }
      }
      val remainingReleases = messages.iterator.drop(converted)
        .map(message => () => message.release())
      convertedReleases ++ remainingReleases
    }

    try {
      while (converted < messages.length) {
        if (closed) {
          throw new StreamingShuffleMessageQueue.QueueClosedDuringSpillException
        }
        entries(converted) = toEntry(messages(converted))
        converted += 1
      }
      var rejectedBecauseClosed = false
      publicationLock.synchronized {
        if (closed) {
          rejectedBecauseClosed = true
        } else {
          messageCount.addAndGet(entries.length)
          batches.put(entries)
        }
      }
      if (rejectedBecauseClosed) {
        releaseAll(rollbackReleases)
      }
    } catch {
      case _: StreamingShuffleMessageQueue.QueueClosedDuringSpillException =>
        releaseAll(rollbackReleases)
      case t: Throwable =>
        try releaseAll(rollbackReleases) catch {
          case NonFatal(error) => if (error ne t) t.addSuppressed(error)
        }
        throw t
    }
  }

  override def put(message: StreamingShuffleMessage): Unit = putBatch(Array(message))

  override def offer(message: StreamingShuffleMessage): Boolean = {
    putBatch(Array(message))
    true
  }

  override def offer(
      message: StreamingShuffleMessage,
      timeout: Long,
      unit: TimeUnit): Boolean = offer(message)

  override def take(): StreamingShuffleMessage = {
    val entry = stateLock.synchronized {
      val fromCurrent = dequeueCurrentEntryLocked()
      if (fromCurrent != null) fromCurrent
      else installAndDequeueBatchLocked(batches.take())
    }
    entry.materialize()
  }

  override def poll(): StreamingShuffleMessage = {
    val entry = stateLock.synchronized {
      val fromCurrent = dequeueCurrentEntryLocked()
      if (fromCurrent != null) fromCurrent
      else {
        val batch = batches.poll()
        if (batch == null) null else installAndDequeueBatchLocked(batch)
      }
    }
    if (entry == null) null else entry.materialize()
  }

  override def poll(timeout: Long, unit: TimeUnit): StreamingShuffleMessage = {
    val entry = stateLock.synchronized {
      val fromCurrent = dequeueCurrentEntryLocked()
      if (fromCurrent != null) fromCurrent
      else {
        val batch = batches.poll(timeout, unit)
        if (batch == null) null else installAndDequeueBatchLocked(batch)
      }
    }
    if (entry == null) null else entry.materialize()
  }

  override def peek(): StreamingShuffleMessage = stateLock.synchronized {
    if (currentBatch != null && currentIndex < currentBatch.length) {
      currentBatch(currentIndex).materialize()
    } else {
      val batch = batches.peek()
      if (batch == null) null else batch(0).materialize()
    }
  }

  override def size(): Int = messageCount.get()

  override def isEmpty: Boolean = messageCount.get() == 0

  override def remainingCapacity(): Int = Int.MaxValue

  override def drainTo(collection: Collection[_ >: StreamingShuffleMessage]): Int =
    drainTo(collection, Int.MaxValue)

  override def drainTo(
      collection: Collection[_ >: StreamingShuffleMessage],
      maxElements: Int): Int = {
    require(collection ne this, "Cannot drain a queue into itself")
    if (maxElements <= 0) return 0

    val dequeued = new ArrayList[QueueEntry]()
    stateLock.synchronized {
      var drained = 0
      var exhausted = false
      while (drained < maxElements && !exhausted) {
        val fromCurrent = dequeueCurrentEntryLocked()
        if (fromCurrent != null) {
          dequeued.add(fromCurrent)
          drained += 1
        } else {
          val batch = batches.poll()
          if (batch == null) {
            exhausted = true
          } else {
            val remaining = maxElements - drained
            val take = math.min(remaining, batch.length)
            var i = 0
            while (i < take) {
              val entry = batch(i)
              val memoryBytes = entry.inMemoryBytes
              if (memoryBytes > 0) queuedMemoryBytes.addAndGet(-memoryBytes)
              messageCount.decrementAndGet()
              dequeued.add(entry)
              drained += 1
              i += 1
            }
            if (take < batch.length) {
              // Keep the not-yet-drained tail as the consumer's current batch without copying it.
              currentBatch = batch
              currentIndex = take
            }
          }
        }
      }
    }
    var idx = 0
    while (idx < dequeued.size()) {
      collection.add(dequeued.get(idx).materialize())
      idx += 1
    }
    dequeued.size()
  }

  override def iterator(): JIterator[StreamingShuffleMessage] = {
    val snapshot = new ArrayList[StreamingShuffleMessage]()
    stateLock.synchronized {
      if (currentBatch != null) {
        var i = currentIndex
        while (i < currentBatch.length) {
          snapshot.add(currentBatch(i).materialize())
          i += 1
        }
      }
      val batchIterator = batches.iterator()
      while (batchIterator.hasNext) {
        batchIterator.next().foreach(entry => snapshot.add(entry.materialize()))
      }
    }
    snapshot.iterator()
  }

  private[streaming] def queuedMemoryBytesCount: Long = queuedMemoryBytes.get()

  private[streaming] def spilledBytesCount: Long = spilledBytes.get()

  private[streaming] def spilledMessagesCount: Long = spilledMessages.get()

  /** Discard a quiesced inbox without reading spilled payloads back into memory. */
  private def discardAll(): Unit = {
    val discarded = new ArrayList[QueueEntry]()
    stateLock.synchronized {
      if (currentBatch != null) {
        while (currentIndex < currentBatch.length) {
          discarded.add(currentBatch(currentIndex))
          currentIndex += 1
        }
        currentBatch = null
        currentIndex = 0
      }
      var batch = batches.poll()
      while (batch != null) {
        batch.foreach(discarded.add)
        batch = batches.poll()
      }
      discarded.asScala.foreach { entry =>
        queuedMemoryBytes.addAndGet(-entry.inMemoryBytes)
        messageCount.decrementAndGet()
      }
    }
    releaseAll(discarded.asScala.iterator.map(entry => () => entry.release()))
  }

  private def releaseAll(releases: Iterator[() => Unit]): Unit = {
    var failure: Throwable = null
    releases.foreach { release =>
      try release() catch {
        case NonFatal(error) =>
          if (failure == null) {
            failure = error
          } else if (failure ne error) {
            failure.addSuppressed(error)
          }
      }
    }
    if (failure != null) throw failure
  }

  private[streaming] def close(): Unit = {
    closed = true
    publicationLock.synchronized {
      if (closeCompleted) return
      closeCompleted = true
      try {
        discardAll()
      } finally {
        ioLock.writeLock().lock()
        try {
          ioClosed = true
          if (spillChannel != null) {
            try spillChannel.close() finally {
              try spillRaf.close() finally {
                if (spillFile != null && !spillFile.delete()) spillFile.deleteOnExit()
                spillChannel = null
                spillRaf = null
                spillFile = null
              }
            }
          }
        } finally {
          ioLock.writeLock().unlock()
        }
        stateLock.synchronized {
          if (!reusableReadBufferInUse.get()) {
            reusableReadBuffer = null
          }
        }
      }
    }
  }
}
