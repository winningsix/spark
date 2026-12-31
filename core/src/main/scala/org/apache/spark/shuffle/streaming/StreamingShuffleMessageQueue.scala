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

import java.util.{AbstractQueue, ArrayList, Collection, Iterator => JIterator}
import java.util.concurrent.{BlockingQueue, LinkedBlockingQueue, TimeUnit}
import java.util.concurrent.atomic.{AtomicInteger, AtomicLong}

import scala.jdk.CollectionConverters._
import scala.util.control.NonFatal

import org.apache.spark.memory.MemoryManager
import org.apache.spark.network.shuffle.streaming.{DataMessage, StreamingShuffleMessage}

/**
 * Strictly in-memory reader queue bounded end-to-end by streaming shuffle credit flow-control.
 *
 * Preserves per-writer FIFO message order while amortizing queue operations over one transport
 * body: the network handler decodes all frames in a body and enqueues them atomically with
 * [[putBatch]], while the single reader consumer observes one [[StreamingShuffleMessage]] at a
 * time without copying entries into a second per-message queue.
 */
private[streaming] final class StreamingShuffleMessageQueue(
    maxInMemoryBytes: Long = 0L,
    memoryManager: Option[MemoryManager] = None)
    extends AbstractQueue[StreamingShuffleMessage] with BlockingQueue[StreamingShuffleMessage] {

  require(maxInMemoryBytes >= 0, "maxInMemoryBytes must be non-negative")

  private val batches = new LinkedBlockingQueue[Array[StreamingShuffleMessage]]()
  // The consumer owns the active batch. Keeping an index avoids copying every entry from the
  // network batch into a second per-message queue before it can be consumed.
  private var currentBatch: Array[StreamingShuffleMessage] = _
  private var currentIndex = 0
  private val stateLock = new Object
  // Serialize publication with close, including optional executor memory reservation.
  // A network callback already in progress must not publish a new owner after cancellation.
  private val publicationLock = new Object
  @volatile private var closed = false
  private var closeCompleted = false
  private var discardedClosed = false
  private val messageCount = new AtomicInteger(0)
  private val queuedMemoryBytes = new AtomicLong(0L)

  private def messageBytes(message: StreamingShuffleMessage): Long = message match {
    case data: DataMessage => data.dataSize.toLong
    case _ => 0L
  }

  private def reserveInMemory(message: StreamingShuffleMessage): Unit = message match {
    case data: DataMessage =>
      val bytes = data.dataSize.toLong
      val withinCap = maxInMemoryBytes > 0L &&
        queuedMemoryBytes.get() + bytes <= maxInMemoryBytes
      if (bytes > 0L) {
        queuedMemoryBytes.addAndGet(bytes)
      }
      // Track retained payload bytes in the executor execution pool when configured and available.
      // When the pool is full, keep the frame in memory without disk spill; route credit flow-
      // control bounds total in-flight bytes until the consumer drains and releases frames.
      if (bytes > 0L && withinCap && memoryManager.isDefined) {
        val manager = memoryManager.get
        manager.tryAcquireExecutionMemoryForExecutor(
          data.dataSize, manager.tungstenMemoryMode).foreach { reservation =>
          val callback = data.takeReleaseCallback()
          data.setReleaseCallback(() => {
            try reservation.close()
            finally if (callback != null) callback.run()
          })
        }
      }
    case _ =>
  }

  private def dequeueCurrentLocked(): StreamingShuffleMessage = {
    if (currentBatch == null || currentIndex >= currentBatch.length) {
      currentBatch = null
      currentIndex = 0
      null
    } else {
      val msg = currentBatch(currentIndex)
      currentBatch(currentIndex) = null
      currentIndex += 1
      if (currentIndex >= currentBatch.length) {
        currentBatch = null
        currentIndex = 0
      }
      val bytes = messageBytes(msg)
      if (bytes > 0L) queuedMemoryBytes.addAndGet(-bytes)
      messageCount.decrementAndGet()
      msg
    }
  }

  private def installAndDequeueBatchLocked(
      batch: Array[StreamingShuffleMessage]): StreamingShuffleMessage = {
    currentBatch = batch
    currentIndex = 0
    dequeueCurrentLocked()
  }

  /** Enqueues all messages atomically with respect to the reader's batch boundary. */
  def putBatch(messages: Array[StreamingShuffleMessage]): Unit = {
    if (closed) {
      releaseAll(messages.iterator.map(message => () => message.release()))
      return
    }
    if (messages.isEmpty) return

    val batch = messages.clone()
    publicationLock.synchronized {
      if (closed) {
        releaseAll(batch.iterator.map(message => () => message.release()))
        return
      }
      var reserved = 0
      try {
        while (reserved < batch.length) {
          reserveInMemory(batch(reserved))
          reserved += 1
        }
        messageCount.addAndGet(batch.length)
        batches.put(batch)
      } catch {
        case t: Throwable =>
          var idx = 0
          while (idx < reserved) {
            val bytes = messageBytes(batch(idx))
            if (bytes > 0L) queuedMemoryBytes.addAndGet(-bytes)
            idx += 1
          }
          try releaseAll(batch.iterator.map(message => () => message.release())) catch {
            case NonFatal(error) => if (error ne t) t.addSuppressed(error)
          }
          throw t
      }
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
    val fast = poll()
    if (fast != null) return fast

    val batch = batches.take()
    var tailToRelease: Array[StreamingShuffleMessage] = null
    val head = stateLock.synchronized {
      if (discardedClosed) {
        var idx = 0
        while (idx < batch.length) {
          val bytes = messageBytes(batch(idx))
          if (bytes > 0L) queuedMemoryBytes.addAndGet(-bytes)
          idx += 1
        }
        messageCount.addAndGet(-batch.length)
        if (batch.length > 1) {
          tailToRelease = batch.slice(1, batch.length)
        }
        batch(0)
      } else {
        installAndDequeueBatchLocked(batch)
      }
    }
    if (tailToRelease != null) {
      releaseAll(tailToRelease.iterator.map(msg => () => msg.release()))
    }
    head
  }

  override def poll(): StreamingShuffleMessage = stateLock.synchronized {
    val fromCurrent = dequeueCurrentLocked()
    if (fromCurrent != null) {
      fromCurrent
    } else {
      val batch = batches.poll()
      if (batch == null) null else installAndDequeueBatchLocked(batch)
    }
  }

  override def poll(timeout: Long, unit: TimeUnit): StreamingShuffleMessage = {
    val fast = poll()
    if (fast != null || timeout <= 0L) return fast

    val batch = batches.poll(timeout, unit)
    if (batch == null) return null

    var discardAfterClose = false
    val result = stateLock.synchronized {
      if (discardedClosed) {
        var idx = 0
        while (idx < batch.length) {
          val bytes = messageBytes(batch(idx))
          if (bytes > 0L) queuedMemoryBytes.addAndGet(-bytes)
          idx += 1
        }
        messageCount.addAndGet(-batch.length)
        discardAfterClose = true
        null
      } else {
        installAndDequeueBatchLocked(batch)
      }
    }
    if (discardAfterClose) {
      releaseAll(batch.iterator.map(msg => () => msg.release()))
    }
    result
  }

  override def peek(): StreamingShuffleMessage = stateLock.synchronized {
    if (currentBatch != null && currentIndex < currentBatch.length) {
      currentBatch(currentIndex)
    } else {
      val batch = batches.peek()
      if (batch == null) null else batch(0)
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

    stateLock.synchronized {
      var drained = 0
      var exhausted = false
      while (drained < maxElements && !exhausted) {
        val fromCurrent = dequeueCurrentLocked()
        if (fromCurrent != null) {
          collection.add(fromCurrent)
          drained += 1
        } else {
          val batch = batches.poll()
          if (batch == null) {
            exhausted = true
          } else {
            val remaining = maxElements - drained
            val takeCount = math.min(remaining, batch.length)
            var i = 0
            while (i < takeCount) {
              val msg = batch(i)
              batch(i) = null
              val bytes = messageBytes(msg)
              if (bytes > 0L) queuedMemoryBytes.addAndGet(-bytes)
              messageCount.decrementAndGet()
              collection.add(msg)
              drained += 1
              i += 1
            }
            if (takeCount < batch.length) {
              // Keep the not-yet-drained tail as the consumer's current batch without copying it.
              currentBatch = batch
              currentIndex = takeCount
            }
          }
        }
      }
      drained
    }
  }

  override def iterator(): JIterator[StreamingShuffleMessage] = {
    val snapshot = new ArrayList[StreamingShuffleMessage]()
    stateLock.synchronized {
      if (currentBatch != null) {
        var i = currentIndex
        while (i < currentBatch.length) {
          snapshot.add(currentBatch(i))
          i += 1
        }
      }
      val batchIterator = batches.iterator()
      while (batchIterator.hasNext) {
        batchIterator.next().foreach(snapshot.add)
      }
    }
    snapshot.iterator()
  }

  private[streaming] def queuedMemoryBytesCount: Long = queuedMemoryBytes.get()

  private def discardAll(): Unit = {
    val discarded = new ArrayList[StreamingShuffleMessage]()
    stateLock.synchronized {
      discardedClosed = true
      if (currentBatch != null) {
        while (currentIndex < currentBatch.length) {
          val msg = currentBatch(currentIndex)
          if (msg != null) discarded.add(msg)
          currentIndex += 1
        }
        currentBatch = null
        currentIndex = 0
      }
      var batch = batches.poll()
      while (batch != null) {
        batch.foreach { msg =>
          if (msg != null) discarded.add(msg)
        }
        batch = batches.poll()
      }
      discarded.asScala.foreach { msg =>
        val bytes = messageBytes(msg)
        if (bytes > 0L) queuedMemoryBytes.addAndGet(-bytes)
        messageCount.decrementAndGet()
      }
    }
    releaseAll(discarded.asScala.iterator.map(msg => () => msg.release()))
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
      discardAll()
    }
  }
}
