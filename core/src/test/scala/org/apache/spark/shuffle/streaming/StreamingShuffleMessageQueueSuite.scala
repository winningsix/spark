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
import java.lang.management.ManagementFactory
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.util.ArrayList
import java.util.concurrent.{Callable, ConcurrentLinkedQueue, CountDownLatch, Executors,
  TimeoutException, TimeUnit}
import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger}

import io.netty.buffer.Unpooled
import org.scalatest.matchers.should.Matchers

import org.apache.spark.SparkFunSuite
import org.apache.spark.network.shuffle.streaming.{DataMessage, StreamingShuffleMessage}

class StreamingShuffleMessageQueueSuite extends SparkFunSuite with Matchers {

  private def newDataMessage(
      size: Int,
      fillByte: Byte,
      seqNum: Long = 0L,
      writerId: Int = 0,
      onResourceRelease: () => Unit = () => (),
      onConsumerRelease: () => Unit = () => ()): DataMessage = {
    val buf = Unpooled.directBuffer(size, size)
    if (size > 0) {
      val arr = Array.tabulate[Byte](size)(i => ((fillByte + i) & 0x7f).toByte)
      buf.writeBytes(arr)
    }
    val msg = new DataMessage(0, writerId, 0, size, buf, seqNum)
    msg.setSeqNum(seqNum)
    buf.release()
    msg.setResourceReleaseCallback(() => onResourceRelease())
    msg.setReleaseCallback(() => onConsumerRelease())
    msg
  }

  test("spill writes run asynchronously off caller threads while preserving data and credits") {
    withTempDir { spillDir =>
      val writeEntered = new CountDownLatch(1)
      val allowWriteFinish = new CountDownLatch(1)
      val writeThreadIds = new ConcurrentLinkedQueue[Long]()
      val hooks = new StreamingShuffleMessageQueue.SpillChannelHooks {
        override def write(channel: FileChannel, src: ByteBuffer, position: Long): Int = {
          writeThreadIds.add(Thread.currentThread().threadId())
          writeEntered.countDown()
          assert(allowWriteFinish.await(10, TimeUnit.SECONDS))
          super.write(channel, src, position)
        }
      }
      val queue = new StreamingShuffleMessageQueue(1L, Some(spillDir))
        .withTestSpillConfig(hooks = hooks)
      val callerThreadId = Thread.currentThread().threadId()
      val resourceReleases = new AtomicInteger(0)
      val creditReleases = new AtomicInteger(0)
      val pool = Executors.newSingleThreadExecutor()

      try {
        val msg = newDataMessage(
          size = 4096,
          fillByte = 17,
          seqNum = 9L,
          onResourceRelease = () => resourceReleases.incrementAndGet(),
          onConsumerRelease = () => creditReleases.incrementAndGet())

        // Even while the physical disk write is blocked on allowWriteFinish, put() returns
        // immediately on the Netty caller thread and releases the incoming payload buffer.
        queue.put(msg)
        resourceReleases.get() shouldBe 1
        creditReleases.get() shouldBe 0
        queue.spilledBytesCount shouldBe 4096L
        queue.spilledMessagesCount shouldBe 1L
        assert(writeEntered.await(10, TimeUnit.SECONDS))
        writeThreadIds.contains(callerThreadId) shouldBe false

        // Consumer take() waits on the entry's completion latch until the async write completes.
        val consumerFuture = pool.submit(new Callable[DataMessage] {
          override def call(): DataMessage = queue.take().asInstanceOf[DataMessage]
        })
        intercept[TimeoutException] {
          consumerFuture.get(50, TimeUnit.MILLISECONDS)
        }

        allowWriteFinish.countDown()
        val consumed = consumerFuture.get(10, TimeUnit.SECONDS)
        try {
          consumed.getSeqNum shouldBe 9L
          consumed.dataSize shouldBe 4096
          consumed.data.getByte(consumed.data.readerIndex()) shouldBe 17.toByte
          consumed.data.getByte(consumed.data.readerIndex() + 100) shouldBe
            ((17 + 100) & 0x7f).toByte
          creditReleases.get() shouldBe 0
        } finally {
          consumed.release()
        }
        creditReleases.get() shouldBe 1
      } finally {
        allowWriteFinish.countDown()
        pool.shutdownNow()
        StreamingShuffleReceiveService.closeQueue(queue)
      }
    }
  }

  test("spill write and read avoid per-frame byte[] heap allocations including oversized frames") {
    val threadBean = ManagementFactory.getThreadMXBean
      .asInstanceOf[com.sun.management.ThreadMXBean]
    withTempDir { spillDir =>
      val queue = new StreamingShuffleMessageQueue(1L, Some(spillDir))
      val frameSize = 128 << 10
      val numFrames = 256 // 32 MiB spilled and read back
      val template = Unpooled.directBuffer(frameSize, frameSize)
      template.writeBytes(Array.tabulate[Byte](frameSize)(i => (i & 0x7f).toByte))
      try {
        // Warm up slab pool and reusable read buffer with one frame.
        val warmSlice = template.retainedDuplicate()
        val warmMsg = new DataMessage(0, 0, 0, frameSize, warmSlice, 0L)
        warmSlice.release()
        queue.put(warmMsg)
        queue.take().release()

        val tid = Thread.currentThread().threadId()
        val allocBefore = threadBean.getThreadAllocatedBytes(tid)
        var i = 0
        while (i < numFrames) {
          val slice = template.retainedDuplicate()
          val dm = new DataMessage(0, 0, 0, frameSize, slice, i.toLong)
          slice.release()
          queue.put(dm)
          i += 1
        }
        var readCount = 0
        while (readCount < numFrames) {
          val out = queue.take().asInstanceOf[DataMessage]
          out.dataSize shouldBe frameSize
          out.data.getByte(out.data.readerIndex() + 63) shouldBe 63.toByte
          out.release()
          readCount += 1
        }
        val allocDelta = threadBean.getThreadAllocatedBytes(tid) - allocBefore
        // 32 MiB of spilled frames must allocate < 1 MiB of wrapper metadata (< 3% of payload),
        // proving zero per-frame byte[131072] allocations on both write and read.
        allocDelta should be < (1L << 20)

        // Also verify oversized frames (> DEFAULT_SPILL_SLAB_BYTES = 256 KiB) and 0-byte frames.
        val oversizedLen = 384 << 10
        val oversized = newDataMessage(oversizedLen, fillByte = 29, seqNum = 77L)
        val empty = newDataMessage(0, fillByte = 0, seqNum = 78L)
        queue.putBatch(Array(oversized, empty))

        val readOversized = queue.take().asInstanceOf[DataMessage]
        try {
          readOversized.dataSize shouldBe oversizedLen
          readOversized.getSeqNum shouldBe 77L
          readOversized.data.getByte(readOversized.data.readerIndex()) shouldBe 29.toByte
          readOversized.data.getByte(readOversized.data.readerIndex() + oversizedLen - 1) shouldBe
            ((29 + oversizedLen - 1) & 0x7f).toByte
        } finally {
          readOversized.release()
        }

        val readEmpty = queue.take().asInstanceOf[DataMessage]
        try {
          readEmpty.dataSize shouldBe 0
          readEmpty.getSeqNum shouldBe 78L
        } finally {
          readEmpty.release()
        }
      } finally {
        template.release()
        StreamingShuffleReceiveService.closeQueue(queue)
      }
    }
  }

  test("concurrent multi-producer spills and lock-free positional preads preserve all payloads") {
    withTempDir { spillDir =>
      val writeActive = new AtomicInteger(0)
      val readActive = new AtomicInteger(0)
      val overlappedReadAndWrite = new AtomicBoolean(false)
      val hooks = new StreamingShuffleMessageQueue.SpillChannelHooks {
        override def write(channel: FileChannel, src: ByteBuffer, position: Long): Int = {
          writeActive.incrementAndGet()
          try {
            if (readActive.get() > 0) overlappedReadAndWrite.set(true)
            super.write(channel, src, position)
          } finally {
            writeActive.decrementAndGet()
          }
        }
        override def read(channel: FileChannel, dst: ByteBuffer, position: Long): Int = {
          readActive.incrementAndGet()
          try {
            if (writeActive.get() > 0) overlappedReadAndWrite.set(true)
            super.read(channel, dst, position)
          } finally {
            readActive.decrementAndGet()
          }
        }
      }

      val queue = new StreamingShuffleMessageQueue(64L << 10, Some(spillDir))
        .withTestSpillConfig(hooks = hooks)
      val numProducers = 4
      val batchesPerProducer = 32
      val batchSize = 4
      val frameSize = 32 << 10
      val totalFrames = numProducers * batchesPerProducer * batchSize
      val credits = new AtomicInteger(0)
      val pool = Executors.newFixedThreadPool(numProducers + 1)

      try {
        val consumer = pool.submit(new Callable[Int] {
          override def call(): Int = {
            var count = 0
            while (count < totalFrames) {
              val dm = queue.take().asInstanceOf[DataMessage]
              try {
                val expectedBase = ((dm.shuffleWriterId * 13 + dm.getSeqNum.toInt) & 0x3f).toByte
                dm.dataSize shouldBe frameSize
                dm.data.getByte(dm.data.readerIndex()) shouldBe expectedBase
                dm.data.getByte(dm.data.readerIndex() + frameSize - 1) shouldBe
                  ((expectedBase + frameSize - 1) & 0x7f).toByte
              } finally {
                dm.release()
              }
              count += 1
            }
            count
          }
        })

        val producers = (0 until numProducers).map { writerId =>
          pool.submit(new Callable[Unit] {
            override def call(): Unit = {
              var seq = 0L
              (0 until batchesPerProducer).foreach { _ =>
                val batch = Array.tabulate[StreamingShuffleMessage](batchSize) { _ =>
                  val s = seq
                  seq += 1L
                  val base = ((writerId * 13 + s.toInt) & 0x3f).toByte
                  newDataMessage(
                    frameSize,
                    base,
                    seqNum = s,
                    writerId = writerId,
                    onConsumerRelease = () => credits.incrementAndGet())
                }
                queue.putBatch(batch)
              }
            }
          })
        }

        producers.foreach(_.get(30, TimeUnit.SECONDS))
        consumer.get(30, TimeUnit.SECONDS) shouldBe totalFrames
        credits.get() shouldBe totalFrames
        // With a 64 KiB in-memory cap and 32 KiB frames, concurrent batches exercise both the
        // in-memory fast path and the async spill + positional pread path simultaneously.
        queue.spilledMessagesCount should be > (totalFrames / 2).toLong
      } finally {
        pool.shutdownNow()
        StreamingShuffleReceiveService.closeQueue(queue)
      }
      spillDir.listFiles() shouldBe empty
    }
  }

  test("simultaneously materialized spilled messages isolate their buffers without corruption") {
    withTempDir { spillDir =>
      val queue = new StreamingShuffleMessageQueue(1L, Some(spillDir))
      try {
        queue.put(newDataMessage(2048, fillByte = 11, seqNum = 1L))
        queue.put(newDataMessage(2048, fillByte = 53, seqNum = 2L))
        queue.put(newDataMessage(2048, fillByte = 91, seqNum = 3L))

        // Dequeue two messages before releasing the first, and drain the third via drainTo.
        val first = queue.take().asInstanceOf[DataMessage]
        val second = queue.take().asInstanceOf[DataMessage]
        val drained = new ArrayList[StreamingShuffleMessage]()
        queue.drainTo(drained) shouldBe 1
        val third = drained.get(0).asInstanceOf[DataMessage]
        try {
          first.data.getByte(first.data.readerIndex()) shouldBe 11.toByte
          second.data.getByte(second.data.readerIndex()) shouldBe 53.toByte
          third.data.getByte(third.data.readerIndex()) shouldBe 91.toByte
        } finally {
          first.release()
          second.release()
          third.release()
        }

        // After releasing first, the per-queue scratch buffer is reusable again for subsequent
        // sequential reads.
        queue.put(newDataMessage(2048, fillByte = 37, seqNum = 4L))
        val fourth = queue.take().asInstanceOf[DataMessage]
        try {
          fourth.data.getByte(fourth.data.readerIndex()) shouldBe 37.toByte
        } finally {
          fourth.release()
        }
      } finally {
        StreamingShuffleReceiveService.closeQueue(queue)
      }
    }
  }

  test("close waits for in-flight pwrite and pread without ClosedChannelException") {
    withTempDir { spillDir =>
      // Subcase A: close() called while pwrite is actively executing on spillChannel.
      val writeEntered = new CountDownLatch(1)
      val allowWriteExit = new CountDownLatch(1)
      val writeSawClosedChannel = new AtomicBoolean(false)
      val writeHooks = new StreamingShuffleMessageQueue.SpillChannelHooks {
        override def write(channel: FileChannel, src: ByteBuffer, position: Long): Int = {
          writeEntered.countDown()
          assert(allowWriteExit.await(10, TimeUnit.SECONDS))
          try {
            super.write(channel, src, position)
          } catch {
            case _: java.nio.channels.ClosedChannelException =>
              writeSawClosedChannel.set(true)
              throw new IOException("channel closed mid-pwrite")
          }
        }
      }
      val writeQueue = new StreamingShuffleMessageQueue(1L, Some(spillDir))
        .withTestSpillConfig(hooks = writeHooks)
      val pool = Executors.newFixedThreadPool(2)
      try {
        writeQueue.put(newDataMessage(1024, fillByte = 5))
        assert(writeEntered.await(10, TimeUnit.SECONDS))

        val closeFuture = pool.submit(new Callable[Unit] {
          override def call(): Unit = {
            StreamingShuffleReceiveService.closeQueue(writeQueue)
            ()
          }
        })
        // close() must wait on ioLock.writeLock() while pwrite holds ioLock.readLock().
        intercept[TimeoutException] {
          closeFuture.get(50, TimeUnit.MILLISECONDS)
        }
        allowWriteExit.countDown()
        closeFuture.get(10, TimeUnit.SECONDS)
        writeSawClosedChannel.get() shouldBe false
        spillDir.listFiles() shouldBe empty

        // Subcase B: close() called while pread is actively executing on spillChannel.
        val readEntered = new CountDownLatch(1)
        val allowReadExit = new CountDownLatch(1)
        val readSawClosedChannel = new AtomicBoolean(false)
        val readHooks = new StreamingShuffleMessageQueue.SpillChannelHooks {
          override def read(channel: FileChannel, dst: ByteBuffer, position: Long): Int = {
            readEntered.countDown()
            assert(allowReadExit.await(10, TimeUnit.SECONDS))
            try {
              super.read(channel, dst, position)
            } catch {
              case _: java.nio.channels.ClosedChannelException =>
                readSawClosedChannel.set(true)
                throw new IOException("channel closed mid-pread")
            }
          }
        }
        val readQueue = new StreamingShuffleMessageQueue(1L, Some(spillDir))
          .withTestSpillConfig(hooks = readHooks)
        try {
          readQueue.put(newDataMessage(1024, fillByte = 23))
          val readFuture = pool.submit(new Callable[Byte] {
            override def call(): Byte = {
              val dm = readQueue.take().asInstanceOf[DataMessage]
              try dm.data.getByte(dm.data.readerIndex()) finally dm.release()
            }
          })
          assert(readEntered.await(10, TimeUnit.SECONDS))

          val closeReadFuture = pool.submit(new Callable[Unit] {
            override def call(): Unit = {
              StreamingShuffleReceiveService.closeQueue(readQueue)
              ()
            }
          })
          intercept[TimeoutException] {
            closeReadFuture.get(50, TimeUnit.MILLISECONDS)
          }
          allowReadExit.countDown()
          readFuture.get(10, TimeUnit.SECONDS) shouldBe 23.toByte
          closeReadFuture.get(10, TimeUnit.SECONDS)
          readSawClosedChannel.get() shouldBe false
          spillDir.listFiles() shouldBe empty
        } finally {
          allowReadExit.countDown()
          StreamingShuffleReceiveService.closeQueue(readQueue)
        }
      } finally {
        allowWriteExit.countDown()
        pool.shutdownNow()
        StreamingShuffleReceiveService.closeQueue(writeQueue)
      }
    }
  }

  test("in-flight spill byte cap applies backpressure and wakes cleanly on close") {
    withTempDir { spillDir =>
      val firstWriteEntered = new CountDownLatch(1)
      val allowWrites = new CountDownLatch(1)
      val hooks = new StreamingShuffleMessageQueue.SpillChannelHooks {
        override def write(channel: FileChannel, src: ByteBuffer, position: Long): Int = {
          firstWriteEntered.countDown()
          assert(allowWrites.await(10, TimeUnit.SECONDS))
          super.write(channel, src, position)
        }
      }
      val singleThreadSpill = Executors.newSingleThreadExecutor()
      val callerPool = Executors.newFixedThreadPool(2)
      val queue = new StreamingShuffleMessageQueue(1L, Some(spillDir))
        .withTestSpillConfig(maxInFlightBytes = 1024L, executor = singleThreadSpill, hooks = hooks)
      val credits = new AtomicInteger(0)

      try {
        // First 1024 B saturates the 1024 B in-flight cap without blocking the caller.
        queue.put(newDataMessage(
          1024, fillByte = 3, onConsumerRelease = () => credits.incrementAndGet()))
        assert(firstWriteEntered.await(10, TimeUnit.SECONDS))

        // Second put exceeds maxInFlightBytes and applies backpressure until drained or closed.
        val blockedPut = callerPool.submit(new Callable[Unit] {
          override def call(): Unit = {
            queue.put(newDataMessage(
              512, fillByte = 7, onConsumerRelease = () => credits.incrementAndGet()))
          }
        })
        intercept[TimeoutException] {
          blockedPut.get(50, TimeUnit.MILLISECONDS)
        }

        // Closing the queue wakes the backpressured producer and releases all credits cleanly.
        val closeFuture = callerPool.submit(new Callable[Unit] {
          override def call(): Unit = {
            StreamingShuffleReceiveService.closeQueue(queue)
            ()
          }
        })
        blockedPut.get(10, TimeUnit.SECONDS)
        allowWrites.countDown()
        closeFuture.get(10, TimeUnit.SECONDS)
        credits.get() shouldBe 2
        spillDir.listFiles() shouldBe empty
      } finally {
        allowWrites.countDown()
        callerPool.shutdownNow()
        singleThreadSpill.shutdownNow()
        StreamingShuffleReceiveService.closeQueue(queue)
      }
    }
  }

  test("async spill write failure surfaces IOException when entry is materialized") {
    withTempDir { spillDir =>
      val injected = new IOException("simulated disk full during pwrite")
      val hooks = new StreamingShuffleMessageQueue.SpillChannelHooks {
        override def write(channel: FileChannel, src: ByteBuffer, position: Long): Int = {
          throw injected
        }
      }
      val queue = new StreamingShuffleMessageQueue(1L, Some(spillDir))
        .withTestSpillConfig(hooks = hooks)
      try {
        queue.put(newDataMessage(1024, fillByte = 9))
        val err = intercept[IOException] {
          queue.take()
        }
        err.getMessage should include("Failed to spill streaming shuffle message to disk")
        assert(err.getCause eq injected)
      } finally {
        StreamingShuffleReceiveService.closeQueue(queue)
      }
    }
  }
}
