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

import java.util.ArrayList
import java.util.concurrent.{Callable, CountDownLatch, Executors, TimeUnit}
import java.util.concurrent.atomic.AtomicInteger

import scala.jdk.CollectionConverters._

import io.netty.buffer.Unpooled
import org.scalatest.matchers.should.Matchers

import org.apache.spark.{SparkConf, SparkFunSuite}
import org.apache.spark.memory.{TaskMemoryManager, UnifiedMemoryManager}
import org.apache.spark.network.shuffle.streaming.{DataMessage, StreamingShuffleMessage,
  TerminationControlMessage}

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

  test("in-memory queue retains zero-copy payload and defers release callbacks until consumed") {
    val queue = new StreamingShuffleMessageQueue()
    val resourceReleases = new AtomicInteger(0)
    val creditReleases = new AtomicInteger(0)
    try {
      val msg = newDataMessage(
        size = 4096,
        fillByte = 17,
        seqNum = 9L,
        onResourceRelease = () => resourceReleases.incrementAndGet(),
        onConsumerRelease = () => creditReleases.incrementAndGet())

      queue.put(msg)
      queue.size() shouldBe 1
      queue.queuedMemoryBytesCount shouldBe 4096L
      resourceReleases.get() shouldBe 0
      creditReleases.get() shouldBe 0

      val peeked = queue.peek().asInstanceOf[DataMessage]
      assert(peeked eq msg)
      queue.queuedMemoryBytesCount shouldBe 4096L

      val consumed = queue.take().asInstanceOf[DataMessage]
      try {
        assert(consumed eq msg)
        queue.size() shouldBe 0
        queue.queuedMemoryBytesCount shouldBe 0L
        consumed.getSeqNum shouldBe 9L
        consumed.dataSize shouldBe 4096
        consumed.data.getByte(consumed.data.readerIndex()) shouldBe 17.toByte
        consumed.data.getByte(consumed.data.readerIndex() + 100) shouldBe
          ((17 + 100) & 0x7f).toByte
        resourceReleases.get() shouldBe 0
        creditReleases.get() shouldBe 0
      } finally {
        consumed.release()
      }
      resourceReleases.get() shouldBe 1
      creditReleases.get() shouldBe 1
    } finally {
      StreamingShuffleReceiveService.closeQueue(queue)
    }
  }

  test("batched enqueue, partial drainTo, and snapshot iterator preserve order and byte counts") {
    val queue = new StreamingShuffleMessageQueue()
    val credits = new AtomicInteger(0)
    try {
      val m1 = newDataMessage(1024, fillByte = 11, seqNum = 1L,
        onConsumerRelease = () => credits.incrementAndGet())
      val m2 = newDataMessage(2048, fillByte = 53, seqNum = 2L,
        onConsumerRelease = () => credits.incrementAndGet())
      val m3 = newDataMessage(0, fillByte = 0, seqNum = 3L,
        onConsumerRelease = () => credits.incrementAndGet())
      val term = new TerminationControlMessage(0, 0, 0)
      term.setSeqNum(4L)
      term.setReleaseCallback(() => credits.incrementAndGet())

      queue.putBatch(Array(m1, m2, m3, term))
      queue.size() shouldBe 4
      queue.queuedMemoryBytesCount shouldBe 3072L
      queue.iterator().asScala.map(_.getSeqNum).toSeq shouldBe Seq(1L, 2L, 3L, 4L)

      val first = queue.poll().asInstanceOf[DataMessage]
      try {
        first.getSeqNum shouldBe 1L
        queue.size() shouldBe 3
        queue.queuedMemoryBytesCount shouldBe 2048L
      } finally {
        first.release()
      }

      val drained = new ArrayList[StreamingShuffleMessage]()
      queue.drainTo(drained, 2) shouldBe 2
      try {
        drained.asScala.map(_.getSeqNum).toSeq shouldBe Seq(2L, 3L)
        queue.size() shouldBe 1
        queue.queuedMemoryBytesCount shouldBe 0L
        queue.iterator().asScala.map(_.getSeqNum).toSeq shouldBe Seq(4L)
      } finally {
        drained.asScala.foreach(_.release())
      }

      val tail = queue.poll(1, TimeUnit.SECONDS)
      try {
        tail shouldBe a[TerminationControlMessage]
        tail.getSeqNum shouldBe 4L
      } finally {
        tail.release()
      }
      queue.isEmpty shouldBe true
      credits.get() shouldBe 4
    } finally {
      StreamingShuffleReceiveService.closeQueue(queue)
    }
  }

  test("concurrent multi-producer putBatch and consumer take preserve payloads and credits") {
    val queue = new StreamingShuffleMessageQueue()
    val numProducers = 4
    val batchesPerProducer = 32
    val batchSize = 4
    val frameSize = 16 << 10
    val totalFrames = numProducers * batchesPerProducer * batchSize
    val credits = new AtomicInteger(0)
    val resources = new AtomicInteger(0)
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
                  onResourceRelease = () => resources.incrementAndGet(),
                  onConsumerRelease = () => credits.incrementAndGet())
              }
              queue.putBatch(batch)
            }
          }
        })
      }

      producers.foreach(_.get(30, TimeUnit.SECONDS))
      consumer.get(30, TimeUnit.SECONDS) shouldBe totalFrames
      queue.size() shouldBe 0
      queue.queuedMemoryBytesCount shouldBe 0L
      resources.get() shouldBe totalFrames
      credits.get() shouldBe totalFrames
    } finally {
      pool.shutdownNow()
      StreamingShuffleReceiveService.closeQueue(queue)
    }
  }

  test("executor memory reservations stay in memory without spilling when pool is full") {
    val manager = new UnifiedMemoryManager(new SparkConf(false), 1024L, 0L, 1)
    val first = new StreamingShuffleMessageQueue(1024L, Some(manager))
    val second = new StreamingShuffleMessageQueue(1024L, Some(manager))
    val credits = new AtomicInteger(0)
    try {
      first.put(newDataMessage(400, fillByte = 3,
        onConsumerRelease = () => credits.incrementAndGet()))
      second.put(newDataMessage(400, fillByte = 7,
        onConsumerRelease = () => credits.incrementAndGet()))

      // UnifiedMemoryManager(1024L) grants 400B from its 614B execution pool to `first`, while
      // `second` stays strictly in-memory bounded by credit flow-control without spilling.
      manager.executionMemoryUsed shouldBe 400L
      first.queuedMemoryBytesCount shouldBe 400L
      second.queuedMemoryBytesCount shouldBe 400L
      new TaskMemoryManager(manager, 1L).cleanUpAllAllocatedMemory()
      manager.executionMemoryUsed shouldBe 400L

      val m1 = first.take().asInstanceOf[DataMessage]
      try {
        first.queuedMemoryBytesCount shouldBe 0L
        manager.executionMemoryUsed shouldBe 400L
        m1.data.getByte(m1.data.readerIndex()) shouldBe 3.toByte
      } finally {
        m1.release()
      }
      manager.executionMemoryUsed shouldBe 0L
      credits.get() shouldBe 1

      val m2 = second.take().asInstanceOf[DataMessage]
      try {
        second.queuedMemoryBytesCount shouldBe 0L
        m2.data.getByte(m2.data.readerIndex()) shouldBe 7.toByte
      } finally {
        m2.release()
      }
      credits.get() shouldBe 2
    } finally {
      StreamingShuffleReceiveService.closeQueue(first)
      StreamingShuffleReceiveService.closeQueue(second)
    }
    manager.executionMemoryUsed shouldBe 0L
  }

  test("close fences concurrent and late putBatch publications and releases partially read tail") {
    val manager = new UnifiedMemoryManager(new SparkConf(false), 4096L, 0L, 1)
    val queue = new StreamingShuffleMessageQueue(4096L, Some(manager))
    val credits = new AtomicInteger(0)
    val started = new CountDownLatch(1)
    val pool = Executors.newSingleThreadExecutor()

    def publishBatch(): Unit = {
      val b1 = newDataMessage(256, fillByte = 5,
        onConsumerRelease = () => credits.incrementAndGet())
      val b2 = newDataMessage(256, fillByte = 9,
        onConsumerRelease = () => credits.incrementAndGet())
      queue.putBatch(Array(b1, b2))
    }

    try {
      publishBatch()
      // Consume one element so currentBatch retains an unread tail when close() runs.
      queue.take().release()
      credits.get() shouldBe 1

      val producer = pool.submit(new Runnable {
        override def run(): Unit = {
          started.countDown()
          (1 to 50).foreach(_ => publishBatch())
        }
      })
      assert(started.await(10, TimeUnit.SECONDS))
      StreamingShuffleReceiveService.closeQueue(queue) shouldBe
        StreamingShuffleReceiveInboxStats(0L, 0L)
      producer.get(10, TimeUnit.SECONDS)
      publishBatch()

      queue.size() shouldBe 0
      queue.queuedMemoryBytesCount shouldBe 0L
      manager.executionMemoryUsed shouldBe 0L
      credits.get() shouldBe 104
    } finally {
      pool.shutdownNow()
      StreamingShuffleReceiveService.closeQueue(queue)
    }
  }
}
