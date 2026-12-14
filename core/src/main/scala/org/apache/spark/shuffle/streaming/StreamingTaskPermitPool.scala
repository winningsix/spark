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

import java.util.concurrent.locks.{Condition, ReentrantLock}

import scala.collection.mutable

/**
 * Executor-wide compute permit pool for pipelined shuffle slot lending.
 *
 * Bounds concurrently computing task threads to `cores`, even when the driver lends extra tasks
 * onto slots temporarily vacated by parked readers (`ParkedShuffleTasks`). When a task blocks in
 * `transportWait`, it immediately releases its compute permit and reports itself as parked; when
 * data arrives and it resumes, it joins a FIFO resumption queue that running tasks yield to at
 * `checkpoint()`, guaranteeing ready consumers are never starved by producers.
 */
private[spark] final class StreamingTaskPermitPool(val cores: Int) {
  require(cores > 0, s"cores must be positive: $cores")

  private final class Lease(val taskId: Long) {
    var holding: Boolean = false
  }

  private final class Waiter(val cond: Condition) {
    var granted: Boolean = false
  }

  private val lock = new ReentrantLock()
  private var available: Int = cores
  private val resumptions = mutable.ArrayDeque.empty[Waiter]
  private val entries = mutable.ArrayDeque.empty[Waiter]
  @volatile private var readyWaiters: Int = 0
  @volatile private var _parkedReporter: StreamingParkedTaskReporter = _

  private val current = new ThreadLocal[Lease]()

  def setParkedReporter(reporter: StreamingParkedTaskReporter): Unit = {
    _parkedReporter = reporter
  }

  def hasIdleQuota: Boolean = {
    lock.lock()
    try available > 0 && resumptions.isEmpty
    finally lock.unlock()
  }

  def hasReadyWaiter: Boolean = readyWaiters > 0

  private def acquirePermit(isResumption: Boolean): Unit = {
    lock.lock()
    try {
      val queue = if (isResumption) resumptions else entries
      if (available > 0 && resumptions.isEmpty && (isResumption || entries.isEmpty)) {
        available -= 1
        return
      }
      val waiter = new Waiter(lock.newCondition())
      queue.append(waiter)
      if (isResumption) readyWaiters = resumptions.size
      // Keep waiting across interrupts so task teardown always leaves permit accounting balanced.
      var interrupted = false
      try {
        while (!waiter.granted) {
          try waiter.cond.await()
          catch { case _: InterruptedException => interrupted = true }
        }
      } finally {
        if (interrupted) Thread.currentThread().interrupt()
      }
    } finally {
      lock.unlock()
    }
  }

  private def releasePermit(): Unit = {
    lock.lock()
    try {
      if (resumptions.nonEmpty) {
        val w = resumptions.removeHead()
        readyWaiters = resumptions.size
        w.granted = true
        w.cond.signal()
      } else if (entries.nonEmpty) {
        val w = entries.removeHead()
        w.granted = true
        w.cond.signal()
      } else {
        available += 1
      }
    } finally {
      lock.unlock()
    }
  }

  def run[T](taskId: Long)(body: => T): T = {
    val lease = new Lease(taskId)
    acquirePermit(isResumption = false)
    lease.holding = true
    current.set(lease)
    try {
      body
    } finally {
      current.remove()
      val rep = _parkedReporter
      if (rep != null) rep.wake(taskId)
      if (lease.holding) {
        lease.holding = false
        releasePermit()
      }
    }
  }

  def transportWait[T](body: => T): T = {
    val lease = current.get()
    if (lease == null || !lease.holding) {
      return body
    }
    lease.holding = false
    releasePermit()
    val rep = _parkedReporter
    if (rep != null) rep.park(lease.taskId)
    try {
      body
    } finally {
      if (rep != null) rep.wake(lease.taskId)
      acquirePermit(isResumption = true)
      lease.holding = true
    }
  }

  /** Yield the compute permit when a resumed reader is waiting for a core. */
  def checkpoint(): Unit = {
    if (readyWaiters == 0) return
    val lease = current.get()
    if (lease == null || !lease.holding) return
    lease.holding = false
    releasePermit()
    acquirePermit(isResumption = false)
    lease.holding = true
  }

  def close(): Unit = {
    val rep = _parkedReporter
    if (rep != null) rep.close()
  }
}
