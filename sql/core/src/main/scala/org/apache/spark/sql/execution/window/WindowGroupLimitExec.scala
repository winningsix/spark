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

package org.apache.spark.sql.execution.window

import org.apache.spark.rdd.RDD
import org.apache.spark.sql.catalyst.InternalRow
import org.apache.spark.sql.catalyst.expressions.{Ascending, Attribute, Expression, SortOrder, UnsafeProjection, UnsafeRow}
import org.apache.spark.sql.catalyst.expressions.codegen.GenerateOrdering
import org.apache.spark.sql.catalyst.plans.physical.{AllTuples, ClusteredDistribution, Distribution, Partitioning}
import org.apache.spark.sql.execution.{SparkPlan, UnaryExecNode}
import org.apache.spark.sql.execution.metric.{SQLMetric, SQLMetrics}
import org.apache.spark.sql.internal.SQLConf

sealed trait WindowGroupLimitMode

case object Partial extends WindowGroupLimitMode

case object Final extends WindowGroupLimitMode

/**
 * This operator is designed to filter out unnecessary rows before WindowExec
 * for top-k computation. When `rankLikeFunction` is `RowNumber`, it emits exactly the first
 * `limit` rows of each group of byte-equal partition keys; `InferWindowGroupLimit`'s top-1
 * elimination relies on that exact-output guarantee to drop the `Window`/`Filter` that would
 * otherwise re-check these rows (see its class doc for the binary-stable partition key
 * requirement that guarantee depends on).
 * @param partitionSpec Should be the same as [[WindowExec#partitionSpec]].
 * @param orderSpec Should be the same as [[WindowExec#orderSpec]].
 * @param rankLikeFunction The function to compute row rank, should be RowNumber/Rank/DenseRank.
 * @param limit The limit for rank value.
 * @param mode The mode describes [[WindowGroupLimitExec]] before or after shuffle.
 * @param child The child spark plan.
 */
case class WindowGroupLimitExec(
    partitionSpec: Seq[Expression],
    orderSpec: Seq[SortOrder],
    rankLikeFunction: Expression,
    limit: Int,
    mode: WindowGroupLimitMode,
    child: SparkPlan) extends UnaryExecNode {

  override def output: Seq[Attribute] = child.output

  override def requiredChildDistribution: Seq[Distribution] = mode match {
    case Partial => super.requiredChildDistribution
    case Final =>
      if (partitionSpec.isEmpty) {
        AllTuples :: Nil
      } else {
        ClusteredDistribution(partitionSpec) :: Nil
      }
  }

  private def fullSortOrder: Seq[SortOrder] =
    partitionSpec.map(SortOrder(_, Ascending)) ++ orderSpec

  private def useHashPartialLimit: Boolean =
    mode == Partial &&
      partitionSpec.nonEmpty &&
      limit > 0 &&
      limit <= 1024 &&
      conf.getConf(SQLConf.WINDOW_GROUP_LIMIT_HASH_PARTIAL_ENABLED) &&
      !SortOrder.orderingSatisfies(child.outputOrdering, fullSortOrder) &&
      !child.outputPartitioning.satisfies(ClusteredDistribution(partitionSpec))

  override def requiredChildOrdering: Seq[Seq[SortOrder]] =
    if (useHashPartialLimit) Seq(Nil) else Seq(fullSortOrder)

  override def outputOrdering: Seq[SortOrder] =
    if (useHashPartialLimit) Nil else child.outputOrdering

  override def outputPartitioning: Partitioning = child.outputPartitioning

  override lazy val metrics = Map(
    "numOutputRows" -> SQLMetrics.createMetric(sparkContext, "number of output rows"))

  protected override def doExecute(): RDD[InternalRow] = {
    val evaluatorFactory =
      new WindowGroupLimitEvaluatorFactory(
        partitionSpec,
        orderSpec,
        rankLikeFunction,
        limit,
        child.output,
        longMetric("numOutputRows"),
        useHashPartialLimit)

    if (conf.usePartitionEvaluator) {
      child.execute().mapPartitionsWithEvaluator(evaluatorFactory)
    } else {
      child.execute().mapPartitionsWithIndexInternal { (index, rowIterator) =>
        val evaluator = evaluatorFactory.createEvaluator()
        evaluator.eval(index, rowIterator)
      }
    }
  }

  override protected def withNewChildInternal(newChild: SparkPlan): WindowGroupLimitExec =
    copy(child = newChild)
}

abstract class BaseLimitIterator extends Iterator[InternalRow] {
  def numOutputRows: SQLMetric

  def input: Iterator[InternalRow]

  def limit: Int

  var rank = 0

  var nextRow: UnsafeRow = null

  // Increase the rank value.
  def increaseRank(): Unit

  override def hasNext: Boolean = rank < limit && input.hasNext

  override def next(): InternalRow = {
    if (!hasNext) throw new NoSuchElementException
    nextRow = input.next().asInstanceOf[UnsafeRow]
    increaseRank()
    numOutputRows += 1
    nextRow
  }

  def reset(): Unit
}

case class SimpleLimitIterator(
    input: Iterator[InternalRow],
    limit: Int,
    numOutputRows: SQLMetric) extends BaseLimitIterator {

  override def increaseRank(): Unit = {
    rank += 1
  }

  override def reset(): Unit = {
    rank = 0
  }
}

trait OrderSpecProvider {
  def output: Seq[Attribute]
  def orderSpec: Seq[SortOrder]

  val ordering = GenerateOrdering.generate(orderSpec, output)
  var currentRankRow: UnsafeRow = null
}

case class RankLimitIterator(
    output: Seq[Attribute],
    input: Iterator[InternalRow],
    orderSpec: Seq[SortOrder],
    limit: Int,
    numOutputRows: SQLMetric) extends BaseLimitIterator with OrderSpecProvider {

  var count = 0

  override def increaseRank(): Unit = {
    if (count == 0) {
      currentRankRow = nextRow.copy()
    } else {
      if (ordering.compare(currentRankRow, nextRow) != 0) {
        rank = count
        currentRankRow = nextRow.copy()
      }
    }
    count += 1
  }

  override def reset(): Unit = {
    rank = 0
    count = 0
    currentRankRow = null
  }
}

case class DenseRankLimitIterator(
    output: Seq[Attribute],
    input: Iterator[InternalRow],
    orderSpec: Seq[SortOrder],
    limit: Int,
    numOutputRows: SQLMetric) extends BaseLimitIterator with OrderSpecProvider {

  override def increaseRank(): Unit = {
    if (currentRankRow == null) {
      currentRankRow = nextRow.copy()
    } else {
      if (ordering.compare(currentRankRow, nextRow) != 0) {
        rank += 1
        currentRankRow = nextRow.copy()
      }
    }
  }

  override def reset(): Unit = {
    rank = 0
    currentRankRow = null
  }
}

class GroupedLimitIterator(
    input: Iterator[InternalRow],
    output: Seq[Attribute],
    partitionSpec: Seq[Expression],
    createLimitIterator: Iterator[InternalRow] => BaseLimitIterator)
  extends Iterator[InternalRow] {

  val grouping = UnsafeProjection.create(partitionSpec, output)

  // Manage the stream and the grouping.
  var nextRow: UnsafeRow = null
  var nextGroup: UnsafeRow = null
  var nextRowAvailable: Boolean = false
  protected[this] def fetchNextRow(): Unit = {
    nextRowAvailable = input.hasNext
    if (nextRowAvailable) {
      nextRow = input.next().asInstanceOf[UnsafeRow]
      nextGroup = grouping(nextRow)
    }
  }
  fetchNextRow()

  var groupIterator: GroupIterator = _
  var limitIterator: BaseLimitIterator = _
  if (nextRowAvailable) {
    groupIterator = new GroupIterator()
    limitIterator = createLimitIterator(groupIterator)
  }

  override final def hasNext: Boolean = nextRowAvailable && {
    if (!limitIterator.hasNext) {
      // if `limitIterator.hasNext` is false, we should jump to the next group if present
      groupIterator.skipRemainingRows()
      limitIterator.reset()
    }
    limitIterator.hasNext
  }

  override final def next(): InternalRow = {
    if (!hasNext) throw new NoSuchElementException
    limitIterator.next()
  }

  class GroupIterator() extends Iterator[InternalRow] {
    // Before we start to fetch new input rows, make a copy of nextGroup.
    var currentGroup = nextGroup.copy()

    def hasNext: Boolean = nextRowAvailable && nextGroup == currentGroup

    def next(): InternalRow = {
      if (!hasNext) throw new NoSuchElementException
      val currentRow = nextRow.copy()
      fetchNextRow()
      currentRow
    }

    def skipRemainingRows(): Unit = {
      // Skip all the remaining rows in this group
      while (hasNext) {
        fetchNextRow()
      }

      // Switch to next group
      if (nextRowAvailable) currentGroup = nextGroup.copy()
    }
  }
}

/**
 * Single-pass hash-grouped partial Top-K iterator for `WindowGroupLimitExec(..., Partial)` when
 * the input is neither sorted on `partitionSpec ++ orderSpec` nor already clustered on
 * `partitionSpec`. Eliminates the pre-shuffle local `SortExec`, flushing bounded epochs if
 * distinct partition keys or buffered rows exceed per-task memory caps.
 */
class HashPartialWindowGroupLimitIterator(
    input: Iterator[InternalRow],
    output: Seq[Attribute],
    partitionSpec: Seq[Expression],
    orderSpec: Seq[SortOrder],
    rankKind: Int, // 0 = RowNumber, 1 = Rank, 2 = DenseRank
    limit: Int,
    numOutputRows: SQLMetric,
    maxGroups: Int = 4096,
    maxBufferedRows: Int = 131072) extends Iterator[InternalRow] {

  private lazy val toUnsafe = UnsafeProjection.create(output, output)
  private val grouping = UnsafeProjection.create(partitionSpec, output)
  private val ord = GenerateOrdering.generate(orderSpec, output)
  private val revCmp = new java.util.Comparator[UnsafeRow] {
    override def compare(a: UnsafeRow, b: UnsafeRow): Int = ord.compare(b, a)
  }
  private val fwdCmp = new java.util.Comparator[UnsafeRow] {
    override def compare(a: UnsafeRow, b: UnsafeRow): Int = ord.compare(a, b)
  }

  private sealed trait GroupBucket {
    def offer(row: UnsafeRow): Int
    def tieCount: Int = 0
    def drainInto(buf: scala.collection.mutable.ArrayBuffer[UnsafeRow]): Unit
  }

  private final class RowNumberBucket extends GroupBucket {
    private val pq = new java.util.PriorityQueue[UnsafeRow](math.min(limit, 16), revCmp)
    override def offer(row: UnsafeRow): Int = {
      if (pq.size < limit) {
        pq.offer(row.copy())
        1
      } else if (ord.compare(row, pq.peek()) < 0) {
        pq.poll()
        pq.offer(row.copy())
        0
      } else 0
    }
    override def drainInto(buf: scala.collection.mutable.ArrayBuffer[UnsafeRow]): Unit = {
      while (!pq.isEmpty) buf += pq.poll()
    }
  }

  private final class RankTreeBucket(isDense: Boolean) extends GroupBucket {
    private val tree =
      new java.util.TreeMap[UnsafeRow, scala.collection.mutable.ArrayBuffer[UnsafeRow]](fwdCmp)
    private var count = 0

    override def offer(row: UnsafeRow): Int = {
      val saturated = if (isDense) tree.size >= limit else count >= limit
      if (saturated) {
        val worstEntry = tree.lastEntry()
        val cmp = ord.compare(row, worstEntry.getKey)
        if (cmp > 0) return 0
        if (cmp == 0) {
          worstEntry.getValue += row.copy()
          count += 1
          return 1
        }
      }
      val existing = tree.get(row)
      val copy = row.copy()
      if (existing != null) {
        existing += copy
      } else {
        val arr = new scala.collection.mutable.ArrayBuffer[UnsafeRow](2)
        arr += copy
        tree.put(copy, arr)
      }
      count += 1
      var delta = 1
      if (isDense) {
        while (tree.size > limit) {
          val removed = tree.pollLastEntry().getValue.size
          count -= removed
          delta -= removed
        }
      } else {
        while (!tree.isEmpty && count - tree.lastEntry().getValue.size >= limit) {
          val removed = tree.pollLastEntry().getValue.size
          count -= removed
          delta -= removed
        }
      }
      delta
    }

    override def tieCount: Int = count - tree.size

    override def drainInto(buf: scala.collection.mutable.ArrayBuffer[UnsafeRow]): Unit = {
      val it = tree.values().iterator()
      while (it.hasNext) buf ++= it.next()
    }
  }

  private val groups = new java.util.LinkedHashMap[UnsafeRow, GroupBucket](64)
  private var bufferedRows = 0
  private var pendingRow: UnsafeRow = null
  private var passthrough = false
  private val ready = new scala.collection.mutable.ArrayBuffer[UnsafeRow]()
  private var readyIdx = 0

  private[window] def isPassthrough: Boolean = passthrough

  private def asUnsafe(row: InternalRow): UnsafeRow = row match {
    case u: UnsafeRow => u
    case other => toUnsafe(other)
  }

  private def makeBucket(): GroupBucket = rankKind match {
    case 0 => new RowNumberBucket
    case 1 => new RankTreeBucket(isDense = false)
    case _ => new RankTreeBucket(isDense = true)
  }

  private def fillNextEpoch(): Unit = {
    while (!passthrough && readyIdx >= ready.length && (pendingRow != null || input.hasNext)) {
      var fullGroups = false
      var epochInputRows = 0
      while (!fullGroups && bufferedRows < maxBufferedRows &&
          (pendingRow != null || input.hasNext)) {
        val row = if (pendingRow != null) {
          val r = pendingRow; pendingRow = null; r
        } else {
          asUnsafe(input.next())
        }
        val key = grouping(row)
        val bucket = groups.get(key)
        if (bucket != null) {
          epochInputRows += 1
          bufferedRows += bucket.offer(row)
        } else if (groups.size >= maxGroups) {
          pendingRow = row.copy()
          fullGroups = true
        } else {
          epochInputRows += 1
          val created = makeBucket()
          groups.put(key.copy(), created)
          bufferedRows += created.offer(row)
        }
      }
      if (!groups.isEmpty) {
        ready.clear()
        readyIdx = 0
        var tieRows = 0
        val it = groups.values().iterator()
        while (it.hasNext) {
          val b = it.next()
          tieRows += b.tieCount
          b.drainInto(ready)
        }
        groups.clear()
        bufferedRows = 0
        val emitted = ready.length
        if (emitted * 10L >= maxBufferedRows * 9L &&
            (tieRows * 10L >= maxBufferedRows * 9L || emitted * 10L >= epochInputRows * 9L) &&
            (pendingRow != null || input.hasNext)) {
          passthrough = true
          if (pendingRow != null) {
            ready += pendingRow
            pendingRow = null
          }
        }
      }
    }
  }

  override def hasNext: Boolean = {
    if (readyIdx < ready.length) {
      true
    } else if (passthrough) {
      input.hasNext
    } else {
      fillNextEpoch()
      readyIdx < ready.length
    }
  }

  override def next(): InternalRow = {
    if (!hasNext) throw new NoSuchElementException
    val r = if (readyIdx < ready.length) {
      val buffered = ready(readyIdx)
      readyIdx += 1
      if (readyIdx >= ready.length) {
        ready.clear()
        readyIdx = 0
      }
      buffered
    } else {
      asUnsafe(input.next())
    }
    numOutputRows += 1
    r
  }
}
