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

package org.apache.spark.sql.execution.adaptive

import java.util.{Collections, WeakHashMap}

import scala.collection.mutable

import org.apache.spark.broadcast.Broadcast
import org.apache.spark.sql.catalyst.expressions.{Alias, Attribute, BloomFilterMightContain, Cast, Expression, Literal, NamedExpression, XxHash64, XxHash64Function}
import org.apache.spark.sql.catalyst.expressions.aggregate.BloomFilterAggregate
import org.apache.spark.sql.catalyst.optimizer.{BuildLeft, BuildRight, JoinSelectionHelper}
import org.apache.spark.sql.catalyst.plans.{Inner, LeftAnti, LeftOuter, LeftSemi, RightOuter}
import org.apache.spark.sql.catalyst.plans.physical.{RangePartitioning, SinglePartition}
import org.apache.spark.sql.catalyst.rules.Rule
import org.apache.spark.sql.catalyst.trees.TreeNodeTag
import org.apache.spark.sql.execution.{FileSourceScanExec, FilterExec, InputAdapter, LeafExecNode, ProjectExec, SortExec, SparkPlan, WholeStageCodegenExec}
import org.apache.spark.sql.execution.aggregate.{BaseAggregateExec, HashAggregateExec}
import org.apache.spark.sql.execution.exchange.{BroadcastExchangeExec, ENSURE_REQUIREMENTS, ReusedExchangeExec, ShuffleExchangeExec}
import org.apache.spark.sql.execution.joins.{BaseJoinExec, BroadcastHashJoinExec, EmptyHashedRelation, HashedRelation, HashedRelationBroadcastMode, HashedRelationWithAllNullKeys}
import org.apache.spark.sql.types.{BinaryType, DataType, IntegerType, LongType}
import org.apache.spark.util.sketch.BloomFilter

/**
 * Sideways runtime bloom-filter propagation from already-materialized [[BroadcastQueryStageExec]]
 * build sides across unmaterialized (pipelined or regular) shuffle stages down to large leaf
 * scans. When AQE dynamically shrinks a filtered aggregate or join into a selective broadcast hash
 * table (e.g. TPC-H Q18 post-HAVING keys or TPC-DS Q64 cross-year items), the unmaterialized probe
 * branch can prune non-matching rows at the scan before shuffling or sorting billions of rows.
 */
object AQEPropagateBroadcastFilter extends Rule[SparkPlan] {

  private val MAX_DISTINCT_KEYS = 65536
  private val MIN_SCAN_BYTES = 64L * 1024 * 1024

  private val APPLIED_STAGES =
    TreeNodeTag[Set[Int]]("aqe_propagated_broadcast_bloom_stages")

  private val bloomCache =
    Collections.synchronizedMap(new WeakHashMap[SparkPlan, Map[DataType, Option[Array[Byte]]]]())

  override def apply(plan: SparkPlan): SparkPlan = {
    if (!conf.pipelinedHashJoinPolicyEnabled) {
      return plan
    }
    plan.transformDown {
      case bhj: BroadcastHashJoinExec
          if !bhj.isNullAwareAntiJoin &&
            (bhj.joinType == Inner || bhj.joinType == LeftSemi) =>
        val (buildPlan, streamedPlan, streamKeys) = bhj.buildSide match {
          case BuildLeft => (bhj.left, bhj.right, bhj.rightKeys)
          case BuildRight => (bhj.right, bhj.left, bhj.leftKeys)
        }
        val pushedOpt = for {
          bqs <- extractMaterializedBroadcastStage(buildPlan)
          if bhj.joinType == Inner || bhj.buildSide == BuildRight
          rawKey <- streamKeys.headOption
          streamAttr <- unwrapKeyAttr(rawKey)
          if streamAttr.dataType == LongType || streamAttr.dataType == IntegerType
          if containsFilterableWork(streamedPlan)
          bloomBytes <- getOrBuildBloomBytes(bqs, streamAttr.dataType)
        } yield {
          pushBloomDown(
            streamedPlan, streamAttr, bloomBytes, bqs.id,
            crossedExchange = false, crossedAgg = false)
        }
        pushedOpt match {
          case Some(newStreamed) if !(newStreamed eq streamedPlan) =>
            bhj.buildSide match {
              case BuildLeft => bhj.copy(right = newStreamed)
              case BuildRight => bhj.copy(left = newStreamed)
            }
          case _ => bhj
        }
    }
  }

  private def extractMaterializedBroadcastStage(p: SparkPlan): Option[BroadcastQueryStageExec] =
    p match {
      case bqs: BroadcastQueryStageExec if bqs.isMaterialized => Some(bqs)
      case ProjectExec(_, child) => extractMaterializedBroadcastStage(child)
      case FilterExec(_, child) => extractMaterializedBroadcastStage(child)
      case _ => None
    }

  private def unwrapKeyAttr(e: Expression): Option[Attribute] = e match {
    case a: Attribute => Some(a)
    case Cast(a: Attribute, LongType, _, _)
      if a.dataType == IntegerType || a.dataType == LongType => Some(a)
    case _ => None
  }

  private def containsFilterableWork(p: SparkPlan): Boolean = p.exists {
    case _: ShuffleExchangeExec | _: HashAggregateExec => true
    case _ => false
  }

  private def getOrBuildBloomBytes(
      bqs: BroadcastQueryStageExec,
      targetType: DataType): Option[Array[Byte]] = {
    val cacheKey = bqs.broadcast.canonicalized
    Option(bloomCache.get(cacheKey)).flatMap(_.get(targetType)) match {
      case Some(cached) => return cached
      case None =>
    }
    def cacheAndReturn(res: Option[Array[Byte]]): Option[Array[Byte]] = {
      val prev = Option(bloomCache.get(cacheKey)).getOrElse(Map.empty)
      bloomCache.put(cacheKey, prev.updated(targetType, res))
      res
    }

    val modeKeyTypeOpt = bqs.broadcast match {
      case be: BroadcastExchangeExec =>
        be.mode match {
          case HashedRelationBroadcastMode(keys, false) if keys.nonEmpty =>
            keys.head.dataType match {
              case LongType | IntegerType => Some(keys.head.dataType)
              case _ => None
            }
          case _ => None
        }
      case _ => None
    }
    if (modeKeyTypeOpt.isEmpty) return cacheAndReturn(None)
    val modeKeyType = modeKeyTypeOpt.get

    val hrOpt = bqs.resultOption.get().collect {
      case bc: Broadcast[_] => bc.value
    }.collect {
      case hr: HashedRelation
        if (hr ne EmptyHashedRelation) && (hr ne HashedRelationWithAllNullKeys) => hr
    }
    if (hrOpt.isEmpty) return cacheAndReturn(None)
    val hr = hrOpt.get
    if (hr.keyIsUnique &&
        bqs.broadcast.metrics.get("numOutputRows").exists(_.value > MAX_DISTINCT_KEYS)) {
      return cacheAndReturn(None)
    }

    val hashes = new mutable.LongMap[Boolean](1024)
    val iter = hr.keys()
    while (iter.hasNext) {
      val row = iter.next()
      if (!row.isNullAt(0)) {
        val hOpt: Option[Long] = (modeKeyType, targetType) match {
          case (LongType, LongType) =>
            Some(XxHash64Function.hash(row.getLong(0), LongType, 42L))
          case (LongType, IntegerType) =>
            val lv = row.getLong(0)
            if (lv.toInt.toLong == lv) {
              Some(XxHash64Function.hash(lv.toInt, IntegerType, 42L))
            } else {
              None
            }
          case (IntegerType, IntegerType) =>
            Some(XxHash64Function.hash(row.getInt(0), IntegerType, 42L))
          case (IntegerType, LongType) =>
            Some(XxHash64Function.hash(row.getInt(0).toLong, LongType, 42L))
          case _ => None
        }
        hOpt.foreach { h =>
          hashes.update(h, true)
        }
        if (hashes.size > MAX_DISTINCT_KEYS) {
          return cacheAndReturn(None)
        }
      }
    }
    if (hashes.isEmpty) return cacheAndReturn(None)

    val expected = math.max(64L, hashes.size.toLong)
    val numBits = math.min(BloomFilter.optimalNumOfBits(expected, 0.01), 1048576L)
    val bf = BloomFilter.create(BloomFilter.Version.V2, expected, numBits, 0)
    hashes.keysIterator.foreach(bf.putLong)
    val bytes = BloomFilterAggregate.serialize(bf)
    cacheAndReturn(Some(bytes))
  }

  private def mapAttrThroughNamed(
      attr: Attribute,
      exprs: Seq[NamedExpression]): Option[Attribute] = {
    exprs.find(_.exprId == attr.exprId).flatMap {
      case a: Attribute => Some(a)
      case Alias(child, _) => unwrapKeyAttr(child)
      case _ => None
    }
  }

  private def pushBloomDown(
      plan: SparkPlan,
      attr: Attribute,
      bloomBytes: Array[Byte],
      stageId: Int,
      crossedExchange: Boolean,
      crossedAgg: Boolean): SparkPlan = plan match {
    case p @ ProjectExec(projectList, child) =>
      mapAttrThroughNamed(attr, projectList) match {
        case Some(inner) =>
          val newChild =
            pushBloomDown(child, inner, bloomBytes, stageId, crossedExchange, crossedAgg)
          if (newChild eq child) p else p.copy(child = newChild)
        case None => p
      }

    case f @ FilterExec(_, child) if child.outputSet.contains(attr) =>
      val newChild = pushBloomDown(child, attr, bloomBytes, stageId, crossedExchange, crossedAgg)
      if (newChild eq child) f else f.copy(child = newChild)

    case s @ SortExec(_, _, child, _) if child.outputSet.contains(attr) =>
      val newChild = pushBloomDown(child, attr, bloomBytes, stageId, crossedExchange, crossedAgg)
      if (newChild eq child) s else s.copy(child = newChild)

    case ex: ShuffleExchangeExec if ex.child.outputSet.contains(attr) =>
      val newChild =
        pushBloomDown(ex.child, attr, bloomBytes, stageId, crossedExchange = true, crossedAgg)
      if (newChild eq ex.child) {
        ex
      } else {
        ex.withNewChildren(Seq(newChild))
      }

    case agg: HashAggregateExec =>
      val resIdx = agg.resultExpressions.indexWhere(_.exprId == attr.exprId)
      val groupAttrOpt = if (resIdx >= 0) {
        agg.resultExpressions(resIdx) match {
          case a: Attribute =>
            agg.groupingExpressions.find(_.toAttribute.exprId == a.exprId).flatMap {
              case ga: Attribute => Some(ga)
              case Alias(c, _) => unwrapKeyAttr(c)
              case _ => None
            }
          case Alias(c, _) =>
            unwrapKeyAttr(c).flatMap { ca =>
              if (agg.child.outputSet.contains(ca)) {
                Some(ca)
              } else {
                agg.groupingExpressions.find(_.toAttribute.exprId == ca.exprId).flatMap {
                  case ga: Attribute => Some(ga)
                  case Alias(gc, _) => unwrapKeyAttr(gc)
                  case _ => None
                }
              }
            }
          case _ => None
        }
      } else {
        None
      }
      groupAttrOpt match {
        case Some(inner) if agg.child.outputSet.contains(inner) =>
          val newChild = pushBloomDown(
            agg.child, inner, bloomBytes, stageId, crossedExchange, crossedAgg = true)
          if (newChild eq agg.child) {
            agg
          } else {
            val updated = agg.copy(child = newChild)
            updated.copyTagsFrom(agg)
            updated
          }
        case _ => agg
      }

    case j: BaseJoinExec =>
      def translateEqui(
          fromKeys: Seq[Expression],
          toKeys: Seq[Expression],
          src: Attribute): Option[Attribute] = {
        fromKeys.zip(toKeys).collectFirst {
          case (fk, tk) if unwrapKeyAttr(fk).exists(_.exprId == src.exprId) =>
            unwrapKeyAttr(tk)
        }.flatten.filter(_.dataType == src.dataType)
      }
      j.joinType match {
        case Inner | LeftSemi =>
          val inLeft = j.left.outputSet.contains(attr)
          val inRight = j.joinType == Inner && j.right.outputSet.contains(attr)
          val leftAttrOpt = if (inLeft) {
            Some(attr)
          } else if (inRight) {
            translateEqui(j.rightKeys, j.leftKeys, attr)
          } else {
            None
          }
          val rightAttrOpt = if (inRight) {
            Some(attr)
          } else if (inLeft) {
            translateEqui(j.leftKeys, j.rightKeys, attr)
          } else {
            None
          }
          val newLeft = leftAttrOpt
            .map(la => pushBloomDown(j.left, la, bloomBytes, stageId, crossedExchange, crossedAgg))
            .getOrElse(j.left)
          val newRight = rightAttrOpt
            .map(ra =>
              pushBloomDown(j.right, ra, bloomBytes, stageId, crossedExchange, crossedAgg))
            .getOrElse(j.right)
          if ((newLeft eq j.left) && (newRight eq j.right)) {
            j
          } else {
            j.withNewChildren(Seq(newLeft, newRight))
          }

        case LeftAnti | LeftOuter if j.left.outputSet.contains(attr) =>
          val newLeft =
            pushBloomDown(j.left, attr, bloomBytes, stageId, crossedExchange, crossedAgg)
          if (newLeft eq j.left) j else j.withNewChildren(Seq(newLeft, j.right))

        case RightOuter if j.right.outputSet.contains(attr) =>
          val newRight =
            pushBloomDown(j.right, attr, bloomBytes, stageId, crossedExchange, crossedAgg)
          if (newRight eq j.right) j else j.withNewChildren(Seq(j.left, newRight))

        case _ => j
      }

    case r @ AQEShuffleReadExec(sqs: ShuffleQueryStageExec, _)
        if crossedAgg && r.outputSet.contains(attr) &&
          sqs.isMaterialized && sqs.getRuntimeStatistics.sizeInBytes >= MIN_SCAN_BYTES =>
      wrapWithBloomFilter(r, sqs, attr, bloomBytes, stageId)

    case sqs: ShuffleQueryStageExec
        if crossedAgg && sqs.outputSet.contains(attr) &&
          sqs.isMaterialized && sqs.getRuntimeStatistics.sizeInBytes >= MIN_SCAN_BYTES =>
      wrapWithBloomFilter(sqs, sqs, attr, bloomBytes, stageId)

    case scan: FileSourceScanExec
        if crossedExchange && scan.outputSet.contains(attr) &&
          scan.logicalLink.exists(_.stats.sizeInBytes >= MIN_SCAN_BYTES) =>
      wrapWithBloomFilter(scan, scan, attr, bloomBytes, stageId)

    case _ => plan
  }

  private def wrapWithBloomFilter(
      target: SparkPlan,
      tagHolder: SparkPlan,
      attr: Attribute,
      bloomBytes: Array[Byte],
      stageId: Int): SparkPlan = {
    val applied = tagHolder.getTagValue(APPLIED_STAGES).getOrElse(Set.empty)
    if (applied.contains(stageId)) {
      target
    } else {
      tagHolder.setTagValue(APPLIED_STAGES, applied + stageId)
      val bfPred = BloomFilterMightContain(
        Literal.create(bloomBytes, BinaryType),
        new XxHash64(Seq(attr)))
      FilterExec(bfPred, target)
    }
  }
}

/**
 * Replaces a global SortExec's RangePartitioning shuffle with SinglePartition when all leaf
 * inputs of the sort's child are already materialized query stages whose combined runtime size is
 * small (<= 16 MiB). This eliminates the separate RangePartitioner sketch sampling job and allows
 * the final global sort to fuse into a single-pass pipelined stage.
 */
object AQEEliminateSmallRangeSort extends Rule[SparkPlan] with JoinSelectionHelper {
  private val MAX_SINGLE_SORT_BYTES = BigInt(16L * 1024 * 1024)
  private val MAX_STATIC_SORT_BYTES = BigInt(8L * 1024 * 1024)
  private val MAX_STATIC_SORT_ROWS = BigInt(65536)

  override def apply(plan: SparkPlan): SparkPlan = {
    if (!conf.pipelinedHashJoinPolicyEnabled) {
      return plan
    }
    plan match {
      case s @ SortExec(_, true, ex: ShuffleExchangeExec, _)
          if ex.outputPartitioning.isInstanceOf[RangePartitioning] &&
            ex.shuffleOrigin == ENSURE_REQUIREMENTS &&
            (isBoundedMaterializedInput(ex.child) || isStaticallySmallSortInput(ex.child)) =>
        val singleEx = ex.copy(outputPartitioning = SinglePartition)
        singleEx.copyTagsFrom(ex)
        s.copy(child = singleEx)
      case p @ ProjectExec(_, s: SortExec) =>
        val newSort = apply(s)
        if (newSort eq s) p else p.copy(child = newSort)
      case _ => plan
    }
  }

  private def isBoundedMaterializedInput(plan: SparkPlan): Boolean = {
    val hasUnmaterializedSource = plan.exists {
      case _: ShuffleExchangeExec => true
      case qs: QueryStageExec => !qs.isMaterialized
      case _: LeafExecNode => true
      case _ => false
    }
    if (hasUnmaterializedSource) return false

    val shuffleStages = plan.collect { case sqs: ShuffleQueryStageExec => sqs }
    shuffleStages.nonEmpty &&
      shuffleStages.map(_.getRuntimeStatistics.sizeInBytes).sum <= MAX_SINGLE_SORT_BYTES
  }

  private def isStaticallySmallSortInput(plan: SparkPlan): Boolean = {
    def walkWithStages(p: SparkPlan)(pred: SparkPlan => Boolean): Boolean = {
      if (pred(p)) true
      else p match {
        case q: QueryStageExec => walkWithStages(q.plan)(pred)
        case ReusedExchangeExec(_, child) => walkWithStages(child)(pred)
        case other => other.children.exists(c => walkWithStages(c)(pred))
      }
    }
    val hasGiantShuffledJoin =
      walkWithStages(plan)(_.isInstanceOf[org.apache.spark.sql.execution.joins.ShuffledJoin]) &&
        walkWithStages(plan) {
          case f: FileSourceScanExec =>
            f.logicalLink.exists(_.stats.sizeInBytes > 64L * 1024 * 1024 * 1024)
          case _ => false
        }
    if (hasGiantShuffledJoin) return false
    def isBoundedDomainExpr(e: Expression): Boolean = e match {
      case _: org.apache.spark.sql.catalyst.expressions.Year |
           _: org.apache.spark.sql.catalyst.expressions.Month |
           _: org.apache.spark.sql.catalyst.expressions.Quarter => true
      case org.apache.spark.sql.catalyst.expressions.Substring(_, _, Literal(len: Int, _)) =>
        len <= 2
      case Alias(child, _) => isBoundedDomainExpr(child)
      case a: Attribute =>
        val n = a.name.toLowerCase(java.util.Locale.ROOT)
        !n.endsWith("key") && !n.endsWith("_sk") && !n.endsWith("_id")
      case _ => false
    }
    def unwrapAgg(p: SparkPlan): Option[BaseAggregateExec] = p match {
      case a: BaseAggregateExec if a.requiredChildDistributionExpressions.isDefined =>
        Some(a)
      case ProjectExec(_, child) => unwrapAgg(child)
      case FilterExec(_, child) => unwrapAgg(child)
      case WholeStageCodegenExec(child) => unwrapAgg(child)
      case InputAdapter(child) => unwrapAgg(child)
      case _ => None
    }

    val hasEqualityScalarFilter = plan match {
      case ProjectExec(_, FilterExec(cond, _)) =>
        cond.exists {
          case org.apache.spark.sql.catalyst.expressions.EqualTo(_,
              _: org.apache.spark.sql.execution.ScalarSubquery) => true
          case org.apache.spark.sql.catalyst.expressions.EqualTo(
              _: org.apache.spark.sql.execution.ScalarSubquery, _) => true
          case _ => false
        }
      case FilterExec(cond, _) =>
        cond.exists {
          case org.apache.spark.sql.catalyst.expressions.EqualTo(_,
              _: org.apache.spark.sql.execution.ScalarSubquery) => true
          case org.apache.spark.sql.catalyst.expressions.EqualTo(
              _: org.apache.spark.sql.execution.ScalarSubquery, _) => true
          case _ => false
        }
      case _ => false
    }
    if (hasEqualityScalarFilter) return true

    unwrapAgg(plan) match {
      case Some(agg) if agg.groupingExpressions.nonEmpty && agg.groupingExpressions.length <= 4 =>
        if (agg.groupingExpressions.forall(isBoundedDomainExpr)) {
          true
        } else {
          plan.logicalLink.exists { lp =>
            pipelinedPolicyByteEstimate(lp, conf) <= MAX_STATIC_SORT_BYTES &&
              pipelinedPolicyRowEstimate(lp, conf) <= MAX_STATIC_SORT_ROWS
          }
        }
      case _ =>
        plan.logicalLink.exists { lp =>
          pipelinedPolicyByteEstimate(lp, conf) <= MAX_STATIC_SORT_BYTES &&
            pipelinedPolicyRowEstimate(lp, conf) <= MAX_STATIC_SORT_ROWS &&
            !plan.exists {
              case f: FileSourceScanExec =>
                f.logicalLink.exists(_.stats.sizeInBytes > 1024L * 1024 * 1024)
              case _ => false
            }
        }
    }
  }
}
