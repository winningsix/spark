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

import java.util.Locale

import scala.collection.mutable

import org.apache.spark.sql.{SparkSessionExtensions, SparkSessionExtensionsProvider}
import org.apache.spark.sql.catalyst.expressions.{Alias, Attribute, BloomFilterMightContain, Expression, Literal, Month, Quarter, Substring, Year}
import org.apache.spark.sql.catalyst.optimizer.JoinSelectionHelper
import org.apache.spark.sql.catalyst.plans.{FullOuter, Inner, LeftAnti, LeftOuter, LeftSemi, RightOuter}
import org.apache.spark.sql.catalyst.plans.physical.{HashPartitioning, RangePartitioning}
import org.apache.spark.sql.execution._
import org.apache.spark.sql.execution.aggregate.{HashAggregateExec, ObjectHashAggregateExec}
import org.apache.spark.sql.execution.exchange._
import org.apache.spark.sql.execution.joins.{BaseJoinExec, ShuffledHashJoinExec, ShuffledJoin, SortMergeJoinExec}
import org.apache.spark.sql.execution.window.{WindowExec, WindowGroupLimitExec}
import org.apache.spark.sql.internal.SQLConf

/**
 * Opt-in M2 extension bundle registering pipelined-execution logical rewrites, AQE stage rules,
 * join/runtime-filter estimation policy, and elastic exchange placement heuristics via
 * `spark.sql.extensions`.
 *
 * When this provider is not configured on the session, Spark's Catalyst optimizer, AQE planner,
 * and exchange placement use only neutral upstream rules.
 */
class PipelinedExecutionExtensions extends SparkSessionExtensionsProvider {
  override def apply(extensions: SparkSessionExtensions): Unit = {
    extensions.injectJoinAndFilterPolicy(_ => M2JoinAndRuntimeFilterPolicy)
    extensions.injectPreOptimizationRule(_ => RetainSharedScalarSubqueryCTE)
    extensions.injectPostRewriteSubqueryRule(_ => SimplifyOuterJoinBelowAggregate)
    extensions.injectPostRewriteSubqueryRule(_ => DeduplicateSemiAntiRight)
    extensions.injectPostRewriteSubqueryRule(_ => PushBroadcastBelowShuffleJoin)
    extensions.injectPostRewriteSubqueryRule(_ => EagerAggregateBeforeJoin)
    extensions.injectPostRewriteSubqueryRule(_ => PushSelectiveSemiJoinThroughAggregate)
    extensions.injectPostRewriteSubqueryRule(_ => PushSelectiveInnerBelowSemiAnti)
    extensions.injectPostRewriteSubqueryRule(_ => FusePairedSemiAntiWitness)
    extensions.injectQueryStagePrepRule(_ => AQEEliminateSmallRangeSort)
    extensions.injectPhysicalPreparationRule(_ => AQEEliminateSmallRangeSort)
    extensions.injectResultStageOptimizerRule(_ => AQEPropagateBroadcastFilter)
    extensions.injectExchangePlacementPolicy(_ => M2PipelinedExchangePlacementPolicy)
  }
}

/**
 * M2 exchange placement policy implementing aggressive single-wave SMJ streaming, elastic stage
 * DOP resizing, standalone regular co-partitioned widening, and pipelined partial-agg epoch flush.
 */
object M2PipelinedExchangePlacementPolicy
  extends PipelinedExchangePlacementPolicy with JoinSelectionHelper {

  private def exchangeFrontier(node: SparkPlan): Seq[Int] = node match {
    case exchange: ShuffleExchangeExec => Seq(exchange.pipelinedReuseKey)
    case ReusedExchangeExec(_, exchange: ShuffleExchangeExec) =>
      Seq(exchange.pipelinedReuseKey)
    case other => other.children.flatMap(exchangeFrontier)
  }

  private def tagPipelinedEpochFlush(node: SparkPlan): Unit = node match {
    case a: HashAggregateExec
        if a.requiredChildDistributionExpressions.isEmpty && a.groupingExpressions.nonEmpty =>
      a.setTagValue(HashAggregateExec.PIPELINED_EPOCH_FLUSH, true)
    case ProjectExec(_, child) => tagPipelinedEpochFlush(child)
    case FilterExec(_, child) => tagPipelinedEpochFlush(child)
    case WholeStageCodegenExec(child) => tagPipelinedEpochFlush(child)
    case InputAdapter(child) => tagPipelinedEpochFlush(child)
    case _ =>
  }

  private def isTinyGroupKey(e: Expression): Boolean = e match {
    case _: Year | _: Month | _: Quarter => true
    case Substring(_, _, Literal(len: Int, _)) => len <= 2
    case Alias(child, _) => isTinyGroupKey(child)
    case a: Attribute =>
      val n = a.name.toLowerCase(Locale.ROOT)
      !n.endsWith("key") && !n.endsWith("_sk") && !n.endsWith("_id") &&
        !n.contains("brand") && !n.contains("type") && !n.contains("name")
    case _ => false
  }

  override def decoratePipelinedExchange(
      exchange: ShuffleExchangeExec,
      context: ExchangePlacementContext): ShuffleExchangeExec = {
    if (exchange.outputPartitioning.numPartitions > 1 &&
        context.conf.pipelinedHashJoinPolicyEnabled &&
        !context.requiresSingleExecutor) {
      tagPipelinedEpochFlush(exchange.child)
    }
    exchange
  }

  override def forcedRegularExchangeKeys(
      plan: SparkPlan,
      context: ExchangePlacementContext): Set[Int] = {
    val conf = context.conf
    if (!conf.pipelinedHashJoinPolicyEnabled) {
      return DefaultPipelinedExchangePlacementPolicy.forcedRegularExchangeKeys(plan, context)
    }

    val rangeSampledKeys: Set[Int] = if (context.requiresSingleExecutor) {
      Set.empty
    } else {
      plan.collectWithSubqueries {
        case s: ShuffleExchangeExec if s.outputPartitioning.isInstanceOf[RangePartitioning] => s
      }.iterator.flatMap(s => s.pipelinedReuseKey +: exchangeFrontier(s.child)).toSet
    }

    val structuralKeys = DefaultPipelinedExchangePlacementPolicy.structuralBarrierExchangeKeys(plan)
    val clusterAqeMode = context.isClusterAqe && !context.isLocalMaster
    if (!clusterAqeMode) {
      val matKeys = plan.collectWithSubqueries {
        case ex: ShuffleExchangeExec
            if ex.logicalLink.exists(
              _.getTagValue(EnablePipelinedShuffle.MATERIALIZE_FOR_REUSE).contains(true)) =>
          ex.pipelinedReuseKey
      }.toSet
      return structuralKeys ++ rangeSampledKeys ++ matKeys
    }

    val clusterReusedKeys: Set[Int] =
      (context.sameScopeReuseCounts.keySet ++ context.sequentialReplayCounts.keySet).filter { k =>
        plan.collectWithSubqueries {
          case s: ShuffleExchangeExec
              if s.pipelinedReuseKey == k && s.outputPartitioning.numPartitions > 1 => s
        }.nonEmpty
      }

    val objectAggKeys: Set[Int] = plan.collectWithSubqueries {
      case o: ObjectHashAggregateExec => o
    }.iterator.flatMap(o => exchangeFrontier(o.child)).toSet

    val unionReaderKeys: Set[Int] = plan.collectWithSubqueries {
      case u: UnionExec => u
    }.iterator.flatMap(_.children.flatMap(exchangeFrontier)).toSet

    val reuseMaterializeSubtreeKeys: Set[Int] = plan.collectWithSubqueries {
      case ex: ShuffleExchangeExec
          if ex.logicalLink.exists(
            _.getTagValue(EnablePipelinedShuffle.MATERIALIZE_FOR_REUSE).contains(true)) =>
        ex.pipelinedReuseKey +:
          ex.collect { case inner: ShuffleExchangeExec => inner.pipelinedReuseKey }
    }.flatten.toSet

    val maxSlots = context.clusterSlots
    val slotFrac = conf.getConf(SQLConf.PIPELINED_SHUFFLE_GROUP_SLOT_FRACTION)
    val maxStreamSlots = math.floor(maxSlots * slotFrac).toInt.max(1)
    val adaptiveBcLimit = BigInt(
      conf.getConf(SQLConf.ADAPTIVE_AUTO_BROADCASTJOIN_THRESHOLD)
        .getOrElse(conf.autoBroadcastJoinThreshold).max(0L)) * 4

    def smjDirectFrontierExchanges(node: SparkPlan): Seq[ShuffleExchangeExec] = node match {
      case e: ShuffleExchangeExec => Seq(e)
      case ReusedExchangeExec(_, e: ShuffleExchangeExec) => Seq(e)
      case _: ShuffledHashJoinExec => Nil
      case other => other.children.flatMap(smjDirectFrontierExchanges)
    }
    def hasNestedSmj(node: SparkPlan): Boolean = node match {
      case _: ShuffleExchangeExec | _: ReusedExchangeExec | _: ShuffledHashJoinExec => false
      case _: SortMergeJoinExec => true
      case other => other.children.exists(hasNestedSmj)
    }
    def hasNonBloomSubqueryExpr(e: Expression): Boolean = e match {
      case _: BloomFilterMightContain => false
      case s: ExecSubqueryExpression => !s.plan.isInstanceOf[ReusedSubqueryExec]
      case other => other.children.exists(hasNonBloomSubqueryExpr)
    }
    def hasUnmaterializedSubquery(node: SparkPlan): Boolean = node match {
      case _: ShuffleExchangeExec =>
        node.expressions.exists(hasNonBloomSubqueryExpr) ||
          node.children.exists(hasUnmaterializedSubquery)
      case _: QueryStageExec => false
      case other =>
        other.expressions.exists(hasNonBloomSubqueryExpr) ||
          other.children.exists(hasUnmaterializedSubquery)
    }
    def isSingleTableScanExchange(e: ShuffleExchangeExec): Boolean = {
      !e.child.exists {
        case _: BaseJoinExec | _: HashAggregateExec | _: ObjectHashAggregateExec => true
        case _ => false
      }
    }
    def hasSemiAntiBelowFrontier(node: SparkPlan): Boolean = node match {
      case _: ShuffleExchangeExec | _: ReusedExchangeExec =>
        node.exists {
          case j: BaseJoinExec => j.joinType == LeftSemi || j.joinType == LeftAnti
          case _ => false
        }
      case other => other.children.exists(hasSemiAntiBelowFrontier)
    }
    def smjSideBytes(node: SparkPlan): BigInt = node match {
      case q: QueryStageExec if q.isMaterialized =>
        q.getRuntimeStatistics.sizeInBytes.max(BigInt(0))
      case _ =>
        node.logicalLink.map { lp =>
          M2JoinAndRuntimeFilterPolicy.estimateJoinSideBytes(lp, conf)
        }.getOrElse {
          node.children.map(smjSideBytes).foldLeft(BigInt(0))(_ max _)
        }
    }

    val maxSortStreamBytes = BigInt(48L * 1024 * 1024 * 1024)
    val singleWaveCapBytes = BigInt(12L * 1024 * 1024 * 1024)
    val smjRegularSmallKeys: Set[Int] = plan.collectWithSubqueries {
      case j: SortMergeJoinExec => j
    }.iterator.flatMap { j =>
      val leftExs = smjDirectFrontierExchanges(j.left)
      val rightExs = smjDirectFrontierExchanges(j.right)
      val leftKeys = leftExs.map(_.pipelinedReuseKey)
      val rightKeys = rightExs.map(_.pipelinedReuseKey)
      val lBytes = smjSideBytes(j.left)
      val rBytes = smjSideBytes(j.right)
      def fitsStream(exs: Seq[ShuffleExchangeExec], bytes: BigInt): Boolean =
        exs.nonEmpty &&
          bytes <= maxSortStreamBytes &&
          exs.map(_.outputPartitioning.numPartitions).sum <= maxStreamSlots
      def fitsSingleWaveSortStream(exs: Seq[ShuffleExchangeExec], bytes: BigInt): Boolean =
        fitsStream(exs, bytes) && bytes <= singleWaveCapBytes && exs.forall { ex =>
          ex.child.collect { case f: FileSourceScanExec => f }.forall { f =>
            f.logicalLink.forall(_.stats.sizeInBytes <= singleWaveCapBytes)
          }
        }
      if (leftKeys.nonEmpty && leftKeys.toSet == rightKeys.toSet) {
        Nil
      } else {
        j.joinType match {
          case FullOuter =>
            (if (fitsStream(leftExs, lBytes)) Nil else leftKeys) ++
              (if (fitsStream(rightExs, rBytes)) Nil else rightKeys)
          case LeftOuter =>
            rightKeys ++ (if (fitsStream(leftExs, lBytes)) Nil else leftKeys)
          case RightOuter =>
            leftKeys ++ (if (fitsStream(rightExs, rBytes)) Nil else rightKeys)
          case Inner if leftKeys.nonEmpty && rightKeys.nonEmpty =>
            val buildCap = BigInt(8L * 1024 * 1024 * 1024)
            val smallScanCap = BigInt(6L * 1024 * 1024 * 1024)
            val probeFloor = BigInt(6L * 1024 * 1024 * 1024)
            if (lBytes <= buildCap && rBytes >= probeFloor && rBytes >= lBytes * 3 &&
                rightExs.size == 1 && rightExs.forall(isSingleTableScanExchange) &&
                !hasSemiAntiBelowFrontier(j.left) &&
                fitsSingleWaveSortStream(rightExs, rBytes)) {
              leftKeys
            } else if (rBytes <= buildCap && lBytes >= probeFloor && lBytes >= rBytes * 3 &&
                leftExs.size == 1 && leftExs.forall(isSingleTableScanExchange) &&
                !hasSemiAntiBelowFrontier(j.right) &&
                fitsSingleWaveSortStream(leftExs, lBytes)) {
              rightKeys
            } else if (rBytes <= smallScanCap && lBytes >= rBytes * 2 &&
                rightExs.size == 1 && rightExs.forall(isSingleTableScanExchange) &&
                !hasSemiAntiBelowFrontier(j.left) &&
                fitsSingleWaveSortStream(leftExs, lBytes)) {
              rightKeys
            } else if (lBytes <= smallScanCap && rBytes >= lBytes * 2 &&
                leftExs.size == 1 && leftExs.forall(isSingleTableScanExchange) &&
                !hasSemiAntiBelowFrontier(j.right) &&
                fitsSingleWaveSortStream(rightExs, rBytes)) {
              leftKeys
            } else {
              leftKeys ++ rightKeys
            }
          case LeftSemi | LeftAnti
              if leftKeys.nonEmpty && rightKeys.nonEmpty &&
                !hasNestedSmj(j.left) && !hasNestedSmj(j.right) =>
            val buildCap = BigInt(8L * 1024 * 1024 * 1024)
            if (lBytes <= buildCap && rBytes >= lBytes * 2 &&
                rightExs.size == 1 && rightExs.forall(isSingleTableScanExchange) &&
                !hasSemiAntiBelowFrontier(j.left) &&
                !hasUnmaterializedSubquery(j.right) &&
                fitsSingleWaveSortStream(rightExs, rBytes)) {
              leftKeys
            } else if (rBytes <= buildCap && lBytes >= rBytes * 2 &&
                leftExs.size == 1 && leftExs.forall(isSingleTableScanExchange) &&
                !hasSemiAntiBelowFrontier(j.right) &&
                !hasUnmaterializedSubquery(j.left) &&
                fitsSingleWaveSortStream(leftExs, lBytes)) {
              rightKeys
            } else {
              leftKeys ++ rightKeys
            }
          case _ if (leftKeys.isEmpty || rightKeys.isEmpty) &&
              !hasNestedSmj(j.left) && !hasNestedSmj(j.right) =>
            if (leftKeys.isEmpty && rightKeys.nonEmpty) {
              val canBcRight = canBuildBroadcastRight(j.joinType) &&
                adaptiveBcLimit > 0 && rBytes <= adaptiveBcLimit
              if (canBcRight || hasUnmaterializedSubquery(j.right) ||
                  hasSemiAntiBelowFrontier(j.right) ||
                  !fitsSingleWaveSortStream(rightExs, rBytes)) {
                rightKeys
              } else {
                Nil
              }
            } else if (rightKeys.isEmpty && leftKeys.nonEmpty) {
              val canBcLeft = canBuildBroadcastLeft(j.joinType) &&
                adaptiveBcLimit > 0 && lBytes <= adaptiveBcLimit
              if (canBcLeft || hasUnmaterializedSubquery(j.left) ||
                  hasSemiAntiBelowFrontier(j.left) ||
                  !fitsSingleWaveSortStream(leftExs, lBytes)) {
                leftKeys
              } else {
                Nil
              }
            } else {
              Nil
            }
          case _ =>
            leftKeys ++ rightKeys
        }
      }
    }.toSet

    structuralKeys ++ rangeSampledKeys ++ clusterReusedKeys ++ objectAggKeys ++
      unionReaderKeys ++ reuseMaterializeSubtreeKeys ++ smjRegularSmallKeys
  }

  override def preferredPipelinedPartitions(
      exchange: ShuffleExchangeExec,
      consumerStage: SparkPlan,
      consumerTasks: Int,
      singleMainComponent: Boolean,
      context: ExchangePlacementContext): Int = {
    val conf = context.conf
    val clusterSlots = context.clusterSlots
    if (!conf.pipelinedHashJoinPolicyEnabled || clusterSlots < 64) {
      return consumerTasks
    }

    def withinConsumerStage(p: SparkPlan)(pred: SparkPlan => Boolean): Boolean = {
      if (pred(p)) true
      else p match {
        case _: ShuffleExchangeExec | _: BroadcastExchangeLike | _: QueryStageExec => false
        case other => other.children.exists(c => withinConsumerStage(c)(pred))
      }
    }

    val hasSmallWindow = withinConsumerStage(consumerStage) {
      case w: WindowExec => w.partitionSpec.nonEmpty && w.partitionSpec.size <= 2
      case _ => false
    }
    val hasProducerGroupLimit = exchange.child match {
      case _: WindowGroupLimitExec => true
      case WholeStageCodegenExec(c) => c.isInstanceOf[WindowGroupLimitExec]
      case ProjectExec(_, c) => c.isInstanceOf[WindowGroupLimitExec]
      case _ => false
    }
    if (hasSmallWindow && hasProducerGroupLimit) {
      return math.min(consumerTasks, 12)
    }

    val producerHasExpand = exchange.child.exists {
      case e: ExpandExec if e.projections.size >= 6 => true
      case _ => false
    }
    def walkStages(p: SparkPlan)(pred: SparkPlan => Boolean): Boolean = {
      if (pred(p)) true
      else p match {
        case q: QueryStageExec => walkStages(q.plan)(pred)
        case ReusedExchangeExec(_, child) => walkStages(child)(pred)
        case other => other.children.exists(c => walkStages(c)(pred))
      }
    }
    val hasFinalAgg = withinConsumerStage(consumerStage) {
      case a: HashAggregateExec => a.requiredChildDistributionExpressions.isDefined
      case _ => false
    }
    val hasTinyFinalAgg = withinConsumerStage(consumerStage) {
      case a: HashAggregateExec if a.requiredChildDistributionExpressions.isDefined =>
        val hasGiantJoinBelow = walkStages(a.child) {
          case _: ShuffledJoin => true
          case _ => false
        } && walkStages(a.child) {
          case f: FileSourceScanExec =>
            f.logicalLink.exists(_.stats.sizeInBytes > 64L * 1024 * 1024 * 1024)
          case _ => false
        }
        !hasGiantJoinBelow &&
          a.groupingExpressions.nonEmpty &&
          a.groupingExpressions.length <= 2 &&
          a.groupingExpressions.forall(isTinyGroupKey)
      case _ => false
    }

    if (hasTinyFinalAgg && !producerHasExpand) {
      math.min(consumerTasks, 16)
    } else if (singleMainComponent && clusterSlots >= 192 && producerHasExpand && hasFinalAgg) {
      val target = ((math.floor(clusterSlots * 0.75).toInt - 16) / 8) * 8
      math.max(consumerTasks, math.min(232, target))
    } else {
      consumerTasks
    }
  }

  override def adjustRegularExchangeWidths(
      plan: SparkPlan,
      exchangeOf: Map[Int, ShuffleExchangeExec],
      inSubqueryKeys: Set[Int],
      shouldPipeline: ShuffleExchangeExec => Boolean,
      context: ExchangePlacementContext): Map[Int, Int] = {
    val clusterSlots = context.clusterSlots
    if (clusterSlots < 192 || !context.conf.pipelinedHashJoinPolicyEnabled) {
      return Map.empty
    }
    val wideTarget = math.min(288, ((clusterSlots * 6 / 7) / 8) * 8)
    val mixedTarget = math.min(216, ((clusterSlots * 5 / 8) / 8) * 8)
    val fullTarget = math.min(336, (clusterSlots / 8) * 8)

    val eqParent = mutable.HashMap.empty[Int, Int]
    def eqFind(x: Int): Int = {
      val p = eqParent.getOrElse(x, x)
      if (p == x) x else { val r = eqFind(p); eqParent(x) = r; r }
    }
    def reachesMaterializedShuffle(n: SparkPlan): Boolean = n match {
      case _: ShuffleExchangeExec | _: BroadcastExchangeLike => false
      case _: ShuffleQueryStageExec => true
      case other => other.children.exists(reachesMaterializedShuffle)
    }
    val lockedClasses = mutable.HashSet.empty[Int]
    def linkGroup(keys: Seq[Int], locked: Boolean): Unit = {
      if (keys.nonEmpty) {
        val r0 = eqFind(keys.head)
        keys.tail.foreach(k => eqParent(eqFind(k)) = r0)
        if (locked) lockedClasses += eqFind(r0)
      }
    }
    plan.collectWithSubqueries { case j: ShuffledJoin => j }.foreach { j =>
      val keys = exchangeFrontier(j.left) ++ exchangeFrontier(j.right)
      val hasMat = reachesMaterializedShuffle(j.left) || reachesMaterializedShuffle(j.right)
      linkGroup(keys, hasMat)
    }
    plan.collectWithSubqueries { case u: UnionExec => u }.foreach { u =>
      val keys = u.children.flatMap(exchangeFrontier)
      val hasMat = u.children.exists(reachesMaterializedShuffle)
      linkGroup(keys, hasMat)
    }
    val lockedRoots = lockedClasses.map(eqFind)
    def hasLargeFactInput(ex: ShuffleExchangeExec): Boolean = {
      ex.child.exists {
        case f: FileSourceScanExec =>
          f.logicalLink.exists(_.stats.sizeInBytes >= 2L * 1024 * 1024 * 1024)
        case _ => false
      }
    }

    val resized = mutable.HashMap.empty[Int, Int]
    exchangeOf.keys.toSeq.groupBy(eqFind).foreach { case (clsRoot, keys) =>
      val distinctWidths =
        keys.map(k => exchangeOf(k).outputPartitioning.numPartitions).distinct
      val initWidth = if (distinctWidths.size == 1) distinctWidths.head else -1
      val pipeCount = keys.count(k => shouldPipeline(exchangeOf(k)))
      val targetW = if (pipeCount == 1 && keys.size >= 2) {
        mixedTarget
      } else if (initWidth > 200 && keys.size >= 3) {
        fullTarget
      } else {
        wideTarget
      }
      val maxInitAllowed = if (keys.size >= 3) 240 else 200
      val eligible = !lockedRoots.contains(clsRoot) &&
        initWidth > 1 &&
        initWidth <= maxInitAllowed &&
        initWidth < targetW &&
        pipeCount <= 1 &&
        (pipeCount == 0 || keys.size >= 2) &&
        keys.forall { k =>
          val ex = exchangeOf(k)
          !inSubqueryKeys.contains(k) &&
            ex.shuffleOrigin == ENSURE_REQUIREMENTS &&
            ex.outputPartitioning.isInstanceOf[HashPartitioning]
        } &&
        keys.exists(k => hasLargeFactInput(exchangeOf(k)))
      if (eligible) {
        keys.foreach(k => resized(k) = targetW)
      }
    }
    resized.toMap
  }
}
