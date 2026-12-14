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

package org.apache.spark.sql.execution.exchange

import org.apache.spark.sql.catalyst.optimizer.JoinSelectionHelper
import org.apache.spark.sql.catalyst.plans.{FullOuter, LeftOuter, RightOuter}
import org.apache.spark.sql.catalyst.plans.physical.RangePartitioning
import org.apache.spark.sql.execution._
import org.apache.spark.sql.execution.adaptive.{QueryStageExec, ShuffleQueryStageExec}
import org.apache.spark.sql.execution.aggregate.ObjectHashAggregateExec
import org.apache.spark.sql.execution.joins.{ShuffledHashJoinExec, SortMergeJoinExec}
import org.apache.spark.sql.internal.SQLConf

/**
 * Execution context passed to [[PipelinedExchangePlacementPolicy]] during physical exchange
 * placement and budget-based barrier cutting.
 */
case class ExchangePlacementContext(
    conf: SQLConf,
    clusterSlots: Int,
    requiresSingleExecutor: Boolean,
    isLocalMaster: Boolean,
    supportsUnmaterializedRegularBoundary: Boolean,
    supportsSequentialReplay: Boolean,
    sameScopeReuseCounts: Map[Int, Int],
    sequentialReplayCounts: Map[Int, Int]) {

  def isClusterAqe: Boolean =
    conf.adaptiveExecutionEnabled &&
      supportsUnmaterializedRegularBoundary &&
      !requiresSingleExecutor

  def isPartialAqe: Boolean =
    isClusterAqe &&
      !conf.pipelinedShuffleFullPlanAQEEnabled &&
      conf.getConf(SQLConf.PIPELINED_SHUFFLE_PARTIAL_AQE_ENABLED)
}

/**
 * Neutral SPI for customizing which shuffle exchanges must remain durable/blocking boundaries,
 * optional partition sizing, and post-placement exchange decoration.
 */
trait PipelinedExchangePlacementPolicy extends Serializable {

  /**
   * Returns `pipelinedReuseKey`s of exchanges that this policy requires to stay regular
   * (`pipelined = false`) so AQE or downstream consumers observe materialized outputs.
   */
  def forcedRegularExchangeKeys(
      plan: SparkPlan,
      context: ExchangePlacementContext): Set[Int] = Set.empty

  /**
   * Optional preferred partition count when merging an eligible single-consumer hash exchange
   * into a pipelined group. Returning `consumerTasks` leaves the planned partitioning unchanged.
   */
  def preferredPipelinedPartitions(
      exchange: ShuffleExchangeExec,
      consumerStage: SparkPlan,
      consumerTasks: Int,
      singleMainComponent: Boolean,
      context: ExchangePlacementContext): Int = consumerTasks

  /**
   * Optional partition-width overrides for standalone regular co-partitioned exchange groups.
   */
  def adjustRegularExchangeWidths(
      plan: SparkPlan,
      exchangeOf: Map[Int, ShuffleExchangeExec],
      inSubqueryKeys: Set[Int],
      shouldPipeline: ShuffleExchangeExec => Boolean,
      context: ExchangePlacementContext): Map[Int, Int] = Map.empty

  /**
   * Optional hook to attach execution hints/tags to an exchange selected for pipelining.
   */
  def decoratePipelinedExchange(
      exchange: ShuffleExchangeExec,
      context: ExchangePlacementContext): ShuffleExchangeExec = exchange
}

/**
 * Built-in strategy-neutral placement policy implementing Partial-AQE boundary rules:
 *  - Range-partitioned exchanges and their immediate exchange frontiers remain regular when
 *    sequential sketch replay is unavailable.
 *  - Under Partial-AQE, uncertain join build sides, broadcast candidates, skewed SMJ peers,
 *    and multi-consumer reused exchanges stay blocking so AQE retains runtime statistics,
 *    broadcast conversion, and skew splitting, while larger probe sides delay and pipeline.
 */
object DefaultPipelinedExchangePlacementPolicy
  extends PipelinedExchangePlacementPolicy with JoinSelectionHelper {

  private def exchangeFrontier(node: SparkPlan): Seq[Int] = node match {
    case exchange: ShuffleExchangeExec => Seq(exchange.pipelinedReuseKey)
    case ReusedExchangeExec(_, exchange: ShuffleExchangeExec) =>
      Seq(exchange.pipelinedReuseKey)
    case other => other.children.flatMap(exchangeFrontier)
  }

  private def directFrontierExchanges(node: SparkPlan): Seq[ShuffleExchangeExec] = node match {
    case e: ShuffleExchangeExec => Seq(e)
    case ReusedExchangeExec(_, e: ShuffleExchangeExec) => Seq(e)
    case _: QueryStageExec => Nil
    case _: ShuffledHashJoinExec => Nil
    case other => other.children.flatMap(directFrontierExchanges)
  }

  private def sideEstimatedBytes(node: SparkPlan, conf: SQLConf): BigInt = node match {
    case q: QueryStageExec if q.isMaterialized =>
      q.getRuntimeStatistics.sizeInBytes.max(BigInt(0))
    case _ =>
      node.logicalLink.map(_.stats.sizeInBytes).filter(_ > 0).getOrElse {
        node.children.map(sideEstimatedBytes(_, conf)).foldLeft(BigInt(0))(_ max _)
      }
  }

  private def hasSkewedMaterializedStage(node: SparkPlan, conf: SQLConf): Boolean = {
    if (!conf.getConf(SQLConf.SKEW_JOIN_ENABLED)) return false
    val factor = conf.getConf(SQLConf.SKEW_JOIN_SKEWED_PARTITION_FACTOR)
    val threshold = conf.getConf(SQLConf.SKEW_JOIN_SKEWED_PARTITION_THRESHOLD)
    def median(sizes: Array[Long]): Long = {
      val nonEmpty = sizes.filter(_ > 0).sorted
      if (nonEmpty.isEmpty) 0L else nonEmpty(nonEmpty.length / 2)
    }
    node.exists {
      case s: ShuffleQueryStageExec if s.isMaterialized =>
        s.mapStats.exists { stats =>
          val sizes = stats.bytesByPartitionId
          val med = median(sizes)
          val skewTarget = math.max(threshold, (med.toDouble * factor).toLong)
          sizes.exists(_ > skewTarget)
        }
      case _ => false
    }
  }

  private def hasUnmaterializedSubquery(node: SparkPlan): Boolean = {
    def nonMaterializedSub(e: org.apache.spark.sql.catalyst.expressions.Expression): Boolean =
      e match {
        case s: ExecSubqueryExpression => !s.plan.isInstanceOf[ReusedSubqueryExec]
        case other => other.children.exists(nonMaterializedSub)
      }
    node match {
      case _: QueryStageExec => false
      case other =>
        other.expressions.exists(nonMaterializedSub) ||
          other.children.exists(hasUnmaterializedSubquery)
    }
  }

  /**
   * Exchanges sitting below or immediately above non-root hidden-shuffle limit operators
   * (SPARK-61517), CTE-reuse boundaries (SPARK-59681), or persisted/cached consumer boundaries
   * (SPARK-60271) must remain durable regular barrier shuffles (`pipelined = false`).
   */
  private[sql] def structuralBarrierExchangeKeys(plan: SparkPlan): Set[Int] = {
    def hasAnyCandidate(node: SparkPlan, isRoot: Boolean): Boolean = node match {
      case s: ShuffleExchangeExec if s.isCreatedForSubplanReuse => true
      case _: CTEReuseExchange => true
      case _: org.apache.spark.sql.execution.adaptive.CTEReuseQueryStageExec => true
      case n if PipelinedShuffleEligibility.isPersistedOrCachedBoundary(n) => true
      case n if !isRoot && PipelinedShuffleEligibility.buildsHiddenShuffleWhenNonRoot(n) => true
      case _: QueryStageExec => false
      case other =>
        other.children.exists(hasAnyCandidate(_, isRoot = false)) ||
          other.subqueries.exists(hasAnyCandidate(_, isRoot = true))
    }
    if (!hasAnyCandidate(plan, isRoot = true)) {
      return Set.empty
    }

    def withinStageContainsHiddenShuffleOrCte(node: SparkPlan): Boolean = node match {
      case _: ShuffleExchangeExec | _: BroadcastExchangeLike | _: QueryStageExec => false
      case n if PipelinedShuffleEligibility.buildsHiddenShuffleWhenNonRoot(n) => true
      case _: CTEReuseExchange => true
      case other => other.children.exists(withinStageContainsHiddenShuffleOrCte)
    }

    val cteAndProducerHiddenKeys: Set[Int] = plan.collectWithSubqueries {
      case s: ShuffleExchangeExec
          if s.isCreatedForSubplanReuse || withinStageContainsHiddenShuffleOrCte(s.child) =>
        s.pipelinedReuseKey
    }.toSet

    val nonRootHiddenShuffleInputKeys: Set[Int] = plan.collectWithSubqueries {
      case n if !(n eq plan) && PipelinedShuffleEligibility.buildsHiddenShuffleWhenNonRoot(n) => n
    }.iterator.flatMap(_.children.flatMap(exchangeFrontier)).toSet

    val persistedConsumerKeys: Set[Int] = plan.collectWithSubqueries {
      case n if PipelinedShuffleEligibility.isPersistedOrCachedBoundary(n) => n
    }.iterator.flatMap(n => exchangeFrontier(n)).toSet

    val cteConsumerKeys: Set[Int] = {
      def stageHasCteOrCacheScan(node: SparkPlan): Boolean = node match {
        case _: ShuffleExchangeExec | _: BroadcastExchangeLike => false
        case _: CTEReuseExchange => true
        case _: org.apache.spark.sql.execution.adaptive.CTEReuseQueryStageExec => true
        case n if PipelinedShuffleEligibility.isPersistedOrCachedBoundary(n) => true
        case _: QueryStageExec => false
        case other => other.children.exists(stageHasCteOrCacheScan)
      }
      def collectStageFrontiers(node: SparkPlan): Seq[Int] = {
        val here = if (stageHasCteOrCacheScan(node)) exchangeFrontier(node) else Nil
        val below = node.collect {
          case s: ShuffleExchangeExec => s.child
          case b: BroadcastExchangeLike => b.child
        }.flatMap { stageRoot =>
          if (stageHasCteOrCacheScan(stageRoot)) exchangeFrontier(stageRoot) else Nil
        }
        here ++ below
      }
      (plan +: plan.subqueriesAll).flatMap(collectStageFrontiers).toSet
    }

    cteAndProducerHiddenKeys ++ nonRootHiddenShuffleInputKeys ++
      persistedConsumerKeys ++ cteConsumerKeys
  }

  override def forcedRegularExchangeKeys(
      plan: SparkPlan,
      context: ExchangePlacementContext): Set[Int] = {
    val conf = context.conf
    val structuralKeys = structuralBarrierExchangeKeys(plan)
    val rangeSampledKeys: Set[Int] =
      if (context.requiresSingleExecutor || context.supportsSequentialReplay) {
        Set.empty
      } else {
        plan.collectWithSubqueries {
          case s: ShuffleExchangeExec if s.outputPartitioning.isInstanceOf[RangePartitioning] => s
        }.iterator.flatMap(s => s.pipelinedReuseKey +: exchangeFrontier(s.child)).toSet
      }

    val explicitReuseMaterializeKeys: Set[Int] = plan.collectWithSubqueries {
      case ex: ShuffleExchangeExec
          if ex.logicalLink.exists(
            _.getTagValue(EnablePipelinedShuffle.MATERIALIZE_FOR_REUSE).contains(true)) =>
        ex.pipelinedReuseKey +:
          (if (context.isClusterAqe) {
            ex.collect { case inner: ShuffleExchangeExec => inner.pipelinedReuseKey }
          } else {
            Nil
          })
    }.flatten.toSet

    if (!context.isPartialAqe) {
      return structuralKeys ++ rangeSampledKeys ++ explicitReuseMaterializeKeys
    }

    val reusedKeys = (context.sameScopeReuseCounts.keySet ++
      context.sequentialReplayCounts.keySet).filter { key =>
      plan.collectWithSubqueries {
        case s: ShuffleExchangeExec
            if s.pipelinedReuseKey == key && s.outputPartitioning.numPartitions > 1 => s
      }.nonEmpty
    }

    val objectAggKeys = plan.collectWithSubqueries {
      case o: ObjectHashAggregateExec => o
    }.iterator.flatMap(o => exchangeFrontier(o.child)).toSet

    val unionFrontierKeys = plan.collectWithSubqueries {
      case u: UnionExec => u
    }.iterator.flatMap(_.children.flatMap(exchangeFrontier)).toSet

    val bcThreshold = BigInt(
      conf.getConf(SQLConf.ADAPTIVE_AUTO_BROADCASTJOIN_THRESHOLD)
        .getOrElse(conf.autoBroadcastJoinThreshold).max(0L))
    val safeProbeFloor = (bcThreshold * 2).max(BigInt(1L))
    val defaultBytes = BigInt(conf.defaultSizeInBytes)

    val partialAqeSmjKeys = plan.collectWithSubqueries {
      case j: SortMergeJoinExec => j
    }.iterator.flatMap { j =>
      val leftExs = directFrontierExchanges(j.left)
      val rightExs = directFrontierExchanges(j.right)
      val leftKeys = leftExs.map(_.pipelinedReuseKey)
      val rightKeys = rightExs.map(_.pipelinedReuseKey)
      val lBytes = sideEstimatedBytes(j.left, conf)
      val rBytes = sideEstimatedBytes(j.right, conf)

      def knownLargeProbe(side: SparkPlan, bytes: BigInt, canBcSide: Boolean): Boolean =
        !hasUnmaterializedSubquery(side) &&
          bytes > 0 && bytes < defaultBytes &&
          (!canBcSide || bcThreshold <= 0 || bytes > safeProbeFloor)

      if (leftKeys.nonEmpty && leftKeys.toSet == rightKeys.toSet) {
        leftKeys
      } else if (leftKeys.nonEmpty && rightKeys.nonEmpty) {
        j.joinType match {
          case FullOuter =>
            leftKeys ++ rightKeys
          case LeftOuter =>
            if (knownLargeProbe(j.left, lBytes, canBcSide = false)) {
              rightKeys
            } else {
              leftKeys ++ rightKeys
            }
          case RightOuter =>
            if (knownLargeProbe(j.right, rBytes, canBcSide = false)) {
              leftKeys
            } else {
              leftKeys ++ rightKeys
            }
          case _ =>
            val canBcL = canBuildBroadcastLeft(j.joinType)
            val canBcR = canBuildBroadcastRight(j.joinType)
            if (lBytes > 0 && rBytes > 0 && lBytes < defaultBytes && rBytes < defaultBytes) {
              if (rBytes <= lBytes && knownLargeProbe(j.left, lBytes, canBcL) &&
                  (canBcR || canBuildShuffledHashJoinRight(j.joinType))) {
                // Keep smaller right side blocking for AQE stats; delay and pipeline left probe.
                rightKeys
              } else if (lBytes < rBytes && knownLargeProbe(j.right, rBytes, canBcR) &&
                  (canBcL || canBuildShuffledHashJoinLeft(j.joinType))) {
                // Keep smaller left side blocking for AQE stats; delay and pipeline right probe.
                leftKeys
              } else {
                leftKeys ++ rightKeys
              }
            } else {
              leftKeys ++ rightKeys
            }
        }
      } else if (leftKeys.isEmpty && rightKeys.nonEmpty) {
        val canBcR = canBuildBroadcastRight(j.joinType)
        val rightCouldBroadcast = canBcR && bcThreshold > 0 &&
          (rBytes <= 0 || rBytes >= defaultBytes || rBytes <= safeProbeFloor)
        if (rightCouldBroadcast ||
            hasSkewedMaterializedStage(j.left, conf) ||
            hasUnmaterializedSubquery(j.right)) {
          rightKeys
        } else {
          Nil
        }
      } else if (rightKeys.isEmpty && leftKeys.nonEmpty) {
        val canBcL = canBuildBroadcastLeft(j.joinType)
        val leftCouldBroadcast = canBcL && bcThreshold > 0 &&
          (lBytes <= 0 || lBytes >= defaultBytes || lBytes <= safeProbeFloor)
        if (leftCouldBroadcast ||
            hasSkewedMaterializedStage(j.right, conf) ||
            hasUnmaterializedSubquery(j.left)) {
          leftKeys
        } else {
          Nil
        }
      } else {
        Nil
      }
    }.toSet

    structuralKeys ++ rangeSampledKeys ++ explicitReuseMaterializeKeys ++ reusedKeys ++
      objectAggKeys ++ unionFrontierKeys ++ partialAqeSmjKeys
  }
}
