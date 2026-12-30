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

import scala.collection.mutable

import org.apache.spark.{MapOutputTrackerMaster, SparkEnv}
import org.apache.spark.annotation.Unstable
import org.apache.spark.sql.catalyst.plans.{FullOuter, RightOuter}
import org.apache.spark.sql.catalyst.trees.TreeNodeTag
import org.apache.spark.sql.execution.{InputAdapter, SortExec, SparkPlan, WholeStageCodegenExec}
import org.apache.spark.sql.execution.adaptive.{BuildFirstStageSchedulingPolicy, QueryStageExec, ShuffleQueryStageExec}
import org.apache.spark.sql.execution.command.DataWritingCommandExec
import org.apache.spark.sql.execution.datasources.v2.V2TableWriteExec
import org.apache.spark.sql.execution.exchange.PipelinedShuffleEligibility.Shuffle
import org.apache.spark.sql.execution.joins.{ShuffledHashJoinExec, ShuffledJoin, SortMergeJoinExec}
import org.apache.spark.sql.internal.{SessionState, SQLConf}

/**
 * A session policy can restrict Spark's pipelined shuffle candidates, not override safety checks.
 * All registered policies must agree to pipeline an exchange. Any policy can request a blocking
 * boundary, for example to limit a group's peak memory use. Both callbacks use the underlying
 * shuffle exchange and its id, not a reuse alias. Approval does not imply that the exchange
 * implementation supports pipelining or that a group with multiple readers is safe.
 */
@Unstable
trait PipelinedExchangePlacementPolicy extends Serializable {
  /** Whether `exchange` is eligible for pipelined shuffle execution within `plan`. */
  def canPipelineExchange(exchange: ShuffleExchangeLike, plan: SparkPlan,
      isAdaptive: Boolean, conf: SQLConf): Boolean = true

  /** Return the subset of candidate `SparkPlan.id`s that must remain blocking. */
  def selectSubgroupBarrierIds(candidateIds: Set[Int], plan: SparkPlan,
      isAdaptive: Boolean, conf: SQLConf): Set[Int] = Set.empty
}

@Unstable
object NoopPipelinedExchangePlacementPolicy extends PipelinedExchangePlacementPolicy

/**
 * Selective cost-based placement policy that preserves `CoalesceShufflePartitions` on small
 * stages, preserves `OptimizeSkewedJoin` on skewed join stages, cuts build exchanges when
 * build-first wave scheduling is active, and skips pipelining pure write sinks, standalone
 * blocking sorts, and high-fan-out partition counts.
 */
@Unstable
object SelectivePipelinedPlacementPolicy extends PipelinedExchangePlacementPolicy {
  private def estimatedStageBytes(plan: SparkPlan, conf: SQLConf): Option[BigInt] = {
    val stages = mutable.ArrayBuffer.empty[QueryStageExec]
    def collectMaterializedStages(p: SparkPlan): Boolean = p match {
      case q: QueryStageExec if q.isMaterialized =>
        stages += q
        true
      case _: QueryStageExec => false
      case r: ReusedExchangeExec => collectMaterializedStages(r.child)
      case p if p.children.isEmpty => false
      case p => p.children.forall(collectMaterializedStages)
    }
    if (collectMaterializedStages(plan) && stages.nonEmpty) {
      Some(stages.iterator.map(_.getRuntimeStatistics.sizeInBytes).sum)
    } else {
      val defaultBytes = BigInt(conf.defaultSizeInBytes)
      plan.logicalLink.map(_.stats.sizeInBytes).filter(b => b >= 0 && b < defaultBytes)
    }
  }

  private def isSmallCoalescibleExchange(
      exchange: ShuffleExchangeLike,
      conf: SQLConf): Boolean = {
    conf.getConf(SQLConf.COALESCE_PARTITIONS_ENABLED) &&
      exchange.outputPartitioning.numPartitions > 1 &&
      exchange.shuffleOrigin != REPARTITION_BY_NUM && {
        val minBytes = BigInt(conf.getConf(SQLConf.PIPELINED_SHUFFLE_MIN_STAGE_SIZE_IN_BYTES))
        estimatedStageBytes(exchange.child, conf).exists(_ < minBytes)
      }
  }

  private def hasSkewedPartitions(stage: ShuffleQueryStageExec, conf: SQLConf): Boolean = {
    stage.mapStats.exists { stats =>
      val sizes = stats.bytesByPartitionId
      if (sizes.length <= 1) {
        false
      } else {
        val sorted = sizes.clone().sorted
        val median = sorted(sorted.length / 2)
        val threshold = conf.getConf(SQLConf.SKEW_JOIN_SKEWED_PARTITION_THRESHOLD).max(
          (median * conf.getConf(SQLConf.SKEW_JOIN_SKEWED_PARTITION_FACTOR)).toLong)
        sorted.last > threshold
      }
    }
  }

  private def unwrapUnaryJoinInput(plan: SparkPlan): SparkPlan = plan match {
    case _: InputAdapter | _: WholeStageCodegenExec | _: SortExec =>
      unwrapUnaryJoinInput(plan.children.head)
    case other => other
  }

  private def skewedJoinExchangeIds(plan: SparkPlan, conf: SQLConf): Set[Int] = {
    if (!conf.getConf(SQLConf.SKEW_JOIN_ENABLED)) return Set.empty
    val ids = mutable.HashSet.empty[Int]
    plan.foreach {
      case j: ShuffledJoin =>
        val leftSkewed = unwrapUnaryJoinInput(j.left) match {
          case q: ShuffleQueryStageExec if q.isMaterialized => hasSkewedPartitions(q, conf)
          case _ => false
        }
        val rightSkewed = unwrapUnaryJoinInput(j.right) match {
          case q: ShuffleQueryStageExec if q.isMaterialized => hasSkewedPartitions(q, conf)
          case _ => false
        }
        if (j.isSkewJoin || leftSkewed || rightSkewed) {
          Seq(j.left, j.right).foreach { side =>
            unwrapUnaryJoinInput(side) match {
              case Shuffle(s) => ids += s.id
              case _ =>
            }
          }
        }
      case _ =>
    }
    ids.toSet
  }

  private def standaloneSortExchangeIds(plan: SparkPlan): Set[Int] = {
    val ids = mutable.HashSet.empty[Int]
    def visit(node: SparkPlan, underSmj: Boolean): Unit = node match {
      case _: SortMergeJoinExec =>
        node.children.foreach(visit(_, underSmj = true))
      case s: SortExec if !underSmj =>
        unwrapSortChild(s.child).foreach(ids += _)
        visit(s.child, underSmj = false)
      case other =>
        other.children.foreach(visit(_, underSmj = false))
    }
    def unwrapSortChild(p: SparkPlan): Option[Int] = p match {
      case Shuffle(s) => Some(s.id)
      case _: InputAdapter | _: WholeStageCodegenExec => unwrapSortChild(p.children.head)
      case _ => None
    }
    visit(plan, underSmj = false)
    ids.toSet
  }

  override def selectSubgroupBarrierIds(
      candidateIds: Set[Int],
      plan: SparkPlan,
      isAdaptive: Boolean,
      conf: SQLConf): Set[Int] = {
    val barriers = mutable.HashSet.empty[Int]
    val buildFirstActive = PipelinedExchangePlacementPolicy.isBuildFirstActive(plan, conf)
    if (isAdaptive && buildFirstActive) {
      plan.foreach {
        case j: ShuffledJoin =>
          val (buildPlan, _) = BuildFirstStageSchedulingPolicy.joinBuildAndProbe(j, conf)
          unwrapUnaryJoinInput(buildPlan) match {
            case Shuffle(s) if candidateIds.contains(s.id) => barriers += s.id
            case _ =>
          }
        case _ =>
      }
    }
    if (isAdaptive && conf.getConf(SQLConf.COALESCE_PARTITIONS_ENABLED)) {
      plan.foreach {
        case Shuffle(s) if candidateIds.contains(s.id) && isSmallCoalescibleExchange(s, conf) =>
          barriers += s.id
        case _ =>
      }
    }
    barriers.toSet
  }

  override def canPipelineExchange(
      exchange: ShuffleExchangeLike,
      plan: SparkPlan,
      isAdaptive: Boolean,
      conf: SQLConf): Boolean = {
    val isPureWriteSink = plan.exists {
      case _: DataWritingCommandExec | _: V2TableWriteExec => true
      case _ => false
    }
    if (isPureWriteSink) return false
    if (!isAdaptive && isSmallCoalescibleExchange(exchange, conf)) return false
    if (isAdaptive && skewedJoinExchangeIds(plan, conf).contains(exchange.id)) return false
    if (standaloneSortExchangeIds(plan).contains(exchange.id)) return false

    val sc = plan.session.sparkContext
    val slots = sc.maxNumConcurrentTasksForPipelinedGroup(
      sc.resourceProfileManager.defaultResourceProfile)
    val maxRatio = conf.getConf(SQLConf.PIPELINED_SHUFFLE_MAX_PARTITION_TO_SLOT_RATIO).toLong
    slots <= 0 || exchange.outputPartitioning.numPartitions.toLong <= slots.toLong * maxRatio
  }
}

private[sql] object PipelinedExchangePlacementPolicy {
  private case class LocalPlacement(
      suffix: Set[Int],
      barriers: Set[Int],
      deferredProbes: Set[Int] = Set.empty,
      asymmetricProbes: Set[Int] = Set.empty)

  private[exchange] def isBuildFirstActive(plan: SparkPlan, conf: SQLConf): Boolean =
    conf.getConf(SQLConf.ADAPTIVE_BUILD_FIRST_STAGE_SCHEDULING_ENABLED) ||
      plan.session.sessionState.adaptiveRulesHolder.queryStageSchedulingPolicies.contains(
        BuildFirstStageSchedulingPolicy)

  private def canPipelineAsymmetricProbe(
      j: ShuffledJoin,
      probeOnLeft: Boolean,
      conf: SQLConf): Boolean = j match {
    case _: ShuffledHashJoinExec => true
    case smj: SortMergeJoinExec if !conf.getConf(SQLConf.SKEW_JOIN_ENABLED) =>
      if (probeOnLeft) smj.joinType != RightOuter
      else smj.joinType == RightOuter || smj.joinType == FullOuter
    case _ => false
  }
  def effectivePolicy(
      sessionState: SessionState,
      conf: SQLConf): PipelinedExchangePlacementPolicy = {
    val base = sessionState.pipelinedExchangePlacementPolicy
    if (conf.getConf(SQLConf.PIPELINED_SHUFFLE_SELECTIVE_COST_GATE_ENABLED) &&
        !(base eq SelectivePipelinedPlacementPolicy)) {
      if (base eq NoopPipelinedExchangePlacementPolicy) {
        SelectivePipelinedPlacementPolicy
      } else {
        compose(Seq(base, SelectivePipelinedPlacementPolicy))
      }
    } else {
      base
    }
  }
  def compose(policies: Seq[PipelinedExchangePlacementPolicy]): PipelinedExchangePlacementPolicy =
    if (policies.isEmpty) NoopPipelinedExchangePlacementPolicy
    else if (policies.size == 1) policies.head
    else new PipelinedExchangePlacementPolicy {
      override def canPipelineExchange(
          ex: ShuffleExchangeLike, plan: SparkPlan, aqe: Boolean, conf: SQLConf): Boolean =
        policies.forall(_.canPipelineExchange(ex, plan, aqe, conf))
      override def selectSubgroupBarrierIds(
          ids: Set[Int], plan: SparkPlan, aqe: Boolean, conf: SQLConf): Set[Int] =
        policies.iterator.flatMap(_.selectSubgroupBarrierIds(ids, plan, aqe, conf)).toSet
    }

  val barrier = TreeNodeTag[Unit]("pipelinedShuffleBarrier")

  def hasOutputs(q: ShuffleQueryStageExec): Boolean =
    if (q.isMaterialized) {
      q.mapStats.forall { stats =>
        SparkEnv.get.mapOutputTracker.asInstanceOf[MapOutputTrackerMaster]
          .getNumAvailableOutputs(stats.shuffleId) == q.shuffle.numMappers
      }
    } else {
      hasOutputs(q.shuffle)
    }

  def hasOutputs(s: ShuffleExchangeLike): Boolean = s match {
    case e: ShuffleExchangeExec => e.initializedShuffleId.exists { id =>
      SparkEnv.get.mapOutputTracker.asInstanceOf[MapOutputTrackerMaster]
        .getNumAvailableOutputs(id) == e.numMappers
    }
    // An unmaterialized custom exchange exposes no non-initializing way to verify map outputs.
    case _ => false
  }

  def applyLocal(plan: SparkPlan, ids: Set[Int], isAdaptive: Boolean): SparkPlan = {
    val policy = effectivePolicy(plan.session.sessionState, plan.conf)
    val placement = if (policy eq NoopPipelinedExchangePlacementPolicy) {
      LocalPlacement(ids, Set.empty)
    } else {
      localSuffix(plan, ids, isAdaptive, policy)
    }
    if (plan.exists(PipelinedShuffleEligibility.unsupportedShuffle)) return plan
    val (suffix, barriers) = if (placement.suffix.nonEmpty) {
      if (PipelinedShuffleEligibility.fitsLocalCapacity(plan, placement.suffix)) {
        (placement.suffix, placement.barriers)
      } else {
        val narrowed = placement.suffix -- placement.asymmetricProbes
        if (narrowed.nonEmpty && PipelinedShuffleEligibility.fitsLocalCapacity(plan, narrowed)) {
          (narrowed, placement.barriers ++ placement.asymmetricProbes)
        } else {
          return plan
        }
      }
    } else if (placement.deferredProbes.nonEmpty && placement.barriers.nonEmpty &&
        PipelinedShuffleEligibility.fitsLocalCapacity(plan, placement.deferredProbes)) {
      (Set.empty[Int], placement.barriers)
    } else {
      return plan
    }
    val marked = if (suffix.nonEmpty) {
      PipelinedShuffleEligibility.markExchanges(plan)(s => suffix(s.id))
    } else {
      plan
    }
    if (barriers.isEmpty) return marked

    // Only publish barriers on the accepted plan. Tag-only copies are structurally equal to
    // their originals, so a normal transformDown would discard them.
    marked.transformDownWithReferenceEquality {
      case s: ShuffleExchangeExec if barriers(s.id) =>
        val blocking = s.copy()
        blocking.copyTagsFrom(s)
        blocking.setTagValue(barrier, ())
        blocking
    }
  }

  private def localSuffix(
      plan: SparkPlan,
      ids: Set[Int],
      isAdaptive: Boolean,
      policy: PipelinedExchangePlacementPolicy): LocalPlacement = {
    val buildFirstActive = isAdaptive && isBuildFirstActive(plan, plan.conf)
    val cuts = policy.selectSubgroupBarrierIds(ids, plan, isAdaptive, plan.conf)
    def allowed(s: ShuffleExchangeLike): Boolean =
      !cuts(s.id) && policy.canPipelineExchange(s, plan, isAdaptive, plan.conf)
    val suffix = Set.newBuilder[Int]
    val barriers = Set.newBuilder[Int]
    val deferredProbes = Set.newBuilder[Int]
    val asymmetricProbes = Set.newBuilder[Int]
    def containsId(subplan: SparkPlan, targetId: Int): Boolean = subplan.exists {
      case Shuffle(s) => s.id == targetId
      case _ => false
    }
    def visit(p: SparkPlan): Boolean = p match {
      case j: ShuffledJoin if isAdaptive =>
        val pair = j.collect { case Shuffle(s) if ids(s.id) => s }
        if (pair.size == 2 && pair.forall(allowed)) {
          suffix ++= pair.map(_.id)
        } else if (pair.size == 2 && buildFirstActive) {
          val (_, probeSide) = BuildFirstStageSchedulingPolicy.joinBuildAndProbe(j, plan.conf)
          pair.find(s => containsId(probeSide, s.id))
            .filter(s => allowed(s) &&
              canPipelineAsymmetricProbe(j, probeSide eq j.left, plan.conf))
            .foreach(s => deferredProbes += s.id)
          barriers ++= pair.map(_.id)
        } else if (pair.size == 1 && buildFirstActive && allowed(pair.head) &&
            canPipelineAsymmetricProbe(j, containsId(j.left, pair.head.id), plan.conf)) {
          suffix += pair.head.id
          asymmetricProbes += pair.head.id
        } else {
          barriers ++= pair.map(_.id)
        }
        true
      case Shuffle(s) if ids(s.id) && allowed(s) =>
        suffix += s.id
        visit(s.child)
      case Shuffle(s) if ids(s.id) =>
        // Stop here: only AQE can materialize a missing prefix before the result job.
        if (isAdaptive) barriers += s.id
        isAdaptive || hasOutputs(s)
      case _ => p.children.forall(visit)
    }
    if (visit(plan)) {
      LocalPlacement(
        suffix.result(), barriers.result(), deferredProbes.result(), asymmetricProbes.result())
    } else {
      LocalPlacement(Set.empty, Set.empty)
    }
  }
}
