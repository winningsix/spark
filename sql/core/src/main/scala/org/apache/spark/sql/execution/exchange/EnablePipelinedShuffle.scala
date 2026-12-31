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

import scala.annotation.tailrec
import scala.collection.mutable

import org.apache.spark.{SparkContext, SparkEnv}
import org.apache.spark.internal.LogKeys.{CONFIG, CONFIG2}
import org.apache.spark.internal.config
import org.apache.spark.shuffle.streaming.StreamingShuffleManager
import org.apache.spark.sql.catalyst.expressions.SortOrder
import org.apache.spark.sql.catalyst.optimizer.{BuildLeft, BuildRight, JoinSelectionHelper}
import org.apache.spark.sql.catalyst.plans.{FullOuter, Inner, LeftOuter, RightOuter}
import org.apache.spark.sql.catalyst.plans.logical.Command
import org.apache.spark.sql.catalyst.plans.physical.{HashPartitioning, RangePartitioning}
import org.apache.spark.sql.catalyst.rules.Rule
import org.apache.spark.sql.catalyst.trees.TreeNodeTag
import org.apache.spark.sql.execution._
import org.apache.spark.sql.execution.aggregate.{HashAggregateExec, ObjectHashAggregateExec}
import org.apache.spark.sql.execution.command.DataWritingCommandExec
import org.apache.spark.sql.execution.datasources.InsertIntoHadoopFsRelationCommand
import org.apache.spark.sql.execution.datasources.WriteFilesExec
import org.apache.spark.sql.execution.joins.{BaseJoinExec, BroadcastHashJoinExec}
import org.apache.spark.sql.execution.joins.{ShuffledHashJoinExec, ShuffledJoin, SortMergeJoinExec}
import org.apache.spark.sql.execution.window.{WindowExec, WindowGroupLimitExec}
import org.apache.spark.sql.internal.SQLConf

/**
 * Selects pipelined exchanges for opt-in batch queries using the configured transport.
 * Local channel execution requires the complete group to fit local capacity. Distributed
 * execution with prepared receive preserves shuffled-hash-join build boundaries when supported
 * by the transport, while standard cluster-mode batch plans without prepared receive are owned
 * by [[DistributedPipelinedShuffle]]. Unsupported consumers and exchange reuse retain regular
 * execution unless the transport can serve them. Streaming queries use their own rule.
 *
 * This rule runs during non-AQE preparation and in the opt-in AQE full-plan path once the
 * adaptive plan is visible. [[PipelinedShuffleEligibility]] owns the shared eligibility checks.
 */
object EnablePipelinedShuffle extends Rule[SparkPlan] {

  private[sql] val MATERIALIZE_FOR_REUSE =
    org.apache.spark.sql.catalyst.optimizer.ReplaceCTERefWithRepartition.MATERIALIZE_FOR_REUSE

  private case class PlacementDecision(
      shouldPipeline: ShuffleExchangeExec => Boolean,
      elasticWidths: Map[Int, Int] = Map.empty)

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


  override def apply(plan: SparkPlan): SparkPlan = {
    // Shared environment gate (opt-in flag and manager-specific deployment requirements),
    // identical to the AQE rule's -- see PipelinedShuffleEligibility for why it is a correctness
    // gate. Under normal query preparation AQE hides the exchanges from this rule; AQE full-plan
    // mode also invokes it directly after the adaptive plan is visible.
    if (!PipelinedShuffleEligibility.enabled(plan, conf)) return plan

    val allShuffleLikes = plan.collect { case PipelinedShuffleEligibility.Shuffle(s) => s }
    if (SparkEnv.get.pipelinedShuffleManager.requiresSingleExecutor &&
        allShuffleLikes.nonEmpty &&
        plan.subqueriesAll.isEmpty) {
      val sessionState = Option(plan.session).map(_.sessionState).orNull
      val policy = PipelinedExchangePlacementPolicy.effectivePolicy(sessionState, conf)
      if (!(policy eq NoopPipelinedExchangePlacementPolicy) ||
          plan.exists(PipelinedShuffleEligibility.unsupportedShuffle)) {
        if (readsShuffleThroughUnsupportedConsumer(plan,
            supportsUnmaterializedRegularBoundary = false)) {
          return plan
        }
        return PipelinedExchangePlacementPolicy.applyLocal(
          plan, allShuffleLikes.map(_.id).toSet, isAdaptive = false)
      }
    }

    val shuffles = plan.collectWithSubqueries { case s: ShuffleExchangeExec => s }
    if (shuffles.isEmpty) return plan

    // Treat the main plan and each subquery as separate execution scopes. Reuse inside one scope
    // is concurrent fan-out; reuse whose selected exchange lives in another scope is a sequential
    // consumer and needs retained replay instead of an additional current-job reader inbox.
    val scopes = plan +: plan.subqueriesAll
    val directExchanges = scopes.flatMap(_.collect { case s: ShuffleExchangeExec => s })
    val reuseTargetByChildKey = mutable.HashMap.empty[Int, ShuffleExchangeExec]
    val sameScopeReuseCountByExchangeKey = mutable.HashMap.empty[Int, Int]
    val sequentialReplayCountByExchangeKey = mutable.HashMap.empty[Int, Int]
    scopes.foreach { scope =>
      val scopeExchanges = scope.collect { case s: ShuffleExchangeExec => s }
      val reused = scope.collect {
        case r @ ReusedExchangeExec(_, _: ShuffleExchangeExec) => r
      }
      reused.foreach { reusedExchange =>
        val reusedChild = reusedExchange.child.asInstanceOf[ShuffleExchangeExec]
        // AQE's result-stage codegen may copy the direct exchange while ReusedExchangeExec, a
        // leaf, still wraps the pre-codegen instance. Fall back to canonical identity so the
        // final transport rewrite reconnects both branches to the actual direct exchange.
        val target = scopeExchanges.find(_.pipelinedReuseKey == reusedChild.pipelinedReuseKey)
          .orElse(scopeExchanges.find(_.canonicalized == reusedChild.canonicalized))
          .orElse(directExchanges.find(
            _.pipelinedReuseKey == reusedChild.pipelinedReuseKey))
          .orElse(directExchanges.find(_.canonicalized == reusedChild.canonicalized))
          .getOrElse(reusedChild)
        reuseTargetByChildKey.update(reusedChild.pipelinedReuseKey, target)
        if (scopeExchanges.exists(_.pipelinedReuseKey == target.pipelinedReuseKey)) {
          sameScopeReuseCountByExchangeKey.update(
            target.pipelinedReuseKey,
            sameScopeReuseCountByExchangeKey.getOrElse(target.pipelinedReuseKey, 0) + 1)
        } else {
          sequentialReplayCountByExchangeKey.update(
            target.pipelinedReuseKey,
            sequentialReplayCountByExchangeKey.getOrElse(target.pipelinedReuseKey, 0) + 1)
        }
      }
    }
    val supportsFanOut = SparkEnv.get.pipelinedShuffleManager.supportsFanOut
    val supportsSequentialReplay =
      SparkEnv.get.pipelinedShuffleManager.supportsSequentialReplay

    def rewriteExchanges(decision: PlacementDecision): SparkPlan = {
      val rewrittenByExchangeKey = mutable.HashMap.empty[Int, ShuffleExchangeExec]
      def rewritten(exchange: ShuffleExchangeExec): ShuffleExchangeExec = {
        rewrittenByExchangeKey.getOrElseUpdate(exchange.pipelinedReuseKey, {
          val asPipelined = decision.shouldPipeline(exchange)
          val newWidthOpt = decision.elasticWidths.get(exchange.pipelinedReuseKey)
          val resized = (newWidthOpt, exchange.outputPartitioning) match {
            case (Some(newW), hp: HashPartitioning) if hp.numPartitions != newW =>
              val upd = exchange.copy(outputPartitioning = hp.copy(numPartitions = newW))
              upd.copyTagsFrom(exchange)
              upd.copyPipelinedTransportStateFrom(exchange)
              upd
            case _ => exchange
          }
          val copied = if (resized.pipelined == asPipelined) {
            resized
          } else if (asPipelined) {
            resized.withPipelinedShuffle
          } else {
            val result = resized.copy(pipelined = false)
            result.copyTagsFrom(resized)
            result.copyPipelinedTransportStateFrom(resized)
            result
          }
          if (asPipelined) {
            if (copied.outputPartitioning.numPartitions > 1 &&
                conf.pipelinedHashJoinPolicyEnabled &&
                !SparkEnv.get.pipelinedShuffleManager.requiresSingleExecutor) {
              tagPipelinedEpochFlush(copied.child)
            }
            copied.setPipelinedReaderRouteMultiplicity(
              1 + sameScopeReuseCountByExchangeKey.getOrElse(exchange.pipelinedReuseKey, 0))
            sequentialReplayCountByExchangeKey.get(exchange.pipelinedReuseKey).foreach {
              copied.addPipelinedSequentialReplays
            }
          }
          copied
        })
      }
      plan.transformUpWithSubqueries {
        // ReusedExchangeExec is a leaf in the SparkPlan tree, so its wrapped exchange is not
        // visited by an ordinary transformUp. Rewire it explicitly to the same copied instance.
        case r @ ReusedExchangeExec(_, s: ShuffleExchangeExec) =>
          val copied = r.copy(
            child = rewritten(reuseTargetByChildKey.getOrElse(s.pipelinedReuseKey, s)))
          copied.copyTagsFrom(r)
          copied
        case s: ShuffleExchangeExec => rewritten(s)
      }
    }

    if ((sameScopeReuseCountByExchangeKey.nonEmpty && !supportsFanOut) ||
        (sequentialReplayCountByExchangeKey.nonEmpty && !supportsSequentialReplay)) {
      // Not a warning: this is a normal, expected fallback (reuse is routine optimizer output,
      // e.g. self-joins), the query still runs correctly as a regular shuffle, and the user has
      // nothing to act on. Log at DEBUG as diagnostic ("why this query did not go pipelined")
      // rather than WARN, which would fire on every reuse-bearing query and read as a fault.
      logDebug("EnablePipelinedShuffle: plan has a reused shuffle exchange but the configured " +
        "manager lacks fan-out or sequential replay; leaving it regular.")
      return rewriteExchanges(PlacementDecision(_ => false))
    }

    // An operator that would read a shuffle in a way the configured transport cannot serve, or that
    // builds its own hidden regular shuffle, forces the whole plan regular (see class doc). Like
    // the reuse fallback this is a normal, expected outcome, so log at DEBUG rather than WARN.
    val supportsUnmaterializedRegularBoundary =
      SparkEnv.get.pipelinedShuffleManager.supportsUnmaterializedRegularBoundary
    if (readsShuffleThroughUnsupportedConsumer(plan, supportsUnmaterializedRegularBoundary)) {
      logDebug("EnablePipelinedShuffle: a shuffle is read through an operator the configured " +
        "transport cannot serve (coalesce / cartesian product / a limit operator that builds a " +
        "hidden shuffle); leaving the plan regular.")
      return rewriteExchanges(PlacementDecision(_ => false))
    }

    if (SparkEnv.get.pipelinedShuffleManager.requiresSingleExecutor &&
        !PipelinedShuffleEligibility.fitsLocalCapacity(plan, shuffles.map(_.id).toSet)) {
      return rewriteExchanges(PlacementDecision(_ => false))
    }

    // A regular range-partitioned exchange samples its child in a separate job (RangePartitioner
    // sketch) before its own map job. Pipelined exchanges feeding that child would be consumed by
    // both jobs: the producers are recomputed (the whole scan runs twice) and the second job's
    // readers depend on cross-job replay. Keep that frontier regular so both jobs read the same
    // materialized output; deeper exchanges form an independent segment and may still pipeline.
    // The range exchange itself also stays regular: its partitioner is built from that same
    // sample, and a columnar transport may not support range partitioning on a pipelined route.
    val rangeSampledKeys: Set[Int] =
      if (SparkEnv.get.pipelinedShuffleManager.requiresSingleExecutor ||
          (supportsSequentialReplay && !conf.pipelinedHashJoinPolicyEnabled)) {
        Set.empty
      } else {
        plan.collectWithSubqueries {
          case s: ShuffleExchangeExec if s.outputPartitioning.isInstanceOf[RangePartitioning] => s
        }.iterator.flatMap(s => s.pipelinedReuseKey +: exchangeFrontier(s.child)).toSet
      }
    // Under AQE on a cluster, pipelining BOTH sides of an asymmetric SortMergeJoin hides the
    // smaller side's post-filter size from AQE and prevents SortMergeJoin -> BroadcastHashJoin /
    // ShuffledHashJoin conversion (multiplying join CPU by 2-3x while still sorting both sides).
    // Keep only the immediate exchange frontier of the strictly smaller side regular so AQE can
    // convert the join when that side turns out small, while keeping the larger side pipelined.
    val clusterAqeMode = conf.adaptiveExecutionEnabled &&
      conf.pipelinedHashJoinPolicyEnabled &&
      supportsUnmaterializedRegularBoundary &&
      !SparkEnv.get.pipelinedShuffleManager.requiresSingleExecutor &&
      !SparkContext.getActive.exists(_.isLocal)
    // Under cluster AQE, pipelined exchanges bypass AQE's query-stage cache, causing multi-consumer
    // multi-partition ReusedExchanges (e.g. TPC-DS Q14, Q47, Q57, Q95) to re-execute across
    // subquery actions or replay/sort multiple times while hiding post-window broadcast sizes.
    val clusterReusedKeys: Set[Int] =
      if (clusterAqeMode) {
        sameScopeReuseCountByExchangeKey.keySet.toSet ++
          sequentialReplayCountByExchangeKey.keySet
      } else {
        Set.empty
      }
    val objectAggKeys: Set[Int] =
      if (clusterAqeMode) {
        plan.collectWithSubqueries {
          case o: ObjectHashAggregateExec => o
        }.iterator.flatMap(o => exchangeFrontier(o.child)).toSet
      } else {
        Set.empty
      }
    val smjRegularSmallKeys: Set[Int] =
      if (clusterAqeMode) {
        val maxSlots = SparkContext.getActive.map { sc =>
          sc.maxNumConcurrentTasks(sc.resourceProfileManager.defaultResourceProfile)
        }.getOrElse(0)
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
        def hasNonBloomSubqueryExpr(
            e: org.apache.spark.sql.catalyst.expressions.Expression): Boolean = e match {
          case _: org.apache.spark.sql.catalyst.expressions.BloomFilterMightContain => false
          case s: ExecSubqueryExpression =>
            !s.plan.isInstanceOf[org.apache.spark.sql.execution.ReusedSubqueryExec]
          case other => other.children.exists(hasNonBloomSubqueryExpr)
        }
        def hasUnmaterializedSubquery(node: SparkPlan): Boolean = node match {
          case _: ShuffleExchangeExec => node.expressions.exists(hasNonBloomSubqueryExpr) ||
            node.children.exists(hasUnmaterializedSubquery)
          case _: org.apache.spark.sql.execution.adaptive.QueryStageExec => false
          case other => other.expressions.exists(hasNonBloomSubqueryExpr) ||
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
              case j: BaseJoinExec =>
                j.joinType == org.apache.spark.sql.catalyst.plans.LeftSemi ||
                  j.joinType == org.apache.spark.sql.catalyst.plans.LeftAnti
              case _ => false
            }
          case other => other.children.exists(hasSemiAntiBelowFrontier)
        }
        object JoinSizeHelper extends JoinSelectionHelper
        def smjSideBytes(node: SparkPlan): BigInt = node match {
          case q: org.apache.spark.sql.execution.adaptive.QueryStageExec if q.isMaterialized =>
            q.getRuntimeStatistics.sizeInBytes.max(BigInt(0))
          case _ =>
            node.logicalLink.map { lp =>
              JoinSizeHelper.pipelinedPolicyByteEstimate(lp, conf)
            }.getOrElse {
              node.children.map(smjSideBytes).foldLeft(BigInt(0))(_ max _)
            }
        }
        val maxSortStreamBytes = BigInt(48L * 1024 * 1024 * 1024)
        plan.collectWithSubqueries {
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
          val singleWaveCapBytes = BigInt(12L * 1024 * 1024 * 1024)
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
              case org.apache.spark.sql.catalyst.plans.LeftSemi |
                   org.apache.spark.sql.catalyst.plans.LeftAnti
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
                  val canBcRight = JoinSizeHelper.canBuildBroadcastRight(j.joinType) &&
                    adaptiveBcLimit > 0 && rBytes <= adaptiveBcLimit
                  if (canBcRight || hasUnmaterializedSubquery(j.right) ||
                      hasSemiAntiBelowFrontier(j.right) ||
                      !fitsSingleWaveSortStream(rightExs, rBytes)) {
                    rightKeys
                  } else {
                    Nil
                  }
                } else if (rightKeys.isEmpty && leftKeys.nonEmpty) {
                  val canBcLeft = JoinSizeHelper.canBuildBroadcastLeft(j.joinType) &&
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
      } else {
        Set.empty
      }
    val unionReaderKeys: Set[Int] =
      if (clusterAqeMode) {
        plan.collectWithSubqueries {
          case u: UnionExec => u
        }.iterator.flatMap(_.children.flatMap(exchangeFrontier)).toSet
      } else {
        Set.empty
      }
    val reuseMaterializeSubtreeKeys: Set[Int] =
      if (clusterAqeMode) {
        plan.collectWithSubqueries {
          case ex: ShuffleExchangeExec
              if ex.logicalLink.exists(_.getTagValue(MATERIALIZE_FOR_REUSE).contains(true)) =>
            ex.collect { case inner: ShuffleExchangeExec => inner.pipelinedReuseKey }
        }.flatten.toSet
      } else {
        Set.empty
      }
    def canPipeline(exchange: ShuffleExchangeExec): Boolean =
      !rangeSampledKeys.contains(exchange.pipelinedReuseKey) &&
        !unionReaderKeys.contains(exchange.pipelinedReuseKey) &&
        !smjRegularSmallKeys.contains(exchange.pipelinedReuseKey) &&
        !objectAggKeys.contains(exchange.pipelinedReuseKey) &&
        !reuseMaterializeSubtreeKeys.contains(exchange.pipelinedReuseKey) &&
        !(exchange.outputPartitioning.numPartitions > 1 &&
          clusterReusedKeys.contains(exchange.pipelinedReuseKey)) &&
        !exchange.logicalLink.exists(_.getTagValue(MATERIALIZE_FOR_REUSE).contains(true))

    // A shuffled hash join retains its build relation while it consumes the streamed side. Keep
    // every shuffle in each build subtree regular by default, so those smaller inputs materialize
    // before the corresponding probe pipeline starts. The experimental nested-probe mode keeps
    // only the immediate build frontiers regular. Exchanges on the streamed spine pipeline.
    // This asymmetric boundary lets a sampled reader build from durable input while an
    // unadmitted probe route applies real credit backpressure; it therefore needs neither an
    // all-reader memory reservation nor pre-attachment disk staging. A reused exchange is keyed
    // by pipelinedReuseKey so one physical exchange never receives contradictory transport modes.
    val memoryRetainingJoins = plan.collectWithSubqueries {
      case join: ShuffledHashJoinExec => join
    }
    if (memoryRetainingJoins.nonEmpty && supportsUnmaterializedRegularBoundary) {
      val smallClusterLeafScans = clusterAqeMode && plan.collect {
        case f: FileSourceScanExec => f
      }.forall(_.logicalLink.forall(_.stats.sizeInBytes <= 12L * 1024 * 1024 * 1024))
      val pipelineNestedProbes =
        conf.getConf(SQLConf.PIPELINED_SHUFFLE_NESTED_PROBE_ENABLED) || smallClusterLeafScans
      // A durable exchange cuts the consumer's build dependency. Exchanges below that cut
      // belong to another execution segment and need not all be materialized. Still protect
      // every join's own build frontier, including joins nested inside another build subtree.
      def buildFrontier(node: SparkPlan): Seq[Int] = node match {
        case exchange: ShuffleExchangeExec => Seq(exchange.pipelinedReuseKey)
        case ReusedExchangeExec(_, exchange: ShuffleExchangeExec) =>
          Seq(exchange.pipelinedReuseKey)
        case other => other.children.flatMap(buildFrontier)
      }
      val regularBuildExchangeKeys: Set[Int] = memoryRetainingJoins.iterator.flatMap { join =>
        val buildPlan = if (join.buildSide == BuildLeft) join.left else join.right
        if (pipelineNestedProbes) {
          buildFrontier(buildPlan)
        } else {
          buildPlan.collect {
            case exchange: ShuffleExchangeExec => exchange.pipelinedReuseKey
            case ReusedExchangeExec(_, exchange: ShuffleExchangeExec) =>
              exchange.pipelinedReuseKey
          }
        }
      }.toSet
      logDebug("EnablePipelinedShuffle: using regular build inputs and pipelined streamed " +
        "inputs for shuffled hash joins.")
      return rewriteExchanges(capacityLimited(plan, exchange =>
        canPipeline(exchange) &&
          !regularBuildExchangeKeys.contains(exchange.pipelinedReuseKey)))
    }

    rewriteExchanges(capacityLimited(plan, canPipeline))
  }

  /** The nearest shuffle exchanges below `node`, without crossing another exchange. */
  private def exchangeFrontier(node: SparkPlan): Seq[Int] = node match {
    case exchange: ShuffleExchangeExec => Seq(exchange.pipelinedReuseKey)
    case ReusedExchangeExec(_, exchange: ShuffleExchangeExec) => Seq(exchange.pipelinedReuseKey)
    case other => other.children.flatMap(exchangeFrontier)
  }

  /**
   * Bound each connected pipelined group by the cluster's concurrent task capacity.
   *
   * Group admission must place every task of every stage that reads a pipelined exchange at
   * the same time (plus a minimum window for each pure producer). A long chain of pipelined
   * joins therefore needs several times the available slots and can never be admitted. This
   * mixes batch and pipelined execution instead: exchanges are kept pipelined bottom-up (the
   * deepest exchanges move the most data) while the resulting group's reader demand fits the
   * budget; an exchange that would exceed it is materialized as a regular shuffle, which cuts
   * the group into independently admitted segments. Stage task counts are taken from the
   * exchanges' partition counts.
   */
  private def capacityLimited(
      plan: SparkPlan,
      base: ShuffleExchangeExec => Boolean): PlacementDecision = {
    val fraction = conf.getConf(SQLConf.PIPELINED_SHUFFLE_GROUP_SLOT_FRACTION)
    val clusterSlots = SparkContext.getActive.map { sc =>
      sc.maxNumConcurrentTasks(sc.resourceProfileManager.defaultResourceProfile)
    }.getOrElse(0)
    val groupAdmissionFlag =
      SparkEnv.get.conf.getBoolean("spark.shuffle.streaming.groupAdmission.enabled", false)
    val groupAdmissionEnabled =
      SparkEnv.get.pipelinedShuffleManager.requiresWholeGroupSlotAdmission || groupAdmissionFlag
    val isLocalCtx = SparkContext.getActive.exists(_.isLocal)
    val rawBudget = if (fraction <= 0 ||
        !groupAdmissionEnabled ||
        SparkEnv.get.pipelinedShuffleManager.requiresSingleExecutor ||
        (isLocalCtx && !(groupAdmissionFlag && conf.adaptiveExecutionEnabled))) {
      0
    } else if (isLocalCtx) {
      clusterSlots
    } else {
      math.floor(clusterSlots * fraction).toInt
    }
    if (rawBudget <= 0) return PlacementDecision(base)

    val fixedWidthKeys: Set[Int] = (
      plan.collectWithSubqueries { case j: ShuffledJoin => j }
        .iterator.flatMap(j => exchangeFrontier(j.left) ++ exchangeFrontier(j.right)) ++
      plan.collectWithSubqueries { case u: UnionExec => u }
        .iterator.flatMap(_.children.flatMap(exchangeFrontier))
    ).toSet
    val expandStages = mutable.HashSet.empty[Int]
    val smallWindowStages = mutable.HashSet.empty[Int]
    val finalAggStages = mutable.HashSet.empty[Int]
    val tinyFinalAggStages = mutable.HashSet.empty[Int]
    def isTinyGroupKey(e: org.apache.spark.sql.catalyst.expressions.Expression): Boolean = e match {
      case _: org.apache.spark.sql.catalyst.expressions.Year |
           _: org.apache.spark.sql.catalyst.expressions.Month |
           _: org.apache.spark.sql.catalyst.expressions.Quarter => true
      case org.apache.spark.sql.catalyst.expressions.Substring(
          _, _, org.apache.spark.sql.catalyst.expressions.Literal(len: Int, _)) => len <= 2
      case org.apache.spark.sql.catalyst.expressions.Alias(child, _) => isTinyGroupKey(child)
      case a: org.apache.spark.sql.catalyst.expressions.Attribute =>
        val n = a.name.toLowerCase(java.util.Locale.ROOT)
        !n.endsWith("key") && !n.endsWith("_sk") && !n.endsWith("_id") &&
          !n.contains("brand") && !n.contains("type") && !n.contains("name")
      case _ => false
    }
    val stageBroadcastBytes = mutable.HashMap.empty[Int, Long]
    val stagePartitionedBytes = mutable.HashMap.empty[Int, Long]
    val numExecutors = SparkContext.getActive.map { sc =>
      val coresPerExec = sc.conf.getInt("spark.executor.cores", 1).max(1)
      (clusterSlots / coresPerExec).max(1)
    }.getOrElse(1)
    val execMemBudgetBytes: Long = if (conf.pipelinedHashJoinPolicyEnabled) {
      val execMemMiB = SparkEnv.get.conf.getSizeAsMb("spark.executor.memory", "1024m")
      val memFraction = SparkEnv.get.conf.getDouble("spark.memory.fraction", 0.6)
      (execMemMiB.toDouble * 1024.0 * 1024.0 * memFraction * 0.80).toLong
    } else {
      Long.MaxValue
    }
    def safeLogicalBytes(p: SparkPlan): Long = {
      p.logicalLink.map { lp =>
        val est = lp.stats.sizeInBytes
        if (est <= 0 || est >= conf.defaultSizeInBytes) 0L
        else est.min(BigInt(Long.MaxValue / 4)).toLong
      }.getOrElse(0L)
    }

    // Assign stage ids by walking exchange boundaries. A stage is the plan root, a subquery
    // root, a broadcast build or an exchange's child; an exchange edge connects its producer
    // stage (rooted at the exchange child) to the consumer stage that contains the exchange.
    case class Edge(
        key: Int,
        consumer: Int,
        consumerTasks: Int,
        depth: Int,
        inSubquery: Boolean = false)
    val producerOf = mutable.HashMap.empty[Int, Int]
    val exchangeOf = mutable.HashMap.empty[Int, ShuffleExchangeExec]
    val edges = mutable.ArrayBuffer.empty[Edge]
    // Materialized boundaries (broadcast builds, subqueries): (producer stage, consumer stage).
    val barriers = mutable.ArrayBuffer.empty[(Int, Int)]
    // Stages that contain a UnionExec whose partition count is the sum of its branches.
    // A union branch without a shuffle exchange (e.g. a Parquet FileScan) can have hundreds or
    // thousands of leaf partitions unknown from exchange outputPartitioning, making the union
    // stage un-admittable as a resident pipelined reader.
    val unboundedUnionStages = mutable.HashSet.empty[Int]
    val unionBranchSums = mutable.HashMap.empty[Int, Long]
    def branchMaxExchangeWidth(node: SparkPlan): Option[Int] = node match {
      case e: ShuffleExchangeExec => Some(e.outputPartitioning.numPartitions)
      case ReusedExchangeExec(_, e: ShuffleExchangeExec) => Some(e.outputPartitioning.numPartitions)
      case s: org.apache.spark.sql.execution.adaptive.ShuffleQueryStageExec =>
        Some(s.outputPartitioning.numPartitions)
      case _: BroadcastExchangeLike => None
      case u: UnionExec =>
        val widths = u.children.map(branchMaxExchangeWidth)
        if (widths.forall(_.isDefined)) Some(widths.flatten.sum) else None
      case other =>
        val widths = other.children.flatMap(branchMaxExchangeWidth)
        if (widths.nonEmpty) Some(widths.max) else None
    }
    var nextStage = 0
    def newStage(): Int = { nextStage += 1; nextStage }
    def visit(
        node: SparkPlan,
        stage: Int,
        depth: Int,
        inSubquery: Boolean = false): Unit = node match {
      case e: ShuffleExchangeExec =>
        edges += Edge(
          e.pipelinedReuseKey, stage, e.outputPartitioning.numPartitions, depth, inSubquery)
        if (!producerOf.contains(e.pipelinedReuseKey)) {
          val producer = newStage()
          producerOf(e.pipelinedReuseKey) = producer
          exchangeOf(e.pipelinedReuseKey) = e
          visit(e.child, producer, depth + 1, inSubquery)
        }
      case ReusedExchangeExec(_, e: ShuffleExchangeExec) =>
        edges += Edge(
          e.pipelinedReuseKey, stage, e.outputPartitioning.numPartitions, depth, inSubquery)
        if (!producerOf.contains(e.pipelinedReuseKey)) {
          val producer = newStage()
          producerOf(e.pipelinedReuseKey) = producer
          exchangeOf(e.pipelinedReuseKey) = e
          visit(e.child, producer, depth + 1, inSubquery)
        }
      case b: BroadcastExchangeLike =>
        val build = newStage()
        barriers += ((build, stage))
        visit(b.child, build, depth + 1, inSubquery)
      case u: UnionExec =>
        branchMaxExchangeWidth(u) match {
          case Some(sumWidth) =>
            unionBranchSums(stage) = unionBranchSums.getOrElse(stage, 0L) max sumWidth.toLong
          case None =>
            unboundedUnionStages += stage
        }
        u.children.foreach(visit(_, stage, depth, inSubquery))
      case other =>
        other match {
          case e: ExpandExec if e.projections.size >= 6 => expandStages += stage
          case w: WindowExec =>
            if (w.partitionSpec.nonEmpty && w.partitionSpec.size <= 2) {
              smallWindowStages += stage
            }
            val wBytes = safeLogicalBytes(w.child) / numExecutors
            stagePartitionedBytes(stage) = stagePartitionedBytes.getOrElse(stage, 0L) + wBytes
          case a: HashAggregateExec if a.requiredChildDistributionExpressions.isDefined =>
            finalAggStages += stage
            def walkStages(p: SparkPlan)(pred: SparkPlan => Boolean): Boolean = {
              if (pred(p)) true
              else p match {
                case q: org.apache.spark.sql.execution.adaptive.QueryStageExec =>
                  walkStages(q.plan)(pred)
                case ReusedExchangeExec(_, child) => walkStages(child)(pred)
                case other => other.children.exists(c => walkStages(c)(pred))
              }
            }
            val hasGiantJoinBelow = walkStages(a.child) {
              case _: ShuffledJoin => true
              case _ => false
            } && walkStages(a.child) {
              case f: FileSourceScanExec =>
                f.logicalLink.exists(_.stats.sizeInBytes > 64L * 1024 * 1024 * 1024)
              case _ => false
            }
            if (!hasGiantJoinBelow &&
                a.groupingExpressions.nonEmpty && a.groupingExpressions.length <= 2 &&
                a.groupingExpressions.forall(isTinyGroupKey)) {
              tinyFinalAggStages += stage
            }
            val aBytes = (safeLogicalBytes(a.child) / numExecutors).min(256L * 1024 * 1024)
            stagePartitionedBytes(stage) = stagePartitionedBytes.getOrElse(stage, 0L) + aBytes
          case bhj: BroadcastHashJoinExec =>
            val bp = if (bhj.buildSide == BuildLeft) bhj.left else bhj.right
            val bBytes = safeLogicalBytes(bp).min(conf.autoBroadcastJoinThreshold.max(0L))
            stageBroadcastBytes(stage) = stageBroadcastBytes.getOrElse(stage, 0L) + bBytes
          case shj: ShuffledHashJoinExec =>
            val bp = if (shj.buildSide == BuildLeft) shj.left else shj.right
            val sBytes = ((safeLogicalBytes(bp).toDouble * 2.0) / numExecutors).toLong
              .min(512L * 1024 * 1024)
            stagePartitionedBytes(stage) = stagePartitionedBytes.getOrElse(stage, 0L) + sBytes
          case _ =>
        }
        other.children.foreach(visit(_, stage, depth, inSubquery))
        other.subqueries.foreach { sub =>
          val subStage = newStage()
          barriers += ((subStage, stage))
          visit(sub, subStage, depth + 1, inSubquery = true)
        }
    }
    visit(plan, newStage(), 0)

    // When capacitySharing is active and the main plan has >= 3 disjoint multi-partition
    // pipelined subgraphs, or 2 concurrent (mutually unreachable) sibling subgraphs whose
    // combined unconstrained demand exceeds clusterSlots (e.g. TPC-DS Q23/Q51/Q75/Q4/Q87),
    // cap per-group demand at half the cluster slots so sibling branches overlap in parallel.
    def hasImmediatePartialAgg(p: SparkPlan): Boolean = p match {
      case a: HashAggregateExec => a.groupingExpressions.nonEmpty
      case ProjectExec(_, child) => hasImmediatePartialAgg(child)
      case WholeStageCodegenExec(child) => hasImmediatePartialAgg(child)
      case InputAdapter(child) => hasImmediatePartialAgg(child)
      case _ => false
    }
    val crowdedPartialAggKeys = mutable.HashSet.empty[Int]
    val capacitySharing = SparkEnv.get.conf.getBoolean(
      "spark.shuffle.streaming.groupAdmission.capacitySharing.enabled", false)
    var singleMainComponent = false
    val budget = if (capacitySharing && clusterSlots >= 4) {
      val comp = mutable.HashMap.empty[Int, Int]
      def cfind(x: Int): Int = {
        val p = comp.getOrElse(x, x)
        if (p == x) x else { val r = cfind(p); comp(x) = r; r }
      }
      val multiEdges = edges.filter { e =>
        !e.inSubquery && !unboundedUnionStages.contains(e.consumer) &&
          exchangeOf.get(e.key).exists(ex => base(ex) && ex.outputPartitioning.numPartitions > 1)
      }
      multiEdges.foreach { e =>
        val (a, b) = (cfind(producerOf(e.key)), cfind(e.consumer))
        if (a != b) comp(a) = b
      }
      val comps = multiEdges.map(e => cfind(e.consumer)).distinct
      if (comps.size >= 4) {
        multiEdges.foreach { e =>
          exchangeOf.get(e.key).foreach { ex =>
            if (3L * (ex.outputPartitioning.numPartitions + 1L) > clusterSlots &&
                hasImmediatePartialAgg(ex.child)) {
              crowdedPartialAggKeys += e.key
            }
          }
        }
      }
      val halfSlots = clusterSlots / 2
      def canFitSingleHopInHalf(c: Int): Boolean = {
        multiEdges.exists(e => cfind(e.consumer) == c && e.consumerTasks + 1 <= halfSlots)
      }
      val shouldCapHalf = if (comps.size >= 3) {
        comps.count(canFitSingleHopInHalf) >= 2
      } else if (comps.size == 2 && comps.forall(canFitSingleHopInHalf)) {
        val stagesByComp = comps.map { c =>
          val es = multiEdges.filter(e => cfind(e.consumer) == c)
          c -> es.flatMap(e => Seq(producerOf(e.key), e.consumer)).toSet
        }.toMap
        val adj = mutable.HashMap.empty[Int, mutable.ArrayBuffer[Int]]
        edges.foreach { e =>
          producerOf.get(e.key).foreach { p =>
            adj.getOrElseUpdate(p, mutable.ArrayBuffer.empty) += e.consumer
          }
        }
        barriers.foreach { case (p, c) =>
          adj.getOrElseUpdate(p, mutable.ArrayBuffer.empty) += c
        }
        def reaches(srcStages: Set[Int], dstStages: Set[Int]): Boolean = {
          val seen = mutable.HashSet.empty[Int] ++= srcStages
          val queue = mutable.Queue.from(srcStages)
          while (queue.nonEmpty) {
            val cur = queue.dequeue()
            if (dstStages.contains(cur) && !srcStages.contains(cur)) return true
            adj.getOrElse(cur, Nil).foreach { nxt =>
              if (seen.add(nxt)) queue.enqueue(nxt)
            }
          }
          false
        }
        def compDemand(c: Int): Long = {
          val es = multiEdges.filter(e => cfind(e.consumer) == c)
          val widths = mutable.HashMap.empty[Int, Long]
          es.foreach { e =>
            val stageMin = unionBranchSums.getOrElse(e.consumer, 0L)
            val w = math.max(e.consumerTasks.toLong, stageMin)
            widths(e.consumer) = math.max(widths.getOrElse(e.consumer, 0L), w)
          }
          stagesByComp(c).iterator.map(s => widths.getOrElse(s, 1L)).sum
        }
        val (c0, c1) = (comps(0), comps(1))
        !reaches(stagesByComp(c0), stagesByComp(c1)) &&
          !reaches(stagesByComp(c1), stagesByComp(c0)) &&
          compDemand(c0) + compDemand(c1) > clusterSlots
      } else {
        false
      }
      singleMainComponent = comps.size == 1 && !shouldCapHalf
      if (shouldCapHalf) math.min(rawBudget, clusterSlots / 2) else rawBudget
    } else {
      rawBudget
    }
    val supportsElasticCap =
      budget == rawBudget && clusterSlots >= 64 &&
        SparkEnv.get.pipelinedShuffleManager.supportsUnmaterializedRegularBoundary
    val elasticCap = if (supportsElasticCap) {
      math.max(budget, math.floor(clusterSlots * 0.90).toInt)
    } else {
      budget
    }
    val elasticWidths = mutable.HashMap.empty[Int, Int]

    val parent = mutable.HashMap.empty[Int, Int]
    def find(x: Int): Int = {
      val p = parent.getOrElse(x, x)
      if (p == x) x else { val r = find(p); parent(x) = r; r }
    }
    // Reader width per consumer stage over its kept pipelined inputs.
    val readerTasks = mutable.HashMap.empty[Int, Int]
    val kept = mutable.HashSet.empty[Int]
    val rejected = mutable.HashSet.empty[Int]
    // Deepest exchanges first; each reuse key is decided once for all of its consumers.
    edges.groupBy(_.key).toSeq.sortBy { case (_, es) => -es.map(_.depth).max }.foreach {
      case (key, es) if exchangeOf.contains(key) && base(exchangeOf(key)) =>
        if (rawBudget > 0 && (crowdedPartialAggKeys.contains(key) ||
            es.exists(e => unboundedUnionStages.contains(e.consumer)))) {
          rejected += key
        } else {
          val producer = producerOf(key)
          val stages = (producer +: es.map(_.consumer)).distinct
          val roots = stages.map(find).distinct
          // Tentatively merge: demand over the union of the affected groups.
          val merged = roots.flatMap(r => (1 to nextStage).filter(find(_) == r)).distinct
          val ex = exchangeOf(key)
          val canResize = conf.pipelinedHashJoinPolicyEnabled &&
            clusterSlots >= 64 &&
            es.size == 1 &&
            !es.head.inSubquery &&
            !fixedWidthKeys.contains(key) &&
            edges.count(_.consumer == es.head.consumer) == 1 &&
            ex.shuffleOrigin == ENSURE_REQUIREMENTS &&
            ex.outputPartitioning.isInstanceOf[HashPartitioning] &&
            es.head.consumerTasks > 1
          val hasProducerGroupLimit = ex.child match {
            case _: WindowGroupLimitExec => true
            case WholeStageCodegenExec(c) => c.isInstanceOf[WindowGroupLimitExec]
            case ProjectExec(_, c) => c.isInstanceOf[WindowGroupLimitExec]
            case _ => false
          }
          val prefTasks = if (!canResize) {
            es.head.consumerTasks
          } else if (smallWindowStages.contains(es.head.consumer) && hasProducerGroupLimit) {
            math.min(es.head.consumerTasks, 12)
          } else if (tinyFinalAggStages.contains(es.head.consumer) &&
              !expandStages.contains(producer)) {
            math.min(es.head.consumerTasks, 16)
          } else if (singleMainComponent && clusterSlots >= 192 &&
              expandStages.contains(producer) && finalAggStages.contains(es.head.consumer)) {
            val target = ((math.floor(clusterSlots * 0.75).toInt - 16) / 8) * 8
            math.max(es.head.consumerTasks, math.min(232, target))
          } else {
            es.head.consumerTasks
          }
          val widths = mutable.HashMap.empty[Int, Int] ++=
            merged.flatMap(s => readerTasks.get(s).map(s -> _))
          es.foreach { e =>
            val effTasks = if (canResize) prefTasks else e.consumerTasks
            val stageMin = unionBranchSums.getOrElse(e.consumer, 0L)
            val w = math.max(widths.getOrElse(e.consumer, 0).toLong,
              math.max(effTasks.toLong, stageMin))
            widths(e.consumer) = math.min(Int.MaxValue.toLong, w).toInt
          }
          val allStages = (merged ++ es.map(_.consumer)).distinct
          val total = allStages.iterator
            .map(s => widths.get(s).map(_.toLong).getOrElse(1L)).sum
          val groupExecStateBytes = allStages.iterator.map { s =>
            stageBroadcastBytes.getOrElse(s, 0L) + stagePartitionedBytes.getOrElse(s, 0L)
          }.sum
          val fitsMemoryBudget = groupExecStateBytes <= execMemBudgetBytes
          val capForPref = if (canResize && prefTasks != es.head.consumerTasks) {
            elasticCap
          } else {
            budget
          }
          if (total <= capForPref && fitsMemoryBudget) {
            kept += key
            if (canResize && prefTasks != es.head.consumerTasks) {
              elasticWidths(key) = prefTasks
            }
            es.foreach { e =>
              val effTasks = if (canResize) prefTasks else e.consumerTasks
              val stageMin = unionBranchSums.getOrElse(e.consumer, 0L)
              val w = math.max(readerTasks.getOrElse(e.consumer, 0).toLong,
                math.max(effTasks.toLong, stageMin))
              readerTasks(e.consumer) = math.min(Int.MaxValue.toLong, w).toInt
            }
            stages.tail.foreach(s => parent(find(s)) = find(stages.head))
          } else if (canResize && supportsElasticCap && fitsMemoryBudget) {
            val consumerStage = es.head.consumer
            val otherTotal = allStages.iterator.filter(_ != consumerStage)
              .map(s => widths.get(s).map(_.toLong).getOrElse(1L)).sum
            val avail = elasticCap - otherTotal
            if (avail >= 24L) {
              val compressed = math.min(es.head.consumerTasks, (avail.toInt / 8) * 8)
              kept += key
              if (compressed != es.head.consumerTasks) {
                elasticWidths(key) = compressed
              }
              readerTasks(consumerStage) = compressed
              stages.tail.foreach(s => parent(find(s)) = find(stages.head))
            } else {
              rejected += key
            }
          } else {
            rejected += key
          }
        }
      case _ =>
    }
    // A group is admitted only after all of its stages are submitted, and a stage is submitted
    // only after its materialized parents finish. So no member may depend, through a regular
    // exchange or another materialized boundary, on a member of its own group. Cutting a group
    // can create such a path (e.g. through a reused exchange); detach the dependent reader.
    var conflict = true
    while (conflict) {
      val group = mutable.HashMap.empty[Int, Int]
      def root(x: Int): Int = {
        val p = group.getOrElse(x, x)
        if (p == x) x else { val r = root(p); group(x) = r; r }
      }
      val members = mutable.HashSet.empty[Int]
      edges.filter(e => kept(e.key) && producerOf.contains(e.key)).foreach { e =>
        members += producerOf(e.key) += e.consumer
        val (a, b) = (root(producerOf(e.key)), root(e.consumer))
        if (a != b) group(a) = b
      }
      val inputs = (edges.iterator.filter(e => producerOf.contains(e.key)).map { e =>
        e.consumer -> (producerOf(e.key), kept(e.key))
      } ++ barriers.iterator.map { case (p, c) => c -> (p, false) }).toSeq
        .groupBy(_._1).view.mapValues(_.map(_._2)).toMap
      def dependsRegularlyOnOwnGroup(stage: Int): Boolean = {
        val seen = mutable.HashSet.empty[(Int, Boolean)]
        def walk(s: Int, crossed: Boolean): Boolean = {
          if (!seen.add((s, crossed))) return false
          (crossed && members(s) && root(s) == root(stage)) ||
            inputs.getOrElse(s, Nil).exists {
              case (p, pipelined) => walk(p, crossed || !pipelined)
            }
        }
        inputs.getOrElse(stage, Nil).exists { case (p, pipelined) => walk(p, !pipelined) }
      }
      val bad = members.toSeq.sorted.find(dependsRegularlyOnOwnGroup)
      conflict = bad.isDefined
      bad.foreach { stage =>
        val keys = edges.filter(e => e.consumer == stage && kept(e.key)).map(_.key)
        val detach = if (keys.nonEmpty) keys else {
          edges.filter(e => kept(e.key) && producerOf.get(e.key).contains(stage)).map(_.key)
        }
        kept --= detach
        detach.foreach(elasticWidths.remove)
        rejected ++= detach
      }
    }
    if (rejected.nonEmpty) {
      logDebug(s"EnablePipelinedShuffle: ${rejected.size} exchange(s) kept regular so every " +
        s"pipelined group fits $budget concurrent slots.")
    }

    val shouldPipelineFn: ShuffleExchangeExec => Boolean =
      exchange => base(exchange) && kept.contains(exchange.pipelinedReuseKey)

    // Widen standalone regular co-partitioned fact shuffles (e.g. heavy SortMergeJoins on 120
    // partitions over a 336-slot cluster) in lockstep when no member is pipelined, reused, or
    // tied to an already-materialized ShuffleQueryStage.
    if (clusterSlots >= 192 && conf.pipelinedHashJoinPolicyEnabled) {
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
        case _: org.apache.spark.sql.execution.adaptive.ShuffleQueryStageExec => true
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
      val allKeys = exchangeOf.keys.toSeq
      val byClass = allKeys.groupBy(eqFind)
      val lockedRoots = lockedClasses.map(eqFind)
      def hasLargeFactInput(ex: ShuffleExchangeExec): Boolean = {
        ex.child.exists {
          case f: FileSourceScanExec =>
            f.logicalLink.exists(_.stats.sizeInBytes >= 2L * 1024 * 1024 * 1024)
          case _ => false
        }
      }
      byClass.foreach { case (clsRoot, keys) =>
        val distinctWidths =
          keys.map(k => exchangeOf(k).outputPartitioning.numPartitions).distinct
        val initWidth = if (distinctWidths.size == 1) distinctWidths.head else -1
        val pipeCount = keys.count(k => shouldPipelineFn(exchangeOf(k)))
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
            !edges.exists(e => e.key == k && e.inSubquery) &&
              ex.shuffleOrigin == ENSURE_REQUIREMENTS &&
              ex.outputPartitioning.isInstanceOf[HashPartitioning]
          } &&
          keys.exists(k => hasLargeFactInput(exchangeOf(k)))
        if (eligible) {
          keys.foreach(k => elasticWidths(k) = targetW)
        }
      }
    }

    PlacementDecision(shouldPipelineFn, elasticWidths.toMap)
  }

  /** Check all child branches for a shuffle read through an unsupported consumer. */
  private def readsShuffleThroughUnsupportedConsumer(
      plan: SparkPlan,
      supportsUnmaterializedRegularBoundary: Boolean): Boolean = {
    def reachesShuffle(p: SparkPlan): Boolean = p match {
      case PipelinedShuffleEligibility.Shuffle(_) => true
      case other => other.children.exists(reachesShuffle)
    }
    plan.exists {
      case p if PipelinedShuffleEligibility.isUnsupportedConsumer(
          p, supportsUnmaterializedRegularBoundary) =>
        p.children.exists(reachesShuffle)
      case _ => false
    }
  }
}

/** Plan a single-source pipeline or a join with one pipelined probe after exchange reuse. */
private[sql] object DistributedPipelinedShuffle extends Rule[SparkPlan] {
  val candidate = TreeNodeTag[Int]("batchPipelinedShuffleCandidate")

  val ownsShuffles = TreeNodeTag[Unit]("ownsDistributedPipelinedShuffles")

  override def apply(plan: SparkPlan): SparkPlan = {
    if (!conf.getConf(SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED)) return plan
    val input = plan match {
      // A V1 file write drains its child when it writes. Inspect the child for exchanges and
      // keep the command as the execution root. Other DataWritingCommands decide how much of
      // their input to consume, so leave them behind the command guard below.
      case DataWritingCommandExec(_: InsertIntoHadoopFsRelationCommand, child) => child
      case other => other
    }
    if (input.exists(_.logicalLink.exists(p => p.isStreaming || p.isInstanceOf[Command]))) {
      return plan
    }

    if (conf.adaptiveExecutionEnabled) {
      if (conf.pipelinedShuffleFullPlanAQEEnabled) return plan
      logWarning(log"Skipping distributed pipelined shuffle for this batch query. " +
        log"${MDC(CONFIG, SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key)} is enabled, " +
        log"but it requires ${MDC(CONFIG2, SQLConf.ADAPTIVE_EXECUTION_ENABLED.key)}=false.")
      return plan
    }
    if (conf.localPipelinedShuffleEnabled && plan.session.sparkContext.isLocal) return plan
    if (plan.session.sparkContext.conf.get(
        config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED)) {
      return plan
    }

    if (input.exists(p => p.subqueries.nonEmpty || p.isInstanceOf[ReusedExchangeExec])) return plan
    val isResult = input eq plan
    val consumer = consumerInput(input, collectTopK = isResult)
    val group = if (input.exists(_.isInstanceOf[BaseJoinExec])) {
      // An exchange can also be referenced twice without a reuse wrapper.
      val ids = input.collect { case s: ShuffleExchangeExec => s.id }
      probe(consumer).filter(s => !s.pipelined &&
        s.outputPartitioning.isInstanceOf[HashPartitioning] && ids.count(_ == s.id) == 1).toList
    } else {
      singleSourceGroup(consumer)
    }
    if (group.isEmpty) return plan
    group.foreach(s => s.setTagValue(candidate, s.id))
    val sc = plan.session.sparkContext
    if (sc.isLocal || sc.cleaner.isEmpty || sc.conf.get(config.SPECULATION_ENABLED) ||
        sc.conf.get(config.DYN_ALLOCATION_ENABLED) ||
        !sc.conf.get(config.PIPELINED_GROUP_SLOT_CHECK_ENABLED) ||
        !SparkEnv.get.pipelinedShuffleManager.isInstanceOf[StreamingShuffleManager]) {
      return plan
    }
    val readers = group.map(_.outputPartitioning.numPartitions)
    val fits = stageWidth(group.head.child).exists { source =>
      PipelinedShuffleEligibility.fitsCapacity(plan, source +: readers)
    }
    if (!fits) return plan
    val ids = group.iterator.map(_.id).toSet
    val sessionState = Option(plan.session).map(_.sessionState).orNull
    val policy = PipelinedExchangePlacementPolicy.effectivePolicy(sessionState, conf)
    if (policy.selectSubgroupBarrierIds(ids, plan, isAdaptive = false, conf).exists(ids) ||
        !group.forall(s => policy.canPipelineExchange(s, plan, isAdaptive = false, conf)) ||
        input.exists(PipelinedShuffleEligibility.unsupportedShuffle)) {
      return plan
    }
    if (isResult) {
      PipelinedShuffleResultExec(input, ids)
    } else {
      val write = plan.withNewChildren(Seq(pipeline(input, ids).clone()))
      write.setTagValue(ownsShuffles, ())
      write
    }
  }

  // These unary operators preserve the task-to-partition mapping and consuming all output drains
  // their inputs. In particular a local sort reads its entire input before yielding a row.
  private def boundary(plan: SparkPlan): SparkPlan = plan match {
    case _: ProjectExec | _: FilterExec | _: WholeStageCodegenExec | _: HashAggregateExec |
        _: WindowExec | _: SortExec | _: ExpandExec | _: InputAdapter | _: ColumnarToRowExec =>
      boundary(plan.children.head)
    case other => other
  }

  // Get the producer task count without executing the joins (which could start broadcast jobs).
  // Ordinary exchanges cut the stage. A shuffled join zips two equally partitioned RDDs.
  private def stageWidth(plan: SparkPlan): Option[Int] = boundary(plan) match {
    case s: ShuffleExchangeExec => Some(s.outputPartitioning.numPartitions)
    case r: RangeExec => Some(r.outputPartitioning.numPartitions)
    case f: FileSourceScanExec => Some(f.inputRDD.getNumPartitions)
    case j: BroadcastHashJoinExec =>
      val (streamed, build) = if (j.buildSide == BuildLeft) (j.right, j.left) else (j.left, j.right)
      boundary(build) match {
        case _: BroadcastExchangeExec => stageWidth(streamed)
        case _ => None
      }
    case j @ (_: SortMergeJoinExec | _: ShuffledHashJoinExec) =>
      stageWidth(j.children.head).filter(n => stageWidth(j.children.last).contains(n))
    case _ => None
  }

  private def exchange(plan: SparkPlan): Option[ShuffleExchangeExec] = boundary(plan) match {
    case s: ShuffleExchangeExec => Some(s)
    case _ => None
  }

  private def sortedInput(plan: SparkPlan): Option[ShuffleExchangeExec] = plan match {
    case s: SortExec if !s.global => exchange(s.child)
    case _: WholeStageCodegenExec | _: InputAdapter => sortedInput(plan.children.head)
    case _ => None
  }

  private def probe(input: SparkPlan): Option[ShuffleExchangeExec] = boundary(input) match {
    case j: ShuffledHashJoinExec =>
      // An outer join drains the preserved probe even when the build partition is empty.
      // An inner hash join may skip the probe and leave its pipelined writer blocked.
      (j.joinType, j.buildSide) match {
        case (LeftOuter, BuildRight) if boundary(j.right).isInstanceOf[ShuffleExchangeExec] =>
          exchange(j.left)
        case (RightOuter, BuildLeft) if boundary(j.left).isInstanceOf[ShuffleExchangeExec] =>
          exchange(j.right)
        case _ => None
      }
    case j: SortMergeJoinExec if j.joinType == Inner && stageWidth(j.right).isDefined =>
      // Inner merge joins request the streamed (left) input even for an empty right
      // partition. Its local sort drains the reader before the join can stop early.
      sortedInput(j.left)
    case other => exchange(other)
  }

  // Walk from the final reader to the scan. One unsupported edge disqualifies the whole chain.
  @tailrec
  private def singleSourceGroup(
      plan: SparkPlan,
      downstream: List[ShuffleExchangeExec] = Nil): List[ShuffleExchangeExec] = {
    boundary(plan) match {
      case s: ShuffleExchangeExec if !s.pipelined &&
          s.outputPartitioning.isInstanceOf[HashPartitioning] =>
        singleSourceGroup(s.child, s :: downstream)
      case _: RangeExec | _: FileSourceScanExec => downstream
      case _ => Nil
    }
  }

  private def consumerInput(plan: SparkPlan, collectTopK: Boolean): SparkPlan = plan match {
    // Only the root uses TakeOrderedAndProjectExec.executeCollect. With ordered input it
    // takes at most K rows per partition, and nested Top-K can introduce another shuffle.
    case k: TakeOrderedAndProjectExec if collectTopK && k.limit > 0 &&
        !SortOrder.orderingSatisfies(k.child.outputOrdering, k.sortOrder) => k.child
    case w: WriteFilesExec => w.child
    case other => other
  }

  private[exchange] def pipeline(plan: SparkPlan, ids: Set[Int]): SparkPlan =
    PipelinedShuffleEligibility.markExchanges(plan)(_.getTagValue(candidate).exists(ids.contains))

  def cleanup(plan: SparkPlan): Unit = {
    plan.session.sparkContext.cleaner.foreach { cleaner =>
      plan.foreach {
        case s: ShuffleExchangeExec =>
          s.initializedShuffleId.foreach(cleaner.doCleanupShuffle(_, blocking = true))
        case _ =>
      }
    }
  }
}
