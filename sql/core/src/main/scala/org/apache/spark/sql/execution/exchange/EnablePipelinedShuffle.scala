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
import org.apache.spark.internal.LogKeys.{CONFIG, CONFIG2, COUNT, REASON}
import org.apache.spark.internal.config
import org.apache.spark.shuffle.streaming.StreamingShuffleManager
import org.apache.spark.sql.catalyst.expressions.SortOrder
import org.apache.spark.sql.catalyst.optimizer.{BuildLeft, BuildRight}
import org.apache.spark.sql.catalyst.plans.{Inner, LeftOuter, RightOuter}
import org.apache.spark.sql.catalyst.plans.logical.Command
import org.apache.spark.sql.catalyst.plans.physical.HashPartitioning
import org.apache.spark.sql.catalyst.rules.Rule
import org.apache.spark.sql.catalyst.trees.TreeNodeTag
import org.apache.spark.sql.execution._
import org.apache.spark.sql.execution.adaptive.QueryStageExec
import org.apache.spark.sql.execution.aggregate.HashAggregateExec
import org.apache.spark.sql.execution.command.DataWritingCommandExec
import org.apache.spark.sql.execution.datasources.{InsertIntoHadoopFsRelationCommand, WriteFilesExec}
import org.apache.spark.sql.execution.joins.{BaseJoinExec, BroadcastHashJoinExec}
import org.apache.spark.sql.execution.joins.{ShuffledHashJoinExec, ShuffledJoin, SortMergeJoinExec}
import org.apache.spark.sql.execution.window.WindowExec
import org.apache.spark.sql.internal.SQLConf

/**
 * Neutral framework rule selecting pipelined vs. durable barrier shuffle exchanges for opt-in
 * batch and Partial-AQE queries.
 *
 * Responsibilities owned by this framework rule:
 *  - Shared transport and operator correctness gates ([[PipelinedShuffleEligibility]]).
 *  -Delegating policy-specific blocking boundary selection, partition sizing, and exchange
 *   decoration to [[PipelinedExchangePlacementPolicy]] (defaulting to
 *   [[DefaultPipelinedExchangePlacementPolicy]]).
 *  - Multi-dimensional Budget-Based Barrier Cutting (`groupSlotFraction`,
 *    `groupMaxMemoryFraction`, `groupMaxRetryBytes`, and `groupMaxDepth`) so every connected
 *    pipelined stage group has bounded concurrent resource demand and bounded failure-recovery
 *    recomputation cost.
 *  - Cycle-free barrier topology enforcement (no pipelined group member may depend through a
 *    materialized boundary on a member of its own group) and `ReusedExchangeExec` rewiring.
 */
object EnablePipelinedShuffle extends Rule[SparkPlan] {

  private[sql] val MATERIALIZE_FOR_REUSE =
    org.apache.spark.sql.catalyst.optimizer.ReplaceCTERefWithRepartition.MATERIALIZE_FOR_REUSE

  private case class PlacementDecision(
      shouldPipeline: ShuffleExchangeExec => Boolean,
      elasticWidths: Map[Int, Int] = Map.empty)

  private def resolvePolicies(plan: SparkPlan): Seq[PipelinedExchangePlacementPolicy] = {
    val injected = Option(plan.session)
      .flatMap(s => Option(s.sessionState))
      .map(_.adaptiveRulesHolder.exchangePlacementPolicies)
      .getOrElse(Nil)
    if (injected.nonEmpty) injected else Seq(DefaultPipelinedExchangePlacementPolicy)
  }

  override def apply(plan: SparkPlan): SparkPlan = {
    if (!PipelinedShuffleEligibility.enabled(plan, conf)) return plan

    val shuffles = plan.collectWithSubqueries { case s: ShuffleExchangeExec => s }
    if (shuffles.isEmpty) return plan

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

    val manager = SparkEnv.get.pipelinedShuffleManager
    val supportsFanOut = manager.supportsFanOut
    val supportsSequentialReplay = manager.supportsSequentialReplay
    val supportsUnmaterializedRegularBoundary = manager.supportsUnmaterializedRegularBoundary
    val requiresSingleExecutor = manager.requiresSingleExecutor
    val isLocalMaster = SparkContext.getActive.exists(_.isLocal)
    val clusterSlots = SparkContext.getActive.map { sc =>
      sc.maxNumConcurrentTasks(sc.resourceProfileManager.defaultResourceProfile)
    }.getOrElse(0)

    val placementContext = ExchangePlacementContext(
      conf = conf,
      clusterSlots = clusterSlots,
      requiresSingleExecutor = requiresSingleExecutor,
      isLocalMaster = isLocalMaster,
      supportsUnmaterializedRegularBoundary = supportsUnmaterializedRegularBoundary,
      supportsSequentialReplay = supportsSequentialReplay,
      sameScopeReuseCounts = sameScopeReuseCountByExchangeKey.toMap,
      sequentialReplayCounts = sequentialReplayCountByExchangeKey.toMap)
    val policies = resolvePolicies(plan)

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
            val decorated = policies.foldLeft(copied) { (ex, policy) =>
              policy.decoratePipelinedExchange(ex, placementContext)
            }
            decorated.setPipelinedReaderRouteMultiplicity(
              1 + sameScopeReuseCountByExchangeKey.getOrElse(exchange.pipelinedReuseKey, 0))
            sequentialReplayCountByExchangeKey.get(exchange.pipelinedReuseKey).foreach {
              decorated.addPipelinedSequentialReplays
            }
            decorated
          } else {
            copied
          }
        })
      }
      plan.transformUpWithSubqueries {
        case r @ ReusedExchangeExec(_, s: ShuffleExchangeExec) =>
          val copied = r.copy(
            child = rewritten(reuseTargetByChildKey.getOrElse(s.pipelinedReuseKey, s)))
          copied.copyTagsFrom(r)
          copied
        case s: ShuffleExchangeExec => rewritten(s)
      }
    }

    val distributedOptIn = conf.getConf(SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED)
    if ((sameScopeReuseCountByExchangeKey.nonEmpty && !supportsFanOut) ||
        (sequentialReplayCountByExchangeKey.nonEmpty && !supportsSequentialReplay)) {
      if (distributedOptIn) {
        logInfo(log"Skipping distributed pipelined shuffle: ${MDC(REASON,
          "reused exchange requires fan-out or sequential replay not supported by manager")}")
      }
      return rewriteExchanges(PlacementDecision(_ => false))
    }

    if (readsShuffleThroughUnsupportedConsumer(plan, supportsUnmaterializedRegularBoundary)) {
      if (distributedOptIn) {
        logInfo(log"Skipping distributed pipelined shuffle: ${MDC(REASON,
          "a shuffle is read through an unsupported consumer operator")}")
      }
      return rewriteExchanges(PlacementDecision(_ => false))
    }

    if (requiresSingleExecutor &&
        !PipelinedShuffleEligibility.fitsLocalCapacity(plan, shuffles.map(_.id).toSet)) {
      return rewriteExchanges(PlacementDecision(_ => false))
    }

    val forcedRegularByPolicies: Set[Int] =
      policies.iterator.flatMap(_.forcedRegularExchangeKeys(plan, placementContext)).toSet

    def canPipeline(exchange: ShuffleExchangeExec): Boolean =
      !forcedRegularByPolicies.contains(exchange.pipelinedReuseKey)

    val memoryRetainingJoins = plan.collectWithSubqueries {
      case join: ShuffledHashJoinExec => join
    }
    if (memoryRetainingJoins.nonEmpty && supportsUnmaterializedRegularBoundary) {
      val pipelineNestedProbes =
        conf.getConf(SQLConf.PIPELINED_SHUFFLE_NESTED_PROBE_ENABLED) ||
          placementContext.isPartialAqe
      def buildFrontier(node: SparkPlan): Seq[Int] = node match {
        case exchange: ShuffleExchangeExec => Seq(exchange.pipelinedReuseKey)
        case ReusedExchangeExec(_, exchange: ShuffleExchangeExec) =>
          Seq(exchange.pipelinedReuseKey)
        case _: QueryStageExec => Nil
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
      return rewriteExchanges(budgetLimited(plan, placementContext, policies, exchange =>
        canPipeline(exchange) &&
          !regularBuildExchangeKeys.contains(exchange.pipelinedReuseKey)))
    }

    rewriteExchanges(budgetLimited(plan, placementContext, policies, canPipeline))
  }

  /** The nearest shuffle exchanges below `node`, without crossing another exchange. */
  private[exchange] def exchangeFrontier(node: SparkPlan): Seq[Int] = node match {
    case exchange: ShuffleExchangeExec => Seq(exchange.pipelinedReuseKey)
    case ReusedExchangeExec(_, exchange: ShuffleExchangeExec) => Seq(exchange.pipelinedReuseKey)
    case other => other.children.flatMap(exchangeFrontier)
  }

  /**
   * Multi-dimensional Budget-Based Barrier Cutter.
   *
   * Merges candidate pipelined exchanges bottom-up while enforcing four orthogonal group budgets:
   *  1. Concurrent slot demand (`groupSlotFraction` of cluster slots);
   *  2. Per-executor stateful operator memory (`groupMaxMemoryFraction`);
   *  3. Cumulative failure-recovery recomputation bytes (`groupMaxRetryBytes`);
   *  4. Maximum consecutive pipelined shuffle hop depth (`groupMaxDepth`).
   *
   * Any exchange whose addition would violate a budget is retained as a durable regular barrier
   * shuffle (`pipelined = false`), splitting the DAG into independently recoverable subgroups.
   */
  private def budgetLimited(
      plan: SparkPlan,
      context: ExchangePlacementContext,
      policies: Seq[PipelinedExchangePlacementPolicy],
      base: ShuffleExchangeExec => Boolean): PlacementDecision = {
    val conf = context.conf
    val slotFraction = conf.getConf(SQLConf.PIPELINED_SHUFFLE_GROUP_SLOT_FRACTION)
    val maxRetryBytes = conf.getConf(SQLConf.PIPELINED_SHUFFLE_GROUP_MAX_RETRY_BYTES)
    val maxGroupDepth = conf.getConf(SQLConf.PIPELINED_SHUFFLE_GROUP_MAX_DEPTH)
    val memCapFraction = conf.getConf(SQLConf.PIPELINED_SHUFFLE_GROUP_MAX_MEMORY_FRACTION)
    val clusterSlots = context.clusterSlots

    val groupAdmissionEnabled =
      SparkEnv.get.pipelinedShuffleManager.requiresWholeGroupSlotAdmission ||
        SparkEnv.get.conf.getBoolean("spark.shuffle.streaming.groupAdmission.enabled", false)
    val rawSlotBudget = if (slotFraction > 0 &&
        groupAdmissionEnabled &&
        !context.requiresSingleExecutor &&
        !context.isLocalMaster) {
      math.floor(clusterSlots * slotFraction).toInt
    } else {
      0
    }
    val enforceSlotBudget = rawSlotBudget > 0
    val enforceRetryBudget = !context.requiresSingleExecutor && maxRetryBytes > 0L &&
      (enforceSlotBudget || conf.contains(SQLConf.PIPELINED_SHUFFLE_GROUP_MAX_RETRY_BYTES.key))
    val enforceDepthBudget = !context.requiresSingleExecutor && maxGroupDepth > 0 &&
      (enforceSlotBudget || conf.contains(SQLConf.PIPELINED_SHUFFLE_GROUP_MAX_DEPTH.key))
    val effectiveMaxRetryBytes = if (enforceRetryBudget) maxRetryBytes else 0L
    val effectiveMaxDepth = if (enforceDepthBudget) maxGroupDepth else 0

    if (!enforceSlotBudget && !enforceRetryBudget && !enforceDepthBudget) {
      return PlacementDecision(base)
    }

    val fixedWidthKeys: Set[Int] = (
      plan.collectWithSubqueries { case j: ShuffledJoin => j }
        .iterator.flatMap(j => exchangeFrontier(j.left) ++ exchangeFrontier(j.right)) ++
      plan.collectWithSubqueries { case u: UnionExec => u }
        .iterator.flatMap(_.children.flatMap(exchangeFrontier))
    ).toSet

    val numExecutors = SparkContext.getActive.map { sc =>
      val coresPerExec = sc.conf.getInt("spark.executor.cores", 1).max(1)
      (clusterSlots.max(1) / coresPerExec).max(1)
    }.getOrElse(1)
    val execMemBudgetBytes: Long =
      if (enforceSlotBudget && memCapFraction > 0.0 && SparkEnv.get != null) {
        val execMemMiB = SparkEnv.get.conf.getSizeAsMb("spark.executor.memory", "1024m")
        val memFraction = SparkEnv.get.conf.getDouble("spark.memory.fraction", 0.6)
        (execMemMiB.toDouble * 1024.0 * 1024.0 * memFraction * memCapFraction).toLong
      } else {
        Long.MaxValue
      }

    def safeLogicalBytes(p: SparkPlan): Long = p match {
      case q: QueryStageExec if q.isMaterialized =>
        val rt = q.getRuntimeStatistics.sizeInBytes
        if (rt <= 0 || rt >= conf.defaultSizeInBytes) 0L
        else rt.min(BigInt(Long.MaxValue / 8)).toLong
      case _ =>
        p.logicalLink.map { lp =>
          val est = lp.stats.sizeInBytes
          if (est <= 0 || est >= conf.defaultSizeInBytes) 0L
          else est.min(BigInt(Long.MaxValue / 8)).toLong
        }.getOrElse(0L)
    }

    case class Edge(
        key: Int,
        consumer: Int,
        consumerTasks: Int,
        depth: Int,
        inSubquery: Boolean = false)

    val producerOf = mutable.HashMap.empty[Int, Int]
    val exchangeOf = mutable.HashMap.empty[Int, ShuffleExchangeExec]
    val stageRootPlan = mutable.HashMap.empty[Int, SparkPlan]
    val stageBroadcastBytes = mutable.HashMap.empty[Int, Long]
    val stagePartitionedBytes = mutable.HashMap.empty[Int, Long]
    val stageInputSourceBytes = mutable.HashMap.empty[Int, Long]
    val edgeShuffleBytes = mutable.HashMap.empty[Int, Long]
    val edges = mutable.ArrayBuffer.empty[Edge]
    val barriers = mutable.ArrayBuffer.empty[(Int, Int)]
    val unboundedUnionStages = mutable.HashSet.empty[Int]
    val unionBranchSums = mutable.HashMap.empty[Int, Long]

    def branchMaxExchangeWidth(node: SparkPlan): Option[Int] = node match {
      case e: ShuffleExchangeExec => Some(e.outputPartitioning.numPartitions)
      case ReusedExchangeExec(_, e: ShuffleExchangeExec) =>
        Some(e.outputPartitioning.numPartitions)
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
    def newStage(root: SparkPlan): Int = {
      nextStage += 1
      stageRootPlan(nextStage) = root
      nextStage
    }

    def addBounded(map: mutable.HashMap[Int, Long], k: Int, delta: Long): Unit = {
      if (delta > 0L) {
        val cur = map.getOrElse(k, 0L)
        map(k) = if (Long.MaxValue - cur < delta) Long.MaxValue else cur + delta
      }
    }

    def visit(
        node: SparkPlan,
        stage: Int,
        depth: Int,
        inSubquery: Boolean = false): Unit = node match {
      case e: ShuffleExchangeExec =>
        edges += Edge(
          e.pipelinedReuseKey, stage, e.outputPartitioning.numPartitions, depth, inSubquery)
        if (!producerOf.contains(e.pipelinedReuseKey)) {
          val producer = newStage(e.child)
          producerOf(e.pipelinedReuseKey) = producer
          exchangeOf(e.pipelinedReuseKey) = e
          edgeShuffleBytes(e.pipelinedReuseKey) = safeLogicalBytes(e.child)
          visit(e.child, producer, depth + 1, inSubquery)
        }
      case ReusedExchangeExec(_, e: ShuffleExchangeExec) =>
        edges += Edge(
          e.pipelinedReuseKey, stage, e.outputPartitioning.numPartitions, depth, inSubquery)
        if (!producerOf.contains(e.pipelinedReuseKey)) {
          val producer = newStage(e.child)
          producerOf(e.pipelinedReuseKey) = producer
          exchangeOf(e.pipelinedReuseKey) = e
          edgeShuffleBytes(e.pipelinedReuseKey) = safeLogicalBytes(e.child)
          visit(e.child, producer, depth + 1, inSubquery)
        }
      case b: BroadcastExchangeLike =>
        val build = newStage(b.child)
        barriers += ((build, stage))
        visit(b.child, build, depth + 1, inSubquery)
      case q: QueryStageExec =>
        addBounded(stageInputSourceBytes, stage, safeLogicalBytes(q))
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
          case l: LeafExecNode =>
            addBounded(stageInputSourceBytes, stage, safeLogicalBytes(l))
          case w: WindowExec =>
            val wBytes = safeLogicalBytes(w.child) / numExecutors
            addBounded(stagePartitionedBytes, stage, wBytes)
          case a: HashAggregateExec if a.requiredChildDistributionExpressions.isDefined =>
            val aBytes = (safeLogicalBytes(a.child) / numExecutors).min(256L * 1024 * 1024)
            addBounded(stagePartitionedBytes, stage, aBytes)
          case bhj: BroadcastHashJoinExec =>
            val bp = if (bhj.buildSide == BuildLeft) bhj.left else bhj.right
            val bBytes = safeLogicalBytes(bp).min(conf.autoBroadcastJoinThreshold.max(0L))
            addBounded(stageBroadcastBytes, stage, bBytes)
          case shj: ShuffledHashJoinExec =>
            val bp = if (shj.buildSide == BuildLeft) shj.left else shj.right
            val sBytes = ((safeLogicalBytes(bp).toDouble * 2.0) / numExecutors).toLong
              .min(512L * 1024 * 1024)
            addBounded(stagePartitionedBytes, stage, sBytes)
          case _ =>
        }
        other.children.foreach(visit(_, stage, depth, inSubquery))
        other.subqueries.foreach { sub =>
          val subStage = newStage(sub)
          barriers += ((subStage, stage))
          visit(sub, subStage, depth + 1, inSubquery = true)
        }
    }
    visit(plan, newStage(plan), 0)

    def hasImmediatePartialAgg(p: SparkPlan): Boolean = p match {
      case a: HashAggregateExec => a.groupingExpressions.nonEmpty
      case ProjectExec(_, child) => hasImmediatePartialAgg(child)
      case WholeStageCodegenExec(child) => hasImmediatePartialAgg(child)
      case InputAdapter(child) => hasImmediatePartialAgg(child)
      case _ => false
    }
    val crowdedPartialAggKeys = mutable.HashSet.empty[Int]
    val capacitySharing = SparkEnv.get != null && SparkEnv.get.conf.getBoolean(
      "spark.shuffle.streaming.groupAdmission.capacitySharing.enabled", false)
    var singleMainComponent = false
    val slotBudget: Long = if (enforceSlotBudget && capacitySharing && clusterSlots >= 4) {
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
      if (shouldCapHalf) math.min(rawSlotBudget, clusterSlots / 2).toLong else rawSlotBudget.toLong
    } else if (enforceSlotBudget) {
      rawSlotBudget.toLong
    } else {
      Long.MaxValue
    }

    val supportsElasticCap =
      enforceSlotBudget &&
        slotBudget == rawSlotBudget.toLong &&
        clusterSlots >= 64 &&
        context.supportsUnmaterializedRegularBoundary
    val elasticSlotCap: Long = if (supportsElasticCap) {
      math.max(slotBudget, math.floor(clusterSlots * 0.90).toLong)
    } else {
      slotBudget
    }
    val elasticWidths = mutable.HashMap.empty[Int, Int]

    val parent = mutable.HashMap.empty[Int, Int]
    def find(x: Int): Int = {
      val p = parent.getOrElse(x, x)
      if (p == x) x else { val r = find(p); parent(x) = r; r }
    }
    val readerTasks = mutable.HashMap.empty[Int, Int]
    val kept = mutable.HashSet.empty[Int]
    val rejected = mutable.HashSet.empty[Int]

    def fitsRetryAndDepthBudgets(
        candidateKey: Int,
        allStages: scala.collection.Seq[Int]): Boolean = {
      val stageSet = allStages.toSet
      if (effectiveMaxRetryBytes > 0L) {
        var retryCost = 0L
        allStages.foreach { s =>
          val b = stageInputSourceBytes.getOrElse(s, 0L)
          retryCost = if (Long.MaxValue - retryCost < b) Long.MaxValue else retryCost + b
        }
        val groupKeys = edges.iterator.filter { e =>
          (kept.contains(e.key) || e.key == candidateKey) &&
            producerOf.get(e.key).exists(stageSet.contains) &&
            stageSet.contains(e.consumer)
        }.map(_.key).toSet
        groupKeys.foreach { k =>
          val b = edgeShuffleBytes.getOrElse(k, 0L)
          retryCost = if (Long.MaxValue - retryCost < b) Long.MaxValue else retryCost + b
        }
        val explicitRetryCap = conf.contains(SQLConf.PIPELINED_SHUFFLE_GROUP_MAX_RETRY_BYTES.key)
        if ((explicitRetryCap || groupKeys.size >= 2) && retryCost > effectiveMaxRetryBytes) {
          return false
        }
      }
      if (effectiveMaxDepth > 0) {
        val downstreamByProducer = mutable.HashMap.empty[Int, mutable.ArrayBuffer[Int]]
        edges.foreach { e =>
          if ((kept.contains(e.key) || e.key == candidateKey) &&
              producerOf.contains(e.key) &&
              stageSet.contains(producerOf(e.key)) &&
              stageSet.contains(e.consumer)) {
            val p = producerOf(e.key)
            val buf = downstreamByProducer.getOrElseUpdate(p, mutable.ArrayBuffer.empty)
            if (!buf.contains(e.consumer)) buf += e.consumer
          }
        }
        val memo = mutable.HashMap.empty[Int, Int]
        val visiting = mutable.HashSet.empty[Int]
        def longestHops(s: Int): Int = memo.getOrElseUpdate(s, {
          if (!visiting.add(s)) {
            0
          } else {
            try {
              val nexts = downstreamByProducer.getOrElse(s, Nil)
              if (nexts.isEmpty) 0 else 1 + nexts.iterator.map(longestHops).max
            } finally {
              visiting -= s
            }
          }
        })
        val maxHops = allStages.iterator.map(longestHops).foldLeft(0)(math.max)
        if (maxHops > effectiveMaxDepth) return false
      }
      true
    }

    edges.groupBy(_.key).toSeq.sortBy { case (_, es) => -es.map(_.depth).max }.foreach {
      case (key, es) if exchangeOf.contains(key) && base(exchangeOf(key)) =>
        if (enforceSlotBudget && (crowdedPartialAggKeys.contains(key) ||
            es.exists(e => unboundedUnionStages.contains(e.consumer)))) {
          rejected += key
        } else {
          val producer = producerOf(key)
          val stages = (producer +: es.map(_.consumer)).distinct
          val roots = stages.map(find).distinct
          val merged = roots.flatMap(r => (1 to nextStage).filter(find(_) == r)).distinct
          val allStages = (merged ++ es.map(_.consumer)).distinct

          val ex = exchangeOf(key)
          val canResize = enforceSlotBudget &&
            es.size == 1 &&
            !es.head.inSubquery &&
            !fixedWidthKeys.contains(key) &&
            edges.count(_.consumer == es.head.consumer) == 1 &&
            ex.shuffleOrigin == ENSURE_REQUIREMENTS &&
            ex.outputPartitioning.isInstanceOf[HashPartitioning] &&
            es.head.consumerTasks > 1
          val consumerPlan = stageRootPlan.getOrElse(es.head.consumer, plan)
          val prefTasks = if (!canResize) {
            es.head.consumerTasks
          } else {
            policies.foldLeft(es.head.consumerTasks) { (cur, policy) =>
              policy.preferredPipelinedPartitions(
                ex, consumerPlan, cur, singleMainComponent, context)
            }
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
          val totalSlots = allStages.iterator
            .map(s => widths.get(s).map(_.toLong).getOrElse(1L)).sum
          val groupExecStateBytes = allStages.iterator.map { s =>
            stageBroadcastBytes.getOrElse(s, 0L) + stagePartitionedBytes.getOrElse(s, 0L)
          }.sum
          val fitsMemoryBudget = groupExecStateBytes <= execMemBudgetBytes
          val fitsCostAndDepth = fitsRetryAndDepthBudgets(key, allStages)
          val capForPref = if (canResize && prefTasks != es.head.consumerTasks) {
            elasticSlotCap
          } else {
            slotBudget
          }

          if (totalSlots <= capForPref && fitsMemoryBudget && fitsCostAndDepth) {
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
          } else if (canResize && supportsElasticCap && fitsMemoryBudget && fitsCostAndDepth &&
              prefTasks != es.head.consumerTasks) {
            val consumerStage = es.head.consumer
            val otherTotal = allStages.iterator.filter(_ != consumerStage)
              .map(s => widths.get(s).map(_.toLong).getOrElse(1L)).sum
            val avail = elasticSlotCap - otherTotal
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
    if (rejected.nonEmpty && conf.getConf(SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED)) {
      val budgetSummary =
        s"slots=$slotBudget, retryBytes=$effectiveMaxRetryBytes, maxDepth=$effectiveMaxDepth"
      logInfo(log"Pipelined shuffle budget cut ${MDC(COUNT, rejected.size)} exchange(s) to " +
        log"regular barriers (${MDC(REASON, budgetSummary)})")
    }

    val shouldPipelineFn: ShuffleExchangeExec => Boolean =
      exchange => base(exchange) && kept.contains(exchange.pipelinedReuseKey)

    val inSubqueryKeys = edges.iterator.filter(_.inSubquery).map(_.key).toSet
    val exchangeSnapshot = exchangeOf.toMap
    policies.foreach { policy =>
      policy.adjustRegularExchangeWidths(
        plan, exchangeSnapshot, inSubqueryKeys, shouldPipelineFn, context).foreach {
        case (k, w) => elasticWidths(k) = w
      }
    }

    PlacementDecision(shouldPipelineFn, elasticWidths.toMap)
  }

  /** Check all child branches for a shuffle read through an unsupported consumer. */
  private def readsShuffleThroughUnsupportedConsumer(
      plan: SparkPlan,
      supportsUnmaterializedRegularBoundary: Boolean): Boolean = {
    def reachesShuffle(p: SparkPlan): Boolean = p match {
      case _: ShuffleExchangeExec => true
      case other => other.children.exists(reachesShuffle)
    }
    plan.exists {
      case _: org.apache.spark.sql.execution.python.AttachDistributedSequenceExec
          if supportsUnmaterializedRegularBoundary =>
        // Under prepared receive / Partial-AQE, structuralBarrierExchangeKeys keeps only the
        // feeding exchange regular as a durable barrier rather than rejecting the whole query.
        false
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
      case DataWritingCommandExec(_: InsertIntoHadoopFsRelationCommand, child) => child
      case other => other
    }
    if (input.exists(_.logicalLink.exists(p => p.isStreaming || p.isInstanceOf[Command]))) {
      return plan
    }

    if (conf.adaptiveExecutionEnabled) {
      if (conf.pipelinedShuffleFullPlanAQEEnabled ||
          (conf.getConf(SQLConf.PIPELINED_SHUFFLE_PARTIAL_AQE_ENABLED) &&
            SparkEnv.get != null &&
            SparkEnv.get.pipelinedShuffleManager != null &&
            SparkEnv.get.pipelinedShuffleManager.supportsUnmaterializedRegularBoundary)) {
        return plan
      }
      logWarning(log"Skipping distributed pipelined shuffle for this batch query. " +
        log"${MDC(CONFIG, SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key)} is enabled, " +
        log"but it requires ${MDC(CONFIG2, SQLConf.ADAPTIVE_EXECUTION_ENABLED.key)}=false " +
        log"or prepared executor receive for Partial-AQE.")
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
    if (isResult) {
      PipelinedShuffleResultExec(input, ids)
    } else {
      val write = plan.withNewChildren(Seq(pipeline(input, ids).clone()))
      write.setTagValue(ownsShuffles, ())
      write
    }
  }

  private def boundary(plan: SparkPlan): SparkPlan = plan match {
    case _: ProjectExec | _: FilterExec | _: WholeStageCodegenExec | _: HashAggregateExec |
        _: WindowExec | _: SortExec | _: ExpandExec | _: InputAdapter | _: ColumnarToRowExec =>
      boundary(plan.children.head)
    case other => other
  }

  private def stageWidth(plan: SparkPlan): Option[Int] = boundary(plan) match {
    case s: ShuffleExchangeExec => Some(s.outputPartitioning.numPartitions)
    case r: RangeExec => Some(r.outputPartitioning.numPartitions)
    case f: FileSourceScanExec => Some(f.inputRDD.getNumPartitions)
    case j: BroadcastHashJoinExec =>
      val (streamed, build) =
        if (j.buildSide == BuildLeft) (j.right, j.left) else (j.left, j.right)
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
      (j.joinType, j.buildSide) match {
        case (LeftOuter, BuildRight) if boundary(j.right).isInstanceOf[ShuffleExchangeExec] =>
          exchange(j.left)
        case (RightOuter, BuildLeft) if boundary(j.left).isInstanceOf[ShuffleExchangeExec] =>
          exchange(j.right)
        case _ => None
      }
    case j: SortMergeJoinExec if j.joinType == Inner && stageWidth(j.right).isDefined =>
      sortedInput(j.left)
    case other => exchange(other)
  }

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
