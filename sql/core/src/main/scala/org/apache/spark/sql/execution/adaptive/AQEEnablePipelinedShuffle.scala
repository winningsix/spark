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

import scala.collection.mutable

import org.apache.spark.{SparkContext, SparkEnv}
import org.apache.spark.internal.config
import org.apache.spark.resource.{CpuAmount, ResourceProfile}
import org.apache.spark.sql.catalyst.expressions.{And, Expression, IsNotNull}
import org.apache.spark.sql.catalyst.plans.physical.{HashPartitioning, SinglePartition}
import org.apache.spark.sql.catalyst.rules.Rule
import org.apache.spark.sql.execution.{BaseLimitExec, BaseSubqueryExec, BinaryExecNode,
  ColumnarToRowExec, ExecSubqueryExpression, FilterExec, InputAdapter, ProjectExec,
  ReusedSubqueryExec, RowToColumnarExec, SortExec, SparkPlan, WholeStageCodegenExec}
import org.apache.spark.sql.execution.aggregate.{BaseAggregateExec, SortAggregateExec}
import org.apache.spark.sql.execution.command.DataWritingCommandExec
import org.apache.spark.sql.execution.datasources.WriteFilesExecBase
import org.apache.spark.sql.execution.datasources.v2.V2TableWriteExec
import org.apache.spark.sql.execution.exchange.{CTEReuseExchange, EnablePipelinedShuffle,
  NoopPipelinedExchangePlacementPolicy, ORDERED_LIMIT, PipelinedExchangePlacementPolicy,
  PipelinedShuffleEligibility, ReusedExchangeExec, ShuffleExchangeExec, ShuffleExchangeLike}
import org.apache.spark.sql.execution.exchange.PipelinedShuffleEligibility.{isPipelined, Shuffle}
import org.apache.spark.sql.execution.joins.{ShuffledJoin, SortMergeJoinExec}
import org.apache.spark.sql.execution.reuse.ReuseExchangeAndSubquery
import org.apache.spark.sql.execution.window.{WindowExec, WindowGroupLimitExec}
import org.apache.spark.sql.internal.SQLConf

/**
 * Opt-in channel shuffle rewrite under AQE. Candidates have no stats-sensitive consumer above
 * them, or are the symmetric shuffle inputs of a join with no such consumer above the join.
 * A SinglePartition candidate can extend the candidate chain into its child.
 *
 * Pipelined exchanges remain inline rather than becoming ShuffleQueryStageExec nodes, so they
 * give up AQE coalescing and skew optimization. If any shuffle would remain regular, skip the
 * rewrite: a mixed plan can lose its materialized outputs between actions, and the pipelined
 * group cannot recover those outputs. Reused exchanges and unsupported consumers also retain
 * regular execution. The shared environment gate excludes streaming, RDD and cache boundaries.
 *
 * The rule never crosses a guaranteed CTE reuse boundary: a `LOCAL_SHUFFLE_FOR_CTE` shuffle is the
 * root stage of an inner adaptive plan that every reference of the CTE reads. The regular-prefix
 * check treats a CTE reference as a regular prefix, because its shuffle is materialized by the
 * inner plan, which the check cannot see through. So every plan that reads a CTE reference is
 * left regular as a whole, and no exchange that reads one is pipelined. The check covers both
 * forms of a reference: the [[CTEReuseExchange]] leaf of the initial adaptive plan and of every
 * replan before its stage is created, and the [[CTEReuseQueryStageExec]] that replaces it.
 */
object AQEEnablePipelinedShuffle extends Rule[SparkPlan] {

  private def isPureNullCheck(expr: Expression): Boolean = expr match {
    case And(left, right) => isPureNullCheck(left) && isPureNullCheck(right)
    case _: IsNotNull => true
    case _ => false
  }

  private def isPostReducedInput(node: SparkPlan): Boolean = node match {
    case _: BaseAggregateExec | _: BaseLimitExec | _: WindowGroupLimitExec => true
    case ProjectExec(_, child) => isPostReducedInput(child)
    case FilterExec(_, child) => isPostReducedInput(child)
    case u @ (_: InputAdapter | _: WholeStageCodegenExec |
              _: ColumnarToRowExec | _: RowToColumnarExec) =>
      u.children.size == 1 && isPostReducedInput(u.children.head)
    case _ => false
  }

  private def passthroughShuffleFrontier(
      node: SparkPlan,
      allowSort: Boolean): Seq[ShuffleExchangeExec] = node match {
    case s: ShuffleExchangeExec => Seq(s)
    case ReusedExchangeExec(_, s: ShuffleExchangeExec) => Seq(s)
    case w: WriteFilesExecBase => passthroughShuffleFrontier(w.child, allowSort)
    case d: DataWritingCommandExec => passthroughShuffleFrontier(d.child, allowSort)
    case p: ProjectExec => passthroughShuffleFrontier(p.child, allowSort)
    case f: FilterExec if isPureNullCheck(f.condition) =>
      passthroughShuffleFrontier(f.child, allowSort)
    case s: SortExec if allowSort => passthroughShuffleFrontier(s.child, allowSort)
    case u @ (_: InputAdapter | _: WholeStageCodegenExec |
              _: ColumnarToRowExec | _: RowToColumnarExec) =>
      u.children.flatMap(passthroughShuffleFrontier(_, allowSort))
    case _ => Nil
  }

  private[sql] def pureSinkOrImmediateSortKeysAndIds(
      plan: SparkPlan): (Set[Int], Set[Int]) = {
    val found = mutable.ArrayBuffer.empty[ShuffleExchangeExec]
    val internalSorts = new java.util.IdentityHashMap[SparkPlan, java.lang.Boolean]()
    def markInternalSort(node: SparkPlan): Unit = node match {
      case s: SortExec => internalSorts.put(s, java.lang.Boolean.TRUE)
      case u @ (_: InputAdapter | _: WholeStageCodegenExec) =>
        u.children.foreach(markInternalSort)
      case _ =>
    }
    (plan +: plan.subqueriesAll).foreach { scope =>
      scope.foreach {
        case w: WriteFilesExecBase =>
          found ++= passthroughShuffleFrontier(w.child, allowSort = true)
        case d: DataWritingCommandExec =>
          found ++= passthroughShuffleFrontier(d.child, allowSort = true)
        case v2: V2TableWriteExec =>
          v2.children.foreach(c => found ++= passthroughShuffleFrontier(c, allowSort = true))
        case smj: SortMergeJoinExec =>
          markInternalSort(smj.left)
          markInternalSort(smj.right)
        case sa: SortAggregateExec =>
          markInternalSort(sa.child)
        case win: WindowExec =>
          markInternalSort(win.child)
        case _ =>
      }
      scope.foreach {
        case s: SortExec if !internalSorts.containsKey(s) =>
          found ++= passthroughShuffleFrontier(s.child, allowSort = false).filterNot { ex =>
            ex.outputPartitioning == SinglePartition || isPostReducedInput(ex.child)
          }
        case _ =>
      }
    }
    (found.iterator.map(_.id).toSet, found.iterator.map(_.pipelinedReuseKey).toSet)
  }

  private def regularCanonical(s: ShuffleExchangeExec): SparkPlan = {
    if (s.pipelined) s.copy(pipelined = false).canonicalized else s.canonicalized
  }

  private[adaptive] def sharedExchangeKeysAndForms(
      plan: SparkPlan,
      countCanonicalDuplicates: Boolean = true): (Set[Int], Set[Int], Set[SparkPlan]) = {
    val byCanon = mutable.HashMap.empty[SparkPlan, mutable.ArrayBuffer[ShuffleExchangeExec]]
    val byKey = mutable.HashMap.empty[Int, mutable.ArrayBuffer[ShuffleExchangeExec]]
    val explicitIds = mutable.HashSet.empty[Int]
    val explicitKeys = mutable.HashSet.empty[Int]
    val explicitCanons = mutable.HashSet.empty[SparkPlan]
    val stageCanonCounts = mutable.HashMap.empty[SparkPlan, Int]
    val visited = new java.util.IdentityHashMap[SparkPlan, java.lang.Boolean]()

    def visit(node: SparkPlan): Unit = {
      if (visited.put(node, java.lang.Boolean.TRUE) == null) {
        node match {
          case ReusedExchangeExec(_, s: ShuffleExchangeExec) =>
            val canon = regularCanonical(s)
            explicitCanons += canon
            explicitIds += s.id
            explicitKeys += s.pipelinedReuseKey
          case sqs: ShuffleQueryStageExec =>
            stageCanonCounts.update(
              sqs.canonicalized, stageCanonCounts.getOrElse(sqs.canonicalized, 0) + 1)
            visit(sqs.plan)
          case bqs: BroadcastQueryStageExec =>
            visit(bqs.plan)
          case aqe: AdaptiveSparkPlanExec =>
            visit(if (aqe.isFinalPlan) aqe.executedPlan else aqe.initialPlan)
          case s: ShuffleExchangeExec =>
            val canon = regularCanonical(s)
            byCanon.getOrElseUpdate(canon, mutable.ArrayBuffer.empty) += s
            byKey.getOrElseUpdate(s.pipelinedReuseKey, mutable.ArrayBuffer.empty) += s
            visit(s.child)
          case other =>
            other.children.foreach(visit)
        }
        node.subqueries.foreach(visit)
      }
    }

    visit(plan)

    val sharedCanons = mutable.HashSet.empty[SparkPlan] ++= explicitCanons
    if (countCanonicalDuplicates) {
      byCanon.foreach { case (canon, exs) =>
        val stageCnt = stageCanonCounts.getOrElse(canon, 0)
        if (exs.map(_.id).distinct.size + stageCnt >= 2) {
          sharedCanons += canon
        }
      }
      stageCanonCounts.foreach { case (canon, cnt) =>
        if (cnt >= 2) sharedCanons += canon
      }
    }

    val sharedIds = mutable.HashSet.empty[Int] ++= explicitIds
    val sharedKeys = mutable.HashSet.empty[Int] ++= explicitKeys
    byKey.foreach { case (k, exs) =>
      if (exs.size >= 2) {
        sharedKeys += k
        exs.foreach(sharedIds += _.id)
      }
    }
    sharedCanons.foreach { canon =>
      byCanon.get(canon).foreach { exs =>
        exs.foreach { s =>
          sharedIds += s.id
          sharedKeys += s.pipelinedReuseKey
        }
      }
    }
    (sharedIds.toSet, sharedKeys.toSet, sharedCanons.toSet)
  }

  private[sql] def maxAllowedConsumerPartitions(
      plan: SparkPlan,
      conf: SQLConf): Option[Long] = {
    if (!conf.getConf(SQLConf.PIPELINED_SHUFFLE_SELECTIVE_COST_GATE_ENABLED)) {
      return None
    }
    val env = SparkEnv.get
    if (env == null || env.pipelinedShuffleManager == null) {
      return None
    }
    if (env.pipelinedShuffleManager.requiresSingleExecutor &&
        !conf.contains(SQLConf.PIPELINED_SHUFFLE_MAX_PARTITION_TO_SLOT_RATIO.key)) {
      return None
    }
    val scOpt = Option(plan.session).map(_.sparkContext).orElse(SparkContext.getActive)
    scOpt.flatMap { sc =>
      val groupAdmissionFlag = sc.conf.get(config.STREAMING_SHUFFLE_GROUP_ADMISSION_ENABLED)
      if (sc.isLocal && !groupAdmissionFlag &&
          !conf.contains(SQLConf.PIPELINED_SHUFFLE_MAX_PARTITION_TO_SLOT_RATIO.key)) {
        return None
      }
      val profile = sc.resourceProfileManager.defaultResourceProfile
      val defaultTaskCpus = ResourceProfile.getTaskCpusOrDefaultForProfile(profile, sc.conf)
      val dynamicSlots = sc.maxNumConcurrentTasks(profile)
      val baseSlots = if (dynamicSlots > 0) {
        dynamicSlots
      } else {
        val inst = sc.conf.getInt("spark.executor.instances", 0)
        val cores = sc.conf.getInt("spark.executor.cores", 1)
        if (inst > 0 && cores > 0 && defaultTaskCpus > 0) {
          (BigDecimal(inst.toLong * cores.toLong) / defaultTaskCpus).toInt
        } else {
          0
        }
      }
      if (baseSlots <= 0 || defaultTaskCpus <= 0) {
        None
      } else {
        val readerCpus = sc.conf.getOption("spark.shuffle.streaming.reader.taskCpus")
          .flatMap(CpuAmount.parseUntrusted)
          .getOrElse(defaultTaskCpus)
        val totalClusterCpus = BigDecimal(baseSlots) * defaultTaskCpus
        val totalReaderSlots = if (readerCpus > 0) {
          (totalClusterCpus / readerCpus).toLong
        } else {
          baseSlots.toLong
        }
        val gangAdmission = !env.pipelinedShuffleManager.requiresSingleExecutor &&
          !conf.contains(SQLConf.PIPELINED_SHUFFLE_MAX_PARTITION_TO_SLOT_RATIO.key) &&
          (env.pipelinedShuffleManager.requiresWholeGroupSlotAdmission || groupAdmissionFlag)
        if (gangAdmission) {
          val minProdTasks = if (sc.conf.get(config.STREAMING_SHUFFLE_GROUP_ADMISSION_ENABLED)) {
            sc.conf.get(config.STREAMING_SHUFFLE_GROUP_PRODUCER_WINDOW)
          } else {
            1
          }
          val minProdCpus = defaultTaskCpus * minProdTasks
          val coResident = if (totalClusterCpus > minProdCpus && readerCpus > 0) {
            ((totalClusterCpus - minProdCpus) / readerCpus).toLong
          } else {
            0L
          }
          val fraction = conf.getConf(SQLConf.PIPELINED_SHUFFLE_GROUP_SLOT_FRACTION)
          val cap = if (!sc.isLocal && fraction > 0) {
            math.min(coResident, math.floor(totalReaderSlots.toDouble * fraction).toLong)
          } else {
            coResident
          }
          Some(math.max(0L, cap))
        } else {
          val ratio = conf.getConf(SQLConf.PIPELINED_SHUFFLE_MAX_PARTITION_TO_SLOT_RATIO).toLong
          Some(totalReaderSlots * ratio)
        }
      }
    }
  }

  override def apply(plan: SparkPlan): SparkPlan = {
    // Shared environment gate (opt-in flag and manager-specific deployment requirements),
    // identical to the non-AQE rule's -- see PipelinedShuffleEligibility for why it is a
    // correctness gate that must not drift between the two rules.
    if (!PipelinedShuffleEligibility.enabled(plan, conf)) return plan

    if (conf.pipelinedShuffleFullPlanAQEEnabled) {
      val preExistingReusedKeys = mutable.HashSet.empty[Int]
      (plan +: plan.subqueriesAll).foreach { scope =>
        scope.foreach {
          case ReusedExchangeExec(_, s: ShuffleExchangeExec) =>
            preExistingReusedKeys += s.pipelinedReuseKey
          case _ =>
        }
      }
      // AQE normally discovers equivalent exchanges when it creates materialized query stages.
      // Pipelined exchanges deliberately do not become query stages, so waiting for that cache
      // would duplicate their producers. Preserve the same exchange-reuse decision first, then
      // let the distributed transport attach every logical consumer to the shared producer.
      // This changes only exchange wrappers and transport flags; join algorithms and build sides
      // are untouched.
      // AQE owns broadcast stage reuse. Its stage preparation inserts columnar-to-row
      // transitions before a broadcast is collected. An eager ReusedExchangeExec is a
      // leaf and can retain the original broadcast child before those transitions run.
      val deduped = if (conf.exchangeReuseEnabled) {
        ReuseExchangeAndSubquery.reuseShufflesAndSubqueries(plan)
      } else {
        plan
      }
      val baseRewritten = EnablePipelinedShuffle.apply(deduped)
      val costGateEnabled = conf.getConf(SQLConf.PIPELINED_SHUFFLE_SELECTIVE_COST_GATE_ENABLED)
      val multicastReuseEnabled = conf.getConf(SQLConf.PIPELINED_SHUFFLE_MULTICAST_REUSE_ENABLED)
      val sessionState = Option(plan.session).map(_.sessionState).orNull
      val policy = PipelinedExchangePlacementPolicy.effectivePolicy(sessionState, conf)
      val policyCutKeys = mutable.HashSet.empty[Int]
      val disallowedKeys = mutable.HashSet.empty[Int]
      if (!(policy eq NoopPipelinedExchangePlacementPolicy)) {
        val candIds = mutable.HashSet.empty[Int]
        (baseRewritten +: baseRewritten.subqueriesAll).foreach { scope =>
          scope.foreach {
            case s: ShuffleExchangeExec if s.pipelined =>
              candIds += s.id
              if (!policy.canPipelineExchange(s, scope, isAdaptive = true, conf)) {
                disallowedKeys += s.pipelinedReuseKey
              }
            case _ =>
          }
        }
        if (candIds.nonEmpty) {
          val cutIds = policy.selectSubgroupBarrierIds(
            candIds.toSet, baseRewritten, isAdaptive = true, conf)
          if (cutIds.nonEmpty) {
            (baseRewritten +: baseRewritten.subqueriesAll).foreach { scope =>
              scope.foreach {
                case s: ShuffleExchangeExec if cutIds.contains(s.id) =>
                  disallowedKeys += s.pipelinedReuseKey
                  policyCutKeys += s.pipelinedReuseKey
                case _ =>
              }
            }
          }
        }
      }
      if (costGateEnabled) {
        disallowedKeys ++= pureSinkOrImmediateSortKeysAndIds(baseRewritten)._2
        maxAllowedConsumerPartitions(plan, conf).foreach { maxParts =>
          (baseRewritten +: baseRewritten.subqueriesAll).foreach { scope =>
            scope.foreach {
              case s: ShuffleExchangeExec
                  if s.pipelined && s.outputPartitioning.numPartitions.toLong > maxParts =>
                disallowedKeys += s.pipelinedReuseKey
              case _ =>
            }
          }
        }
      }
      val (_, sharedKeys, _) = sharedExchangeKeysAndForms(
        baseRewritten, countCanonicalDuplicates = conf.exchangeReuseEnabled)
      if (!multicastReuseEnabled) {
        disallowedKeys ++= sharedKeys
      } else if (sharedKeys.nonEmpty) {
        (baseRewritten +: baseRewritten.subqueriesAll).foreach { scope =>
          scope.foreach {
            case s: ShuffleExchangeExec
                if sharedKeys.contains(s.pipelinedReuseKey) &&
                  (!s.pipelined || disallowedKeys.contains(s.pipelinedReuseKey)) =>
              disallowedKeys += s.pipelinedReuseKey
            case ReusedExchangeExec(_, s: ShuffleExchangeExec)
                if !s.pipelined || disallowedKeys.contains(s.pipelinedReuseKey) =>
              disallowedKeys += s.pipelinedReuseKey
            case _ =>
          }
        }
      }
      if (disallowedKeys.nonEmpty &&
          !SparkEnv.get.pipelinedShuffleManager.supportsUnmaterializedRegularBoundary) {
        def markBelowRegular(node: SparkPlan, underRegular: Boolean): Unit = node match {
          case s: ShuffleExchangeExec =>
            val isReg = !s.pipelined || disallowedKeys.contains(s.pipelinedReuseKey)
            if (underRegular && s.pipelined) {
              disallowedKeys += s.pipelinedReuseKey
            }
            markBelowRegular(s.child, underRegular || isReg)
          case ReusedExchangeExec(_, s: ShuffleExchangeExec) =>
            if (underRegular && s.pipelined) {
              disallowedKeys += s.pipelinedReuseKey
            }
          case other =>
            other.children.foreach(markBelowRegular(_, underRegular))
        }
        (baseRewritten +: baseRewritten.subqueriesAll).foreach(markBelowRegular(_, false))
      }
      val rewritten = if (disallowedKeys.isEmpty) {
        baseRewritten
      } else {
        val demotedByKey = mutable.HashMap.empty[Int, ShuffleExchangeExec]
        val directDemoted = baseRewritten.transformUpWithSubqueries {
          case s: ShuffleExchangeExec
              if s.pipelined && disallowedKeys.contains(s.pipelinedReuseKey) =>
            demotedByKey.getOrElseUpdate(s.pipelinedReuseKey, {
              val reg = s.copy(pipelined = false)
              reg.copyTagsFrom(s)
              if (policyCutKeys.contains(s.pipelinedReuseKey)) {
                reg.setTagValue(PipelinedExchangePlacementPolicy.barrier, ())
              }
              reg
            })
          case s: ShuffleExchangeExec
              if !s.pipelined && disallowedKeys.contains(s.pipelinedReuseKey) =>
            demotedByKey.getOrElseUpdate(s.pipelinedReuseKey, s)
        }
        directDemoted.transformUpWithSubqueries {
          case r @ ReusedExchangeExec(_, s: ShuffleExchangeExec)
              if demotedByKey.contains(s.pipelinedReuseKey) =>
            val copied = r.copy(child = demotedByKey(s.pipelinedReuseKey))
            copied.copyTagsFrom(r)
            copied
        }
      }
      // Unwrap any eagerly reused exchange that remained regular so AQE prepares it with
      // columnar transitions and shares it through its own query-stage cache. Memoize
      // unwrapped subquery plans by identity so ReusedSubqueryExec wrappers keep sharing
      // the exact same target BaseSubqueryExec instance.
      val defaultParts = conf.numShufflePartitions
      val decisionByCanonical = mutable.HashMap.empty[SparkPlan, (Boolean, Int)]
      rewritten.foreachWithSubqueries {
        case s: ShuffleExchangeExec =>
          val entry = (s.pipelined, s.outputPartitioning.numPartitions)
          decisionByCanonical.put(s.canonicalized, entry)
          s.outputPartitioning match {
            case hp: HashPartitioning if hp.numPartitions != defaultParts =>
              val preResize = s.copy(outputPartitioning = hp.copy(numPartitions = defaultParts))
              decisionByCanonical.put(preResize.canonicalized, entry)
            case _ =>
          }
        case _ =>
      }
      val subqueryMemo =
        new java.util.IdentityHashMap[BaseSubqueryExec, BaseSubqueryExec]()
      def unwrapSubquery(sub: BaseSubqueryExec): BaseSubqueryExec = {
        val cached = subqueryMemo.get(sub)
        if (cached != null) {
          cached
        } else {
          val res = sub match {
            case rs: ReusedSubqueryExec =>
              val target = unwrapSubquery(rs.child)
              if (target eq rs.child) rs else ReusedSubqueryExec(target)
            case other =>
              unwrapRegularReused(other).asInstanceOf[BaseSubqueryExec]
          }
          subqueryMemo.put(sub, res)
          res
        }
      }
      def applyDecision(s: ShuffleExchangeExec, wantPipe: Boolean, wantParts: Int): SparkPlan = {
        val resized = s.outputPartitioning match {
          case hp: HashPartitioning if hp.numPartitions != wantParts =>
            val upd = s.copy(outputPartitioning = hp.copy(numPartitions = wantParts))
            upd.copyTagsFrom(s)
            upd
          case _ => s
        }
        if (resized.pipelined == wantPipe) {
          resized
        } else if (wantPipe) {
          resized.withPipelinedShuffle
        } else {
          val upd = resized.copy(pipelined = false)
          upd.copyTagsFrom(resized)
          upd
        }
      }
      def syncUnwrapped(p: SparkPlan): SparkPlan = p.transformUp {
        case s: ShuffleExchangeExec =>
          decisionByCanonical.get(s.canonicalized) match {
            case Some((wantPipe, wantParts)) =>
              applyDecision(s, wantPipe, wantParts)
            case None => s
          }
      }
      def unwrapRegularReused(p: SparkPlan): SparkPlan = {
        p.transformUp {
          case r @ ReusedExchangeExec(_, e: ShuffleExchangeExec)
              if !e.pipelined && !preExistingReusedKeys.contains(e.pipelinedReuseKey) =>
            r.getTagValue(ReuseExchangeAndSubquery.ORIGINAL_EXCHANGE)
              .map { orig =>
                val synced = syncUnwrapped(unwrapRegularReused(orig))
                synced match {
                  case s: ShuffleExchangeExec =>
                    applyDecision(s, e.pipelined, e.outputPartitioning.numPartitions)
                  case other => other
                }
              }
              .getOrElse(r)
          case other =>
            other.transformExpressionsUp {
              case sub: ExecSubqueryExpression =>
                sub.withNewPlan(unwrapSubquery(sub.plan))
            }
        }
      }
      unwrapRegularReused(rewritten)
    } else if (!conf.localPipelinedShuffleEnabled &&
        !SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED) &&
        !SparkEnv.get.pipelinedShuffleManager.supportsUnmaterializedRegularBoundary) {
      plan
    } else {
      flipEligibleExchanges(plan)
    }
  }

  /**
   * The plan-shape core of the rule, factored out of [[apply]]'s environment guards (opt-in flag,
   * manager deployment requirements) so it can be unit-tested on a hand-built plan directly.
   * Collects eligible exchanges and returns the plan with each flipped to `pipelined = true`.
   */
  private[adaptive] def flipEligibleExchanges(plan: SparkPlan): SparkPlan = {
    val costGateEnabled = conf.getConf(SQLConf.PIPELINED_SHUFFLE_SELECTIVE_COST_GATE_ENABLED)
    val multicastReuseEnabled = conf.getConf(SQLConf.PIPELINED_SHUFFLE_MULTICAST_REUSE_ENABLED)
    val (sinkSortIds, _) = if (costGateEnabled) {
      pureSinkOrImmediateSortKeysAndIds(plan)
    } else {
      (Set.empty[Int], Set.empty[Int])
    }
    val maxPartsOpt = if (costGateEnabled) {
      maxAllowedConsumerPartitions(plan, conf)
    } else {
      None
    }
    val (sharedIds, _, sharedCanons) = if (!multicastReuseEnabled && conf.exchangeReuseEnabled) {
      val dups = AQEUtils.duplicatedShuffleForms(plan)
      val dupIds = mutable.HashSet.empty[Int]
      plan.foreachWithSubqueries {
        case s: ShuffleExchangeExec if dups.contains(regularCanonical(s)) => dupIds += s.id
        case _ =>
      }
      (dupIds.toSet, Set.empty[Int], dups)
    } else {
      (Set.empty[Int], Set.empty[Int], Set.empty[SparkPlan])
    }
    val shared = sharedCanons
    val blockedIds = mutable.HashSet.empty[Int] ++= sinkSortIds ++= sharedIds
    maxPartsOpt.foreach { maxParts =>
      plan.foreachWithSubqueries {
        case Shuffle(s) if s.outputPartitioning.numPartitions.toLong > maxParts =>
          blockedIds += s.id
        case _ =>
      }
    }
    // Collect the exchanges to flip BY IDENTITY (SparkPlan.id, unique per instance), not by the
    // node itself: TreeNode overrides hashCode but not equals, so a HashSet[ShuffleExchangeExec]
    // matches structurally, and the transformDown below would then flip EVERY exchange
    // structurally equal to a collected one -- including a twin the collector deliberately left
    // regular on a blocked path. That twin, if it sits below a regular boundary, makes
    // classifyJobShuffleShape reject the whole job. Keying on the instance id flips exactly the
    // nodes the collector chose, regardless of spark.sql.exchange.reuse (duplicatedShuffleForms,
    // the only other guard, is empty when reuse is off). transformDown matches each ORIGINAL node
    // before rebuilding it, so its id is the same instance id the collector recorded.
    val toFlip = mutable.HashSet.empty[Int]
    collectCandidates(plan, blocked = false, shared, blockedIds.toSet, toFlip)
    if (toFlip.isEmpty) return plan

    // A regular prefix can lose its files between actions. The scheduler cannot recover that
    // prefix inside a running pipelined group. Keep the entire plan regular if any
    // exchange stays regular, including sibling branches and materialized query stages.
    def hasRegularPrefix(p: SparkPlan): Boolean = p match {
      case Shuffle(s) =>
        (!isPipelined(s) && !toFlip.contains(s.id)) || hasRegularPrefix(s.child)
      case _: CTEReuseQueryStageExec | _: CTEReuseExchange => true
      case q: ShuffleQueryStageExec if q.isMaterialized &&
          q.shuffle.containsTag(PipelinedExchangePlacementPolicy.barrier) => false
      case q: QueryStageExec => hasRegularPrefix(q.plan)
      case r: ReusedExchangeExec => hasRegularPrefix(r.child)
      case other => other.children.exists(hasRegularPrefix)
    }
    if (hasRegularPrefix(plan)) return plan

    PipelinedExchangePlacementPolicy.applyLocal(
      plan, toFlip.toSet, isAdaptive = true, allowMulticastReuse = multicastReuseEnabled)
  }

  private def isCandidate(
      s: ShuffleExchangeLike,
      shared: Set[SparkPlan],
      blockedIds: Set[Int]): Boolean = {
    val isSubplanOrOrdered = s match {
      case se: ShuffleExchangeExec =>
        se.isCreatedForSubplanReuse || se.shuffleOrigin == ORDERED_LIMIT
      case _ => false
    }
    !isPipelined(s) && !isSubplanOrOrdered && !blockedIds.contains(s.id) &&
      (shared.isEmpty || !shared.contains(s.canonicalized))
  }

  /**
   * Top-down walk collecting exchanges to flip. `blocked` is true once the path from the
   * root has crossed a stats-sensitive node.
   */
  private def collectCandidates(
      plan: SparkPlan,
      blocked: Boolean,
      shared: Set[SparkPlan],
      blockedIds: Set[Int],
      out: mutable.HashSet[Int]): Unit = plan match {
    case Shuffle(s) =>
      val flipped = !blocked && isCandidate(s, shared, blockedIds)
      if (flipped) {
        out += s.id
      }
      // A flipped SinglePartition exchange keeps the walk going: AQE makes no decision at
      // it (it cannot be coalesced or skew-split), so free candidates BELOW it flip too,
      // forming a pipelined chain: all exchanges in such a chain must flip together (a
      // SinglePartition exchange cannot be coalesced or skew-split, so AQE makes no decision
      // at it and free candidates below it flip too). Below any OTHER exchange (flipped or
      // not) the walk stops: what is underneath either materializes as the prefix or feeds
      // a regular exchange whose stats AQE uses, and keeps full AQE treatment either way.
      if (flipped && s.outputPartitioning == SinglePartition) {
        collectCandidates(s.child, blocked = false, shared, blockedIds, out)
      }

    case _: QueryStageExec => // already materialized; a leaf here

    case j: ShuffledJoin if !blocked =>
      // Flip the join's immediate shuffle inputs only as a symmetric pair.
      val leftCandidate = immediateShuffleInput(j.left, shared, blockedIds)
      val rightCandidate = immediateShuffleInput(j.right, shared, blockedIds)
      (leftCandidate, rightCandidate) match {
        case (Some(l), Some(r)) =>
          out += l.id
          out += r.id
        // A deferred partner of an accepted barrier may be replanned as a fresh exchange.
        // Include it in placement so localSuffix can restore the cut, never flip it alone.
        case (Some(l), None) if materializedBarrier(j.right) => out += l.id
        case (None, Some(r)) if materializedBarrier(j.left) => out += r.id
        case _ => // asymmetric (a broadcast side, a materialized stage, no clean input): skip
      }
      // Anything deeper is below a join input; blocked either way.

    case p if isStatsSensitive(p) =>
      p.children.foreach(collectCandidates(_, blocked = true, shared, blockedIds, out))

    case p =>
      p.children.foreach(collectCandidates(_, blocked, shared, blockedIds, out))
  }

  /**
   * The single eligible [[ShuffleExchangeLike]] at the top of one join input, looking
   * through unary non-stats-sensitive forwarders. None if the input is anything else.
   */
  private def immediateShuffleInput(
      plan: SparkPlan,
      shared: Set[SparkPlan],
      blockedIds: Set[Int]): Option[ShuffleExchangeLike] = plan match {
    case Shuffle(s) => Some(s).filter(isCandidate(_, shared, blockedIds))
    case _: QueryStageExec => None
    case p if isStatsSensitive(p) => None
    case p if p.children.size == 1 => immediateShuffleInput(p.children.head, shared, blockedIds)
    case _ => None
  }

  private def materializedBarrier(plan: SparkPlan): Boolean = plan match {
    case q: ShuffleQueryStageExec =>
      q.isMaterialized && q.shuffle.containsTag(PipelinedExchangePlacementPolicy.barrier)
    case p if !isStatsSensitive(p) && p.children.size == 1 => materializedBarrier(p.children.head)
    case _ => false
  }

  /** Block candidates below stats consumers and operators unsupported by the channel. */
  private def isStatsSensitive(plan: SparkPlan): Boolean = plan match {
    case _: BinaryExecNode => true
    case Shuffle(_) => true
    case p if PipelinedShuffleEligibility.isUnsupportedConsumer(p) => true
    case _ => false
  }

}
