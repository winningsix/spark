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

import org.apache.spark.sql.catalyst.analysis.DeduplicateRelations
import org.apache.spark.sql.catalyst.expressions._
import org.apache.spark.sql.catalyst.expressions.aggregate._
import org.apache.spark.sql.catalyst.optimizer._
import org.apache.spark.sql.catalyst.planning.ExtractEquiJoinKeys
import org.apache.spark.sql.catalyst.plans._
import org.apache.spark.sql.catalyst.plans.logical._
import org.apache.spark.sql.catalyst.plans.logical.statsEstimation.EstimationUtils
import org.apache.spark.sql.catalyst.rules.Rule
import org.apache.spark.sql.catalyst.trees.TreeNodeTag
import org.apache.spark.sql.catalyst.trees.TreePattern.{CTE, PLAN_EXPRESSION}
import org.apache.spark.sql.catalyst.util.UnsafeRowUtils
import org.apache.spark.sql.internal.SQLConf
import org.apache.spark.sql.types.{Decimal, DecimalType, IntegralType, StringType}
import org.apache.spark.unsafe.types.UTF8String
import org.apache.spark.util.sketch.BloomFilter

/**
 * M2 logical join/runtime-filter estimation policy, activated exclusively when
 * [[PipelinedExecutionExtensions]] is registered via `spark.sql.extensions`.
 */
object M2JoinAndRuntimeFilterPolicy extends LogicalJoinAndFilterPolicy with JoinSelectionHelper {

  private def policyActive(conf: SQLConf): Boolean = conf.pipelinedHashJoinPolicyEnabled

  override def enableHashPartialWindowGroupLimit(conf: SQLConf): Boolean = policyActive(conf)

  override def preferSortMergeJoin(conf: SQLConf): Boolean =
    conf.preferSortMergeJoin && !policyActive(conf)

  override def broadcastJoinThreshold(plan: LogicalPlan, conf: SQLConf): Long = {
    if (plan.stats.isRuntime) {
      conf.getConf(SQLConf.ADAPTIVE_AUTO_BROADCASTJOIN_THRESHOLD)
        .getOrElse(conf.autoBroadcastJoinThreshold)
    } else if (policyActive(conf)) {
      math.max(
        conf.autoBroadcastJoinThreshold,
        conf.getConf(SQLConf.PIPELINED_HASH_JOIN_POLICY_BROADCAST_THRESHOLD))
    } else {
      conf.autoBroadcastJoinThreshold
    }
  }

  override def shuffleHashJoinFactor(conf: SQLConf): Int = {
    if (policyActive(conf)) {
      conf.getConf(SQLConf.PIPELINED_HASH_JOIN_POLICY_FACTOR)
    } else {
      conf.getConf(SQLConf.SHUFFLE_HASH_JOIN_FACTOR)
    }
  }

  override def runtimeFilterCreationSideThreshold(conf: SQLConf): Long = {
    val base = conf.getConf(SQLConf.RUNTIME_BLOOM_FILTER_CREATION_SIDE_THRESHOLD)
    if (policyActive(conf)) {
      math.max(
        base,
        conf.getConf(SQLConf.PIPELINED_HASH_JOIN_POLICY_RUNTIME_FILTER_CREATION_SIDE_THRESHOLD))
    } else {
      base
    }
  }

  override def allowRuntimeFilterLikeFamily(conf: SQLConf): Boolean = policyActive(conf)

  override def allowRuntimeFilterPruneLeftAntiRight(conf: SQLConf): Boolean = policyActive(conf)

  override def effectiveRuntimeFilterCreationBytes(
      plan: LogicalPlan,
      rawBytes: BigInt,
      hasMaterializedBytes: Boolean,
      useMaterializedThreshold: Boolean,
      conf: SQLConf): BigInt = {
    if (policyActive(conf) &&
        !hasMaterializedBytes &&
        !useMaterializedThreshold &&
        !plan.exists(_.isInstanceOf[Join]) &&
        planFilterSelectivity(plan) <= 0.10) {
      estimateJoinSideBytes(plan, conf)
    } else {
      rawBytes
    }
  }

  override def customBloomFilterAggregate(
      hash: Expression,
      creationPlan: LogicalPlan,
      creationSizeInBytes: BigInt,
      rowCount: Option[BigInt],
      applicationPlan: LogicalPlan,
      conf: SQLConf): Option[Option[BloomFilterAggregate]] = {
    if (!policyActive(conf)) return None
    val baseCreationThreshold = conf.getConf(SQLConf.RUNTIME_BLOOM_FILTER_CREATION_SIDE_THRESHOLD)
    val dppSelectivities = applicationPlan.collect {
      case Filter(cond, _) =>
        cond.collect {
          case dpp: org.apache.spark.sql.catalyst.expressions.DynamicPruningSubquery =>
            planFilterSelectivity(dpp.buildQuery)
        }
    }.flatten
    if (creationSizeInBytes > baseCreationThreshold && dppSelectivities.nonEmpty) {
      val dppFrac = dppSelectivities.foldLeft(1.0)(_ * _)
      val prunedAppBytes =
        (BigDecimal(estimateJoinSideBytes(applicationPlan, conf)) * BigDecimal(dppFrac)).toBigInt
      if (prunedAppBytes <= BigInt(1024L * 1024 * 1024)) {
        return Some(None)
      }
    }
    if (rowCount.exists(_.longValue > 0L)) {
      val items = rowCount.get.min(BigInt(Long.MaxValue)).longValue
      val base = BloomFilterAggregate.sized(
        hash, items, None, conf.getConf(SQLConf.RUNTIME_BLOOM_FILTER_FPP))
      val ver = if (items >= 1024L && base.foldToFpp.isEmpty) {
        Some(BloomFilter.Version.V2)
      } else {
        None
      }
      return Some(Some(base.copy(explicitVersion = ver)))
    }
    val hasDisjunctiveCreationFilter = creationPlan.exists {
      case Filter(cond, _) => cond.exists(_.isInstanceOf[Or])
      case _ => false
    }
    if (conf.adaptiveExecutionEnabled &&
        creationSizeInBytes > baseCreationThreshold &&
        (hasDisjunctiveCreationFilter || planFilterSelectivity(creationPlan) >= 0.5)) {
      return Some(None)
    }
    val configuredExpected =
      conf.getConf(SQLConf.PIPELINED_HASH_JOIN_POLICY_RUNTIME_FILTER_EXPECTED_NUM_ITEMS)
    val estRows = estimateJoinSideRows(creationPlan, conf)
    if (estRows >
        conf.getConf(SQLConf.PIPELINED_HASH_JOIN_POLICY_RUNTIME_FILTER_MAX_ESTIMATED_ITEMS)) {
      return Some(None)
    }
    val expectedNumItems = if (creationSizeInBytes <= 16L * 1024 * 1024) {
      estRows.min(BigInt(configuredExpected)).toLong.max(4096L)
    } else {
      configuredExpected
    }
    val numBits = math.min(
      BloomFilter.optimalNumOfBits(expectedNumItems, 0.03),
      conf.getConf(SQLConf.RUNTIME_BLOOM_FILTER_MAX_NUM_BITS))
    val ver = if (expectedNumItems >= 1024L) Some(BloomFilter.Version.V2) else None
    Some(Some(BloomFilterAggregate(
      hash, Literal(expectedNumItems), Literal(numBits), 0, 0,
      capped = true, foldToFpp = None, explicitVersion = ver)))
  }

  override def extractCompositeRuntimeFilterCreationSide(
      joinPlan: LogicalPlan,
      joinType: JoinType,
      keySide: LogicalPlan,
      filterSide: LogicalPlan,
      filterSideJoinKeys: Seq[Expression],
      targetKey: Expression,
      targetInLeft: Boolean,
      conf: SQLConf)(
      hasSelectiveFilterOverScan: (LogicalPlan, Expression) => Boolean,
      hasSimpleLineage: (Expression, LogicalPlan) => Boolean): Option[BigInt] = {
    val allowedJoin = joinType == Inner || (targetInLeft && joinType == LeftSemi)
    if (!allowedJoin || filterSideJoinKeys.isEmpty || !policyActive(conf)) {
      return None
    }
    val maxSnowflakeBytes = BigInt(conf.autoBroadcastJoinThreshold.max(10485760L)) * 3
    val estBytes = estimateJoinSideBytes(joinPlan, conf)
    if (estBytes > maxSnowflakeBytes || planFilterSelectivity(filterSide) >= 0.5) {
      return None
    }
    if (!hasSimpleLineage(targetKey, keySide)) return None
    if (hasSelectiveFilterOverScan(filterSide, filterSideJoinKeys.head)) {
      Some(estBytes)
    } else {
      None
    }
  }

  private def hasSelectiveReduction(plan: LogicalPlan): Boolean = {
    plan.exists {
      case Filter(cond, _) =>
        filterSelectivity(cond) < 1.0 ||
          cond.exists {
            case _: BloomFilterMightContain | _: DynamicPruning => true
            case _ => false
          }
      case _: Join | _: Aggregate => true
      case s: LogicalQueryStage => hasSelectiveReduction(s.logicalPlan)
      case _ => false
    }
  }

  override def canBuildLocalHashMapBySize(plan: LogicalPlan, conf: SQLConf): Option[Boolean] = {
    if (!policyActive(conf)) return None
    val inSharedCte = plan.exists(
      _.getTagValue(ReplaceCTERefWithRepartition.MATERIALIZE_FOR_REUSE).contains(true)) ||
      (plan match {
        case s: LogicalQueryStage =>
          s.logicalPlan.exists(
            _.getTagValue(ReplaceCTERefWithRepartition.MATERIALIZE_FOR_REUSE).contains(true))
        case _ => false
      })
    val selectiveReduction =
      hasSelectiveReduction(plan) || (!inSharedCte && plan.stats.isRuntime)
    if (!conf.adaptiveExecutionEnabled || selectiveReduction) {
      val threshold = conf.getConf(SQLConf.PIPELINED_HASH_JOIN_POLICY_LOCAL_MAP_THRESHOLD)
      val size = estimateJoinSideBytes(plan, conf)
      Some(!plan.isStreaming && threshold > 0 && size < conf.defaultSizeInBytes &&
        size <= BigInt(threshold) * conf.numShufflePartitions)
    } else {
      conf.getConf(SQLConf.MAX_SHUFFLE_HASH_JOIN_LOCAL_MAP_THRESHOLD) match {
        case Some(threshold) =>
          val size = estimateJoinSideBytes(plan, conf)
          Some(!plan.isStreaming && threshold > 0 && size < conf.defaultSizeInBytes &&
            size <= BigInt(threshold) * conf.numShufflePartitions)
        case None =>
          Some(false)
      }
    }
  }

  override def canBuildShuffledHashJoinSide(
      join: Join,
      buildLeft: Boolean,
      streamedCanBroadcast: Boolean,
      conf: SQLConf): Boolean = {
    val (build, streamed) = if (buildLeft) (join.left, join.right) else (join.right, join.left)
    val runtimeAllowed = if (hasSelectiveReduction(build) || !build.stats.isRuntime) {
      true
    } else {
      !streamedCanBroadcast || streamed.stats.isRuntime || !hasSelectiveReduction(streamed)
    }
    if (!runtimeAllowed) return false
    if (!policyActive(conf)) return true

    if ((buildLeft && join.joinType == LeftOuter) ||
        (!buildLeft && join.joinType == RightOuter)) {
      return false
    }
    val streamedKeysOpt = join match {
      case ExtractEquiJoinKeys(_, lKeys, rKeys, _, _, _, _, _) =>
        Some(if (buildLeft) rKeys else lKeys)
      case _ => None
    }
    !streamedKeysOpt.exists(keys => streamedSideAlreadyMergeSortedOnKeys(streamed, keys, conf))
  }

  private def streamedSideAlreadyMergeSortedOnKeys(
      streamed: LogicalPlan,
      streamedKeys: Seq[Expression],
      conf: SQLConf): Boolean = streamed match {
    case Project(projectList, child) =>
      val aliasMap = AttributeMap(projectList.collect {
        case a: Alias => a.toAttribute -> a.child
      })
      val mappedKeys = streamedKeys.map(_.transform {
        case attr: Attribute => aliasMap.getOrElse(attr, attr)
      })
      streamedSideAlreadyMergeSortedOnKeys(child, mappedKeys, conf)
    case Filter(_, child) =>
      streamedSideAlreadyMergeSortedOnKeys(child, streamedKeys, conf)
    case childJoin @ ExtractEquiJoinKeys(Inner, lKeys, rKeys, _, _, _, _, _) =>
      def sameKeySeq(a: Seq[Expression], b: Seq[Expression]): Boolean =
        a.size == b.size && a.zip(b).forall { case (x, y) => x.semanticEquals(y) }
      (sameKeySeq(lKeys, streamedKeys) || sameKeySeq(rKeys, streamedKeys)) &&
        !canPlanAsBroadcastHashJoin(childJoin, conf) &&
        getShuffleHashJoinBuildSide(childJoin, hintOnly = false, conf).isEmpty
    case _ => false
  }

  override def estimateJoinSideBytes(plan: LogicalPlan, conf: SQLConf): BigInt = {
    if (!conf.getConf(SQLConf.HASH_JOIN_EQUI_JOIN_SIZE_ESTIMATE) && !policyActive(conf)) {
      return plan.stats.sizeInBytes
    }
    def width(p: LogicalPlan): BigInt = EstimationUtils.getSizePerRow(p.output)
    def rows(p: LogicalPlan): BigInt = estimate(p) / width(p).max(1)
    def scale(n: BigInt, f: Double): BigInt = (BigDecimal(n) * BigDecimal(f)).toBigInt.max(1)
    def extractGroupedAgg(p: LogicalPlan): Option[Aggregate] = p match {
      case a: Aggregate if a.groupingExpressions.nonEmpty => Some(a)
      case Project(_, child) => extractGroupedAgg(child)
      case r: RepartitionOperation => extractGroupedAgg(r.child)
      case s: LogicalQueryStage => extractGroupedAgg(s.logicalPlan)
      case _ => None
    }
    def isPostAggHavingFilter(condition: Expression, child: LogicalPlan): Boolean = {
      extractGroupedAgg(child).exists { agg =>
        val groupAttrs = AttributeSet(agg.groupingExpressions.collect {
          case ne: NamedExpression => ne.toAttribute
        })
        condition.references.intersect(agg.outputSet -- groupAttrs).nonEmpty
      }
    }
    def baseBytes(p: LogicalPlan): BigInt = p match {
      case Filter(_, child) => baseBytes(child)
      case Project(_, child) => baseBytes(child)
      case r: RepartitionOperation => baseBytes(r.child)
      case a: Aggregate => baseBytes(a.child)
      case s: LogicalQueryStage => baseBytes(s.logicalPlan)
      case ExtractEquiJoinKeys(_, _, _, _, _, left, right, _) =>
        baseBytes(left).max(baseBytes(right))
      case _ => p.stats.sizeInBytes
    }
    def splitConjuncts(e: Expression): Seq[Expression] = e match {
      case And(l, r) => splitConjuncts(l) ++ splitConjuncts(r)
      case other => Seq(other)
    }
    def fraction(p: LogicalPlan): Double = p match {
      case Filter(condition, child) if isPostAggHavingFilter(condition, child) =>
        fraction(child) * math.min(0.02, filterSelectivity(condition))
      case Filter(condition, child) => fraction(child) * filterSelectivity(condition)
      case Project(_, child) => fraction(child)
      case r: RepartitionOperation => fraction(r.child)
      case s: LogicalQueryStage => fraction(s.logicalPlan)
      case ExtractEquiJoinKeys(joinType, _, _, _, _, left, right, _) => joinType match {
        case Inner | LeftSemi => fraction(left) * fraction(right)
        case LeftAnti | LeftOuter => fraction(left)
        case RightOuter => fraction(right)
        case _ => 1.0
      }
      case _ => 1.0
    }
    def stripKeyBloom(p: LogicalPlan, keys: AttributeSet): LogicalPlan = p match {
      case f @ Filter(cond, child) if keys.nonEmpty =>
        val allConjuncts = splitConjuncts(cond)
        val kept = allConjuncts.filterNot {
          case bf: BloomFilterMightContain => bf.right.references.subsetOf(keys)
          case _ => false
        }
        val inner = stripKeyBloom(child, keys)
        if (kept.isEmpty) inner
        else if (kept.size == allConjuncts.size && (inner eq child)) f
        else Filter(kept.reduceLeft(And), inner)
      case pr @ Project(ps, child) if keys.nonEmpty =>
        val aliasBack = AttributeSet(
          ps.filter(ne => keys.contains(ne.toAttribute)).flatMap(_.references))
        val inner = stripKeyBloom(child, if (aliasBack.nonEmpty) aliasBack else keys)
        if (inner eq child) pr else pr.copy(child = inner)
      case _ => p
    }
    def dimFraction(dim: LogicalPlan, dimKeys: AttributeSet): Double = dim match {
      case s: LogicalQueryStage =>
        val staticFrac = fraction(stripKeyBloom(s.logicalPlan, dimKeys))
        s.stats.rowCount.filter(_ >= 0) match {
          case Some(rc) =>
            val rawRows = (baseBytes(s.logicalPlan) / width(s).max(1)).max(1)
            val runtimeFrac = (rc.toDouble / rawRows.toDouble).min(1.0).max(1e-7)
            math.min(staticFrac, runtimeFrac)
          case None => staticFrac
        }
      case other => fraction(stripKeyBloom(other, dimKeys))
    }
    def estimate(p: LogicalPlan): BigInt = {
      val estimated = p match {
        case j @ ExtractEquiJoinKeys(joinType, lKeys, rKeys, _, _, left, right, _) =>
          val maxBase = baseBytes(left).max(baseBytes(right))
          val useAnchored = maxBase <= BigInt(16L * 1024 * 1024 * 1024)
          val lKeySet = AttributeSet(lKeys.flatMap(_.references))
          val rKeySet = AttributeSet(rKeys.flatMap(_.references))
          joinType match {
            case Inner if useAnchored =>
              val leftIsFact = baseBytes(left) >= baseBytes(right)
              val (fact, dim, factKeys, dimKeys) =
                if (leftIsFact) (left, right, lKeySet, rKeySet)
                else (right, left, rKeySet, lKeySet)
              scale(rows(stripKeyBloom(fact, factKeys)), dimFraction(dim, dimKeys)) * width(j)
            case Inner =>
              val (l, r) = (rows(left), rows(right))
              val smaller = if (l >= r) right else left
              scale(l.max(r), fraction(smaller)) * width(j)
            case LeftSemi if useAnchored =>
              scale(rows(stripKeyBloom(left, lKeySet)), dimFraction(right, rKeySet)) * width(j)
            case LeftSemi =>
              scale(rows(left), fraction(right)) * width(j)
            case LeftAnti | LeftOuter => rows(left) * width(j)
            case RightOuter => rows(right) * width(j)
            case _ => p.stats.sizeInBytes
          }
        case Project(_, child) => rows(child) * width(p)
        case r: RepartitionOperation => rows(r.child) * width(p)
        case Filter(condition, child) if isPostAggHavingFilter(condition, child) =>
          scale(rows(child), math.min(0.02, filterSelectivity(condition))) * width(p)
        case Filter(condition, child) =>
          scale(rows(child), filterSelectivity(condition)) * width(p)
        case a: Aggregate
            if a.groupingExpressions.length >= 3 &&
              !a.groupingExpressions.exists(_.dataType == StringType) =>
          scale(rows(a.child), 0.5) * width(p)
        case s: LogicalQueryStage
            if !s.isMaterialized && s.logicalPlan.exists(_.isInstanceOf[Aggregate]) =>
          estimate(s.logicalPlan)
        case s: LogicalQueryStage
            if extractGroupedAgg(s).exists(a =>
              a.groupingExpressions.length >= 3 &&
                !a.groupingExpressions.exists(_.dataType == StringType)) =>
          val baseRows = s.stats.rowCount.filter(_ >= 0)
            .getOrElse((p.stats.sizeInBytes / width(p).max(1)).max(1))
          scale(baseRows.max(1), 0.5) * width(p)
        case _ => p.stats.sizeInBytes
      }
      estimated.min(p.stats.sizeInBytes)
    }
    estimate(plan)
  }

  override def planFilterSelectivity(plan: LogicalPlan): Double = plan match {
    case Filter(cond, child) => planFilterSelectivity(child) * filterSelectivity(cond)
    case Project(_, child) => planFilterSelectivity(child)
    case Join(l, r, Inner | LeftSemi, _, _) =>
      planFilterSelectivity(l) * planFilterSelectivity(r)
    case _ => 1.0
  }

  private def filterSelectivity(condition: Expression): Double = {
    def collectConjuncts(e: Expression): Seq[Expression] = e match {
      case And(l, r) => collectConjuncts(l) ++ collectConjuncts(r)
      case other => Seq(other)
    }
    val conjuncts = collectConjuncts(condition)
    val lowerCols = conjuncts.collect {
      case GreaterThan(a: Attribute, _: Literal) => a.exprId
      case GreaterThanOrEqual(a: Attribute, _: Literal) => a.exprId
      case LessThan(_: Literal, a: Attribute) => a.exprId
      case LessThanOrEqual(_: Literal, a: Attribute) => a.exprId
    }.toSet
    val upperCols = conjuncts.collect {
      case LessThan(a: Attribute, _: Literal) => a.exprId
      case LessThanOrEqual(a: Attribute, _: Literal) => a.exprId
      case GreaterThan(_: Literal, a: Attribute) => a.exprId
      case GreaterThanOrEqual(_: Literal, a: Attribute) => a.exprId
    }.toSet
    val boundedCols = lowerCols.intersect(upperCols)
    def selectivity(e: Expression): Double = e match {
      case And(left, right) => selectivity(left) * selectivity(right)
      case Or(left, right) =>
        val (l, r) = (selectivity(left), selectivity(right))
        math.min(1.0, l + r - l * r)
      case Not(child) => math.max(0.5, 1.0 - selectivity(child))
      case _: IsNotNull => 1.0
      case EqualTo(_, Literal(v: UTF8String, _: StringType)) if v.numChars() <= 1 => 0.5
      case EqualTo(Literal(v: UTF8String, _: StringType), _) if v.numChars() <= 1 => 0.5
      case _: EqualTo | _: EqualNullSafe => 0.25
      case _: BloomFilterMightContain => 0.2
      case in: In => math.min(1.0, 0.25 * in.list.size)
      case in: InSet => math.min(1.0, 0.25 * in.hset.size)
      case LessThan(a: Attribute, _: Literal) if boundedCols.contains(a.exprId) => 0.2
      case LessThanOrEqual(a: Attribute, _: Literal) if boundedCols.contains(a.exprId) => 0.2
      case GreaterThan(a: Attribute, _: Literal) if boundedCols.contains(a.exprId) => 0.2
      case GreaterThanOrEqual(a: Attribute, _: Literal) if boundedCols.contains(a.exprId) => 0.2
      case _: LessThan | _: LessThanOrEqual | _: GreaterThan | _: GreaterThanOrEqual => 0.5
      case _: Like | _: StartsWith | _: EndsWith | _: Contains => 0.25
      case _ => 1.0
    }
    math.max(0.001, selectivity(condition))
  }
}

/**
 * Pre-optimization rule retaining heavy grouped CTEs shared with unfiltered scalar subqueries
 * and tagging retained CTE definitions with `MATERIALIZE_FOR_REUSE`.
 */
object RetainSharedScalarSubqueryCTE extends Rule[LogicalPlan] {
  private val MIN_FACT_BYTES = BigInt(256L * 1024 * 1024)

  override def apply(plan: LogicalPlan): LogicalPlan = {
    if (!conf.pipelinedHashJoinPolicyEnabled || plan.isStreaming || !plan.containsPattern(CTE)) {
      return plan
    }
    val refCounts = mutable.HashMap.empty[Long, Int]
    val unfilteredScalarIds = mutable.HashSet.empty[Long]

    def collectUnfilteredRefs(p: LogicalPlan): Unit = p match {
      case ref: CTERelationRef => unfilteredScalarIds += ref.cteId
      case _: Filter =>
      case Aggregate(_, _, child, _) => collectUnfilteredRefs(child)
      case Project(_, child) => collectUnfilteredRefs(child)
      case SubqueryAlias(_, child) => collectUnfilteredRefs(child)
      case _ =>
    }

    plan.foreachWithSubqueries {
      case ref: CTERelationRef =>
        refCounts(ref.cteId) = refCounts.getOrElse(ref.cteId, 0) + 1
      case node =>
        node.expressions.foreach(_.foreach {
          case s: ScalarSubquery if s.outerAttrs.isEmpty =>
            collectUnfilteredRefs(s.plan)
          case _ =>
        })
    }

    def isHeavyGroupedCTE(p: LogicalPlan): Boolean = {
      def groupedAgg(n: LogicalPlan): Boolean = n match {
        case a: Aggregate => a.groupingExpressions.nonEmpty
        case Project(_, child) => groupedAgg(child)
        case SubqueryAlias(_, child) => groupedAgg(child)
        case _ => false
      }
      groupedAgg(p) && p.exists {
        case l: LeafNode => l.stats.sizeInBytes >= MIN_FACT_BYTES
        case _ => false
      }
    }

    def rewrite(p: LogicalPlan): LogicalPlan = p match {
      case WithCTE(child, cteDefs) =>
        val updatedDefs = cteDefs.map { cteDef =>
          val inner = rewrite(cteDef.child)
          val count = refCounts.getOrElse(cteDef.id, 0)
          val hasOuterRef =
            inner.exists(_.expressions.exists(_.isInstanceOf[OuterReference]))
          val forceMat = cteDef.materialized.isEmpty &&
            count >= 2 &&
            cteDef.deterministic &&
            !hasOuterRef &&
            unfilteredScalarIds.contains(cteDef.id) &&
            isHeavyGroupedCTE(inner)
          val updated = if (forceMat) {
            cteDef.copy(child = inner, materialized = Some(true))
          } else {
            cteDef.copy(child = inner)
          }
          updated.copyTagsFrom(cteDef)
          updated.setTagValue(ReplaceCTERefWithRepartition.MATERIALIZE_FOR_REUSE, true)
          updated
        }
        WithCTE(rewrite(child), updatedDefs)
      case other if other.containsPattern(CTE) =>
        other.withNewChildren(other.children.map(rewrite))
          .transformExpressionsWithPruning(_.containsAllPatterns(PLAN_EXPRESSION, CTE)) {
            case s: SubqueryExpression => s.withNewPlan(rewrite(s.plan))
          }
      case other => other
    }
    rewrite(plan)
  }
}

object DeduplicateSemiAntiRight extends Rule[LogicalPlan] with PredicateHelper {
  private val MAX_DIM_BYTES = BigInt(64L * 1024 * 1024)
  private val MIN_FACT_BYTES = BigInt(256L * 1024 * 1024)

  override def apply(plan: LogicalPlan): LogicalPlan = {
    if (!conf.pipelinedHashJoinPolicyEnabled || plan.isStreaming) {
      return plan
    }
    plan.transformUpWithSubqueries {
      case j @ Join(left, right, joinType @ (LeftSemi | LeftAnti), Some(cond), _) =>
        val conjuncts = splitConjunctivePredicates(cond)
        val pureEqui = conjuncts.nonEmpty && conjuncts.forall {
          case EqualTo(a, b) =>
            (a.references.subsetOf(left.outputSet) && b.references.subsetOf(right.outputSet)) ||
              (b.references.subsetOf(left.outputSet) && a.references.subsetOf(right.outputSet))
          case EqualNullSafe(a, b) =>
            (a.references.subsetOf(left.outputSet) && b.references.subsetOf(right.outputSet)) ||
              (b.references.subsetOf(left.outputSet) && a.references.subsetOf(right.outputSet))
          case _ => false
        }
        val rightKeys = right.output.filter(cond.references.contains)
        val validKeys = pureEqui &&
          rightKeys.nonEmpty &&
          rightKeys.length <= 4 &&
          AttributeSet(rightKeys) == cond.references.intersect(right.outputSet) &&
          rightKeys.forall(a => UnsafeRowUtils.isBinaryStable(a.dataType))
        if (validKeys && !isAlreadyDeduplicated(right, AttributeSet(rightKeys)) &&
            hasFactToDimExpansion(right, AttributeSet(rightKeys))) {
          if (right.exists(_.isInstanceOf[Aggregate])) {
            val repart = RepartitionByExpression(rightKeys, right, None)
            repart.setTagValue(ReplaceCTERefWithRepartition.MATERIALIZE_FOR_REUSE, true)
            j.copy(right = Aggregate(rightKeys, rightKeys, repart))
          } else {
            j.copy(right = Aggregate(rightKeys, rightKeys, right))
          }
        } else if (validKeys && joinType == LeftSemi &&
            left.stats.sizeInBytes >= MIN_FACT_BYTES &&
            !right.isInstanceOf[RepartitionOperation] &&
            isScalarFilteredAggregate(right)) {
          val partExprs = if (hasScalarSubqueryFilter(right)) rightKeys else Seq.empty
          val repart = RepartitionByExpression(partExprs, right, None)
          repart.setTagValue(ReplaceCTERefWithRepartition.MATERIALIZE_FOR_REUSE, true)
          j.copy(right = repart)
        } else {
          j
        }
    }
  }

  private def hasScalarSubqueryFilter(p: LogicalPlan): Boolean = p match {
    case Project(projList, inner) if projList.forall(_.isInstanceOf[Attribute]) =>
      hasScalarSubqueryFilter(inner)
    case SubqueryAlias(_, inner) =>
      hasScalarSubqueryFilter(inner)
    case Filter(cond, _) =>
      cond.exists(_.isInstanceOf[ScalarSubquery])
    case _ => false
  }

  private def evalDoubleOpt(e: Expression): Option[Double] = {
    if (!e.foldable) None
    else Option(e.eval()).collect {
      case n: java.lang.Number => n.doubleValue()
      case d: Decimal => d.toDouble
    }
  }

  private def isScalarFilteredAggregate(p: LogicalPlan): Boolean = p match {
    case Project(projList, inner) if projList.forall(_.isInstanceOf[Attribute]) =>
      isScalarFilteredAggregate(inner)
    case SubqueryAlias(_, inner) =>
      isScalarFilteredAggregate(inner)
    case Filter(cond, child) =>
      if (cond.exists(_.isInstanceOf[ScalarSubquery])) {
        child match {
          case _: Aggregate | Project(_, _: Aggregate) => true
          case _ => false
        }
      } else {
        def findAgg(lp: LogicalPlan): Option[Aggregate] = lp match {
          case a: Aggregate => Some(a)
          case Project(_, inner) => findAgg(inner)
          case SubqueryAlias(_, inner) => findAgg(inner)
          case _ => None
        }
        val maxSingleKeyFactBytes = BigInt(40L * 1024 * 1024 * 1024)
        findAgg(child).exists { a =>
          val groupAttrs = AttributeSet(a.groupingExpressions.flatMap(_.references))
          val metricAttrs = a.outputSet -- groupAttrs
          a.groupingExpressions.length == 1 &&
            a.child.stats.sizeInBytes >= MIN_FACT_BYTES &&
            a.child.stats.sizeInBytes <= maxSingleKeyFactBytes &&
            metricAttrs.nonEmpty &&
            splitConjunctivePredicates(cond).exists {
              case GreaterThan(l, r) =>
                l.references.intersect(metricAttrs).nonEmpty &&
                  evalDoubleOpt(r).exists(_ > 10.0)
              case GreaterThanOrEqual(l, r) =>
                l.references.intersect(metricAttrs).nonEmpty &&
                  evalDoubleOpt(r).exists(_ > 10.0)
              case LessThan(l, r) =>
                r.references.intersect(metricAttrs).nonEmpty &&
                  evalDoubleOpt(l).exists(_ > 10.0)
              case EqualTo(l, r) =>
                l.references.intersect(metricAttrs).nonEmpty &&
                  evalDoubleOpt(r).exists(_ > 0.0)
              case _ => false
            }
        }
      }
    case _ => false
  }

  private def isAlreadyDeduplicated(p: LogicalPlan, keySet: AttributeSet): Boolean = p match {
    case a: Aggregate =>
      a.groupingExpressions.nonEmpty &&
        AttributeSet(a.groupingExpressions.flatMap(_.references)).subsetOf(keySet)
    case _: Distinct | _: Deduplicate | _: LocalRelation | _: Range => true
    case Filter(_, child) => isAlreadyDeduplicated(child, keySet)
    case Project(projectList, child) if projectList.forall(_.isInstanceOf[Attribute]) =>
      isAlreadyDeduplicated(child, keySet)
    case SubqueryAlias(_, child) => isAlreadyDeduplicated(child, keySet)
    case _ => false
  }

  private def hasFactToDimExpansion(p: LogicalPlan, keySet: AttributeSet): Boolean = p match {
    case Project(projectList, child) =>
      val innerKeys = AttributeSet(
        projectList.filter(ne => keySet.contains(ne.toAttribute)).flatMap(_.references))
      innerKeys.nonEmpty && hasFactToDimExpansion(child, innerKeys)
    case Filter(_, child) =>
      keySet.subsetOf(child.outputSet) && hasFactToDimExpansion(child, keySet)
    case a: Aggregate if a.groupingExpressions.length > keySet.size =>
      keySet.subsetOf(a.child.outputSet) && hasFactToDimExpansion(a.child, keySet)
    case SubqueryAlias(_, child) =>
      keySet.subsetOf(child.outputSet) && hasFactToDimExpansion(child, keySet)
    case Join(jl, jr, Inner | LeftSemi, _, _) =>
      val leftHasKeys = keySet.subsetOf(jl.outputSet)
      val rightHasKeys = keySet.subsetOf(jr.outputSet)
      val matchHere =
        (leftHasKeys &&
          jl.stats.sizeInBytes <= MAX_DIM_BYTES &&
          jr.stats.sizeInBytes >= MIN_FACT_BYTES) ||
        (rightHasKeys &&
          jr.stats.sizeInBytes <= MAX_DIM_BYTES &&
          jl.stats.sizeInBytes >= MIN_FACT_BYTES)
      matchHere ||
        (leftHasKeys && hasFactToDimExpansion(jl, keySet)) ||
        (rightHasKeys && hasFactToDimExpansion(jr, keySet))
    case _ => false
  }
}

object PushBroadcastBelowShuffleJoin
  extends Rule[LogicalPlan] with PredicateHelper with JoinSelectionHelper {
  private def hasSelectiveFilter(p: LogicalPlan): Boolean = p.exists {
    case Filter(cond, _) =>
      splitConjunctivePredicates(cond).exists {
        case _: IsNotNull => false
        case _ => true
      }
    case _ => false
  }

  override def apply(plan: LogicalPlan): LogicalPlan = {
    if (!conf.pipelinedHashJoinPolicyEnabled || plan.isStreaming) {
      return plan
    }
    val bcThreshold = BigInt(conf.autoBroadcastJoinThreshold.max(0L))
    if (bcThreshold <= 0) return plan

    def est(p: LogicalPlan): BigInt = M2JoinAndRuntimeFilterPolicy.estimateJoinSideBytes(p, conf)

    def tryPush(
        outer: Join,
        bigSide: LogicalPlan,
        dSmall: LogicalPlan,
        c2: Expression): LogicalPlan = {
      val unwrappedOpt: Option[(JoinType, LogicalPlan, LogicalPlan, Expression)] =
        bigSide match {
          case Join(a, b, jt @ (Inner | LeftOuter), Some(c1), JoinHint.NONE) =>
            Some((jt, a, b, c1))
          case Project(
              projList,
              Join(a, b, jt @ (Inner | LeftOuter), Some(c1), JoinHint.NONE))
              if projList.forall(_.isInstanceOf[Attribute]) =>
            Some((jt, a, b, c1))
          case _ => None
        }
      unwrappedOpt match {
        case Some((jt, a, b, c1)) =>
          if (jt == Inner &&
              est(a) > bcThreshold * 2 &&
              c2.references.subsetOf(b.outputSet ++ dSmall.outputSet) &&
              c2.references.intersect(b.outputSet).nonEmpty) {
            val newRight = Join(b, dSmall, Inner, Some(c2), JoinHint.NONE)
            val newJoin = Join(a, newRight, Inner, Some(c1), JoinHint.NONE)
            if (newJoin.output == outer.output) newJoin else Project(outer.output, newJoin)
          } else if (est(b) > bcThreshold * 2 &&
              c2.references.subsetOf(a.outputSet ++ dSmall.outputSet) &&
              c2.references.intersect(a.outputSet).nonEmpty) {
            val newLeft = Join(a, dSmall, Inner, Some(c2), JoinHint.NONE)
            val newJoin = Join(newLeft, b, jt, Some(c1), JoinHint.NONE)
            if (newJoin.output == outer.output) newJoin else Project(outer.output, newJoin)
          } else {
            outer
          }
        case _ => outer
      }
    }

    def pushOnce(p: LogicalPlan): LogicalPlan = p.transformUpWithSubqueries {
      case outer @ Join(leftPlan, dSmall, Inner, Some(c2), JoinHint.NONE)
          if est(dSmall) <= bcThreshold &&
            dSmall.output.length <= 4 &&
            hasSelectiveFilter(dSmall) =>
        tryPush(outer, leftPlan, dSmall, c2)
      case outer @ Join(dSmall, rightPlan, Inner, Some(c2), JoinHint.NONE)
          if est(dSmall) <= bcThreshold &&
            dSmall.output.length <= 4 &&
            hasSelectiveFilter(dSmall) =>
        tryPush(outer, rightPlan, dSmall, c2)
    }
    pushOnce(pushOnce(plan))
  }
}

object EagerAggregateBeforeJoin extends Rule[LogicalPlan] with PredicateHelper {
  private val PRE_AGG_DONE = TreeNodeTag[Boolean]("eager_fact_pre_agg_done")
  private val MIN_FACT_BYTES = BigInt(512L * 1024 * 1024)

  override def apply(plan: LogicalPlan): LogicalPlan = {
    if (!conf.pipelinedHashJoinPolicyEnabled || plan.isStreaming) {
      return plan
    }
    plan.transformUpWithSubqueries {
      case agg @ Aggregate(groupingExprs, resultExprs, child, _)
          if groupingExprs.nonEmpty && !agg.getTagValue(PRE_AGG_DONE).contains(true) =>
        tryPreAggregate(agg, groupingExprs, resultExprs, child).getOrElse(agg)
    }
  }

  private def unwrapProjects(
      p: LogicalPlan): Option[(Expression => Expression, Join)] = p match {
    case j @ Join(_, _, Inner, Some(_), JoinHint.NONE) =>
      Some((identity, j))
    case Project(projList, inner) if projList.forall(_.deterministic) =>
      val m = projList.collect { case a: Alias => a.exprId -> a.child }.toMap
      unwrapProjects(inner).map { case (innerSubst, j) =>
        val combined: Expression => Expression = { expr =>
          val step1 = expr.transformUp {
            case a: Attribute if m.contains(a.exprId) => m(a.exprId)
          }
          innerSubst(step1)
        }
        (combined, j)
      }
    case _ => None
  }

  private def isSimpleFactInput(p: LogicalPlan, maxBroadcastBytes: BigInt): Boolean = p match {
    case _: LeafNode =>
      !p.expressions.exists(SubqueryExpression.hasSubquery)
    case Project(projList, child) =>
      !projList.exists(SubqueryExpression.hasSubquery) &&
        isSimpleFactInput(child, maxBroadcastBytes)
    case Filter(cond, child) =>
      !SubqueryExpression.hasSubquery(cond) &&
        isSimpleFactInput(child, maxBroadcastBytes)
    case SubqueryAlias(_, child) =>
      isSimpleFactInput(child, maxBroadcastBytes)
    case Join(jl, jr, Inner, condOpt, JoinHint.NONE)
        if !condOpt.exists(SubqueryExpression.hasSubquery) =>
      (jl.stats.sizeInBytes <= maxBroadcastBytes &&
        isSimpleFactInput(jl, maxBroadcastBytes) &&
        isSimpleFactInput(jr, maxBroadcastBytes)) ||
      (jr.stats.sizeInBytes <= maxBroadcastBytes &&
        isSimpleFactInput(jl, maxBroadcastBytes) &&
        isSimpleFactInput(jr, maxBroadcastBytes))
    case _ => false
  }

  private def tryPreAggregate(
      agg: Aggregate,
      groupingExprs: Seq[Expression],
      resultExprs: Seq[NamedExpression],
      child: LogicalPlan): Option[LogicalPlan] = {
    val (subst, join) = unwrapProjects(child) match {
      case Some(pair) => pair
      case None => return None
    }
    val minDimBytes = BigInt(conf.autoBroadcastJoinThreshold.max(0L)) + 1
    val Join(left, right, joinType, Some(cond), _) = join
    val conjuncts = splitConjunctivePredicates(cond)
    if (conjuncts.isEmpty || conjuncts.length > 2) return None

    val equiPairs = conjuncts.map {
      case EqualTo(a: Attribute, b: Attribute)
          if left.outputSet.contains(a) && right.outputSet.contains(b) =>
        Some((a, b))
      case EqualTo(a: Attribute, b: Attribute)
          if right.outputSet.contains(a) && left.outputSet.contains(b) =>
        Some((b, a))
      case _ => None
    }
    if (equiPairs.exists(_.isEmpty)) return None
    val (leftKeys, rightKeys) = equiPairs.flatten.unzip

    val (leftSize, rightSize) = (left.stats.sizeInBytes, right.stats.sizeInBytes)
    val isLeftOuter = joinType == LeftOuter
    val (factIsLeft, factPlan, dimPlan, factJoinKeys) =
      if (!isLeftOuter && leftSize >= MIN_FACT_BYTES &&
          rightSize >= minDimBytes && leftSize >= rightSize * 3) {
        (true, left, right, leftKeys)
      } else if (
          rightSize >= MIN_FACT_BYTES && leftSize >= minDimBytes && rightSize >= leftSize * 3) {
        (false, right, left, rightKeys)
      } else {
        return None
      }
    if (factPlan.isInstanceOf[Aggregate] ||
        !isSimpleFactInput(factPlan, minDimBytes - 1)) {
      return None
    }

    val substGrouping = groupingExprs.map(subst)
    val factGroupAttrs = mutable.ArrayBuffer.empty[Attribute]
    val allGroupingClean = substGrouping.forall {
      case a: Attribute if !isLeftOuter && factPlan.outputSet.contains(a) =>
        factGroupAttrs += a
        true
      case e if e.references.nonEmpty && e.references.subsetOf(dimPlan.outputSet) =>
        true
      case _ => false
    }
    if (!allGroupingClean) return None
    if (isLeftOuter &&
        !AttributeSet(leftKeys).subsetOf(AttributeSet(substGrouping.flatMap(_.references)))) {
      return None
    }

    val substResults = resultExprs.map(r => subst(r).asInstanceOf[NamedExpression])
    val aggExprs = substResults.flatMap(_.collect { case ae: AggregateExpression => ae })
    if (aggExprs.isEmpty) return None

    val preAggOutputs = mutable.ArrayBuffer.empty[NamedExpression]
    val rewriteMap = mutable.HashMap.empty[AggregateExpression, Expression]
    val allAggSupported = aggExprs.forall { ae =>
      if (rewriteMap.contains(ae)) {
        true
      } else if (ae.mode != Complete || ae.isDistinct || ae.filter.isDefined) {
        false
      } else {
        ae.aggregateFunction match {
          case s @ Sum(arg, _)
              if !isLeftOuter &&
                (arg.dataType.isInstanceOf[DecimalType] ||
                  arg.dataType.isInstanceOf[IntegralType]) &&
                arg.references.nonEmpty && arg.references.subsetOf(factPlan.outputSet) =>
            val preAlias = Alias(s.toAggregateExpression(), "_pre_sum")()
            preAggOutputs += preAlias
            val outerSum = s.copy(child = preAlias.toAttribute).toAggregateExpression()
            val casted = if (outerSum.dataType == ae.dataType) {
              outerSum
            } else {
              Cast(outerSum, ae.dataType)
            }
            rewriteMap(ae) = casted
            true
          case m @ Min(arg)
              if arg.references.nonEmpty && arg.references.subsetOf(factPlan.outputSet) =>
            val preAlias = Alias(m.toAggregateExpression(), "_pre_min")()
            preAggOutputs += preAlias
            rewriteMap(ae) = Min(preAlias.toAttribute).toAggregateExpression()
            true
          case m @ Max(arg)
              if arg.references.nonEmpty && arg.references.subsetOf(factPlan.outputSet) =>
            val preAlias = Alias(m.toAggregateExpression(), "_pre_max")()
            preAggOutputs += preAlias
            rewriteMap(ae) = Max(preAlias.toAttribute).toAggregateExpression()
            true
          case Count(Seq(lit @ Literal(v, _))) if !isLeftOuter && v != null =>
            val preAlias = Alias(Count(Seq(lit)).toAggregateExpression(), "_pre_cnt")()
            preAggOutputs += preAlias
            rewriteMap(ae) = Sum(preAlias.toAttribute).toAggregateExpression()
            true
          case Count(Seq(arg))
              if isLeftOuter &&
                arg.references.nonEmpty && arg.references.subsetOf(factPlan.outputSet) =>
            val preAlias = Alias(Count(Seq(arg)).toAggregateExpression(), "_pre_cnt")()
            preAggOutputs += preAlias
            rewriteMap(ae) = Coalesce(Seq(
              Sum(preAlias.toAttribute).toAggregateExpression(),
              Literal(0L)))
            true
          case _ => false
        }
      }
    }
    if (!allAggSupported) return None

    val preKeys = (factJoinKeys ++ factGroupAttrs).distinct
    if (!preKeys.forall(k => UnsafeRowUtils.isBinaryStable(k.dataType))) {
      return None
    }

    val newResults = substResults.map { r =>
      val rewritten = r.transformDown {
        case ae: AggregateExpression if rewriteMap.contains(ae) => rewriteMap(ae)
      }
      rewritten match {
        case ne: NamedExpression if ne.exprId == r.exprId => ne
        case other => Alias(other, r.name)(exprId = r.exprId)
      }
    }
    val preKeySet = AttributeSet(preKeys ++ preAggOutputs.map(_.toAttribute))
    val allowedAttrs = dimPlan.outputSet ++ preKeySet
    if (!substGrouping.forall(_.references.subsetOf(allowedAttrs)) ||
        !newResults.forall(_.references.subsetOf(allowedAttrs))) {
      return None
    }

    val preAgg = Aggregate(preKeys, preKeys ++ preAggOutputs, factPlan)
    preAgg.setTagValue(PRE_AGG_DONE, true)
    val newJoin = if (factIsLeft) {
      join.copy(left = preAgg)
    } else {
      join.copy(right = preAgg)
    }
    val outerAgg = Aggregate(substGrouping, newResults, newJoin)
    outerAgg.setTagValue(PRE_AGG_DONE, true)
    Some(outerAgg)
  }
}

object SimplifyOuterJoinBelowAggregate extends Rule[LogicalPlan] with PredicateHelper {
  override def apply(plan: LogicalPlan): LogicalPlan = {
    if (!conf.pipelinedHashJoinPolicyEnabled || plan.isStreaming) {
      return plan
    }
    plan.transformUpWithSubqueries {
      case f @ Filter(
          cond,
          agg @ Aggregate(groupExprs, aggExprs, aggChild, _)) if groupExprs.nonEmpty =>
        extractOuterJoin(aggChild) match {
          case Some((j, nullAttrs, rebuildChild)) =>
            val unmatchedMap = collectUnmatchedGroupValues(aggExprs, nullAttrs)
            if (unmatchedMap.nonEmpty && rejectsUnmatchedGroup(cond, unmatchedMap)) {
              f.copy(child = agg.copy(child = rebuildChild(j.copy(joinType = Inner))))
            } else {
              f
            }
          case None => f
        }
    }
  }

  private def extractOuterJoin(
      p: LogicalPlan): Option[(Join, AttributeSet, Join => LogicalPlan)] = p match {
    case j @ Join(left, right, jt @ (LeftOuter | RightOuter), _, _) =>
      val nullAttrs = if (jt == LeftOuter) right.outputSet else left.outputSet
      Some((j, nullAttrs, identity))
    case proj @ Project(ps, j @ Join(left, right, jt @ (LeftOuter | RightOuter), _, _))
        if ps.forall(_.isInstanceOf[Attribute]) =>
      val nullAttrs = if (jt == LeftOuter) right.outputSet else left.outputSet
      Some((j, nullAttrs, newJ => proj.copy(child = newJ)))
    case _ => None
  }

  private def evalWhenAllNull(e: Expression, nullAttrs: AttributeSet): Option[Any] = {
    if (e.references.isEmpty || !e.references.subsetOf(nullAttrs) || !e.deterministic ||
        SubqueryExpression.hasSubquery(e)) {
      return None
    }
    val subst = e.transformDown {
      case a: Attribute if nullAttrs.contains(a) => Literal.create(null, a.dataType)
    }
    val folded = ConstantFolding(Project(Seq(Alias(subst, "v")()), OneRowRelation()))
      .asInstanceOf[Project].projectList.head.asInstanceOf[Alias].child
    if (folded.foldable) Some(folded.eval()) else None
  }

  private def collectUnmatchedGroupValues(
      aggExprs: Seq[NamedExpression],
      nullAttrs: AttributeSet): Map[ExprId, Literal] = {
    aggExprs.flatMap {
      case a @ Alias(ae: AggregateExpression, _)
          if !ae.isDistinct && ae.filter.isEmpty && ae.mode == Complete =>
        ae.aggregateFunction match {
          case Count(children)
              if children.exists(c => evalWhenAllNull(c, nullAttrs).contains(null)) =>
            Some(a.exprId -> Literal(0L))
          case Sum(c, _) if evalWhenAllNull(c, nullAttrs).contains(null) =>
            Some(a.exprId -> Literal.create(null, ae.dataType))
          case Average(c, _) if evalWhenAllNull(c, nullAttrs).contains(null) =>
            Some(a.exprId -> Literal.create(null, ae.dataType))
          case Min(c) if evalWhenAllNull(c, nullAttrs).contains(null) =>
            Some(a.exprId -> Literal.create(null, ae.dataType))
          case Max(c) if evalWhenAllNull(c, nullAttrs).contains(null) =>
            Some(a.exprId -> Literal.create(null, ae.dataType))
          case _ => None
        }
      case _ => None
    }.toMap
  }

  private def rejectsUnmatchedGroup(
      cond: Expression,
      unmatchedMap: Map[ExprId, Literal]): Boolean = {
    splitConjunctivePredicates(cond).exists { pred =>
      pred.deterministic &&
        !SubqueryExpression.hasSubquery(pred) &&
        pred.references.nonEmpty &&
        pred.references.forall(r => unmatchedMap.contains(r.exprId)) && {
          val subst = pred.transformDown {
            case a: Attribute if unmatchedMap.contains(a.exprId) => unmatchedMap(a.exprId)
          }
          val folded = ConstantFolding(Project(Seq(Alias(subst, "p")()), OneRowRelation()))
            .asInstanceOf[Project].projectList.head.asInstanceOf[Alias].child
          folded.foldable && {
            val v = folded.eval()
            v == null || v == java.lang.Boolean.FALSE
          }
        }
    }
  }
}

object PushSelectiveSemiJoinThroughAggregate
  extends Rule[LogicalPlan] with PredicateHelper with JoinSelectionHelper {
  private val SEMI_PUSHED_KEYS = TreeNodeTag[Set[ExprId]]("semi_pushed_agg_group_keys")
  private val MIN_AGG_INPUT_BYTES = BigInt(64L * 1024 * 1024)

  private def isSelectiveBroadcastDim(p: LogicalPlan, bcThreshold: BigInt): Boolean = {
    p.output.nonEmpty &&
      p.output.length <= 6 &&
      !p.exists {
        case _: Aggregate | _: Window | _: Join => true
        case _ => false
      } &&
      M2JoinAndRuntimeFilterPolicy.planFilterSelectivity(p) <= 0.25 &&
      M2JoinAndRuntimeFilterPolicy.estimateJoinSideBytes(p, conf) <= bcThreshold
  }

  private def refreshPlanExprIds(
      p: LogicalPlan,
      key: Attribute): Option[(LogicalPlan, Attribute)] = {
    val idx = p.output.indexWhere(_.exprId == key.exprId)
    if (idx < 0) return None
    val deduped = DeduplicateRelations(Join(p, p, Inner, None, JoinHint.NONE))
    deduped match {
      case Join(_, freshRight, _, _, _)
          if idx < freshRight.output.length &&
            freshRight.output(idx).dataType == key.dataType =>
        Some((freshRight, freshRight.output(idx)))
      case _ => None
    }
  }

  override def apply(plan: LogicalPlan): LogicalPlan = {
    if (!conf.pipelinedHashJoinPolicyEnabled || plan.isStreaming) {
      return plan
    }
    val bcThreshold = BigInt(conf.autoBroadcastJoinThreshold.max(0L))
    if (bcThreshold <= 0) return plan

    plan.transformUpWithSubqueries {
      case j @ Join(left, right, jt @ (Inner | LeftSemi), Some(cond), _) =>
        val eqs = splitConjunctivePredicates(cond).collect {
          case EqualTo(a: Attribute, b: Attribute) => (a, b)
        }
        if (isSelectiveBroadcastDim(right, bcThreshold)) {
          var newLeft = left
          eqs.foreach {
            case (a, b) if newLeft.outputSet.contains(a) && right.outputSet.contains(b) =>
              newLeft = pushSemiIntoSubtree(newLeft, a, right, b)
            case (a, b) if right.outputSet.contains(a) && newLeft.outputSet.contains(b) =>
              newLeft = pushSemiIntoSubtree(newLeft, b, right, a)
            case _ =>
          }
          if (newLeft eq left) j else j.copy(left = newLeft)
        } else if (jt == Inner && isSelectiveBroadcastDim(left, bcThreshold)) {
          var newRight = right
          eqs.foreach {
            case (a, b) if left.outputSet.contains(a) && newRight.outputSet.contains(b) =>
              newRight = pushSemiIntoSubtree(newRight, b, left, a)
            case (a, b) if newRight.outputSet.contains(a) && left.outputSet.contains(b) =>
              newRight = pushSemiIntoSubtree(newRight, a, left, b)
            case _ =>
          }
          if (newRight eq right) j else j.copy(right = newRight)
        } else {
          j
        }
    }
  }

  private def pushSemiIntoSubtree(
      node: LogicalPlan,
      targetAttr: Attribute,
      dimPlan: LogicalPlan,
      dimKey: Attribute): LogicalPlan = {
    if (!node.outputSet.contains(targetAttr) ||
        !UnsafeRowUtils.isBinaryStable(targetAttr.dataType)) {
      return node
    }
    node match {
      case p @ Project(ps, child) =>
        val underlying = ps.collectFirst {
          case a: Attribute if a.exprId == targetAttr.exprId => a
          case Alias(src: Attribute, _) if ps.exists(_.exprId == targetAttr.exprId) &&
            ps.find(_.exprId == targetAttr.exprId).exists {
              case Alias(s: Attribute, _) => s.exprId == src.exprId
              case _ => false
            } => src
        }
        underlying match {
          case Some(src) =>
            val nc = pushSemiIntoSubtree(child, src, dimPlan, dimKey)
            if (nc eq child) p else p.copy(child = nc)
          case None => p
        }
      case f @ Filter(_, child) =>
        val nc = pushSemiIntoSubtree(child, targetAttr, dimPlan, dimKey)
        if (nc eq child) f else f.copy(child = nc)
      case j @ Join(jl, jr, Inner, Some(jCond), _) =>
        val eqPairs = splitConjunctivePredicates(jCond).collect {
          case EqualTo(x: Attribute, y: Attribute) => (x, y)
        }
        val equivAttrs = mutable.LinkedHashSet[Attribute](targetAttr)
        var changed = true
        while (changed) {
          changed = false
          eqPairs.foreach { case (x, y) =>
            if (equivAttrs.exists(_.semanticEquals(x)) &&
                !equivAttrs.exists(_.semanticEquals(y))) {
              equivAttrs += y
              changed = true
            } else if (equivAttrs.exists(_.semanticEquals(y)) &&
                !equivAttrs.exists(_.semanticEquals(x))) {
              equivAttrs += x
              changed = true
            }
          }
        }
        var nl = jl
        var nr = jr
        equivAttrs.foreach { a =>
          if (nl.outputSet.contains(a)) nl = pushSemiIntoSubtree(nl, a, dimPlan, dimKey)
          if (nr.outputSet.contains(a)) nr = pushSemiIntoSubtree(nr, a, dimPlan, dimKey)
        }
        if ((nl eq jl) && (nr eq jr)) j else j.copy(left = nl, right = nr)
      case j @ Join(jl, jr, LeftOuter, Some(jCond), _) if jl.outputSet.contains(targetAttr) =>
        val nl = pushSemiIntoSubtree(jl, targetAttr, dimPlan, dimKey)
        val rightEquiv = splitConjunctivePredicates(jCond).collect {
          case EqualTo(x: Attribute, y: Attribute)
              if x.semanticEquals(targetAttr) && jr.outputSet.contains(y) => y
          case EqualTo(x: Attribute, y: Attribute)
              if y.semanticEquals(targetAttr) && jr.outputSet.contains(x) => x
        }
        var nr = jr
        rightEquiv.foreach { ry => nr = pushSemiIntoSubtree(nr, ry, dimPlan, dimKey) }
        if ((nl eq jl) && (nr eq jr)) j else j.copy(left = nl, right = nr)
      case agg @ Aggregate(groupExprs, aggExprs, aggChild, _) =>
        val groupAttrOpt = aggExprs.find(_.exprId == targetAttr.exprId).flatMap {
          case a: Attribute if groupExprs.exists(_.semanticEquals(a)) => Some(a)
          case Alias(g: Attribute, _) if groupExprs.exists(_.semanticEquals(g)) => Some(g)
          case _ => None
        }
        groupAttrOpt match {
          case Some(gAttr) =>
            val deeper = pushSemiIntoSubtree(aggChild, gAttr, dimPlan, dimKey)
            if (!(deeper eq aggChild)) {
              val res = agg.copy(child = deeper)
              res.copyTagsFrom(agg)
              res
            } else {
              val pushed = agg.getTagValue(SEMI_PUSHED_KEYS).getOrElse(Set.empty)
              if (!pushed.contains(gAttr.exprId) &&
                  aggChild.stats.sizeInBytes >= MIN_AGG_INPUT_BYTES) {
                refreshPlanExprIds(dimPlan, dimKey) match {
                  case Some((freshDim, freshKey)) =>
                    val distinctDim = Aggregate(Seq(freshKey), Seq(freshKey), freshDim)
                    val semiChild = Join(
                      aggChild, distinctDim, LeftSemi,
                      Some(EqualTo(gAttr, freshKey)), JoinHint.NONE)
                    val res = agg.copy(child = semiChild)
                    res.copyTagsFrom(agg)
                    res.setTagValue(SEMI_PUSHED_KEYS, pushed + gAttr.exprId)
                    res
                  case None => agg
                }
              } else {
                agg
              }
            }
          case None => agg
        }
      case _ => node
    }
  }
}

object PushSelectiveInnerBelowSemiAnti
  extends Rule[LogicalPlan] with PredicateHelper with JoinSelectionHelper {
  private val MIN_CORE_BYTES = BigInt(512L * 1024 * 1024)

  override def apply(plan: LogicalPlan): LogicalPlan = {
    if (!conf.pipelinedHashJoinPolicyEnabled || plan.isStreaming) {
      return plan
    }
    plan.transformUpWithSubqueries {
      case j @ Join(left, right, Inner, Some(cond), JoinHint.NONE) =>
        tryPushSide(left, right, cond, filterOnLeft = true)
          .orElse(tryPushSide(right, left, cond, filterOnLeft = false))
          .getOrElse(j)
    }
  }

  private def extractSemiAntiCore(
      p: LogicalPlan): Option[(LogicalPlan, BigInt)] = p match {
    case Project(ps, child) if ps.forall(_.isInstanceOf[Attribute]) =>
      extractSemiAntiCore(child)
    case Join(jl, jr, LeftSemi | LeftAnti, Some(_), JoinHint.NONE) =>
      val rBytes = M2JoinAndRuntimeFilterPolicy.estimateJoinSideBytes(jr, conf)
      extractSemiAntiCore(jl) match {
        case Some((core, maxR)) => Some((core, maxR.max(rBytes)))
        case None => Some((jl, rBytes))
      }
    case _ => None
  }

  private def isEligibleFilterSide(p: LogicalPlan, maxSemiRightBytes: BigInt): Boolean = {
    !p.exists {
      case _: Aggregate | _: Window => true
      case Join(_, _, LeftSemi | LeftAnti, _, _) => true
      case _ => false
    } && {
      val est = M2JoinAndRuntimeFilterPolicy.estimateJoinSideBytes(p, conf)
      est * 4 <= maxSemiRightBytes &&
        (M2JoinAndRuntimeFilterPolicy.planFilterSelectivity(p) < 0.5 || p.output.length == 1)
    }
  }

  private def tryPushSide(
      filterSide: LogicalPlan,
      chainSide: LogicalPlan,
      cond: Expression,
      filterOnLeft: Boolean): Option[LogicalPlan] = {
    val conjuncts = splitConjunctivePredicates(cond)
    val pureEqui = conjuncts.nonEmpty && conjuncts.forall {
      case EqualTo(a: Attribute, b: Attribute) =>
        (filterSide.outputSet.contains(a) && chainSide.outputSet.contains(b)) ||
          (chainSide.outputSet.contains(a) && filterSide.outputSet.contains(b))
      case _ => false
    }
    if (!pureEqui) return None
    extractSemiAntiCore(chainSide).flatMap { case (core, maxSemiRightBytes) =>
      if (core.stats.sizeInBytes < MIN_CORE_BYTES ||
          !isEligibleFilterSide(filterSide, maxSemiRightBytes)) {
        None
      } else {
        val chainRefs = cond.references.intersect(chainSide.outputSet)
        if (!chainRefs.subsetOf(core.outputSet)) {
          None
        } else {
          val desiredOut = if (filterOnLeft) {
            filterSide.output ++ chainSide.output
          } else {
            chainSide.output ++ filterSide.output
          }
          val pushed = pushIntoChain(chainSide, filterSide, cond, filterOnLeft, chainRefs)
          if (pushed.output == desiredOut) Some(pushed) else Some(Project(desiredOut, pushed))
        }
      }
    }
  }

  private def pushIntoChain(
      node: LogicalPlan,
      filterSide: LogicalPlan,
      cond: Expression,
      filterOnLeft: Boolean,
      requiredCoreAttrs: AttributeSet): LogicalPlan = node match {
    case Project(ps, child) if ps.forall(_.isInstanceOf[Attribute]) =>
      val pushedChild = pushIntoChain(child, filterSide, cond, filterOnLeft, requiredCoreAttrs)
      val neededFromChild = (ps ++ filterSide.output ++ requiredCoreAttrs.toSeq)
        .distinct.filter(pushedChild.outputSet.contains)
      Project(neededFromChild, pushedChild)
    case j @ Join(jl, jr, LeftSemi | LeftAnti, Some(sCond), JoinHint.NONE)
        if extractSemiAntiCore(j).isDefined =>
      val extraRefs = sCond.references.intersect(jl.outputSet)
      val pushedLeft = pushIntoChain(
        jl, filterSide, cond, filterOnLeft, requiredCoreAttrs ++ extraRefs)
      j.copy(left = pushedLeft)
    case core =>
      if (filterOnLeft) {
        Join(filterSide, core, Inner, Some(cond), JoinHint.NONE)
      } else {
        Join(core, filterSide, Inner, Some(cond), JoinHint.NONE)
      }
  }
}

object FusePairedSemiAntiWitness
  extends Rule[LogicalPlan] with PredicateHelper with JoinSelectionHelper {

  override def apply(plan: LogicalPlan): LogicalPlan = {
    if (!conf.pipelinedHashJoinPolicyEnabled || plan.isStreaming) {
      return plan
    }
    plan.transformUpWithSubqueries {
      case anti @ Join(semiOrProj, rAnti, LeftAnti, Some(antiCond), JoinHint.NONE) =>
        rewritePairedWitness(anti, semiOrProj, rAnti, antiCond).getOrElse(anti)
    }
  }

  private def orientPair(
      x: Expression,
      y: Expression,
      left: LogicalPlan,
      right: LogicalPlan): Option[(Attribute, Attribute)] = (x, y) match {
    case (a: Attribute, b: Attribute)
        if left.outputSet.contains(a) && right.outputSet.contains(b) =>
      Some((a, b))
    case (a: Attribute, b: Attribute)
        if right.outputSet.contains(a) && left.outputSet.contains(b) =>
      Some((b, a))
    case _ => None
  }

  private def extractScanColumnsAndPreds(
      p: LogicalPlan,
      rk: Attribute,
      rv: Attribute): Option[(LeafNode, Int, Int, Seq[Expression])] = {
    def loop(
        cur: LogicalPlan,
        curK: Attribute,
        curV: Attribute,
        preds: Seq[Expression]): Option[(LeafNode, Int, Int, Seq[Expression])] = cur match {
      case leaf: LeafNode =>
        val ki = leaf.output.indexWhere(_.exprId == curK.exprId)
        val vi = leaf.output.indexWhere(_.exprId == curV.exprId)
        if (ki >= 0 && vi >= 0 && ki != vi) Some((leaf, ki, vi, preds)) else None
      case Filter(c, child) if c.deterministic && !SubqueryExpression.hasSubquery(c) =>
        loop(child, curK, curV, preds ++ splitConjunctivePredicates(c))
      case Project(ps, child) =>
        def resolveAttr(target: Attribute): Option[Attribute] = ps.collectFirst {
          case a: Attribute if a.exprId == target.exprId => a
          case Alias(src: Attribute, _) if ps.exists(ne =>
            ne.exprId == target.exprId && ne.children.contains(src)) => src
        }
        for {
          nk <- resolveAttr(curK)
          nv <- resolveAttr(curV)
          if ps.forall {
            case _: Attribute | Alias(_: Attribute, _) => true
            case _ => false
          }
          res <- loop(child, nk, nv, preds)
        } yield res
      case _ => None
    }
    loop(p, rk, rv, Nil)
  }

  private def isNullCheckOn(e: Expression, k: Attribute, v: Attribute): Boolean = e match {
    case IsNotNull(a: Attribute) => a.semanticEquals(k) || a.semanticEquals(v)
    case _ => false
  }

  private def rewritePairedWitness(
      anti: Join,
      semiOrProj: LogicalPlan,
      rAnti: LogicalPlan,
      antiCond: Expression): Option[LogicalPlan] = {
    val (outerProjAttrsOpt, semiJoin) = semiOrProj match {
      case Project(ps, j @ Join(_, _, LeftSemi, Some(_), JoinHint.NONE))
          if ps.forall(_.isInstanceOf[Attribute]) =>
        (Some(ps.map(_.asInstanceOf[Attribute])), j)
      case j @ Join(_, _, LeftSemi, Some(_), JoinHint.NONE) =>
        (None, j)
      case _ => return None
    }
    val cand = semiJoin.left
    val rSemi = semiJoin.right
    val semiTerms = splitConjunctivePredicates(semiJoin.condition.get)
    val antiTerms = splitConjunctivePredicates(antiCond)
    if (semiTerms.length != 2 || antiTerms.length != 2) return None

    val rCand = M2JoinAndRuntimeFilterPolicy.estimateJoinSideRows(cand, conf)
    val rWitness = M2JoinAndRuntimeFilterPolicy.estimateJoinSideRows(rSemi, conf)
    if (rCand * 8 > rWitness) {
      return None
    }

    for {
      (sEqX, sEqY) <- semiTerms.collectFirst { case EqualTo(x, y) => (x, y) }
      (sNeX, sNeY) <- semiTerms.collectFirst { case Not(EqualTo(x, y)) => (x, y) }
      (lk, rk1) <- orientPair(sEqX, sEqY, cand, rSemi)
      (lv, rv1) <- orientPair(sNeX, sNeY, cand, rSemi)
      if lk.dataType.isInstanceOf[IntegralType] && lv.dataType.isInstanceOf[IntegralType] &&
        !lk.semanticEquals(lv)
      (aEqX, aEqY) <- antiTerms.collectFirst { case EqualTo(x, y) => (x, y) }
      (aNeX, aNeY) <- antiTerms.collectFirst { case Not(EqualTo(x, y)) => (x, y) }
      (lkA, rk2) <- orientPair(aEqX, aEqY, semiOrProj, rAnti)
      (lvA, rv2) <- orientPair(aNeX, aNeY, semiOrProj, rAnti)
      if lkA.semanticEquals(lk) && lvA.semanticEquals(lv)
      (leaf1, kIdx1, vIdx1, semiPreds) <- extractScanColumnsAndPreds(rSemi, rk1, rv1)
      if semiPreds.forall(p => isNullCheckOn(p, leaf1.output(kIdx1), leaf1.output(vIdx1)))
      (leaf2, kIdx2, vIdx2, antiPreds) <- extractScanColumnsAndPreds(rAnti, rk2, rv2)
      if kIdx1 == kIdx2 && vIdx1 == vIdx2 && leaf1.sameResult(leaf2) &&
        antiPreds.forall(_.references.subsetOf(leaf2.outputSet))
      extraPreds = antiPreds.filterNot(p =>
        isNullCheckOn(p, leaf2.output(kIdx2), leaf2.output(vIdx2)))
      if extraPreds.nonEmpty
    } yield {
      val attrMap = AttributeMap(leaf2.output.zip(leaf1.output))
      val reboundExtra = extraPreds.map(_.transformUp {
        case a: Attribute if attrMap.contains(a) => attrMap(a)
      }).reduceLeft(And)

      val baseK = leaf1.output(kIdx1)
      val baseV = leaf1.output(vIdx1)
      val badAlias = Alias(If(reboundExtra, Literal(1), Literal(0)), "_witness_bad")()
      val fusedRight = Project(
        Seq(baseK, baseV, badAlias),
        Filter(And(IsNotNull(baseK), IsNotNull(baseV)), leaf1))

      val cidAlias = Alias(MonotonicallyIncreasingID(), "_witness_cid")()
      val candWithId = Project(cand.output :+ cidAlias, cand)
      val shjHint = JoinHint(Some(HintInfo(strategy = Some(SHUFFLE_HASH))), None)
      val joined = Join(
        candWithId,
        fusedRight,
        Inner,
        Some(And(EqualTo(lk, baseK), Not(EqualTo(lv, baseV)))),
        shjHint)

      val maxBad = Alias(Max(badAlias.toAttribute).toAggregateExpression(), "_max_bad")()
      val grouped = Aggregate(candWithId.output, candWithId.output :+ maxBad, joined)
      val surviving = Filter(EqualTo(maxBad.toAttribute, Literal(0)), grouped)
      val finalCols = outerProjAttrsOpt.getOrElse(cand.output)
      Project(finalCols, surviving)
    }
  }
}
