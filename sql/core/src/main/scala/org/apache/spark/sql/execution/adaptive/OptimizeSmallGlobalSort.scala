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

import org.apache.spark.sql.catalyst.expressions.{Alias, Expression, PlanExpression, UserDefinedExpression}
import org.apache.spark.sql.catalyst.expressions.aggregate.{Collect, Complete, Final, ListAgg}
import org.apache.spark.sql.catalyst.plans.LeftExistence
import org.apache.spark.sql.catalyst.plans.physical.{RangePartitioning, SinglePartition}
import org.apache.spark.sql.execution.{CoalescedPartitionSpec, CollectMetricsExec, EmptyRelationExec, FilterExec, GlobalLimitExec, LocalLimitExec, LocalTableScanExec, OneRowRelationExec, ProjectExec, SortExec, SparkPlan, UnionExec}
import org.apache.spark.sql.execution.aggregate.BaseAggregateExec
import org.apache.spark.sql.execution.columnar.InMemoryTableScanLike
import org.apache.spark.sql.execution.exchange.{CTEReuseExchange, ENSURE_REQUIREMENTS, Exchange, ShuffleExchangeExec, ShuffleOrigin}
import org.apache.spark.sql.execution.joins.BaseJoinExec
import org.apache.spark.sql.execution.window.{WindowExecBase, WindowGroupLimitExec}
import org.apache.spark.sql.internal.SQLConf
import org.apache.spark.sql.types.DecimalType

/**
 * Replaces a terminal global [[SortExec]]'s [[RangePartitioning]] shuffle with [[SinglePartition]]
 * when all child inputs are materialized query stages whose combined runtime size does not exceed
 * `spark.sql.adaptive.singlePartitionGlobalSortThreshold` (default 16 MiB) and every intervening
 * operator and sort expression is cardinality- and row-width-bounded without UDFs or subqueries.
 *
 * Also supports external registration via `SparkSessionExtensions.injectQueryStageOptimizerRule`
 * (or `injectQueryStagePrepRule`) with `new OptimizeSmallGlobalSort(...)`.
 */
class OptimizeSmallGlobalSort(
    thresholdOverride: Option[Long] = None,
    coalesceMaterializedStage: Boolean = true) extends AQEShuffleReadRule {

  override protected val supportedShuffleOrigins: Seq[ShuffleOrigin] = Seq(ENSURE_REQUIREMENTS)

  override def apply(plan: SparkPlan): SparkPlan = {
    val threshold = thresholdOverride.getOrElse(
      conf.getConf(SQLConf.ADAPTIVE_SINGLE_PARTITION_GLOBAL_SORT_THRESHOLD))
    if (threshold <= 0) return plan
    rewriteTerminalSort(plan, BigInt(threshold))
  }

  private def rewriteTerminalSort(plan: SparkPlan, maxBytes: BigInt): SparkPlan = plan match {
    case s @ SortExec(sortOrder, true, ex: ShuffleExchangeExec, _)
        if sortOrder.forall(o => isBoundedExpr(o.child)) =>
      ex.outputPartitioning match {
        case r: RangePartitioning
            if r.numPartitions > 1 && isSupported(ex) && !ex.pipelined &&
              boundedMaterializedBytes(ex.child).exists(_ <= maxBytes) =>
          val singleEx = ex.copy(outputPartitioning = SinglePartition)
          singleEx.copyTagsFrom(ex)
          s.copy(child = singleEx)
        case _ => plan
      }
    case s @ SortExec(sortOrder, true, child, _)
        if coalesceMaterializedStage && sortOrder.forall(o => isBoundedExpr(o.child)) =>
      extractCoalesceableRangeStage(child, maxBytes) match {
        case Some((stage, numPartitions, dataSize)) =>
          val singleRead = AQEShuffleReadExec(
            stage, Seq(CoalescedPartitionSpec(0, numPartitions, dataSize)))
          s.copy(child = singleRead)
        case None => plan
      }
    case p @ ProjectExec(projectList, child) if !projectList.exists(hasUdfOrSubquery) =>
      val updated = rewriteTerminalSort(child, maxBytes)
      if (updated eq child) p else p.copy(child = updated)
    case c: CollectMetricsExec =>
      val updated = rewriteTerminalSort(c.child, maxBytes)
      if (updated eq c.child) c else c.copy(child = updated)
    case _ => plan
  }

  private def extractCoalesceableRangeStage(
      plan: SparkPlan,
      maxBytes: BigInt): Option[(ShuffleQueryStageExec, Int, Long)] = {
    val stageOpt = plan match {
      case s: ShuffleQueryStageExec => Some(s)
      case AQEShuffleReadExec(s: ShuffleQueryStageExec, specs) if specs.length > 1 => Some(s)
      case _ => None
    }
    stageOpt.flatMap { stage =>
      stage.outputPartitioning match {
        case r: RangePartitioning
            if r.numPartitions > 1 && stage.isMaterialized && stage.mapStats.isDefined &&
              isSupported(stage.shuffle) =>
          val numPartitions = stage.mapStats.get.bytesByPartitionId.length
          val sizeInBytes = stage.getRuntimeStatistics.sizeInBytes.max(BigInt(0))
          Option.when(numPartitions > 1 && sizeInBytes <= maxBytes)(
            (stage, numPartitions, sizeInBytes.toLong))
        case _ => None
      }
    }
  }

  private def hasUdfOrSubquery(expr: Expression): Boolean = expr.exists {
    case _: UserDefinedExpression | _: PlanExpression[_] => true
    case _ => false
  }

  private def hasExpandingAggFunc(expr: Expression): Boolean = expr.exists {
    case _: Collect[_] | _: ListAgg => true
    case _ => false
  }

  private def isBoundedExpr(expr: Expression): Boolean = {
    if (!expr.deterministic || hasUdfOrSubquery(expr) || hasExpandingAggFunc(expr)) {
      return false
    }
    expr match {
      case a: Alias => isBoundedExpr(a.child)
      case e if e.dataType.isInstanceOf[DecimalType] => true
      case e => ConvertSortMergeJoinToShuffledHashJoin.isSizeBoundedExpr(e)
    }
  }

  private def allStagesMaterialized(plan: SparkPlan): Boolean = plan match {
    case q: QueryStageExec => q.isMaterialized
    case _: Exchange | _: CTEReuseExchange | _: InMemoryTableScanLike => false
    case _: LocalTableScanExec | _: OneRowRelationExec | _: EmptyRelationExec => true
    case p if p.children.isEmpty => false
    case p => p.children.forall(allStagesMaterialized)
  }

  private def boundedMaterializedBytes(plan: SparkPlan): Option[BigInt] = plan match {
    case s: ShuffleQueryStageExec if s.isMaterialized && s.mapStats.isDefined =>
      Some(s.getRuntimeStatistics.sizeInBytes.max(BigInt(0)))
    case r: AQEShuffleReadExec =>
      boundedMaterializedBytes(r.child)
    case s: SortExec if s.sortOrder.forall(o => isBoundedExpr(o.child)) =>
      boundedMaterializedBytes(s.child)
    case f: FilterExec if !hasUdfOrSubquery(f.condition) =>
      boundedMaterializedBytes(f.child)
    case _: LocalLimitExec | _: GlobalLimitExec | _: WindowGroupLimitExec | _: CollectMetricsExec =>
      boundedMaterializedBytes(plan.children.head)
    case p: ProjectExec if p.projectList.forall(isBoundedExpr) =>
      boundedMaterializedBytes(p.child)
    case a: BaseAggregateExec
        if a.aggregateExpressions.forall(e =>
          (e.mode == Final || e.mode == Complete) && !hasUdfOrSubquery(e) &&
            !(e.mode == Complete && hasExpandingAggFunc(e))) &&
          !a.groupingExpressions.exists(hasUdfOrSubquery) &&
          a.resultExpressions.forall(isBoundedExpr) =>
      boundedMaterializedBytes(a.child)
    case w: WindowExecBase
        if !w.windowExpression.exists(hasExpandingAggFunc) &&
          w.windowExpression.forall(isBoundedExpr) &&
          w.partitionSpec.forall(isBoundedExpr) &&
          w.orderSpec.forall(o => isBoundedExpr(o.child)) =>
      boundedMaterializedBytes(w.child)
    case u: UnionExec =>
      val sizes = u.children.map(boundedMaterializedBytes)
      Option.when(sizes.nonEmpty && sizes.forall(_.isDefined))(sizes.flatten.sum)
    case j: BaseJoinExec =>
      j.joinType match {
        case LeftExistence(_) if allStagesMaterialized(j.right) =>
          boundedMaterializedBytes(j.left)
        case _ => None
      }
    case _ => None
  }
}

object OptimizeSmallGlobalSort
  extends OptimizeSmallGlobalSort(None, coalesceMaterializedStage = false)
