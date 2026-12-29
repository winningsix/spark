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

import org.apache.spark.annotation.Unstable
import org.apache.spark.sql.SparkSessionExtensions
import org.apache.spark.sql.catalyst.optimizer.{BuildLeft, BuildRight}
import org.apache.spark.sql.catalyst.plans.{Inner, LeftAnti, LeftOuter, LeftSemi, RightOuter}
import org.apache.spark.sql.execution.SparkPlan
import org.apache.spark.sql.execution.exchange.{BroadcastExchangeLike, Exchange, SelectivePipelinedPlacementPolicy}
import org.apache.spark.sql.execution.joins.{ShuffledHashJoinExec, ShuffledJoin, SortMergeJoinExec}
import org.apache.spark.sql.internal.SQLConf

/**
 * An identity token valid only in the wave that issued it. Neither structural plan equality
 * nor a stage id (local to one adaptive plan) identifies a dependency across queries.
 */
@Unstable
sealed trait WaveRef {
  def plan: SparkPlan
}

@Unstable
final class ReadyExchangeRef private[adaptive] (val exchange: Exchange) extends WaveRef {
  override def plan: SparkPlan = exchange
}

@Unstable
final class StageRef private[adaptive] (val stage: QueryStageExec) extends WaveRef {
  override def plan: SparkPlan = stage
}

/** Wait for all live gates. Higher priority protects a wait when a cycle has to be broken. */
@Unstable
case class StageDeferral(exchange: ReadyExchangeRef, gates: Set[WaveRef], priority: Int = 0)

/**
 * Snapshot of the preceding wave, using that wave's tokens. `completedGates` reports observed
 * materializations, not merely launches or gates absent after replanning. A broken wait is
 * recorded separately even if its gates subsequently complete.
 */
@Unstable
case class WaveResolution(
    deferred: Seq[StageDeferral] = Nil,
    cycleBreaks: Seq[StageDeferral] = Nil,
    completedGates: Set[WaveRef] = Set.empty)

/**
 * Read-only view after placement, preparation and cache lookup, before stage optimization.
 * Only ready exchanges can be deferred. Existing unfinished stages and mandatory new stages
 * (including reuse, table cache and shared CTE reads) can be gates but cannot be held back.
 */
@Unstable
case class StageWaveContext(
    plan: SparkPlan,
    readyExchanges: Seq[ReadyExchangeRef],
    inFlight: Seq[WaveRef],
    mandatoryLaunches: Seq[WaveRef],
    materializedStages: Seq[QueryStageExec],
    lastWaveResolution: WaveResolution,
    conf: SQLConf,
    isSubquery: Boolean,
    isSharedCTEPlan: Boolean)

/**
 * Session policies may be called concurrently. Return fresh advice on every wave; do not
 * mutate or execute the plan. Use a placement policy to keep required shuffles out of an
 * inline pipeline. Spark unions waits, discards invalid edges and owns all stage lifecycles.
 */
@Unstable
trait QueryStageSchedulingPolicy {
  def deferStages(context: StageWaveContext): Seq[StageDeferral]
}

private[sql] object QueryStageSchedulingPolicy {
  def effectivePolicies(
      registered: Seq[QueryStageSchedulingPolicy],
      conf: SQLConf): Seq[QueryStageSchedulingPolicy] = {
    if (conf.getConf(SQLConf.ADAPTIVE_BUILD_FIRST_STAGE_SCHEDULING_ENABLED) &&
        !registered.contains(BuildFirstStageSchedulingPolicy)) {
      registered :+ BuildFirstStageSchedulingPolicy
    } else {
      registered
    }
  }
}

/**
 * Built-in AQE wave-scheduling policy that defers shuffled join probe exchanges behind their
 * build-side exchanges so empty-build pruning, dynamic broadcast conversion, and runtime skew
 * detection complete before launching the probe stage.
 */
@Unstable
object BuildFirstStageSchedulingPolicy extends QueryStageSchedulingPolicy {
  private[sql] def joinBuildAndProbe(join: ShuffledJoin, conf: SQLConf): (SparkPlan, SparkPlan) = {
    join match {
      case shj: ShuffledHashJoinExec =>
        if (shj.buildSide == BuildLeft) (shj.left, shj.right) else (shj.right, shj.left)
      case smj: SortMergeJoinExec =>
        smj.joinType match {
          case LeftOuter | LeftSemi | LeftAnti => (smj.right, smj.left)
          case RightOuter => (smj.left, smj.right)
          case Inner =>
            val defaultBytes = BigInt(conf.defaultSizeInBytes)
            val leftBytes = smj.left.logicalLink.map(_.stats.sizeInBytes).getOrElse(defaultBytes)
            val rightBytes = smj.right.logicalLink.map(_.stats.sizeInBytes).getOrElse(defaultBytes)
            if (leftBytes < rightBytes) (smj.left, smj.right) else (smj.right, smj.left)
          case _ => (smj.right, smj.left)
        }
    }
  }

  private def collectReadyRefs(
      plan: SparkPlan,
      readyById: Map[Int, ReadyExchangeRef]): Seq[ReadyExchangeRef] = plan match {
    case _: QueryStageExec => Nil
    case e: Exchange if readyById.contains(e.id) => Seq(readyById(e.id))
    case other => other.children.flatMap(collectReadyRefs(_, readyById))
  }

  override def deferStages(context: StageWaveContext): Seq[StageDeferral] = {
    if (context.readyExchanges.size <= 1) return Nil
    val readyById = context.readyExchanges.iterator.map(r => r.exchange.id -> r).toMap
    val deferrals = mutable.ArrayBuffer.empty[StageDeferral]
    def visit(p: SparkPlan): Unit = p match {
      case _: QueryStageExec =>
      case j: ShuffledJoin =>
        val (buildPlan, probePlan) = joinBuildAndProbe(j, context.conf)
        val buildRefs = collectReadyRefs(buildPlan, readyById)
        val probeRefs = collectReadyRefs(probePlan, readyById)
        if (buildRefs.nonEmpty && probeRefs.nonEmpty) {
          val gates: Set[WaveRef] = buildRefs.toSet
          probeRefs.filterNot(gates).foreach { probeRef =>
            deferrals += StageDeferral(probeRef, gates, priority = 10)
          }
        }
        j.children.foreach(visit)
      case other =>
        other.children.foreach(visit)
    }
    visit(context.plan)
    deferrals.toSeq
  }
}

/**
 * Convenience extension installer registering both [[SelectivePipelinedPlacementPolicy]] and
 * [[BuildFirstStageSchedulingPolicy]] on a `SparkSession`.
 */
@Unstable
object SelectivePipelinedExecutionExtension extends (SparkSessionExtensions => Unit) {
  override def apply(extensions: SparkSessionExtensions): Unit = {
    extensions.injectPipelinedExchangePlacementPolicy(_ => SelectivePipelinedPlacementPolicy)
    extensions.injectQueryStageSchedulingPolicy(_ => BuildFirstStageSchedulingPolicy)
  }
}

private[adaptive] object StageWaveScheduler {
  def resolve(
      context: StageWaveContext,
      policies: Seq[QueryStageSchedulingPolicy]): WaveResolution = {
    val ready = context.readyExchanges
    val order = ready.zipWithIndex.toMap
    val live = (context.inFlight ++ context.mandatoryLaunches).collect {
      case s: StageRef if !s.stage.isMaterialized => s: WaveRef
    }.toSet ++ ready
    val waits = mutable.HashMap.empty[ReadyExchangeRef, StageDeferral]
    policies.foreach(_.deferStages(context).foreach { advice =>
      val ref = advice.exchange
      if (order.contains(ref)) {
        val gates = (advice.gates - ref).intersect(live)
        if (gates.nonEmpty) {
          val merged = waits.get(ref) match {
            case Some(prev) => StageDeferral(ref, prev.gates ++ gates,
              math.max(prev.priority, advice.priority))
            case None => advice.copy(gates = gates)
          }
          waits(ref) = merged
        }
      }
    })
    if (waits.isEmpty) return WaveResolution()

    // Kosaraju on waiting vertices only. Keep the full gate sets for the closure check:
    // an edge to a running stage or to a launchable exchange is also an exit. Use explicit
    // stacks since a policy can chain arbitrarily many siblings even in a shallow plan.
    val edges = waits.iterator.map { case (v, wait) =>
      v -> wait.gates.collect { case r: ReadyExchangeRef if waits.contains(r) => r }
    }.toMap
    val reverse = edges.iterator.flatMap { case (v, deps) => deps.iterator.map(_ -> v) }
      .toList.groupMap(_._1)(_._2)
    val visited = mutable.HashSet.empty[ReadyExchangeRef]
    val finished = mutable.ArrayBuffer.empty[ReadyExchangeRef]
    val stack = mutable.Stack.empty[(ReadyExchangeRef, Iterator[ReadyExchangeRef])]
    edges.keysIterator.foreach { root =>
      if (visited.add(root)) {
        stack.push((root, edges(root).iterator))
        while (stack.nonEmpty) {
          val (v, children) = stack.top
          if (children.hasNext) {
            val child = children.next()
            if (visited.add(child)) stack.push((child, edges(child).iterator))
          } else {
            finished += v
            stack.pop()
          }
        }
      }
    }
    val broken = mutable.HashSet.empty[ReadyExchangeRef]
    finished.reverseIterator.foreach { root =>
      if (visited.remove(root)) {
        val component = mutable.HashSet(root)
        val pending = mutable.Stack(root)
        while (pending.nonEmpty) {
          reverse.getOrElse(pending.pop(), Nil).foreach { v =>
            if (visited.remove(v)) {
              component += v
              pending.push(v)
            }
          }
        }
        if (component.size > 1 && component.forall { v =>
            edges(v).size == waits(v).gates.size && edges(v).forall(component)
          }) {
          broken += component.minBy { v =>
            (!v.exchange.isInstanceOf[BroadcastExchangeLike], waits(v).priority, order(v))
          }
        }
      }
    }
    val (breaks, deferred) = ready.flatMap(waits.get).partition(d => broken(d.exchange))
    WaveResolution(deferred, breaks)
  }
}
