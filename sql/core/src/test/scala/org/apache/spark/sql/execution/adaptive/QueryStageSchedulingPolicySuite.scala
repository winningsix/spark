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

import java.util.concurrent.{ConcurrentLinkedQueue, CyclicBarrier, TimeUnit}

import scala.concurrent.{ExecutionContext, Future}
import scala.concurrent.duration._
import scala.jdk.CollectionConverters._

import org.apache.spark.SparkException
import org.apache.spark.sql.{LocalSparkSession, Row, SparkSessionExtensions}
import org.apache.spark.sql.catalyst.plans.PlanTest
import org.apache.spark.sql.catalyst.plans.logical.CTERelationDef
import org.apache.spark.sql.catalyst.plans.physical.{IdentityBroadcastMode, SinglePartition}
import org.apache.spark.sql.catalyst.rules.Rule
import org.apache.spark.sql.classic.{Dataset, SparkSession}
import org.apache.spark.sql.execution.{ColumnarRule, SparkPlan}
import org.apache.spark.sql.execution.exchange._
import org.apache.spark.sql.execution.joins.{ShuffledHashJoinExec, SortMergeJoinExec}
import org.apache.spark.sql.internal.SQLConf
import org.apache.spark.util.ThreadUtils

class QueryStageSchedulingPolicySuite extends PlanTest with LocalSparkSession
    with AdaptiveSparkPlanHelper {
  private val join = "SELECT /*+ SHUFFLE_HASH(b) */ a.id FROM range(0, 20, 1, 2) a " +
    "JOIN range(0, 4, 1, 2) b ON a.id = b.id"

  private def withSession(ext: SparkSessionExtensions => Unit)(f: SparkSession => Unit): Unit = {
    val session = SparkSession.builder().master("local[6]").appName(getClass.getSimpleName)
      .config("spark.ui.enabled", "false")
      .config("spark.shuffle.manager.incremental",
        "org.apache.spark.shuffle.local.pipelined.PipelinedChannelShuffleManager")
      .withExtensions(ext).getOrCreate()
    spark = session
    withSQLConf(
        SQLConf.SHUFFLE_PARTITIONS.key -> "2",
        SQLConf.EXCHANGE_REUSE_ENABLED.key -> "true",
        SQLConf.COALESCE_PARTITIONS_ENABLED.key -> "false",
        SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "-1",
        SQLConf.ADAPTIVE_AUTO_BROADCASTJOIN_THRESHOLD.key -> "-1",
        SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
        SQLConf.LOCAL_PIPELINED_SHUFFLE_ENABLED.key -> "false")(f(session))
  }

  private def buildFirst(w: StageWaveContext): Seq[StageDeferral] = w.readyExchanges match {
    case Seq(probe, build) => Seq(StageDeferral(probe, Set(build)))
    case _ => Nil
  }

  test("no scheduling policy leaves ordinary stage creation and exchange reuse intact") {
    withSession(_ => ()) { session =>
      assert(session.sessionState.adaptiveRulesHolder.queryStageSchedulingPolicies.isEmpty)
      assert(!session.extensions.hasOptimizerOrPlannerExtensions)
      val df = session.sql(join)
      assert(df.collect().map(_.getLong(0)).sorted.toSeq == (0L until 4L))
      assert(collect(df.queryExecution.executedPlan) {
        case s: ShuffleQueryStageExec => s.isMaterialized
      } == Seq(true, true))
    }
  }

  test("BSP build first with independent cloned sessions and concurrent action histories") {
    val barrier = new CyclicBarrier(2)
    val waves = new ConcurrentLinkedQueue[StageWaveContext]()
    withSession { ext =>
      ext.injectQueryStageSchedulingPolicy(session => w => {
        assert(w.plan.session eq session)
        assert(!w.isSubquery && !w.isSharedCTEPlan)
        assert(!w.conf.getConf(SQLConf.LOCAL_PIPELINED_SHUFFLE_ENABLED))
        waves.add(w)
        if (w.readyExchanges.size == 2) {
          assert(w.lastWaveResolution == WaveResolution())
          barrier.await(30, TimeUnit.SECONDS)
        }
        buildFirst(w)
      })
    } { session =>
      val clone = session.cloneSession()
      assert(session.extensions.hasOptimizerOrPlannerExtensions)
      def policy(s: SparkSession): Seq[QueryStageSchedulingPolicy] =
        s.sessionState.adaptiveRulesHolder.queryStageSchedulingPolicies
      assert(policy(clone).head ne policy(session).head)
      implicit val ec: ExecutionContext = ExecutionContext.global
      for (s <- Seq(session, clone)) {
        waves.clear()
        val queries = Seq.fill(2)(Future(s.withActive { s.sql(join).collect() }))
        queries.foreach { q =>
          assert(ThreadUtils.awaitResult(q, 60.seconds).map(_.getLong(0)).sorted.toSeq ==
            (0L until 4L))
        }
        val first = waves.asScala.filter(_.readyExchanges.size == 2).toList
        val second = waves.asScala.filter(_.readyExchanges.size == 1).toList
        assert(first.size == 2 && second.size == 2)
        assert(second.map(_.lastWaveResolution.deferred.head.exchange).toSet ==
          first.map(_.readyExchanges.head).toSet)
        second.foreach { w =>
          val last = w.lastWaveResolution
          assert(last.completedGates == last.deferred.head.gates)
          assert(last.cycleBreaks.isEmpty && w.materializedStages.size == 1)
          assert(w.plan.collectFirst {
            case j: ShuffledHashJoinExec => j.right.isInstanceOf[ShuffleQueryStageExec]
          }.contains(true))
        }
      }
    }
  }

  test("closed SCCs exclude downstream waiters, honor exits, priority and broadcast order") {
    withSession(_ => ()) { session =>
      val leaf = session.range(2).queryExecution.sparkPlan
      def ref(): ReadyExchangeRef =
        new ReadyExchangeRef(ShuffleExchangeExec(SinglePartition, leaf))
      val z = ref()
      val x = ref()
      val y = ref()
      val t = ref()
      val b = new ReadyExchangeRef(BroadcastExchangeExec(IdentityBroadcastMode, leaf))
      val stage = ShuffleQueryStageExec(1, x.plan, x.plan.canonicalized)
      val running = new StageRef(stage)
      val w = StageWaveContext(leaf, Seq(z, x, y, t, b), Seq(running), Nil, Nil,
        WaveResolution(), session.sessionState.conf, false, false)
      def resolve(groups: Seq[StageDeferral]*): WaveResolution =
        StageWaveScheduler.resolve(w, groups.map(g => (_: StageWaveContext) => g))
      val downstream = StageDeferral(z, Set(x), -100)
      val xy = StageDeferral(x, Set(y))
      val yx = StageDeferral(y, Set(x))
      val pair = Seq(downstream, xy, yx)
      assert(resolve(pair) == WaveResolution(Seq(downstream, yx), Seq(xy)))
      val triple = Seq(downstream, xy, StageDeferral(y, Set(t)), StageDeferral(t, Set(x)))
      assert(resolve(triple) == WaveResolution(triple.filterNot(_ == xy), Seq(xy)))
      val high = StageDeferral(x, Set(y), 10)
      assert(resolve(Seq(high), pair) == WaveResolution(Seq(downstream, high), Seq(yx)))
      val broadcast = StageDeferral(b, Set(t), 100)
      val both = resolve(pair, Seq(broadcast, StageDeferral(t, Set(b))))
      assert(both.cycleBreaks == Seq(xy, broadcast))
      val extra = StageDeferral(x, Set(running), 2)
      val open = resolve(pair, Seq(extra))
      assert(open.cycleBreaks.isEmpty)
      assert(open.deferred(1) == StageDeferral(x, Set(y, running), 2))
      assert(resolve(pair, Seq(StageDeferral(y, Set(t)))).cycleBreaks.isEmpty)
      stage.resultOption.set(Some(null))
      val stale = new ReadyExchangeRef(x.exchange)
      val ignored = Seq(StageDeferral(stale, Set(x)), StageDeferral(x, Set(x, stale, running)))
      assert(resolve(ignored) == WaveResolution())
    }
  }

  test("cycle resolution reports only the broken wait and the gates that really completed") {
    val waves = new ConcurrentLinkedQueue[StageWaveContext]()
    withSession(_.injectQueryStageSchedulingPolicy(_ => w => {
      waves.add(w)
      w.readyExchanges match {
        case Seq(x, y) => Seq(StageDeferral(x, Set(y)), StageDeferral(y, Set(x)))
        case _ => Nil
      }
    })) { session =>
      assert(session.sql(join).collect().length == 4)
      val Seq(x, y) = waves.remove().readyExchanges
      assert(waves.remove().lastWaveResolution ==
        WaveResolution(Seq(StageDeferral(y, Set(x))), Seq(StageDeferral(x, Set(y))), Set(x)))
    }
  }

  test("cache hits expose fresh parents in both orders and pending aliases are mandatory") {
    val waves = new ConcurrentLinkedQueue[StageWaveContext]()
    withSession(_.injectQueryStageSchedulingPolicy(_ => w => {
      waves.add(w)
      w.mandatoryLaunches.headOption.toSeq.flatMap { gate =>
        w.readyExchanges.map(StageDeferral(_, Set(gate)))
      }
    })) { session =>
      for (reverse <- Seq(false, true); complete <- Seq(false, true)) {
        waves.clear()
        val branches = Seq(4, 5).map(n =>
          s"SELECT sum(id) FROM (SELECT /*+ REPARTITION(2, id) */ id FROM range(0,$n,1,2))")
        val df = session.sql((if (reverse) branches.reverse else branches).mkString(" UNION ALL "))
        val aqe = df.queryExecution.executedPlan.asInstanceOf[AdaptiveSparkPlanExec]
        val inputs = aqe.initialPlan.collect {
          case s: ShuffleExchangeExec if s.shuffleOrigin == REPARTITION_BY_NUM => s
        }
        assert(inputs.size == 2)
        val cached = inputs(if (reverse) 1 else 0)
        val stage = ShuffleQueryStageExec(99, cached, cached.canonicalized)
        if (complete) {
          stage.resultOption.set(Some(ThreadUtils.awaitResult(stage.materialize(), 30.seconds)))
        }
        aqe.context.stageCache.put(cached.canonicalized, stage)
        assert(df.collect().map(_.getLong(0)).sorted.toSeq == Seq(6L, 10L))
        val first = waves.remove()
        assert(!first.readyExchanges.exists(_.exchange eq cached))
        if (complete) {
          val single = first.readyExchanges.map(_.exchange.outputPartitioning == SinglePartition)
          assert(single == Seq(!reverse, reverse))
          assert(first.materializedStages.size == 1)
        } else {
          assert(first.mandatoryLaunches.size == 1 && first.readyExchanges.size == 1)
          val next = waves.remove()
          assert(next.lastWaveResolution.completedGates == first.mandatoryLaunches.toSet)
          assert(next.readyExchanges.size == 2)
        }
      }
    }
  }

  test("a completed cache hit between discovery and launch wakes the deferred probe") {
    val waves = new ConcurrentLinkedQueue[StageWaveContext]()
    var publish: () => Unit = () => fail("cache entry not ready")
    withSession(_.injectQueryStageSchedulingPolicy(_ => w => {
      waves.add(w)
      if (w.readyExchanges.size == 2) publish()
      buildFirst(w)
    })) { session =>
      val df = session.sql(join)
      val aqe = df.queryExecution.executedPlan.asInstanceOf[AdaptiveSparkPlanExec]
      val build = aqe.initialPlan.collectFirst { case j: ShuffledHashJoinExec => j.right }.get
      val stage = ShuffleQueryStageExec(99, build, build.canonicalized)
      stage.resultOption.set(Some(ThreadUtils.awaitResult(stage.materialize(), 30.seconds)))
      // Simulate a concurrent adaptive plan winning the second cache lookup. No stage will
      // issue a completion event for this hit, so AQE must rediscover the frontier immediately.
      publish = () => aqe.context.stageCache.put(build.canonicalized, stage)
      assert(df.collect().map(_.getLong(0)).sorted.toSeq == (0L until 4L))
      val Seq(probe, gate) = waves.remove().readyExchanges
      val next = waves.remove()
      assert(next.readyExchanges.size == 1 && next.materializedStages.size == 1)
      assert(next.lastWaveResolution ==
        WaveResolution(Seq(StageDeferral(probe, Set(gate))), completedGates = Set(gate)))
    }
  }

  test("shared CTE reads launch unconditionally with a separate inner wave history") {
    val waves = new ConcurrentLinkedQueue[StageWaveContext]()
    withSession(_.injectQueryStageSchedulingPolicy(_ => w => {
      waves.add(w)
      Nil
    })) { session =>
      withSQLConf(SQLConf.REPLACE_CTE_REF_WITH_CTE_REUSE.key -> "true") {
        val plan = session.sql(s"WITH t AS ($join) SELECT * FROM t UNION ALL SELECT * FROM t")
          .queryExecution.analyzed.transformWithSubqueries {
            case d: CTERelationDef => d.copy(forceSkipInline = true)
          }
        assert(Dataset.ofRows(session, plan).collect().length == 8)
        assert(waves.asScala.exists(_.mandatoryLaunches.count(
          _.plan.isInstanceOf[CTEReuseQueryStageExec]) == 2))
        assert(waves.asScala.exists(w => w.isSharedCTEPlan && w.readyExchanges.nonEmpty))
      }
    }
  }

  test("cancellation of a build never creates the deferred probe stage") {
    val waves = new ConcurrentLinkedQueue[StageWaveContext]()
    withSession { ext =>
      ext.injectQueryStageSchedulingPolicy(_ => w => {
        waves.add(w)
        buildFirst(w)
      })
      ext.injectColumnar(_ => new ColumnarRule {
        override def postColumnarTransitions: Rule[SparkPlan] = p => {
          p.foreach { case s: ShuffleExchangeExec => s.cancelShuffleJob(None); case _ => }
          p
        }
      })
    } { session =>
      withSQLConf(SQLConf.WHOLESTAGE_CODEGEN_ENABLED.key -> "false") {
        val df = session.sql(join)
        val aqe = df.queryExecution.executedPlan.asInstanceOf[AdaptiveSparkPlanExec]
        val error = intercept[SparkException](df.collect())
        assert(error.getMessage.contains("Shuffle cancelled"))
        assert(waves.size == 1)
        val Seq(probe, build) = waves.remove().readyExchanges
        assert(!aqe.context.stageCache.contains(probe.exchange.canonicalized))
        assert(aqe.context.stageCache.contains(build.exchange.canonicalized))
      }
    }
  }

  test("hybrid placement cuts the build before prep and pipelines only the result suffix") {
    val events = new ConcurrentLinkedQueue[String]()
    withSession { ext =>
      ext.injectQueryStagePrepRule(_ => p => { events.add("prep"); p })
      ext.injectPipelinedExchangePlacementPolicy(_ => new PipelinedExchangePlacementPolicy {
        override def selectSubgroupBarrierIds(
            ids: Set[Int], p: SparkPlan, aqe: Boolean, conf: SQLConf): Set[Int] = {
          events.add("placement")
          p.collect { case j: ShuffledHashJoinExec => j.right.id }.toSet.intersect(ids)
        }
      })
      ext.injectQueryStageSchedulingPolicy(_ => w => {
        events.add(if (w.lastWaveResolution.completedGates.nonEmpty) "completed" else "wave")
        assert(w.readyExchanges.forall(_.exchange.containsTag(
          PipelinedExchangePlacementPolicy.barrier)), s"$events ${w.plan}")
        buildFirst(w)
      })
    } { session =>
      withSQLConf(SQLConf.LOCAL_PIPELINED_SHUFFLE_ENABLED.key -> "true") {
        val df = session.sql(s"SELECT sum(id) FROM ($join)")
        assert(df.collect().toSeq == Seq(Row(6L)))
        assert(events.asScala.take(3).toList == List("placement", "prep", "wave"))
        assert(events.contains("completed"))
        val plan = df.queryExecution.executedPlan
        assert(collect(plan) { case s: ShuffleExchangeExec => s.pipelined } ==
          Seq(true, false, false))
      }
    }
  }

  test("built-in selective cost gate preserves CoalesceShufflePartitions on small stages") {
    withSession(_ => ()) { session =>
      withSQLConf(
          SQLConf.LOCAL_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.COALESCE_PARTITIONS_ENABLED.key -> "true",
          SQLConf.ADVISORY_PARTITION_SIZE_IN_BYTES.key -> "64MB",
          SQLConf.SHUFFLE_PARTITIONS.key -> "4",
          SQLConf.PIPELINED_SHUFFLE_SELECTIVE_COST_GATE_ENABLED.key -> "true",
          SQLConf.PIPELINED_SHUFFLE_MIN_STAGE_SIZE_IN_BYTES.key -> "64MB") {
        val smallDf = session.sql("SELECT id % 4 AS k, count(*) FROM range(0, 40, 1, 2) GROUP BY k")
        assert(smallDf.collect().map(_.getLong(1)).toSeq == Seq(10L, 10L, 10L, 10L))
        val smallPlan = smallDf.queryExecution.executedPlan
        assert(collect(smallPlan) { case s: ShuffleExchangeExec => s.pipelined } == Seq(false))
        val reads = collect(smallPlan) { case r: AQEShuffleReadExec => r }
        assert(reads.nonEmpty && reads.forall(_.outputPartitioning.numPartitions == 1))
      }

      withSQLConf(
          SQLConf.LOCAL_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.COALESCE_PARTITIONS_ENABLED.key -> "true",
          SQLConf.SHUFFLE_PARTITIONS.key -> "2",
          SQLConf.PIPELINED_SHUFFLE_SELECTIVE_COST_GATE_ENABLED.key -> "true",
          SQLConf.PIPELINED_SHUFFLE_MIN_STAGE_SIZE_IN_BYTES.key -> "1b") {
        val largeDf = session.sql("SELECT id % 4 AS k, count(*) FROM range(0, 40, 1, 2) GROUP BY k")
        assert(largeDf.collect().map(_.getLong(1)).toSeq == Seq(10L, 10L, 10L, 10L))
        assert(collect(largeDf.queryExecution.executedPlan) {
          case s: ShuffleExchangeExec => s.pipelined
        } == Seq(true))
      }
    }
  }

  test("build-first scheduling prunes empty-build probes and preserves OptimizeSkewedJoin") {
    withSession(SelectivePipelinedExecutionExtension) { session =>
      // 1. Empty build side prunes the deferred probe shuffle without creating its stage.
      val emptyJoinDf = session.sql(
        """SELECT /*+ SHUFFLE_HASH(b) */ a.id
          |FROM range(0, 100, 1, 2) a
          |JOIN (SELECT id FROM range(0, 10, 1, 2) WHERE id > 100) b
          |ON a.id = b.id""".stripMargin)
      val emptyAqe = emptyJoinDf.queryExecution.executedPlan.asInstanceOf[AdaptiveSparkPlanExec]
      val probeExchange = emptyAqe.initialPlan.collectFirst {
        case j: ShuffledHashJoinExec => j.left.asInstanceOf[ShuffleExchangeExec]
      }.get
      assert(emptyJoinDf.collect().isEmpty)
      assert(!emptyAqe.context.stageCache.contains(probeExchange.canonicalized))

      // 2. Skewed join preserves OptimizeSkewedJoin on materialized inputs while pipelining
      // the SinglePartition aggregation suffix above the join.
      withSQLConf(
          SQLConf.LOCAL_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.SKEW_JOIN_ENABLED.key -> "true",
          SQLConf.SKEW_JOIN_SKEWED_PARTITION_THRESHOLD.key -> "800b",
          SQLConf.SKEW_JOIN_SKEWED_PARTITION_FACTOR.key -> "2.0",
          SQLConf.ADVISORY_PARTITION_SIZE_IN_BYTES.key -> "2500b",
          SQLConf.SHUFFLE_PARTITIONS.key -> "3") {
        val query =
          """SELECT sum(va + vb) FROM (
            |  SELECT /*+ MERGE(a, b) */ a.v AS va, b.v AS vb
            |  FROM (SELECT CASE WHEN id < 450 THEN 0L ELSE id END AS k, id AS v
            |        FROM range(0, 500, 1, 4)) a
            |  JOIN (SELECT id % 10 AS k, id AS v FROM range(0, 20, 1, 2)) b
            |  ON a.k = b.k
            |)""".stripMargin
        val skewedDf = session.sql(query)
        val control = withSQLConf(SQLConf.LOCAL_PIPELINED_SHUFFLE_ENABLED.key -> "false") {
          session.sql(query).collect().toSeq
        }
        assert(skewedDf.collect().toSeq == control)
        val executed = skewedDf.queryExecution.executedPlan
        val smjs = collect(executed) { case j: SortMergeJoinExec => j }
        assert(smjs.nonEmpty && smjs.forall(_.isSkewJoin))
        assert(collect(executed) { case s: ShuffleExchangeExec => s.pipelined } ==
          Seq(true, false, false))
      }
    }
  }

  test("standalone 2-way SHUFFLE_HASH join cuts build in wave 1 and pipelines probe in wave 2") {
    val waves = new ConcurrentLinkedQueue[StageWaveContext]()
    withSession { ext =>
      SelectivePipelinedExecutionExtension(ext)
      ext.injectQueryStageSchedulingPolicy(_ => w => {
        waves.add(w)
        Nil
      })
    } { session =>
      withSQLConf(SQLConf.LOCAL_PIPELINED_SHUFFLE_ENABLED.key -> "true") {
        // Test both full build partitions and a sparse build with an empty partition so Wave 2
        // exercises pipelined probe execution and empty-build probe draining.
        for ((buildRows, expected) <- Seq(4 -> (0L until 4L), 1 -> Seq(0L))) {
          waves.clear()
          val df = session.sql(
            s"""SELECT /*+ SHUFFLE_HASH(b) */ a.id
               |FROM range(0, 20, 1, 2) a
               |JOIN range(0, $buildRows, 1, 2) b ON a.id = b.id""".stripMargin)
          assert(df.collect().map(_.getLong(0)).sorted.toSeq == expected)

          // Wave 1 saw both join inputs tagged as barriers and deferred probe behind build;
          // Wave 2 pipelined probe inline so no second non-result wave was needed.
          assert(waves.size == 1)
          val first = waves.remove()
          assert(first.readyExchanges.size == 2)
          assert(first.readyExchanges.forall(_.exchange.containsTag(
            PipelinedExchangePlacementPolicy.barrier)))

          val executed = df.queryExecution.executedPlan
          val shj = collect(executed) { case j: ShuffledHashJoinExec => j }.head
          val probeExchanges = collect(shj.left) { case s: ShuffleExchangeExec => s }
          val buildStages = collect(shj.right) { case q: ShuffleQueryStageExec => q }
          assert(probeExchanges.size == 1 && probeExchanges.head.pipelined)
          assert(buildStages.size == 1 && buildStages.head.isMaterialized)
          assert(buildStages.head.shuffle.containsTag(PipelinedExchangePlacementPolicy.barrier))
          assert(collect(executed) { case s: ShuffleExchangeExec => s.pipelined } ==
            Seq(true, false))
        }
      }
    }
  }
}
