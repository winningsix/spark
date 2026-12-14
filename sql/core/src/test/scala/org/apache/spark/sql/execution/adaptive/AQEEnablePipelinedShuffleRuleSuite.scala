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

import org.apache.spark.SparkEnv
import org.apache.spark.internal.config
import org.apache.spark.sql.QueryTest
import org.apache.spark.sql.catalyst.expressions.{Alias, And, AttributeReference, BloomFilterMightContain, EqualTo, GreaterThan, In, Literal, Not}
import org.apache.spark.sql.catalyst.expressions.aggregate.Sum
import org.apache.spark.sql.catalyst.optimizer.{BuildLeft, BuildRight, InjectRuntimeFilter, JoinSelectionHelper}
import org.apache.spark.sql.catalyst.plans.{Inner, LeftSemi}
import org.apache.spark.sql.catalyst.plans.logical.{Aggregate, Filter, Join, JoinHint, LeafNode, Project, Statistics}
import org.apache.spark.sql.catalyst.plans.physical.{HashPartitioning, SinglePartition}
import org.apache.spark.sql.execution.{FilterExec, ProjectExec, SparkPlan, SubqueryAdaptiveBroadcastExec, TakeOrderedAndProjectExec, UnionExec}
import org.apache.spark.sql.execution.exchange.{BroadcastExchangeExec, ReusedExchangeExec,
  ShuffleExchangeExec}
import org.apache.spark.sql.execution.joins.{HashedRelationBroadcastMode, ShuffledHashJoinExec, SortMergeJoinExec}
import org.apache.spark.sql.internal.SQLConf
import org.apache.spark.sql.test.SharedSparkSession
import org.apache.spark.sql.types.{IntegerType, LongType}

/** Plan-level coverage of the conservative AQE channel eligibility policy. */
class AQEEnablePipelinedShuffleRuleSuite extends QueryTest with SharedSparkSession {

  private def exchangesWithPipelined(plan: SparkPlan): Seq[Boolean] =
    plan.collect { case s: ShuffleExchangeExec => s.pipelined }

  test("the local opt-in does not enable the distributed transport") {
    assert(!SparkEnv.get.pipelinedShuffleManager.requiresSingleExecutor)
    for (local <- Seq(false, true); distributed <- Seq(false, true)) {
      withSQLConf(
          "spark.sql.shuffle.localPipelined.enabled" -> local.toString,
          "spark.sql.shuffle.distributedPipelined.enabled" -> distributed.toString,
          "spark.sql.adaptive.pipelinedShuffle.fullPlan.enabled" -> "true") {
        val leaf = spark.range(10).queryExecution.executedPlan
        val exchange = ShuffleExchangeExec(HashPartitioning(leaf.output, 4), leaf)
        val rewritten = AQEEnablePipelinedShuffle.apply(exchange)
        assert(exchangesWithPipelined(rewritten) === Seq(distributed))
      }
    }
  }

  test("a regular sibling prevents a mixed pipelined job") {
    // A free candidate and its blocked twin would form a mixed job. The regular sibling must
    // remain recoverable across actions, so the entire plan must retain regular shuffles.
    withSQLConf("spark.sql.exchange.reuse" -> "false") {
      import testImplicits._
      val leaf = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
      val hp = HashPartitioning(leaf.output, 4)

      val otherLeaf = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan

      // E1: free twin as a UnionExec child
      val freeTwin = ShuffleExchangeExec(hp, leaf)

      // E2: blocked twin inside the join's left input (same partitioning, same leaf child)
      val blockedTwin = ShuffleExchangeExec(hp, leaf)
      // Join with E2 on the left, otherLeaf on the right (asymmetric, so no join-paired flip)
      val join = SortMergeJoinExec(
        leaf.output, otherLeaf.output, Inner, None, blockedTwin, otherLeaf)

      // A candidate and a blocked sibling must not become a mixed result job.
      val root = UnionExec(Seq(freeTwin, join))

      val rule = AQEEnablePipelinedShuffle
      val flipped = rule.flipEligibleExchanges(root)

      val flippedUnion = flipped match {
        case u: UnionExec => u
        case other => fail(s"expected a top UnionExec; got:\n$other")
      }
      assert(exchangesWithPipelined(flippedUnion) == Seq(false, false),
        s"both branches must stay regular so the sibling can recover lost outputs: $flipped")
    }
  }

  test("an eligible exchange beside a CTE reuse stage stays regular") {
    // A replan can leave an unstaged eligible exchange beside a CTE reuse stage. The stage's
    // shuffle is materialized by its inner adaptive plan, which the regular-prefix check cannot
    // see through, so the stage itself must count as a regular prefix. Every branch is
    // single-partition and the union reports a single partition, so the plan fits the shared
    // session's local task slots and only that guard keeps the exchange regular.
    withSQLConf(SQLConf.UNION_OUTPUT_PARTITIONING.key -> "true") {
      import testImplicits._
      def oneRow(): SparkPlan =
        spark.range(0, 1, 1, 1).select($"id" as Symbol("k")).queryExecution.sparkPlan
      def flipUnion(sibling: SparkPlan): SparkPlan = {
        val leaf = oneRow()
        assert(leaf.outputPartitioning == SinglePartition && sibling.outputPartitioning ==
          SinglePartition, s"expected single-partition branches: $leaf\n$sibling")
        AQEEnablePipelinedShuffle.flipEligibleExchanges(
          UnionExec(Seq(ShuffleExchangeExec(SinglePartition, leaf), sibling)))
      }

      // Control: beside a plain one-partition leaf, the exchange is flipped.
      val control = flipUnion(oneRow())
      assert(exchangesWithPipelined(control) == Seq(true),
        s"expected the exchange beside a plain leaf to be pipelined: $control")

      val body = oneRow()
      val inner = AdaptiveSparkPlanExec(
        body, AdaptiveExecutionContext(spark, spark.range(1).queryExecution), Nil,
        isSubquery = true)
      val stage = CTEReuseQueryStageExec(0, inner, body.output, body.canonicalized)
      val flipped = flipUnion(stage)
      assert(exchangesWithPipelined(flipped) == Seq(false),
        s"an exchange beside a CTE reuse stage must stay regular: $flipped")
    }
  }

  test("full-plan mode changes exchange transport without changing the join operator") {
    withSQLConf(
        "spark.sql.shuffle.distributedPipelined.enabled" -> "true",
        "spark.sql.adaptive.pipelinedShuffle.fullPlan.enabled" -> "true",
        "spark.sql.exchange.reuse" -> "false") {
      import testImplicits._
      val left = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
      val right = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
      val leftExchange = ShuffleExchangeExec(HashPartitioning(left.output, 4), left)
      val rightExchange = ShuffleExchangeExec(HashPartitioning(right.output, 4), right)
      val join = SortMergeJoinExec(
        left.output, right.output, Inner, None, leftExchange, rightExchange)

      val rewritten = AQEEnablePipelinedShuffle.apply(join)
      assert(rewritten.isInstanceOf[SortMergeJoinExec])
      assert(exchangesWithPipelined(rewritten) === Seq(true, true))
    }
  }

  test("a reused broadcast exchange does not block a pipelined shuffle") {
    withSQLConf(
        "spark.sql.shuffle.distributedPipelined.enabled" -> "true",
        "spark.sql.adaptive.pipelinedShuffle.fullPlan.enabled" -> "true") {
      import testImplicits._
      val leaf = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
      val shuffle = ShuffleExchangeExec(HashPartitioning(leaf.output, 4), leaf)
      val broadcast = BroadcastExchangeExec(
        HashedRelationBroadcastMode(leaf.output), leaf)
      val reusedBroadcast = ReusedExchangeExec(broadcast.output, broadcast)
      val plan = UnionExec(Seq(shuffle, reusedBroadcast))

      val rewritten = AQEEnablePipelinedShuffle.apply(plan)
      assert(exchangesWithPipelined(rewritten) === Seq(true))
      assert(rewritten.collect { case _: ReusedExchangeExec => true }.size === 1)
    }
  }

  test("a reused shuffle is rewired to one shared pipelined exchange") {
    withSQLConf(
        "spark.sql.shuffle.distributedPipelined.enabled" -> "true",
        "spark.sql.adaptive.pipelinedShuffle.fullPlan.enabled" -> "true") {
      import testImplicits._
      val leaf = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
      val shuffle = ShuffleExchangeExec(HashPartitioning(leaf.output, 4), leaf)
      val reused = ReusedExchangeExec(shuffle.output, shuffle)
      val plan = UnionExec(Seq(shuffle, reused))

      val rewritten = AQEEnablePipelinedShuffle.apply(plan).asInstanceOf[UnionExec]
      val rewrittenShuffle = rewritten.children.head.asInstanceOf[ShuffleExchangeExec]
      val rewrittenReuse = rewritten.children(1).asInstanceOf[ReusedExchangeExec]
      assert(rewrittenShuffle.pipelined)
      assert(rewrittenReuse.child.asInstanceOf[ShuffleExchangeExec].pipelined)
      assert(rewrittenReuse.child eq rewrittenShuffle,
        "the original and reused branches must share one pipelined exchange instance")
    }
  }

  test("prepared receive mode pipelines below a limit's hidden regular boundary") {
    val previousEnabled = SparkEnv.get.conf.get(
      config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED)
    val previousQueue = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY)
    val previousSharedConnections = SparkEnv.get.conf.get(
      config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED)
    val previousSharedServer = SparkEnv.get.conf.get(
      config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED)
    val previousWaitForAcks = SparkEnv.get.conf.get(
      config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, 1024L)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
    try {
      withSQLConf(
          "spark.sql.shuffle.distributedPipelined.enabled" -> "true",
          "spark.sql.adaptive.pipelinedShuffle.fullPlan.enabled" -> "true") {
        import testImplicits._
        val leaf = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
        val exchange = ShuffleExchangeExec(HashPartitioning(leaf.output, 4), leaf)
        val limit = TakeOrderedAndProjectExec(1, Nil, exchange.output, exchange)

        val rewritten = AQEEnablePipelinedShuffle.apply(limit)
        assert(rewritten.isInstanceOf[TakeOrderedAndProjectExec])
        assert(exchangesWithPipelined(rewritten) === Seq(true))
      }
    } finally {
      SparkEnv.get.conf.set(
        config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, previousEnabled)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, previousQueue)
      SparkEnv.get.conf.set(
        config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, previousSharedConnections)
      SparkEnv.get.conf.set(
        config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, previousSharedServer)
      SparkEnv.get.conf.set(
        config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, previousWaitForAcks)
    }
  }

  test("SubqueryAdaptiveBroadcastExec canonicalization ignores buildPlan divergence") {
    import testImplicits._
    val df1 = spark.range(10).select($"id" as Symbol("d1"))
    val df2 = spark.range(20).select($"id" as Symbol("d2"))
    val childPlan = df1.queryExecution.executedPlan
    val sub1 = SubqueryAdaptiveBroadcastExec(
      "dpp1", Seq(0), onlyInBroadcast = true, df1.queryExecution.optimizedPlan,
      Seq(childPlan.output.head), childPlan)(None)
    val sub2 = SubqueryAdaptiveBroadcastExec(
      "dpp2", Seq(0), onlyInBroadcast = true, df2.queryExecution.optimizedPlan,
      Seq(childPlan.output.head), childPlan)(None)
    assert(sub1.canonicalized === sub2.canonicalized)
  }

  test("unwrapped regular outer exchange keeps inner pipelined decision synchronized") {
    val prevRecv = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED)
    val prevQueue = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY)
    val prevConn = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED)
    val prevSrv = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED)
    val prevAck = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS)
    val fracKey = "spark.shuffle.streaming.maxConcurrentTaskFraction"
    val prevFrac = SparkEnv.get.conf.getOption(fracKey)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, 1024L)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
    SparkEnv.get.conf.set(fracKey, "10.0")
    try {
      withSQLConf(
          "spark.sql.shuffle.distributedPipelined.enabled" -> "true",
          "spark.sql.adaptive.pipelinedShuffle.fullPlan.enabled" -> "true",
          "spark.sql.exchange.reuse" -> "true",
          SQLConf.PIPELINED_SHUFFLE_NESTED_PROBE_ENABLED.key -> "true") {
        import testImplicits._
        val leaf1 = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
        val leaf2 = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
        val probe1 = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
        val probe2 = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
        val inner1 = ShuffleExchangeExec(HashPartitioning(leaf1.output, 1), leaf1)
        val inner2 = ShuffleExchangeExec(HashPartitioning(leaf2.output, 1), leaf2)
        val cond1 = GreaterThan(inner1.output.head, Literal(0L))
        val cond2 = GreaterThan(inner2.output.head, Literal(0L))
        val proj1 = ProjectExec(inner1.output, FilterExec(cond1, inner1))
        val proj2 = ProjectExec(inner2.output, FilterExec(cond2, inner2))
        val outer1 = ShuffleExchangeExec(HashPartitioning(proj1.output, 4), proj1)
        val outer2 = ShuffleExchangeExec(HashPartitioning(proj2.output, 4), proj2)
        val shj1 = ShuffledHashJoinExec(
          outer1.output, probe1.output, Inner, BuildLeft, None, outer1, probe1)
        val shj2 = ShuffledHashJoinExec(
          outer2.output, probe2.output, Inner, BuildLeft, None, outer2, probe2)
        val root = SortMergeJoinExec(shj1.output.take(1), shj2.output.take(1), Inner, None,
          shj1, shj2)
        val rewritten = AQEEnablePipelinedShuffle.apply(root)
        val outers = rewritten.collect {
          case s: ShuffleExchangeExec if s.child.isInstanceOf[ProjectExec] => s
        }
        assert(outers.size === 2)
        assert(outers.forall(!_.pipelined))
        assert(outers.head.canonicalized === outers(1).canonicalized)
        val innerFlags = outers.map(_.child.collect {
          case s: ShuffleExchangeExec => s.pipelined
        })
        assert(innerFlags === Seq(Seq(true), Seq(true)))
      }
    } finally {
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, prevRecv)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, prevQueue)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, prevConn)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, prevSrv)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, prevAck)
      prevFrac match {
        case Some(v) => SparkEnv.get.conf.set(fracKey, v)
        case None => SparkEnv.get.conf.remove(fracKey)
      }
    }
  }

  import AQEEnablePipelinedShuffleRuleSuite.SizedLeaf

  private def withM2Policy(pairs: (String, String)*)(f: => Unit): Unit = {
    withSQLConf(pairs: _*) {
      val prev = SQLConf.get.logicalJoinAndFilterPolicy
      SQLConf.get.setLogicalJoinAndFilterPolicy(M2JoinAndRuntimeFilterPolicy)
      try {
        f
      } finally {
        SQLConf.get.setLogicalJoinAndFilterPolicy(prev)
      }
    }
  }

  private def withM2ExtensionSession(pairs: (String, String)*)(
      f: org.apache.spark.sql.SparkSession => Unit): Unit = {
    val extSession = spark.newSession()
    val ext = new org.apache.spark.sql.SparkSessionExtensions()
    new PipelinedExecutionExtensions().apply(ext)
    val extField = classOf[org.apache.spark.sql.classic.SparkSession]
      .getDeclaredField("extensions")
    extField.setAccessible(true)
    extField.set(extSession, ext)
    extSession.withActive {
      pairs.foreach { case (k, v) => extSession.conf.set(k, v) }
      f(extSession)
    }
  }

  test("widened runtime bloom filter requires selective creation filter under AQE") {
    withM2Policy(
        SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
        SQLConf.RUNTIME_BLOOM_FILTER_ENABLED.key -> "true",
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
        SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "-1") {
      def hasBloom(p: org.apache.spark.sql.catalyst.plans.logical.LogicalPlan): Boolean =
        p.exists {
          case Filter(cond, _) => cond.exists(_.isInstanceOf[BloomFilterMightContain])
          case _ => false
        }

      val fk = AttributeReference("fk", LongType)()
      val pk = AttributeReference("pk", LongType)()
      val flag = AttributeReference("flag", IntegerType)()
      val app = SizedLeaf(Seq(fk), BigInt(50L * 1024 * 1024 * 1024))
      val dim = SizedLeaf(Seq(pk, flag), BigInt(200L * 1024 * 1024))

      val unselectiveIn = In(flag, (1 to 6).map(Literal(_)))
      val unselectiveJoin = Join(
        app, Project(Seq(pk), Filter(unselectiveIn, dim)),
        Inner, Some(EqualTo(fk, pk)), JoinHint.NONE)
      assert(!hasBloom(InjectRuntimeFilter(unselectiveJoin)))

      val selectiveEq = EqualTo(flag, Literal(1))
      val selectiveJoin = Join(
        app, Project(Seq(pk), Filter(selectiveEq, dim)),
        Inner, Some(EqualTo(fk, pk)), JoinHint.NONE)
      assert(hasBloom(InjectRuntimeFilter(selectiveJoin)))
    }
  }

  test("pipelined hash join policy keeps SortMergeJoin when streamed side is SMJ on same keys") {
    object Helper extends JoinSelectionHelper
    withM2Policy(
        SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
        SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "10m") {
      val k1 = AttributeReference("k1", LongType)()
      val w1 = AttributeReference("w1", LongType)()
      val k2 = AttributeReference("k2", LongType)()
      val w2 = AttributeReference("w2", LongType)()
      val kr = AttributeReference("kr", LongType)()
      val f = AttributeReference("f", IntegerType)()

      val ws1 = SizedLeaf(Seq(k1, w1), BigInt(40L * 1024 * 1024 * 1024))
      val ws2 = SizedLeaf(Seq(k2, w2), BigInt(40L * 1024 * 1024 * 1024))
      val wsWh = Project(
        Seq(k1),
        Join(ws1, ws2, Inner, Some(And(EqualTo(k1, k2), Not(EqualTo(w1, w2)))), JoinHint.NONE))
      val wr = Project(
        Seq(kr),
        Filter(GreaterThan(f, Literal(0)), SizedLeaf(Seq(kr, f), BigInt(500L * 1024 * 1024))))
      val parentJoin = Join(wr, wsWh, Inner, Some(EqualTo(kr, k1)), JoinHint.NONE)

      assert(Helper.getShuffleHashJoinBuildSide(parentJoin, hintOnly = false, SQLConf.get).isEmpty)
    }
  }

  test("pipelined hash join policy recognizes post-aggregation HAVING selectivity") {
    object Helper extends JoinSelectionHelper
    withM2Policy(
        SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
        SQLConf.SHUFFLE_PARTITIONS.key -> "240",
        SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "10m") {
      val k1 = AttributeReference("k1", LongType)()
      val q1 = AttributeReference("q1", LongType)()
      val k2 = AttributeReference("k2", LongType)()
      val q2 = AttributeReference("q2", LongType)()
      val sumAttr = Alias(Sum(q2).toAggregateExpression(), "s")()

      val factProbe = SizedLeaf(Seq(k1, q1), BigInt(22L * 1024 * 1024 * 1024))
      val rawAggStage = SizedLeaf(Seq(k2, q2), BigInt(67L * 1024 * 1024 * 1024))
      val agg = Aggregate(Seq(k2), Seq(k2, sumAttr), rawAggStage)
      val having = Project(
        Seq(k2),
        Filter(GreaterThan(sumAttr.toAttribute, Literal(300L)), agg))
      val semiJoin = Join(factProbe, having, LeftSemi, Some(EqualTo(k1, k2)), JoinHint.NONE)

      assert(
        Helper.getShuffleHashJoinBuildSide(semiJoin, hintOnly = false, SQLConf.get)
          .contains(BuildRight))
    }
  }

  test("AQEPropagateBroadcastFilter pushes bloom filter across LeftSemi and HashAggregate") {
    withSQLConf(
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") {
      val dimDf = spark.range(10, 30, 10).selectExpr("id as dk")
      val dimPlan = dimDf.queryExecution.sparkPlan
      val bcEx = BroadcastExchangeExec(
        HashedRelationBroadcastMode(
          org.apache.spark.sql.catalyst.expressions.BindReferences
            .bindReferences(Seq(dimPlan.output.head), dimPlan.output)),
        dimPlan)
      val bqs = BroadcastQueryStageExec(0, bcEx, bcEx.canonicalized)
      val bcVal = org.apache.spark.util.ThreadUtils.awaitResult(
        bcEx.submitBroadcastJob(), scala.concurrent.duration.Duration(10, "seconds"))
      bqs.resultOption.set(Some(bcVal))

      val lk = AttributeReference("lk", LongType)()
      val bigStats = Statistics(sizeInBytes = BigInt(128L * 1024 * 1024))
      val mockLogical = SizedLeaf(Seq(lk), bigStats.sizeInBytes)

      val rkDf = spark.range(10, 40, 10).selectExpr("id as rk")
      val rkPlan = rkDf.queryExecution.sparkPlan
      val rk = rkPlan.output.head
      val sqsEx = ShuffleExchangeExec(HashPartitioning(Seq(rk), 2), rkPlan)
      val sqs = new ShuffleQueryStageExec(1, sqsEx, sqsEx.canonicalized) {
        override def getRuntimeStatistics: Statistics = bigStats
      }
      sqs.resultOption.set(Some(new Object()))
      val finalAgg = org.apache.spark.sql.execution.aggregate.HashAggregateExec(
        requiredChildDistributionExpressions = Some(Seq(rk)),
        isStreaming = false,
        numShufflePartitions = None,
        groupingExpressions = Seq(rk),
        aggregateExpressions = Nil,
        aggregateAttributes = Nil,
        initialInputBufferOffset = 0,
        resultExpressions = Seq(rk),
        child = sqs)

      val probeLeaf = ProjectExec(
        Seq(Alias(dimPlan.output.head, "lk")(exprId = lk.exprId)), dimPlan)
      probeLeaf.setLogicalLink(mockLogical)
      val semi = ShuffledHashJoinExec(
        Seq(lk), Seq(rk), LeftSemi, BuildRight, None, probeLeaf, finalAgg)
      val bhj = org.apache.spark.sql.execution.joins.BroadcastHashJoinExec(
        Seq(dimPlan.output.head), Seq(lk), Inner, BuildLeft, None, bqs, semi)

      val rewritten = AQEPropagateBroadcastFilter.apply(bhj)
      val blooms = rewritten.collect {
        case FilterExec(bf: BloomFilterMightContain, _) => bf
      }
      assert(blooms.size === 1)
      val bound = org.apache.spark.sql.catalyst.expressions.BindReferences
        .bindReference(blooms.head, Seq(rk))
      assert(bound.eval(org.apache.spark.sql.catalyst.InternalRow(10L)) === true)
      assert(bound.eval(org.apache.spark.sql.catalyst.InternalRow(20L)) === true)
      assert(bound.eval(org.apache.spark.sql.catalyst.InternalRow(999999L)) === false)
    }
  }

  test("DeduplicateSemiAntiRight pre-aggregates fact-to-dim expanded semi-join right side") {
    withSQLConf(
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") {
      val lk = AttributeReference("lk", LongType)()
      val fk = AttributeReference("fk", LongType)()
      val dk = AttributeReference("dk", LongType)()
      val cat = AttributeReference("cat", LongType)()

      val leftRel = SizedLeaf(Seq(lk), BigInt(10L * 1024 * 1024))
      val factRel = SizedLeaf(Seq(fk), BigInt(512L * 1024 * 1024))
      val dimRel = SizedLeaf(Seq(dk, cat), BigInt(8L * 1024 * 1024))
      val expandedRight = Project(
        Seq(cat),
        Join(factRel, dimRel, Inner, Some(EqualTo(fk, dk)), JoinHint.NONE))
      val semi = Join(
        leftRel, expandedRight, LeftSemi,
        Some(org.apache.spark.sql.catalyst.expressions.EqualNullSafe(lk, cat)),
        JoinHint.NONE)

      val rewritten = DeduplicateSemiAntiRight.apply(semi)
      rewritten match {
        case Join(_, a: Aggregate, LeftSemi, _, _) =>
          assert(a.groupingExpressions === Seq(cat))
        case other =>
          fail(s"Expected right side wrapped in Aggregate, got: $other")
      }
    }
  }

  test("AQEEliminateSmallRangeSort replaces small RangePartitioning with SinglePartition") {
    withSQLConf(
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") {
      val rkDf = spark.range(0, 10).selectExpr("id as rk")
      val rkPlan = rkDf.queryExecution.sparkPlan
      val rk = rkPlan.output.head
      val sqsEx = ShuffleExchangeExec(HashPartitioning(Seq(rk), 4), rkPlan)
      val smallStats = Statistics(sizeInBytes = BigInt(1024 * 1024))
      val sqs = new ShuffleQueryStageExec(2, sqsEx, sqsEx.canonicalized) {
        override def getRuntimeStatistics: Statistics = smallStats
      }
      sqs.resultOption.set(Some(new Object()))
      val order = Seq(
        org.apache.spark.sql.catalyst.expressions.SortOrder(
          rk, org.apache.spark.sql.catalyst.expressions.Ascending))
      val rangeEx = ShuffleExchangeExec(
        org.apache.spark.sql.catalyst.plans.physical.RangePartitioning(order, 4), sqs)
      val globalSort = org.apache.spark.sql.execution.SortExec(
        order, global = true, child = rangeEx)

      val rewritten = AQEEliminateSmallRangeSort.apply(globalSort)
      rewritten match {
        case org.apache.spark.sql.execution.SortExec(_, true, ex: ShuffleExchangeExec, _) =>
          assert(ex.outputPartitioning ===
            org.apache.spark.sql.catalyst.plans.physical.SinglePartition)
        case other =>
          fail(s"Expected SinglePartition exchange under SortExec, got: $other")
      }
    }
  }

  test("PushBroadcastBelowShuffleJoin and EagerAggregateBeforeJoin pre-aggregate fact side") {
    withSQLConf(
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") {
      val cSk = AttributeReference("c_sk", LongType)()
      val cId = AttributeReference("c_id", LongType)()
      val ssSk = AttributeReference("ss_sk", LongType)()
      val ssDate = AttributeReference("ss_date", LongType)()
      val ssAmt = AttributeReference("ss_amt", LongType)()
      val dSk = AttributeReference("d_sk", LongType)()
      val dYear = AttributeReference("d_year", LongType)()

      val cust = SizedLeaf(Seq(cSk, cId), BigInt(128L * 1024 * 1024))
      val sales = SizedLeaf(Seq(ssSk, ssDate, ssAmt), BigInt(2L * 1024 * 1024 * 1024))
      val dates = Filter(
        EqualTo(dYear, Literal(2001L)),
        SizedLeaf(Seq(dSk, dYear), BigInt(1L * 1024 * 1024)))

      val j1 = Join(cust, sales, Inner, Some(EqualTo(cSk, ssSk)), JoinHint.NONE)
      val j2 = Join(j1, dates, Inner, Some(EqualTo(ssDate, dSk)), JoinHint.NONE)
      val sumAlias = Alias(
        org.apache.spark.sql.catalyst.expressions.aggregate.Sum(ssAmt).toAggregateExpression(),
        "total")()
      val agg = Aggregate(Seq(cId, dYear), Seq(cId, sumAlias), j2)

      val pushed = PushBroadcastBelowShuffleJoin(agg)
      val eager = EagerAggregateBeforeJoin(pushed)
      val aggs = eager.collect { case a: Aggregate => a }
      assert(aggs.size === 2)
      assert(aggs.last.groupingExpressions.toSet === Set(ssSk, dYear))
    }
  }

  test("InjectRuntimeFilter extracts Snowflake dimension filter across inner join") {
    withTempPath { dir =>
      val p = dir.getCanonicalPath
      spark.range(0, 200).selectExpr("id as l_suppkey").write.parquet(s"$p/lineitem")
      spark.range(0, 50).selectExpr("id as s_suppkey", "id % 5 as s_nationkey")
        .write.parquet(s"$p/supplier")
      spark.range(0, 5).selectExpr("id as n_nationkey", "concat('N', id) as n_name")
        .write.parquet(s"$p/nation")

      withM2ExtensionSession(
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
          SQLConf.HASH_JOIN_EQUI_JOIN_SIZE_ESTIMATE.key -> "true",
          SQLConf.RUNTIME_BLOOM_FILTER_ENABLED.key -> "true",
          SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "-1",
          SQLConf.PIPELINED_HASH_JOIN_POLICY_BROADCAST_THRESHOLD.key -> "-1",
          SQLConf.RUNTIME_BLOOM_FILTER_APPLICATION_SIDE_SCAN_SIZE_THRESHOLD.key -> "1") { s =>
        s.read.parquet(s"$p/lineitem").createOrReplaceTempView("sf_li")
        s.read.parquet(s"$p/supplier").createOrReplaceTempView("sf_sup")
        s.read.parquet(s"$p/nation").createOrReplaceTempView("sf_nat")
        val df = s.sql(
          "SELECT l_suppkey FROM sf_li JOIN " +
            "(SELECT s_suppkey FROM sf_sup JOIN sf_nat ON s_nationkey = n_nationkey " +
            "WHERE n_name = 'N1') d ON l_suppkey = s_suppkey")
        val opt = df.queryExecution.optimizedPlan
        val blooms = opt.collect {
          case Filter(c, _) if c.exists(_.isInstanceOf[BloomFilterMightContain]) => c
        }
        assert(blooms.nonEmpty)
      }
    }
  }

  test("InjectRuntimeFilter supports string Contains filter under distributed pipelining") {
    withTempPath { dir =>
      val p = dir.getCanonicalPath
      spark.range(0, 200).selectExpr("id as l_partkey").write.parquet(s"$p/li")
      spark.range(0, 40).selectExpr("id as p_partkey", "concat('part_', id) as p_name")
        .write.parquet(s"$p/part")

      withM2ExtensionSession(
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
          SQLConf.RUNTIME_BLOOM_FILTER_ENABLED.key -> "true",
          SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "-1",
          SQLConf.PIPELINED_HASH_JOIN_POLICY_BROADCAST_THRESHOLD.key -> "-1",
          SQLConf.RUNTIME_BLOOM_FILTER_APPLICATION_SIDE_SCAN_SIZE_THRESHOLD.key -> "1") { s =>
        s.read.parquet(s"$p/li").createOrReplaceTempView("q9_li")
        s.read.parquet(s"$p/part").createOrReplaceTempView("q9_part")
        val df = s.sql(
          "SELECT l_partkey FROM q9_li JOIN q9_part ON l_partkey = p_partkey " +
            "WHERE p_name LIKE '%_1%'")
        val blooms = df.queryExecution.optimizedPlan.collect {
          case Filter(c, _) if c.exists(_.isInstanceOf[BloomFilterMightContain]) => c
        }
        assert(blooms.nonEmpty)
      }
    }
  }

  test("SimplifyOuterJoinBelowAggregate only activates when M2 extensions are configured") {
    withTempView("lo_a", "lo_b") {
      spark.sql("SELECT * FROM VALUES (1L, 10L), (2L, 20L), (3L, 30L) AS t(k, va)")
        .createOrReplaceTempView("lo_a")
      spark.sql("SELECT * FROM VALUES (1L, 5L), (1L, 8L), (2L, null) AS t(k, vb)")
        .createOrReplaceTempView("lo_b")

      val qReject =
        "SELECT a.k, sum(b.vb + 1) c FROM lo_a a LEFT JOIN lo_b b ON a.k = b.k " +
          "GROUP BY a.k HAVING sum(b.vb + 1) > 10 ORDER BY a.k"
      val qKeep =
        "SELECT a.k, count(*) c FROM lo_a a LEFT JOIN lo_b b ON a.k = b.k " +
          "GROUP BY a.k HAVING count(*) > 0 ORDER BY a.k"

      val expReject = spark.sql(qReject).collect().toSeq
      val expKeep = spark.sql(qKeep).collect().toSeq

      // Without PipelinedExecutionExtensions, core Catalyst keeps LeftOuter untouched!
      withSQLConf(
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") {
        assert(spark.sql(qReject).queryExecution.optimizedPlan.treeString.contains("LeftOuter"))
      }

      // With PipelinedExecutionExtensions, M2 post-RewriteSubquery rule converts it cleanly.
      withM2ExtensionSession(
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") { s =>
        s.sql("SELECT * FROM VALUES (1L, 10L), (2L, 20L), (3L, 30L) AS t(k, va)")
          .createOrReplaceTempView("lo_a")
        s.sql("SELECT * FROM VALUES (1L, 5L), (1L, 8L), (2L, null) AS t(k, vb)")
          .createOrReplaceTempView("lo_b")
        val dfReject = s.sql(qReject)
        assert(!dfReject.queryExecution.optimizedPlan.treeString.contains("LeftOuter"))
        assert(dfReject.collect().toSeq === expReject)

        val dfKeep = s.sql(qKeep)
        assert(dfKeep.queryExecution.optimizedPlan.treeString.contains("LeftOuter"))
        assert(dfKeep.collect().toSeq === expKeep)
      }
    }
  }

  test("PushSelectiveSemiJoinThroughAggregate prunes grouped and correlated aggregates") {
    withSQLConf(
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
        SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "10m") {
      val cSk = AttributeReference("sr_cust", LongType)()
      val sSk = AttributeReference("sr_store", LongType)()
      val amt = AttributeReference("sr_amt", LongType)()
      val sSk2 = AttributeReference("sr_store2", LongType)()
      val amt2 = AttributeReference("sr_amt2", LongType)()
      val dimSk = AttributeReference("s_store_sk", LongType)()
      val dimState = AttributeReference("s_state", org.apache.spark.sql.types.StringType)()

      val sr1 = SizedLeaf(Seq(cSk, sSk, amt), BigInt(256L * 1024 * 1024))
      val sr2 = SizedLeaf(Seq(sSk2, amt2), BigInt(256L * 1024 * 1024))
      val sum1 = Alias(
        org.apache.spark.sql.catalyst.expressions.aggregate.Sum(amt).toAggregateExpression(),
        "ctr1_tot")()
      val sum2 = Alias(
        org.apache.spark.sql.catalyst.expressions.aggregate.Sum(amt2).toAggregateExpression(),
        "ctr2_tot")()
      val ctr1 = Aggregate(Seq(cSk, sSk), Seq(cSk, sSk, sum1), sr1)
      val ctr2 = Aggregate(Seq(sSk2), Seq(sSk2, sum2), sr2)
      val dimId = AttributeReference("s_id_str", org.apache.spark.sql.types.StringType)()
      val dim = Project(
        Seq(dimSk),
        Filter(
          EqualTo(dimState, Literal("TN")),
          SizedLeaf(Seq(dimId, dimSk, dimState), BigInt(64L * 1024))))

      val j12 = Join(ctr1, ctr2, Inner, Some(EqualTo(sSk, sSk2)), JoinHint.NONE)
      val top = Join(j12, dim, Inner, Some(EqualTo(sSk, dimSk)), JoinHint.NONE)
      val rewritten = PushSelectiveSemiJoinThroughAggregate(top)
      val semiJoins = rewritten.collect { case j: Join if j.joinType == LeftSemi => j }
      assert(semiJoins.size === 2, rewritten.treeString)
      semiJoins.foreach { sj =>
        val Some(EqualTo(lk, rk)) = sj.condition
        assert(lk.dataType === rk.dataType)
      }
    }
  }

  test("FusePairedSemiAntiWitness fuses paired EXISTS and NOT EXISTS witness scans") {
    withTempPath { dir =>
      withTempView("w_li", "w_ord", "w_sup") {
        val p = dir.getCanonicalPath
        spark.sql(
          """SELECT * FROM VALUES
            |  (1L, 10L, 2, 1),
            |  (1L, 10L, 2, 1),
            |  (1L, 20L, 1, 2),
            |  (2L, 10L, 2, 1),
            |  (2L, 30L, 3, 1),
            |  (3L, 10L, 2, 1),
            |  (4L, 10L, 2, 1),
            |  (4L, 20L, 1, 2)
            |AS t(l_orderkey, l_suppkey, l_receipt, l_commit)
            |UNION ALL
            |SELECT id + 100L, 99L, 1, 2 FROM range(0, 500)""".stripMargin
        ).write.parquet(s"$p/li")
        spark.sql("SELECT * FROM VALUES (1L, 'F'), (2L, 'F'), (3L, 'F'), (4L, 'O') AS t(ok, st)")
          .write.parquet(s"$p/ord")
        spark.sql("SELECT * FROM VALUES (10L, 'S10', 'UK'), (20L, 'S20', 'US') AS t(sk, sn, nat)")
          .write.parquet(s"$p/sup")

        spark.read.parquet(s"$p/li").createOrReplaceTempView("w_li")
        spark.read.parquet(s"$p/ord").createOrReplaceTempView("w_ord")
        spark.read.parquet(s"$p/sup").createOrReplaceTempView("w_sup")

        val q =
          """SELECT sn, count(*) AS cnt
            |FROM w_sup, w_li l1, w_ord
            |WHERE sk = l1.l_suppkey
            |  AND ok = l1.l_orderkey
            |  AND st = 'F'
            |  AND nat = 'UK'
            |  AND l1.l_receipt > l1.l_commit
            |  AND EXISTS (
            |    SELECT 1 FROM w_li l2
            |    WHERE l2.l_orderkey = l1.l_orderkey AND l2.l_suppkey <> l1.l_suppkey)
            |  AND NOT EXISTS (
            |    SELECT 1 FROM w_li l3
            |    WHERE l3.l_orderkey = l1.l_orderkey AND l3.l_suppkey <> l1.l_suppkey
            |      AND l3.l_receipt > l3.l_commit)
            |GROUP BY sn""".stripMargin

        var expected: Seq[org.apache.spark.sql.Row] = Nil
        withSQLConf(SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "false") {
          expected = spark.sql(q).collect().toSeq
        }
        withM2ExtensionSession(
            SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
            SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
            SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "-1",
            SQLConf.PIPELINED_HASH_JOIN_POLICY_BROADCAST_THRESHOLD.key -> "-1") { s =>
          s.read.parquet(s"$p/li").createOrReplaceTempView("w_li")
          s.read.parquet(s"$p/ord").createOrReplaceTempView("w_ord")
          s.read.parquet(s"$p/sup").createOrReplaceTempView("w_sup")
          val df = s.sql(q)
          assert(df.collect().toSeq === expected)
        }

        // Also verify structural rewrite when fact tables exceed 512MB/8x ratio
        withM2Policy(
            SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
            SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") {
          val lk = AttributeReference("lk", LongType)()
          val lv = AttributeReference("lv", LongType)()
          val sn = AttributeReference("sn", org.apache.spark.sql.types.StringType)()
          val cand = SizedLeaf(Seq(sn, lk, lv), BigInt(1L * 1024 * 1024 * 1024))

          val rk1 = AttributeReference("rk", LongType)()
          val rv1 = AttributeReference("rv", LongType)()
          val rc1 = AttributeReference("rc", IntegerType)()
          val cm1 = AttributeReference("cm", IntegerType)()
          val base1 = SizedLeaf(Seq(rk1, rv1, rc1, cm1), BigInt(64L * 1024 * 1024 * 1024))
          val rk2 = rk1.newInstance()
          val rv2 = rv1.newInstance()
          val rc2 = rc1.newInstance()
          val cm2 = cm1.newInstance()
          val base2 = SizedLeaf(Seq(rk2, rv2, rc2, cm2), BigInt(64L * 1024 * 1024 * 1024))

          val semi = Join(
            cand,
            Project(Seq(rk1, rv1), base1),
            LeftSemi,
            Some(And(EqualTo(lk, rk1), Not(EqualTo(lv, rv1)))),
            JoinHint.NONE)
          val anti = Join(
            semi,
            Project(Seq(rk2, rv2), Filter(GreaterThan(rc2, cm2), base2)),
            org.apache.spark.sql.catalyst.plans.LeftAnti,
            Some(And(EqualTo(lk, rk2), Not(EqualTo(lv, rv2)))),
            JoinHint.NONE)
          val fused = FusePairedSemiAntiWitness(anti)
          assert(fused.treeString.contains("_max_bad"), fused.treeString)
          assert(!fused.treeString.contains("LeftAnti"), fused.treeString)
        }
      }
    }
  }

  test("AQEEliminateSmallRangeSort converts bounded-domain aggregate sort statically") {
    withSQLConf(
        SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "false",
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "false",
        SQLConf.SHUFFLE_PARTITIONS.key -> "4") {
      val boundedAgg = spark.range(0, 100)
        .selectExpr("cast(id % 3 as string) as returnflag", "id as v")
        .groupBy("returnflag").sum("v").queryExecution.executedPlan
      val boundedOrder = Seq(
        org.apache.spark.sql.catalyst.expressions.SortOrder(
          boundedAgg.output.head, org.apache.spark.sql.catalyst.expressions.Ascending))
      val boundedSort = org.apache.spark.sql.execution.SortExec(
        boundedOrder, global = true,
        child = ShuffleExchangeExec(
          org.apache.spark.sql.catalyst.plans.physical.RangePartitioning(boundedOrder, 4),
          boundedAgg))

      val bigKey = AttributeReference("l_orderkey", LongType)()
      val bigVal = AttributeReference("v", LongType)()
      val bigLeaf = SizedLeaf(Seq(bigKey, bigVal), BigInt(64L * 1024 * 1024 * 1024))
      val sumAlias = Alias(Sum(bigVal).toAggregateExpression(), "s")()
      val bigAggLogical = Aggregate(Seq(bigKey), Seq(bigKey, sumAlias), bigLeaf)
      val dummyChild = spark.range(0, 100)
        .selectExpr("id as l_orderkey", "id as v")
        .groupBy("l_orderkey").sum("v").queryExecution.executedPlan
      dummyChild.setLogicalLink(bigAggLogical)
      val order = Seq(
        org.apache.spark.sql.catalyst.expressions.SortOrder(
          dummyChild.output.head, org.apache.spark.sql.catalyst.expressions.Ascending))
      val bigSort = org.apache.spark.sql.execution.SortExec(
        order, global = true,
        child = ShuffleExchangeExec(
          org.apache.spark.sql.catalyst.plans.physical.RangePartitioning(order, 60),
          dummyChild))

      withSQLConf(
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") {
        val rewrittenBounded = AQEEliminateSmallRangeSort.apply(boundedSort)
        val boundedParts = rewrittenBounded.collect {
          case ex: ShuffleExchangeExec => ex.outputPartitioning
        }
        assert(
          boundedParts.contains(org.apache.spark.sql.catalyst.plans.physical.SinglePartition))

        val rewrittenBig = AQEEliminateSmallRangeSort.apply(bigSort)
        val bigParts = rewrittenBig.collect {
          case ex: ShuffleExchangeExec => ex.outputPartitioning
        }
        assert(!bigParts.contains(org.apache.spark.sql.catalyst.plans.physical.SinglePartition))
      }
    }
  }

  test("DeduplicateSemiAntiRight materializes single-key selective HAVING semi-join") {
    withSQLConf(
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") {
      val ok = AttributeReference("o_orderkey", LongType)()
      val lk = AttributeReference("l_orderkey", LongType)()
      val qty = AttributeReference("l_qty", LongType)()
      val ordersRel = SizedLeaf(Seq(ok), BigInt(8L * 1024 * 1024 * 1024))
      val lineRel = SizedLeaf(Seq(lk, qty), BigInt(32L * 1024 * 1024 * 1024))
      val sumQty = Alias(Sum(qty).toAggregateExpression(), "sum_q")()
      val agg = Aggregate(Seq(lk), Seq(lk, sumQty), lineRel)
      val having = Project(
        Seq(lk),
        Filter(GreaterThan(sumQty.toAttribute, Literal(300L)), agg))
      val semi = Join(ordersRel, having, LeftSemi, Some(EqualTo(ok, lk)), JoinHint.NONE)
      val rewritten = DeduplicateSemiAntiRight(semi)
      rewritten match {
        case Join(_, r: org.apache.spark.sql.catalyst.plans.logical.RepartitionByExpression,
            LeftSemi, _, _) =>
          assert(r.partitionExpressions.isEmpty)
        case other =>
          fail(s"Expected RepartitionByExpression boundary above HAVING, got: $other")
      }
    }
  }

  test("RetainSharedScalarSubqueryCTE retains heavy grouped CTE only via extension rule") {
    withSQLConf(
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") {
      val sk = AttributeReference("l_suppkey", LongType)()
      val price = AttributeReference("l_price", LongType)()
      val fact = SizedLeaf(Seq(sk, price), BigInt(2L * 1024 * 1024 * 1024))
      val revAlias = Alias(Sum(price).toAggregateExpression(), "total_rev")()
      val cteBody = Aggregate(Seq(sk), Seq(sk, revAlias), fact)
      val cteDef = org.apache.spark.sql.catalyst.plans.logical.CTERelationDef(cteBody, id = 99L)
      val refMain = org.apache.spark.sql.catalyst.plans.logical.CTERelationRef(
        99L, _resolved = true, cteBody.output, isStreaming = false)
      val refSubOut = cteBody.output.map(_.newInstance())
      val refSub = org.apache.spark.sql.catalyst.plans.logical.CTERelationRef(
        99L, _resolved = true, refSubOut, isStreaming = false)
      val maxAlias = Alias(
        org.apache.spark.sql.catalyst.expressions.aggregate.Max(refSubOut(1))
          .toAggregateExpression(),
        "max_rev")()
      val scalarSub = org.apache.spark.sql.catalyst.expressions.ScalarSubquery(
        Aggregate(Nil, Seq(maxAlias), refSub), Nil)
      val mainPlan = org.apache.spark.sql.catalyst.plans.logical.WithCTE(
        Filter(EqualTo(refMain.output(1), scalarSub), refMain),
        Seq(cteDef))

      // Core InlineCTE inlines deterministic CTEs when RetainSharedScalarSubqueryCTE is absent.
      val coreInlined = org.apache.spark.sql.catalyst.optimizer.InlineCTE()(mainPlan)
      assert(!coreInlined.isInstanceOf[org.apache.spark.sql.catalyst.plans.logical.WithCTE])

      // With RetainSharedScalarSubqueryCTE applied first, InlineCTE preserves the WithCTE barrier.
      val marked = RetainSharedScalarSubqueryCTE(mainPlan)
      val extInlined = org.apache.spark.sql.catalyst.optimizer.InlineCTE()(marked)
      assert(extInlined.isInstanceOf[org.apache.spark.sql.catalyst.plans.logical.WithCTE])
    }
  }

  test("Partial-AQE retains blocking build exchange for stats and delays probe shuffle") {
    val prevRecv = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED)
    val prevQueue = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY)
    val prevConn = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED)
    val prevSrv = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED)
    val prevAck = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, 1024L)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
    try {
      withSQLConf(
          SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_SHUFFLE_FULL_PLAN_AQE_ENABLED.key -> "false",
          SQLConf.PIPELINED_SHUFFLE_PARTIAL_AQE_ENABLED.key -> "true",
          SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "10m") {
        import testImplicits._
        val probeLeaf = spark.range(100).select($"id" as Symbol("lk")).queryExecution.executedPlan
        val buildLeaf = spark.range(10).select($"id" as Symbol("rk")).queryExecution.executedPlan
        probeLeaf.setLogicalLink(
          SizedLeaf(probeLeaf.output.map(_.toAttribute.asInstanceOf[AttributeReference]),
            BigInt(2L * 1024 * 1024 * 1024)))
        buildLeaf.setLogicalLink(
          SizedLeaf(buildLeaf.output.map(_.toAttribute.asInstanceOf[AttributeReference]),
            BigInt(64L * 1024 * 1024)))

        val probeEx = ShuffleExchangeExec(HashPartitioning(probeLeaf.output, 4), probeLeaf)
        val buildEx = ShuffleExchangeExec(HashPartitioning(buildLeaf.output, 4), buildLeaf)
        val smj = SortMergeJoinExec(
          probeLeaf.output, buildLeaf.output, Inner, None, probeEx, buildEx)

        // Round 1: smaller build side stays regular for AQE stats; larger probe side pipelines!
        val round1 = AQEEnablePipelinedShuffle.apply(smj).asInstanceOf[SortMergeJoinExec]
        assert(round1.left.asInstanceOf[ShuffleExchangeExec].pipelined === true)
        assert(round1.right.asInstanceOf[ShuffleExchangeExec].pipelined === false)

        // Round 2 with skewed materialized build stage: probe falls back to regular so
        // OptimizeSkewedJoin can split skewed partitions across both sides.
        val skewedStats = new org.apache.spark.MapOutputStatistics(
          1, Array(1024L, 1024L, 1024L, 512L * 1024 * 1024))
        val skewedStage = new ShuffleQueryStageExec(1, buildEx, buildEx.canonicalized) {
          override def mapStats: Option[org.apache.spark.MapOutputStatistics] = Some(skewedStats)
          override def getRuntimeStatistics: Statistics =
            Statistics(sizeInBytes = BigInt(512L * 1024 * 1024))
        }
        skewedStage.resultOption.set(Some(skewedStats))
        val smjWithSkew = SortMergeJoinExec(
          probeLeaf.output, buildLeaf.output, Inner, None, probeEx, skewedStage)
        val round2Skewed =
          AQEEnablePipelinedShuffle.apply(smjWithSkew).asInstanceOf[SortMergeJoinExec]
        assert(round2Skewed.left.asInstanceOf[ShuffleExchangeExec].pipelined === false)
      }
    } finally {
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, prevRecv)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, prevQueue)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, prevConn)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, prevSrv)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, prevAck)
    }
  }

  test("Budget-based barrier shuffle cuts deep or expensive pipelines into bounded subgroups") {
    val prevRecv = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED)
    val prevQueue = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY)
    val prevConn = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED)
    val prevSrv = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED)
    val prevAck = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, 1024L)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
    try {
      import testImplicits._
      val leaf = spark.range(100).select($"id" as Symbol("k")).queryExecution.executedPlan
      val attr = leaf.output.head.toAttribute.asInstanceOf[AttributeReference]
      leaf.setLogicalLink(SizedLeaf(Seq(attr), BigInt(10L * 1024 * 1024 * 1024)))

      val ex1 = ShuffleExchangeExec(HashPartitioning(leaf.output, 4), leaf)
      val mid = ProjectExec(ex1.output, ex1)
      mid.setLogicalLink(SizedLeaf(Seq(attr), BigInt(8L * 1024 * 1024 * 1024)))
      val ex2 = ShuffleExchangeExec(HashPartitioning(mid.output, 4), mid)
      val top = ProjectExec(ex2.output, ex2)

      // 1) Depth bound = 1 hop: deeper exchange pipelines, upper exchange becomes regular barrier.
      withSQLConf(
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_SHUFFLE_FULL_PLAN_AQE_ENABLED.key -> "true",
          SQLConf.PIPELINED_SHUFFLE_GROUP_MAX_DEPTH.key -> "1",
          SQLConf.PIPELINED_SHUFFLE_GROUP_MAX_RETRY_BYTES.key -> "1024g") {
        val cutByDepth = AQEEnablePipelinedShuffle.apply(top)
        // Top-down collect: outer ex2 is regular (false), inner ex1 is pipelined (true).
        assert(exchangesWithPipelined(cutByDepth) === Seq(false, true))
      }

      // 2) Retry-bytes bound = 15g: ex1 alone costs ~10g shuffle (fits); adding ex2 (+8g = 18g >
      //    15g) forces ex2 to become a regular barrier shuffle.
      withSQLConf(
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_SHUFFLE_FULL_PLAN_AQE_ENABLED.key -> "true",
          SQLConf.PIPELINED_SHUFFLE_GROUP_MAX_DEPTH.key -> "4",
          SQLConf.PIPELINED_SHUFFLE_GROUP_MAX_RETRY_BYTES.key -> "15g") {
        val cutByBytes = AQEEnablePipelinedShuffle.apply(top)
        assert(exchangesWithPipelined(cutByBytes) === Seq(false, true))
      }
    } finally {
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, prevRecv)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, prevQueue)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, prevConn)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, prevSrv)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, prevAck)
    }
  }

  test("SPARK-61517: non-root top-K hidden shuffle succeeds with AQE on and off") {
    val prevRecv = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED)
    val prevQueue = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY)
    val prevConn = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED)
    val prevSrv = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED)
    val prevAck = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, 65536L)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
    try {
      for (aqe <- Seq(true, false)) {
        withSQLConf(
            SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> aqe.toString,
            SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
            SQLConf.PIPELINED_SHUFFLE_FULL_PLAN_AQE_ENABLED.key -> "true",
            SQLConf.SHUFFLE_PARTITIONS.key -> "2") {
          val rows = spark.range(0, 50, 1, 4)
            .orderBy("id")
            .limit(10)
            .repartition(2)
            .collect()
            .map(_.longValue())
            .sorted
          assert(rows.toSeq === (0L until 10L))
        }
      }
    } finally {
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, prevRecv)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, prevQueue)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, prevConn)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, prevSrv)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, prevAck)
    }
  }

  test("SPARK-60271: AttachDistributedSequenceExec(cache=true) forces feeding shuffle regular") {
    val prevRecv = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED)
    val prevQueue = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY)
    val prevConn = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED)
    val prevSrv = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED)
    val prevAck = SparkEnv.get.conf.get(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, 65536L)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, true)
    SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, false)
    try {
      withSQLConf(
          SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_SHUFFLE_FULL_PLAN_AQE_ENABLED.key -> "true") {
        import testImplicits._
        val leaf = spark.range(10).select($"id" as Symbol("k")).queryExecution.executedPlan
        val ex1 = ShuffleExchangeExec(HashPartitioning(leaf.output, 4), leaf)
        val seqAttr = AttributeReference("seq", LongType)()
        val cachedSeq = org.apache.spark.sql.execution.python.AttachDistributedSequenceExec(
          seqAttr, ex1, cache = true)
        val ex2 = ShuffleExchangeExec(HashPartitioning(cachedSeq.output, 4), cachedSeq)
        val rewritten = AQEEnablePipelinedShuffle.apply(ex2)
        // Outer ex2 above the cached sequence can pipeline, while inner ex1 feeding cache=true
        // stays a regular durable barrier shuffle.
        assert(exchangesWithPipelined(rewritten) === Seq(true, false))
        val localFlipped = AQEEnablePipelinedShuffle.flipEligibleExchanges(cachedSeq)
        assert(exchangesWithPipelined(localFlipped) === Seq(false))
      }
    } finally {
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED, prevRecv)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, prevQueue)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED, prevConn)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED, prevSrv)
      SparkEnv.get.conf.set(config.STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS, prevAck)
    }
  }

  test("unmaterialized LogicalQueryStage preserves inner selective byte estimate") {
    withM2Policy(
        SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
        SQLConf.SHUFFLE_PARTITIONS.key -> "120") {
      import testImplicits._
      val k1 = AttributeReference("k1", LongType)()
      val k2 = AttributeReference("k2", LongType)()
      val k3 = AttributeReference("k3", LongType)()
      val dk = AttributeReference("dk", LongType)()
      val fact = SizedLeaf(Seq(k1, k2, k3), BigInt(40L * 1024 * 1024 * 1024))
      val dim = Filter(
        EqualTo(dk, Literal(2001L)),
        SizedLeaf(Seq(dk), BigInt(16L * 1024 * 1024)))
      val joined = Join(fact, dim, Inner, Some(EqualTo(k1, dk)), JoinHint.NONE)
      val agg = Aggregate(Seq(k1, k2, k3), Seq(k1, k2, k3), joined)
      val directEst = M2JoinAndRuntimeFilterPolicy.estimateJoinSideBytes(agg, SQLConf.get)

      val dummyLeaf = spark.range(4).select($"id" as Symbol("a")).queryExecution.executedPlan
      val dummyEx = ShuffleExchangeExec(HashPartitioning(dummyLeaf.output, 4), dummyLeaf)
      val unmatStage = ShuffleQueryStageExec(0, dummyEx, dummyEx.canonicalized)
      assert(!unmatStage.isMaterialized)
      val lqs = LogicalQueryStage(agg, unmatStage)
      val stageEst = M2JoinAndRuntimeFilterPolicy.estimateJoinSideBytes(lqs, SQLConf.get)

      assert(stageEst === directEst)
      assert(stageEst < BigInt(6L * 1024 * 1024 * 1024))
    }
  }

  test("M2 runtime bloom policy uses V2 for large filters and skips DPP-pruned small returns") {
    withM2Policy(
        SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
        SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
        SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
        SQLConf.RUNTIME_BLOOM_FILTER_CREATION_SIDE_THRESHOLD.key -> "10m") {
      val ck = AttributeReference("ck", LongType)()
      val rk = AttributeReference("rk", LongType)()
      val dt = AttributeReference("dt", IntegerType)()
      val dsk = AttributeReference("dsk", IntegerType)()
      val hash = new org.apache.spark.sql.catalyst.expressions.XxHash64(Seq(ck))
      val creation = Filter(
        EqualTo(ck, Literal(1L)),
        SizedLeaf(Seq(ck), BigInt(48L * 1024 * 1024)))
      val dppBuild = Filter(
        And(EqualTo(dsk, Literal(2002)), EqualTo(dsk, Literal(11))),
        SizedLeaf(Seq(dsk), BigInt(1024L)))
      val dppExpr = org.apache.spark.sql.catalyst.expressions.DynamicPruningSubquery(
        dt, dppBuild, Seq(dsk), Seq(0), onlyInBroadcast = true)()
      val dppReturns = Filter(dppExpr, SizedLeaf(Seq(rk, dt), BigInt(8L * 1024 * 1024 * 1024)))
      val unprunedFact = SizedLeaf(Seq(rk, dt), BigInt(140L * 1024 * 1024 * 1024))

      val skipped = M2JoinAndRuntimeFilterPolicy.customBloomFilterAggregate(
        hash, creation, BigInt(48L * 1024 * 1024), None, dppReturns, SQLConf.get)
      assert(skipped === Some(None))

      val built = M2JoinAndRuntimeFilterPolicy.customBloomFilterAggregate(
        hash, creation, BigInt(48L * 1024 * 1024), None, unprunedFact, SQLConf.get)
      assert(built.exists(_.exists(_.explicitVersion.contains(
        org.apache.spark.util.sketch.BloomFilter.Version.V2))))
    }
  }
}

object AQEEnablePipelinedShuffleRuleSuite {
  case class SizedLeaf(
      output: Seq[AttributeReference],
      bytes: BigInt) extends LeafNode {
    override def computeStats(): Statistics = Statistics(sizeInBytes = bytes)
  }
}
