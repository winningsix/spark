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
import org.apache.spark.sql.execution.exchange.{BroadcastExchangeExec, ORDERED_LIMIT,
  ReusedExchangeExec, ShuffleExchangeExec}
import org.apache.spark.sql.execution.joins.{HashedRelationBroadcastMode, ShuffledHashJoinExec, SortMergeJoinExec}
import org.apache.spark.sql.internal.SQLConf
import org.apache.spark.sql.test.SharedSparkSession
import org.apache.spark.sql.types.{IntegerType, LongType}

/** Plan-level coverage of the conservative AQE channel eligibility policy. */
class AQEEnablePipelinedShuffleRuleSuite extends QueryTest with SharedSparkSession {

  private def exchangesWithPipelined(plan: SparkPlan): Seq[Boolean] =
    plan.collect { case s: ShuffleExchangeExec => s.pipelined }

  test("an ordered limit prevents mixed pipelined shuffle candidates") {
    withSQLConf(SQLConf.EXCHANGE_REUSE_ENABLED.key -> "false") {
      val leaf = spark.range(0, 8, 1, 2).queryExecution.sparkPlan
      val ordered = ShuffleExchangeExec(SinglePartition, leaf, ORDERED_LIMIT)
      val candidate = ShuffleExchangeExec(SinglePartition, leaf)
      val result = AQEEnablePipelinedShuffle.flipEligibleExchanges(
        UnionExec(Seq(ordered, candidate)))
      assert(exchangesWithPipelined(result) === Seq(false, false))
    }
  }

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
        "spark.sql.adaptive.pipelinedShuffle.fullPlan.enabled" -> "true",
        SQLConf.PIPELINED_SHUFFLE_MULTICAST_REUSE_ENABLED.key -> "true") {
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

  test("selective cost gate skips pure file-sinks, unreduced sorts, splits, and fan-out") {
    import testImplicits._
    val leaf = spark.range(20).select($"id" as Symbol("k"), ($"id" * 2) as Symbol("v"))
      .queryExecution.executedPlan
    val order = Seq(org.apache.spark.sql.catalyst.expressions.SortOrder(
      leaf.output.head, org.apache.spark.sql.catalyst.expressions.Ascending))

    for (fullPlan <- Seq(true, false)) {
      withSQLConf(
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_SHUFFLE_FULL_PLAN_AQE_ENABLED.key -> fullPlan.toString,
          SQLConf.PIPELINED_SHUFFLE_SELECTIVE_COST_GATE_ENABLED.key -> "true",
          SQLConf.PIPELINED_SHUFFLE_MULTICAST_REUSE_ENABLED.key -> "false") {
        // 1. Pure WriteFilesExec sink (with Project + IsNotNull) stays non-pipelined
        val exWrite = ShuffleExchangeExec(HashPartitioning(Seq(leaf.output.head), 2), leaf)
        val nullFilter = FilterExec(
          org.apache.spark.sql.catalyst.expressions.IsNotNull(exWrite.output.head), exWrite)
        val projWrite = ProjectExec(nullFilter.output, nullFilter)
        val writeSink = org.apache.spark.sql.execution.datasources.WriteFilesExec(
          projWrite,
          new org.apache.spark.sql.execution.datasources.parquet.ParquetFileFormat(),
          Nil, None, Map.empty, Map.empty)
        assert(exchangesWithPipelined(AQEEnablePipelinedShuffle.apply(writeSink)) === Seq(false),
          s"Pure file-write sink must stay regular (fullPlan=$fullPlan)")

        // Negative control 1a: Selective filter between Exchange and WriteFilesExec pipelines
        val exSelective = ShuffleExchangeExec(HashPartitioning(Seq(leaf.output.head), 2), leaf)
        val selFilter = FilterExec(GreaterThan(exSelective.output.head, Literal(5L)), exSelective)
        val selWrite = writeSink.copy(child = ProjectExec(selFilter.output, selFilter))
        if (fullPlan) {
          assert(exchangesWithPipelined(AQEEnablePipelinedShuffle.apply(selWrite)) === Seq(true),
            "Selective filter before write sink must remain eligible")
        }

        // 2. Standalone SortExec over unreduced scan stays non-pipelined, while post-agg SortExec
        // remains eligible so GROUP BY ... ORDER BY queries stay fully streaming
        val exSort = ShuffleExchangeExec(HashPartitioning(Seq(leaf.output.head), 2), leaf)
        val standaloneSort = org.apache.spark.sql.execution.SortExec(
          order, global = false, child = ProjectExec(exSort.output, exSort))
        assert(exchangesWithPipelined(
          AQEEnablePipelinedShuffle.apply(standaloneSort)) === Seq(false),
          s"Standalone SortExec over unreduced input must stay regular (fullPlan=$fullPlan)")

        if (fullPlan) {
          val aggSortPlan = withSQLConf(SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "false") {
            spark.range(20).select($"id" % 5 as Symbol("k"))
              .groupBy($"k").count().orderBy($"k").queryExecution.executedPlan
          }
          val aggSortExchanges =
            exchangesWithPipelined(AQEEnablePipelinedShuffle.apply(aggSortPlan))
          assert(aggSortExchanges.nonEmpty && aggSortExchanges.forall(identity),
            "Post-aggregation ORDER BY exchange must remain eligible for pipelining")
        }

        // Negative control 2a: Disabling selectiveCostGate allows standaloneSort & writeSink
        withSQLConf(SQLConf.PIPELINED_SHUFFLE_SELECTIVE_COST_GATE_ENABLED.key -> "false") {
          if (fullPlan) {
            assert(exchangesWithPipelined(
              AQEEnablePipelinedShuffle.apply(writeSink)) === Seq(true))
            assert(exchangesWithPipelined(
              AQEEnablePipelinedShuffle.apply(standaloneSort)) === Seq(true))
          }
        }

        // 3. ReusedExchangeExec is preserved non-pipelined by default
        val sharedEx = ShuffleExchangeExec(HashPartitioning(Seq(leaf.output.head), 2), leaf)
        val reusedEx = ReusedExchangeExec(sharedEx.output, sharedEx)
        val unionShared = UnionExec(Seq(sharedEx, reusedEx))
        val rewrittenShared = AQEEnablePipelinedShuffle.apply(unionShared).asInstanceOf[UnionExec]
        assert(exchangesWithPipelined(rewrittenShared) === Seq(false))
        val keptReuse = rewrittenShared.children(1).asInstanceOf[ReusedExchangeExec]
        assert(!keptReuse.child.asInstanceOf[ShuffleExchangeExec].pipelined)
        assert(keptReuse.child eq rewrittenShared.children.head)

        // Even with multicastReuse=true, an unshared split keeps both branches regular
        if (fullPlan) {
          withSQLConf(SQLConf.PIPELINED_SHUFFLE_MULTICAST_REUSE_ENABLED.key -> "true") {
            val s1 = ShuffleExchangeExec(HashPartitioning(Seq(leaf.output.head), 2), leaf)
            val r1 = ReusedExchangeExec(s1.output, s1)
            val blockedBranch = org.apache.spark.sql.execution.SortExec(
              order, global = false, child = r1)
            val splitUnion = UnionExec(Seq(s1, blockedBranch))
            val resSplit = AQEEnablePipelinedShuffle.apply(splitUnion).asInstanceOf[UnionExec]
            assert(exchangesWithPipelined(resSplit) === Seq(false),
              s"Blocked/free split on shared exchange must keep both regular:\n$resSplit")
            val rewiredBranch = resSplit.children(1).asInstanceOf[
              org.apache.spark.sql.execution.SortExec].child.asInstanceOf[ReusedExchangeExec]
            assert(!rewiredBranch.child.asInstanceOf[ShuffleExchangeExec].pipelined)
          }
        }

        // 4. Partition-to-slot fan-out bound (SharedSparkSession is local[2], ratio=4 -> cap=8)
        if (fullPlan) {
          withSQLConf(SQLConf.PIPELINED_SHUFFLE_MAX_PARTITION_TO_SLOT_RATIO.key -> "4") {
            val fitsEx = ShuffleExchangeExec(HashPartitioning(Seq(leaf.output.head), 8), leaf)
            assert(exchangesWithPipelined(AQEEnablePipelinedShuffle.apply(fitsEx)) === Seq(true),
              "numPartitions == 8 (exact 4x ratio boundary on 2 slots) must pipeline")

            val overEx = ShuffleExchangeExec(HashPartitioning(Seq(leaf.output.head), 9), leaf)
            assert(exchangesWithPipelined(AQEEnablePipelinedShuffle.apply(overEx)) === Seq(false),
              "numPartitions == 9 (> 4x ratio boundary on 2 slots) must fall back to batch")

            val hugeEx = ShuffleExchangeExec(HashPartitioning(Seq(leaf.output.head), 4096), leaf)
            assert(exchangesWithPipelined(AQEEnablePipelinedShuffle.apply(hugeEx)) === Seq(false),
              "numPartitions == 4096 must fall back cleanly to batch shuffle")
          }
        }
      }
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

  test("widened runtime bloom filter requires selective creation filter under AQE") {
    withSQLConf(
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

      // Creation scan (500 MiB > 200 MiB threshold) with 0.25 equality selectivity scales to
      // effectiveSizeInBytes <= 200 MiB and injects a runtime Bloom filter, whereas unselective IN
      // stays above threshold. Also verify > 16 GiB Inner join estimate strips duplicate key Bloom.
      withSQLConf(
          SQLConf.PIPELINED_HASH_JOIN_POLICY_RUNTIME_FILTER_CREATION_SIDE_THRESHOLD.key -> "200m") {
        val bigDim = SizedLeaf(Seq(pk, flag), BigInt(500L * 1024 * 1024))
        val bigSelectiveJoin = Join(
          app, Project(Seq(pk), Filter(selectiveEq, bigDim)),
          Inner, Some(EqualTo(fk, pk)), JoinHint.NONE)
        val injectedBig = InjectRuntimeFilter(bigSelectiveJoin)
        assert(hasBloom(injectedBig),
          "500 MiB filtered scan with 0.25 equality selectivity must pass 200 MiB threshold")
        val bigUnselectiveJoin = Join(
          app, Project(Seq(pk), Filter(unselectiveIn, bigDim)),
          Inner, Some(EqualTo(fk, pk)), JoinHint.NONE)
        assert(!hasBloom(InjectRuntimeFilter(bigUnselectiveJoin)))
      }

      object JoinEstHelper extends JoinSelectionHelper {
        def estimateJoinBytes(j: Join): BigInt = pipelinedPolicyByteEstimate(j, SQLConf.get)
      }
      val bloomPlaceholder = BloomFilterMightContain(Literal(new Array[Byte](64)), fk)
      val bigRight =
        Filter(selectiveEq, SizedLeaf(Seq(pk, flag), BigInt(20L * 1024 * 1024 * 1024)))
      val plainBigJoin = Join(app, bigRight, Inner, Some(EqualTo(fk, pk)), JoinHint.NONE)
      val bloomedBigJoin = Join(
        Filter(bloomPlaceholder, app), bigRight, Inner, Some(EqualTo(fk, pk)), JoinHint.NONE)
      assert(JoinEstHelper.estimateJoinBytes(bloomedBigJoin) ===
        JoinEstHelper.estimateJoinBytes(plainBigJoin),
        "hashJoinSizeEstimate on > 16 GiB Inner join must strip duplicate key Bloom filters")
    }
  }

  test("pipelined hash join policy keeps SortMergeJoin when streamed side is SMJ on same keys") {
    object Helper extends JoinSelectionHelper
    withSQLConf(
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
    withSQLConf(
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

      val rewritten = org.apache.spark.sql.catalyst.optimizer.DeduplicateSemiAntiRight.apply(semi)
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

      val pushed = org.apache.spark.sql.catalyst.optimizer.PushBroadcastBelowShuffleJoin(agg)
      val eager = org.apache.spark.sql.catalyst.optimizer.EagerAggregateBeforeJoin(pushed)
      val aggs = eager.collect { case a: Aggregate => a }
      assert(aggs.size === 2)
      assert(aggs.last.groupingExpressions.toSet === Set(ssSk, dYear))
    }
  }

  test("InjectRuntimeFilter extracts Snowflake dimension filter across inner join") {
    withTempPath { dir =>
      withTempView("sf_li", "sf_sup", "sf_nat") {
        withSQLConf(
            SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
            SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
            SQLConf.HASH_JOIN_EQUI_JOIN_SIZE_ESTIMATE.key -> "true",
            SQLConf.RUNTIME_BLOOM_FILTER_ENABLED.key -> "true",
            SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "-1",
            SQLConf.PIPELINED_HASH_JOIN_POLICY_BROADCAST_THRESHOLD.key -> "-1",
            SQLConf.RUNTIME_BLOOM_FILTER_APPLICATION_SIDE_SCAN_SIZE_THRESHOLD.key -> "1") {
          val p = dir.getCanonicalPath
          spark.range(0, 200).selectExpr("id as l_suppkey").write.parquet(s"$p/lineitem")
          spark.range(0, 50).selectExpr("id as s_suppkey", "id % 5 as s_nationkey")
            .write.parquet(s"$p/supplier")
          spark.range(0, 5).selectExpr("id as n_nationkey", "concat('N', id) as n_name")
            .write.parquet(s"$p/nation")

          spark.read.parquet(s"$p/lineitem").createOrReplaceTempView("sf_li")
          spark.read.parquet(s"$p/supplier").createOrReplaceTempView("sf_sup")
          spark.read.parquet(s"$p/nation").createOrReplaceTempView("sf_nat")
          val df = spark.sql(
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
  }

  test("InjectRuntimeFilter supports string Contains filter under distributed pipelining") {
    withTempPath { dir =>
      withTempView("q9_li", "q9_part") {
        withSQLConf(
            SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
            SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
            SQLConf.RUNTIME_BLOOM_FILTER_ENABLED.key -> "true",
            SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "-1",
            SQLConf.PIPELINED_HASH_JOIN_POLICY_BROADCAST_THRESHOLD.key -> "-1",
            SQLConf.RUNTIME_BLOOM_FILTER_APPLICATION_SIDE_SCAN_SIZE_THRESHOLD.key -> "1") {
          val p = dir.getCanonicalPath
          spark.range(0, 200).selectExpr("id as l_partkey").write.parquet(s"$p/li")
          spark.range(0, 40).selectExpr("id as p_partkey", "concat('part_', id) as p_name")
            .write.parquet(s"$p/part")
          spark.read.parquet(s"$p/li").createOrReplaceTempView("q9_li")
          spark.read.parquet(s"$p/part").createOrReplaceTempView("q9_part")

          val df = spark.sql(
            "SELECT l_partkey FROM q9_li JOIN q9_part ON l_partkey = p_partkey " +
              "WHERE p_name LIKE '%_1%'")
          val blooms = df.queryExecution.optimizedPlan.collect {
            case Filter(c, _) if c.exists(_.isInstanceOf[BloomFilterMightContain]) => c
          }
          assert(blooms.nonEmpty)
        }
      }
    }
  }

  test("SimplifyOuterJoinBelowAggregate converts null-rejecting post-agg outer join only") {
    withTempView("lo_a", "lo_b") {
      spark.sql("SELECT * FROM VALUES (1L, 10L), (2L, 20L), (3L, 30L) AS t(k, va)")
        .createOrReplaceTempView("lo_a")
      spark.sql("SELECT * FROM VALUES (1L, 5L), (1L, 8L), (2L, null) AS t(k, vb)")
        .createOrReplaceTempView("lo_b")

      val qReject =
        "SELECT a.k, count(b.vb) c FROM lo_a a LEFT JOIN lo_b b ON a.k = b.k " +
          "GROUP BY a.k HAVING count(b.vb) > 0 ORDER BY a.k"
      val qKeep =
        "SELECT a.k, count(*) c FROM lo_a a LEFT JOIN lo_b b ON a.k = b.k " +
          "GROUP BY a.k HAVING count(*) > 0 ORDER BY a.k"

      var expReject: Seq[org.apache.spark.sql.Row] = Nil
      var expKeep: Seq[org.apache.spark.sql.Row] = Nil
      withSQLConf(SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "false") {
        expReject = spark.sql(qReject).collect().toSeq
        expKeep = spark.sql(qKeep).collect().toSeq
      }
      withSQLConf(
          SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
          SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true") {
        val dfReject = spark.sql(qReject)
        assert(!dfReject.queryExecution.optimizedPlan.treeString.contains("LeftOuter"))
        assert(dfReject.collect().toSeq === expReject)

        val dfKeep = spark.sql(qKeep)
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
      val rewritten =
        org.apache.spark.sql.catalyst.optimizer.PushSelectiveSemiJoinThroughAggregate(top)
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
        withSQLConf(
            SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key -> "true",
            SQLConf.PIPELINED_HASH_JOIN_POLICY_ENABLED.key -> "true",
            SQLConf.AUTO_BROADCASTJOIN_THRESHOLD.key -> "-1",
            SQLConf.PIPELINED_HASH_JOIN_POLICY_BROADCAST_THRESHOLD.key -> "-1") {
          val df = spark.sql(q)
          assert(df.collect().toSeq === expected)
        }

        // Also verify structural rewrite when fact tables exceed 512MB/8x ratio
        withSQLConf(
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
          val fused = org.apache.spark.sql.catalyst.optimizer.FusePairedSemiAntiWitness(anti)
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
      val rewritten = org.apache.spark.sql.catalyst.optimizer.DeduplicateSemiAntiRight(semi)
      rewritten match {
        case Join(_, r: org.apache.spark.sql.catalyst.plans.logical.RepartitionByExpression,
            LeftSemi, _, _) =>
          assert(r.partitionExpressions.isEmpty)
        case other =>
          fail(s"Expected RepartitionByExpression boundary above HAVING, got: $other")
      }
    }
  }

  test("InlineCTE retains single-table heavy grouped CTE shared with scalar subquery") {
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
      val inlined = org.apache.spark.sql.catalyst.optimizer.InlineCTE()(mainPlan)
      assert(inlined.isInstanceOf[org.apache.spark.sql.catalyst.plans.logical.WithCTE])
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
