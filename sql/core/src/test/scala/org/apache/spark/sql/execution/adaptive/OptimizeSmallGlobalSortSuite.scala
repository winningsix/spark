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

import java.util.concurrent.atomic.AtomicInteger

import org.apache.spark.scheduler.{SparkListener, SparkListenerJobStart}
import org.apache.spark.sql.{QueryTest, SparkSession}
import org.apache.spark.sql.catalyst.plans.physical.{RangePartitioning, SinglePartition}
import org.apache.spark.sql.execution.SortExec
import org.apache.spark.sql.execution.exchange.ShuffleExchangeExec
import org.apache.spark.sql.functions.udf
import org.apache.spark.sql.internal.SQLConf
import org.apache.spark.sql.test.SharedSparkSession

class OptimizeSmallGlobalSortSuite extends QueryTest
  with SharedSparkSession with AdaptiveSparkPlanHelper {

  private def countJobs(f: => Unit): Int = {
    val jobs = new AtomicInteger(0)
    val listener = new SparkListener {
      override def onJobStart(jobStart: SparkListenerJobStart): Unit = jobs.incrementAndGet()
    }
    sparkContext.addSparkListener(listener)
    try {
      f
      sparkContext.listenerBus.waitUntilEmpty(10000)
      jobs.get()
    } finally {
      sparkContext.removeSparkListener(listener)
    }
  }

  test("replaces small materialized global sort RangePartitioning with SinglePartition") {
    withTempView("agg_src") {
      spark.range(0, 500, 1, 4).selectExpr("id % 17 AS k", "id AS v")
        .createOrReplaceTempView("agg_src")
      val q = "SELECT k, SUM(v) AS total FROM agg_src GROUP BY k ORDER BY total DESC, k ASC"

      var baselineRows = Array.empty[org.apache.spark.sql.Row]
      val jobsWithoutOpt = withSQLConf(
        SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
        SQLConf.SHUFFLE_PARTITIONS.key -> "4",
        SQLConf.ADAPTIVE_SINGLE_PARTITION_GLOBAL_SORT_THRESHOLD.key -> "0") {
        countJobs { baselineRows = sql(q).collect() }
      }

      var optDf: org.apache.spark.sql.DataFrame = null
      var optRows = Array.empty[org.apache.spark.sql.Row]
      val jobsWithOpt = withSQLConf(
        SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
        SQLConf.SHUFFLE_PARTITIONS.key -> "4",
        SQLConf.ADAPTIVE_SINGLE_PARTITION_GLOBAL_SORT_THRESHOLD.key -> "16MB") {
        countJobs {
          optDf = sql(q)
          optRows = optDf.collect()
        }
      }

      assert(optRows === baselineRows)
      // Eliminating RangePartitioner's sketch-sampling job saves one Spark job.
      assert(jobsWithOpt < jobsWithoutOpt,
        s"expected fewer jobs than $jobsWithoutOpt, got $jobsWithOpt")
      val exchanges = collect(optDf.queryExecution.executedPlan) {
        case ex: ShuffleExchangeExec => ex
      }
      assert(exchanges.exists(_.outputPartitioning == SinglePartition))
      assert(!exchanges.exists(_.outputPartitioning.isInstanceOf[RangePartitioning]))
    }
  }

  test("supports Project above SortExec and respects threshold, repartition, and explode") {
    withTempView("s_data") {
      spark.range(0, 200, 1, 4).selectExpr("id % 13 AS k", "id AS v", "'abc' AS s")
        .createOrReplaceTempView("s_data")

      withSQLConf(
        SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
        SQLConf.SHUFFLE_PARTITIONS.key -> "4") {
        // 1. Project above SortExec (ORDER BY expression not in SELECT list).
        val projDf = sql("SELECT k FROM s_data GROUP BY k, s ORDER BY LENGTH(s), k DESC")
        assert(projDf.collect().map(_.getLong(0)).toSeq === (12L to 0L by -1L))
        val topSort = collect(projDf.queryExecution.executedPlan) {
          case s: SortExec if s.global => s
        }
        assert(topSort.nonEmpty)
        assert(collect(projDf.queryExecution.executedPlan) {
          case ex: ShuffleExchangeExec if ex.outputPartitioning == SinglePartition => ex
        }.nonEmpty)

        // 2. Threshold smaller than runtime stage bytes keeps RangePartitioning.
        withSQLConf(SQLConf.ADAPTIVE_SINGLE_PARTITION_GLOBAL_SORT_THRESHOLD.key -> "1b") {
          val overDf = sql("SELECT k, COUNT(*) AS c FROM s_data GROUP BY k ORDER BY c, k")
          overDf.collect()
          assert(collect(overDf.queryExecution.executedPlan) {
            case ex: ShuffleExchangeExec if ex.outputPartitioning.isInstanceOf[RangePartitioning] =>
              ex
          }.nonEmpty)
        }

        // 3. User-requested repartitionByRange is preserved.
        import testImplicits._
        val userRange = sql("SELECT k, COUNT(*) AS c FROM s_data GROUP BY k")
          .repartitionByRange(4, $"k")
        assert(userRange.rdd.getNumPartitions == 4)

        // 4. Row-expanding explode or widening repeat above stage keeps RangePartitioning.
        val explodeDf = sql(
          """SELECT k, e FROM (
            |  SELECT k, EXPLODE(ARRAY(1, 2, 3)) AS e FROM (SELECT k FROM s_data GROUP BY k)
            |) ORDER BY e, k""".stripMargin)
        explodeDf.collect()
        assert(collect(explodeDf.queryExecution.executedPlan) {
          case ex: ShuffleExchangeExec
              if ex.outputPartitioning.isInstanceOf[RangePartitioning] => ex
        }.nonEmpty)

        val wideDf = sql(
          "SELECT k, REPEAT(s, 5000) AS big FROM s_data GROUP BY k, s ORDER BY k")
        wideDf.collect()
        assert(collect(wideDf.queryExecution.executedPlan) {
          case ex: ShuffleExchangeExec
              if ex.outputPartitioning.isInstanceOf[RangePartitioning] => ex
        }.nonEmpty)
      }
    }
  }

  test("guards sortOrder UDF/widening, Window collect_list/collect_set, and safe leaf existence") {
    withTempView("g_data") {
      spark.range(0, 120, 1, 4)
        .selectExpr("id % 11 AS k", "id AS v", "CONCAT('x', CAST(id % 3 AS STRING)) AS s")
        .createOrReplaceTempView("g_data")
      spark.udf.register("plus_one_udf", udf((x: Long) => x + 1L))
      try {
        withSQLConf(
          SQLConf.ADAPTIVE_EXECUTION_ENABLED.key -> "true",
          SQLConf.SHUFFLE_PARTITIONS.key -> "4") {
          // 1. Widening expression in SortExec.sortOrder keeps RangePartitioning.
          for (selectCols <- Seq("k", "k, s")) {
            val wideSortDf = sql(
              s"SELECT $selectCols FROM g_data GROUP BY k, s ORDER BY REPEAT(s, 5000), k DESC")
            wideSortDf.collect()
            assert(collect(wideSortDf.queryExecution.executedPlan) {
              case ex: ShuffleExchangeExec
                  if ex.outputPartitioning.isInstanceOf[RangePartitioning] => ex
            }.nonEmpty)
          }

          // 2. UDF or scalar subquery in ORDER BY keeps RangePartitioning.
          val udfSortDf = sql(
            "SELECT k, COUNT(*) AS c FROM g_data GROUP BY k ORDER BY plus_one_udf(k)")
          udfSortDf.collect()
          assert(collect(udfSortDf.queryExecution.executedPlan) {
            case ex: ShuffleExchangeExec
                if ex.outputPartitioning.isInstanceOf[RangePartitioning] => ex
          }.nonEmpty)

          val subqSortDf = sql(
            "SELECT k, COUNT(*) AS c FROM g_data GROUP BY k " +
              "ORDER BY k + (SELECT MAX(v) FROM g_data)")
          subqSortDf.collect()
          assert(collect(subqSortDf.queryExecution.executedPlan) {
            case ex: ShuffleExchangeExec
                if ex.outputPartitioning.isInstanceOf[RangePartitioning] => ex
          }.nonEmpty)

          // 3. Expanding window functions (COLLECT_LIST / COLLECT_SET) keep RangePartitioning,
          // even when wrapped in fixed-length SIZE(...), whereas bounded ROW_NUMBER optimizes.
          for (fn <- Seq("COLLECT_LIST", "COLLECT_SET")) {
            val winCollectDf = sql(
              s"""SELECT k, SIZE(lst) AS sz FROM (
                 |  SELECT k, $fn(v) OVER (PARTITION BY k ORDER BY v) AS lst
                 |  FROM (SELECT k, v FROM g_data GROUP BY k, v)
                 |) ORDER BY sz DESC, k ASC""".stripMargin)
            winCollectDf.collect()
            assert(collect(winCollectDf.queryExecution.executedPlan) {
              case ex: ShuffleExchangeExec
                  if ex.outputPartitioning.isInstanceOf[RangePartitioning] => ex
            }.nonEmpty)
          }

          val winBoundedDf = sql(
            """SELECT k, rn FROM (
              |  SELECT k, ROW_NUMBER() OVER (PARTITION BY k ORDER BY v) AS rn
              |  FROM (SELECT k, v FROM g_data GROUP BY k, v)
              |) ORDER BY rn, k""".stripMargin)
          winBoundedDf.collect()
          assert(collect(winBoundedDf.queryExecution.executedPlan) {
            case ex: ShuffleExchangeExec if ex.outputPartitioning == SinglePartition => ex
          }.nonEmpty)

          // 4. LeftExistence join with LocalTableScanExec / OneRowRelationExec on right optimizes.
          val semiLocalDf = sql(
            """SELECT a.k, a.c FROM (SELECT k, COUNT(*) AS c FROM g_data GROUP BY k) a
              |WHERE a.k IN (1, 3, 5, 7) AND EXISTS (SELECT 1 WHERE a.c > 0)
              |ORDER BY a.c DESC, a.k ASC""".stripMargin)
          semiLocalDf.collect()
          assert(collect(semiLocalDf.queryExecution.executedPlan) {
            case ex: ShuffleExchangeExec if ex.outputPartitioning == SinglePartition => ex
          }.nonEmpty)
        }
      } finally {
        sql("DROP TEMPORARY FUNCTION IF EXISTS plus_one_udf")
      }
    }
  }

  test("plugs cleanly into SparkSessionExtensions.injectQueryStageOptimizerRule") {
    val injectedRule = new OptimizeSmallGlobalSort(Some(16L * 1024 * 1024))
    SparkSession.clearActiveSession()
    SparkSession.clearDefaultSession()
    try {
      val extSession = SparkSession.builder()
        .withExtensions(_.injectQueryStageOptimizerRule(_ => injectedRule))
        .create()
      assert(extSession.sessionState.adaptiveRulesHolder.queryStageOptimizerRules
        .contains(injectedRule))

      // Disable the built-in prep threshold (= 0) and force minNumPartitions = 3 so
      // CoalesceShufflePartitions alone leaves multiple partitions, proving the injected
      // queryStageOptimizerRule collapses the small terminal global sort to 1 partition with
      // zero Core AQE rule-list effect.
      extSession.conf.set(SQLConf.ADAPTIVE_EXECUTION_ENABLED.key, "true")
      extSession.conf.set(SQLConf.SHUFFLE_PARTITIONS.key, "4")
      extSession.conf.set(SQLConf.COALESCE_PARTITIONS_MIN_PARTITION_NUM.key, "3")
      extSession.conf.set(SQLConf.ADAPTIVE_SINGLE_PARTITION_GLOBAL_SORT_THRESHOLD.key, "0")

      val df = extSession.range(0, 300, 1, 4)
        .selectExpr("id % 11 AS k", "id AS v")
        .groupBy("k")
        .sum("v")
        .orderBy("sum(v)", "k")
      val rows = df.collect()
      assert(rows.length == 11)
      assert(df.rdd.getNumPartitions == 1)
      val coalescedReads = collect(df.queryExecution.executedPlan) {
        case r: AQEShuffleReadExec if r.partitionSpecs.length == 1 => r
      }
      assert(coalescedReads.nonEmpty)
    } finally {
      SparkSession.setActiveSession(spark)
      SparkSession.setDefaultSession(spark)
    }
  }
}
