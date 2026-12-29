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

package org.apache.spark.sql.execution.window

import org.apache.spark.sql.QueryTest
import org.apache.spark.sql.catalyst.InternalRow
import org.apache.spark.sql.catalyst.expressions.{Ascending, AttributeReference, SortOrder, UnsafeProjection}
import org.apache.spark.sql.execution.{InputAdapter, SortExec, SparkPlan, WholeStageCodegenExec}
import org.apache.spark.sql.execution.adaptive.AdaptiveSparkPlanHelper
import org.apache.spark.sql.execution.metric.SQLMetrics
import org.apache.spark.sql.internal.SQLConf
import org.apache.spark.sql.test.SharedSparkSession
import org.apache.spark.sql.types.LongType

class WindowGroupLimitSuite extends QueryTest
  with SharedSparkSession with AdaptiveSparkPlanHelper {

  private def unwrapCodegen(plan: SparkPlan): SparkPlan = plan match {
    case w: WholeStageCodegenExec => unwrapCodegen(w.child)
    case i: InputAdapter => unwrapCodegen(i.child)
    case other => other
  }

  test("hash partial WindowGroupLimit skips pre-shuffle sort and preserves exact tie semantics") {
    withTempView("w_ties") {
      spark.range(0, 400, 1, 4)
        .selectExpr(
          "id % 5 AS grp",
          "CASE WHEN id % 11 = 0 THEN NULL ELSE id % 7 END AS score",
          "id")
        .createOrReplaceTempView("w_ties")

      for {
        codegen <- Seq(true, false)
        fn <- Seq("row_number", "rank", "dense_rank")
        orderClause <- Seq("score ASC NULLS FIRST", "score DESC NULLS LAST")
      } {
        val tieBreaker = if (fn == "row_number") ", id ASC" else ""
        val q =
          s"""SELECT grp, score, id FROM (
             |  SELECT grp, score, id,
             |         $fn() OVER (PARTITION BY grp ORDER BY $orderClause$tieBreaker) AS rk
             |  FROM w_ties
             |) WHERE rk <= 3""".stripMargin

        val expected = withSQLConf(
          SQLConf.WHOLESTAGE_CODEGEN_ENABLED.key -> codegen.toString,
          SQLConf.WINDOW_GROUP_LIMIT_HASH_PARTIAL_ENABLED.key -> "false") {
          sql(q).collect().sortBy(r => (r.getLong(0), r.getLong(2)))
        }
        withSQLConf(
          SQLConf.WHOLESTAGE_CODEGEN_ENABLED.key -> codegen.toString,
          SQLConf.WINDOW_GROUP_LIMIT_HASH_PARTIAL_ENABLED.key -> "true") {
          val df = sql(q)
          val actual = df.collect().sortBy(r => (r.getLong(0), r.getLong(2)))
          assert(actual === expected, s"mismatch for fn=$fn order=$orderClause codegen=$codegen")
          val partials = collectWithSubqueries(df.queryExecution.executedPlan) {
            case w: WindowGroupLimitExec if w.mode == Partial => w
          }
          assert(partials.size == 1)
          assert(!unwrapCodegen(partials.head.child).isInstanceOf[SortExec],
            s"expected no pre-shuffle SortExec below Partial WindowGroupLimit:\n" +
              df.queryExecution.executedPlan)
        }
      }
    }
  }

  test("epoch-bounded flushing and already-clustered / pre-sorted fallbacks") {
    // 1. Direct unit check of multi-epoch flushing over GenericInternalRow input.
    val grpAttr = AttributeReference("grp", LongType, nullable = false)()
    val valAttr = AttributeReference("v", LongType, nullable = false)()
    val rows = (0L until 140L).map(i => InternalRow(i % 5L, 100L - (i % 7L)))
    val metric = SQLMetrics.createMetric(sparkContext, "output rows")
    val iter = new HashPartialWindowGroupLimitIterator(
      rows.iterator,
      Seq(grpAttr, valAttr),
      Seq(grpAttr),
      Seq(SortOrder(valAttr, Ascending)),
      rankKind = 1, // Rank
      limit = 2,
      numOutputRows = metric,
      maxGroups = 2,
      maxBufferedRows = 6)
    val emitted = iter.map(r => (r.getLong(0), r.getLong(1))).toList
    assert(metric.value == emitted.size)
    assert(!iter.isPassthrough)
    // Every group's global minimum (94L, 4 ties per group across 140 rows) must survive epochs.
    (0L until 5L).foreach { g =>
      val bestForGroup = emitted.filter(_._1 == g).map(_._2).sorted
      assert(bestForGroup.take(4) == List(94L, 94L, 94L, 94L))
    }

    // 2. High-tie-ratio epoch switches to zero-copy passthrough instead of repeated row.copy().
    val proj = UnsafeProjection.create(Seq(grpAttr, valAttr), Seq(grpAttr, valAttr))
    val allTieRows = (0L until 100L).map(_ => proj(InternalRow(0L, 42L)).copy())
    val tieMetric = SQLMetrics.createMetric(sparkContext, "tie output rows")
    val tieIter = new HashPartialWindowGroupLimitIterator(
      allTieRows.iterator,
      Seq(grpAttr, valAttr),
      Seq(grpAttr),
      Seq(SortOrder(valAttr, Ascending)),
      rankKind = 1, // Rank
      limit = 2,
      numOutputRows = tieMetric,
      maxGroups = 8,
      maxBufferedRows = 10)
    val tieEmitted = tieIter.toVector
    assert(tieIter.isPassthrough)
    assert(tieEmitted.size == 100 && tieMetric.value == 100)
    val zeroCopyTail = tieEmitted.zip(allTieRows).drop(10).count { case (out, in) => out eq in }
    assert(zeroCopyTail == 90, s"expected 90 zero-copy passthrough rows, got $zeroCopyTail")

    // 3. Input already clustered on PARTITION BY keeps single local sort and removes Partial node.
    withTempView("w_agg") {
      spark.range(0, 100, 1, 4).selectExpr("id % 10 AS grp", "id AS v")
        .createOrReplaceTempView("w_agg")
      withSQLConf(SQLConf.WINDOW_GROUP_LIMIT_HASH_PARTIAL_ENABLED.key -> "true") {
        val df = sql(
          """SELECT grp, mx FROM (
            |  SELECT grp, MAX(v) AS mx, RANK() OVER (PARTITION BY grp ORDER BY MAX(v)) AS rk
            |  FROM w_agg GROUP BY grp
            |) WHERE rk <= 2""".stripMargin)
        assert(df.collect().length == 10)
        val limits = collect(df.queryExecution.executedPlan) {
          case w: WindowGroupLimitExec => w.mode
        }
        assert(limits == Seq(Final))
      }
    }
  }
}
