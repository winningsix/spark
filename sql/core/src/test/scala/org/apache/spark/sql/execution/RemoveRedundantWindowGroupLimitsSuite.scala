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

package org.apache.spark.sql.execution

import org.apache.spark.sql.DataFrame
import org.apache.spark.sql.execution.adaptive.{AdaptiveSparkPlanHelper, DisableAdaptiveExecutionSuite, EnableAdaptiveExecutionSuite}
import org.apache.spark.sql.execution.window.WindowGroupLimitExec
import org.apache.spark.sql.functions.lit
import org.apache.spark.sql.test.SharedSparkSession

abstract class RemoveRedundantWindowGroupLimitsSuiteBase
    extends SharedSparkSession
    with AdaptiveSparkPlanHelper {

  private def checkNumWindowGroupLimits(df: DataFrame, count: Int): Unit = {
    val plan = df.queryExecution.executedPlan
    assert(collectWithSubqueries(plan) { case exec: WindowGroupLimitExec => exec }.length == count)
  }

  private def checkWindowGroupLimits(query: String, count: Int): Unit = {
    val df = sql(query)
    checkNumWindowGroupLimits(df, count)
    val result = df.collect()
    checkAnswer(df, result)
  }

  protected def unwrapCodegen(plan: SparkPlan): SparkPlan = plan match {
    case w: WholeStageCodegenExec => unwrapCodegen(w.child)
    case i: InputAdapter => unwrapCodegen(i.child)
    case other => other
  }

  test("remove redundant WindowGroupLimits") {
    withTempView("t") {
      spark.range(0, 100).withColumn("value", lit(1)).createOrReplaceTempView("t")
      val query1 =
        """
          |SELECT *
          |FROM (
          |    SELECT id, rank() OVER w AS rn
          |    FROM t
          |    GROUP BY id
          |    WINDOW w AS (PARTITION BY id ORDER BY max(value))
          |)
          |WHERE rn < 3
          |""".stripMargin
      checkWindowGroupLimits(query1, 1)
      // The child is already clustered on the window's PARTITION BY, so no exchange lands between
      // the two limit nodes and nothing above them orders the rows the final node ranks: the local
      // sort that fed the partial node is the one carrying that ordering, and it stays where the
      // partial node was.
      val plan = sql(query1).queryExecution.executedPlan
      val limits = collectWithSubqueries(plan) { case w: WindowGroupLimitExec => w }
      assert(limits.length == 1, s"expected the final limit alone, got ${limits.length}:\n$plan")
      val sorts = collectWithSubqueries(plan) { case s: SortExec => s }.filter(!_.global)
      assert(sorts.length == 1, s"expected one local sort, got ${sorts.length}:\n$plan")
      assert(unwrapCodegen(limits.head.child).isInstanceOf[SortExec],
        s"expected the sort to stay where the partial node was:\n$plan")

      val query2 =
        """
          |SELECT *
          |FROM (
          |    SELECT id, rank() OVER w AS rn
          |    FROM t
          |    GROUP BY id
          |    WINDOW w AS (ORDER BY max(value))
          |)
          |WHERE rn < 3
          |""".stripMargin
      checkWindowGroupLimits(query2, 2)
    }
  }
}

class RemoveRedundantWindowGroupLimitsSuite extends RemoveRedundantWindowGroupLimitsSuiteBase
  with DisableAdaptiveExecutionSuite

class RemoveRedundantWindowGroupLimitsSuiteAE extends RemoveRedundantWindowGroupLimitsSuiteBase
  with EnableAdaptiveExecutionSuite {

  test("hash partial WindowGroupLimit skips local sort and preserves tie semantics") {
    withTempView("w_ties") {
      spark.range(0, 400, 1, 4)
        .selectExpr("id % 5 AS grp", "(id % 7) AS score", "id")
        .createOrReplaceTempView("w_ties")
      Seq("row_number", "rank", "dense_rank").foreach { fn =>
        val q = fn match {
          case "row_number" =>
            s"""
               |SELECT grp, score, id FROM (
               |  SELECT grp, score, id, $fn() OVER (PARTITION BY grp ORDER BY score, id) AS rk
               |  FROM w_ties
               |) WHERE rk <= 3
               |""".stripMargin
          case _ =>
            s"""
               |SELECT grp, score, id FROM (
               |  SELECT grp, score, id, $fn() OVER (PARTITION BY grp ORDER BY score) AS rk
               |  FROM w_ties
               |) WHERE rk <= 3
               |""".stripMargin
        }
        val expected = withSQLConf(
            org.apache.spark.sql.internal.SQLConf.WINDOW_GROUP_LIMIT_HASH_PARTIAL_ENABLED.key ->
              "false") {
          val baseDf = sql(q)
          val basePartials = collectWithSubqueries(baseDf.queryExecution.executedPlan) {
            case w: WindowGroupLimitExec
                if w.mode == org.apache.spark.sql.execution.window.Partial => w
          }
          assert(basePartials.nonEmpty)
          assert(unwrapCodegen(basePartials.head.child).isInstanceOf[SortExec],
            "expected SortExec below Partial WindowGroupLimit when hash partial is off")
          baseDf.collect().sortBy(r => (r.getLong(0), r.getLong(1), r.getLong(2)))
        }
        withSQLConf(
            org.apache.spark.sql.internal.SQLConf.WINDOW_GROUP_LIMIT_HASH_PARTIAL_ENABLED.key ->
              "true") {
          val df = sql(q)
          val actual = df.collect().sortBy(r => (r.getLong(0), r.getLong(1), r.getLong(2)))
          assert(actual.sameElements(expected), s"mismatch for $fn")
          val partials = collectWithSubqueries(df.queryExecution.executedPlan) {
            case w: WindowGroupLimitExec
                if w.mode == org.apache.spark.sql.execution.window.Partial => w
          }
          assert(partials.nonEmpty)
          assert(!unwrapCodegen(partials.head.child).isInstanceOf[SortExec],
            s"expected no local SortExec below Partial WindowGroupLimit")
        }
      }
    }
  }
}
