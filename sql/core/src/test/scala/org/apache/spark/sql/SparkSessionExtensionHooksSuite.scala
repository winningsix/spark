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

package org.apache.spark.sql

import java.util.concurrent.ConcurrentLinkedQueue

import scala.jdk.CollectionConverters._

import org.apache.spark.SparkFunSuite
import org.apache.spark.sql.catalyst.optimizer.LogicalJoinAndFilterPolicy
import org.apache.spark.sql.catalyst.plans.LeftSemi
import org.apache.spark.sql.catalyst.plans.logical.{CTERelationDef, Join, LogicalPlan, WithCTE}
import org.apache.spark.sql.catalyst.rules.Rule
import org.apache.spark.sql.catalyst.trees.TreeNodeTag
import org.apache.spark.sql.classic.SparkSession
import org.apache.spark.sql.execution.SparkPlan
import org.apache.spark.sql.execution.exchange.PipelinedExchangePlacementPolicy
import org.apache.spark.sql.internal.SQLConf

class SparkSessionExtensionHooksSuite extends SparkFunSuite {

  test("neutral logical, physical, and policy extension SPIs fire in phase order") {
    val events = new ConcurrentLinkedQueue[String]()
    val cteTag = TreeNodeTag[Boolean]("fw_a_test_cte_tag")

    val builder = SparkSession.builder()
      .master("local[2]")
      .appName("fw-a-hooks")
      .config("spark.ui.enabled", "false")
      .withExtensions { ext =>
        ext.injectPreOptimizationRule { _ =>
          new Rule[LogicalPlan] {
            override def apply(plan: LogicalPlan): LogicalPlan = {
              events.add("preOpt")
              plan.transformDown {
                case w: WithCTE =>
                  val taggedDefs = w.cteDefs.map { d =>
                    d.setTagValue(cteTag, true)
                    d
                  }
                  w.copy(cteDefs = taggedDefs)
              }
            }
          }
        }
        ext.injectPostRewriteSubqueryRule { _ =>
          new Rule[LogicalPlan] {
            override def apply(plan: LogicalPlan): LogicalPlan = {
              val sawSemi = plan.exists {
                case j: Join if j.joinType == LeftSemi => true
                case _ => false
              }
              if (sawSemi) events.add("postRewriteSubquerySawSemi")
              plan
            }
          }
        }
        ext.injectPostHocOptimizerRule { _ =>
          new Rule[LogicalPlan] {
            override def apply(plan: LogicalPlan): LogicalPlan = {
              val retainedTagged = plan.collect {
                case d: CTERelationDef if d.getTagValue(cteTag).contains(true) => d
              }
              if (retainedTagged.nonEmpty) events.add("postHocSawRetainedCteTag")
              plan
            }
          }
        }
        ext.injectPhysicalPreparationRule { _ =>
          new Rule[SparkPlan] {
            override def apply(plan: SparkPlan): SparkPlan = {
              events.add("physicalPrep")
              plan
            }
          }
        }
        ext.injectResultStageOptimizerRule { _ =>
          new Rule[SparkPlan] {
            override def apply(plan: SparkPlan): SparkPlan = {
              events.add("resultStageOpt")
              plan
            }
          }
        }
        ext.injectJoinAndFilterPolicy { _ =>
          new LogicalJoinAndFilterPolicy {
            override def runtimeFilterCreationSideThreshold(conf: SQLConf): Long = 12345678L
          }
        }
        ext.injectExchangePlacementPolicy { _ =>
          new PipelinedExchangePlacementPolicy {
            override def isActive(conf: SQLConf): Boolean = true
          }
        }
      }

    val spark = builder.getOrCreate()
    try {
      assert(spark.sessionState.conf.runtimeFilterCreationSideThreshold === 12345678L)
      assert(spark.sessionState.adaptiveRulesHolder.exchangePlacementPolicies.size === 1)

      events.clear()
      spark.conf.set(SQLConf.ADAPTIVE_EXECUTION_ENABLED.key, "true")
      val sqlText =
        """WITH shared_cte AS (
          |  SELECT id, rand(0) AS r FROM range(0, 10, 1, 2)
          |)
          |SELECT a.id FROM shared_cte a JOIN shared_cte b ON a.id = b.id
          |WHERE EXISTS (SELECT 1 FROM range(0, 5, 1, 2) s WHERE s.id = a.id)""".stripMargin
      val aqeRows = spark.sql(sqlText).collect().map(_.getLong(0)).sorted.toSeq
      assert(aqeRows === (0L until 5L))
      val recordedAqe = events.asScala.toSeq
      assert(recordedAqe.contains("preOpt"))
      assert(recordedAqe.contains("postRewriteSubquerySawSemi"))
      assert(recordedAqe.contains("postHocSawRetainedCteTag"))
      assert(recordedAqe.contains("resultStageOpt"))

      events.clear()
      spark.conf.set(SQLConf.ADAPTIVE_EXECUTION_ENABLED.key, "false")
      val nonAqeRows = spark.sql("SELECT /*+ REPARTITION(2, id) */ id FROM range(0, 4, 1, 2)")
      assert(nonAqeRows.collect().length === 4)
      assert(events.asScala.toSeq.contains("physicalPrep"))
    } finally {
      spark.stop()
    }
  }
}
