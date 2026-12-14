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

package org.apache.spark.sql.catalyst.optimizer

import org.apache.spark.sql.catalyst.expressions.Expression
import org.apache.spark.sql.catalyst.expressions.aggregate.BloomFilterAggregate
import org.apache.spark.sql.catalyst.plans.JoinType
import org.apache.spark.sql.catalyst.plans.logical.{Join, LogicalPlan}
import org.apache.spark.sql.catalyst.plans.logical.statsEstimation.EstimationUtils
import org.apache.spark.sql.internal.SQLConf

/**
 * Pluggable policy SPI for logical join cost/cardinality estimation and runtime filter sizing.
 *
 * By default [[DefaultLogicalJoinAndFilterPolicy]] preserves standard Spark Catalyst behavior
 * with zero policy overrides. Extensions (such as pipelined execution rules registered through
 * `SparkSessionExtensions`) can install a custom policy per session without modifying Catalyst
 * core rules.
 */
trait LogicalJoinAndFilterPolicy extends Serializable {

  def estimateJoinSideBytes(plan: LogicalPlan, conf: SQLConf): BigInt =
    plan.stats.sizeInBytes

  def estimateJoinSideRows(plan: LogicalPlan, conf: SQLConf): BigInt =
    estimateJoinSideBytes(plan, conf) / EstimationUtils.getSizePerRow(plan.output).max(1)

  def planFilterSelectivity(plan: LogicalPlan): Double = 1.0

  def broadcastJoinThreshold(plan: LogicalPlan, conf: SQLConf): Long = {
    if (plan.stats.isRuntime) {
      conf.getConf(SQLConf.ADAPTIVE_AUTO_BROADCASTJOIN_THRESHOLD)
        .getOrElse(conf.autoBroadcastJoinThreshold)
    } else {
      conf.autoBroadcastJoinThreshold
    }
  }

  def preferSortMergeJoin(conf: SQLConf): Boolean = conf.preferSortMergeJoin

  def canBuildShuffledHashJoinSide(
      join: Join,
      buildLeft: Boolean,
      streamedCanBroadcast: Boolean,
      conf: SQLConf): Boolean = true

  def canBuildLocalHashMapBySize(plan: LogicalPlan, conf: SQLConf): Option[Boolean] = None

  def shuffleHashJoinFactor(conf: SQLConf): Int = conf.getConf(SQLConf.SHUFFLE_HASH_JOIN_FACTOR)

  def runtimeFilterCreationSideThreshold(conf: SQLConf): Long =
    conf.getConf(SQLConf.RUNTIME_BLOOM_FILTER_CREATION_SIDE_THRESHOLD)

  def effectiveRuntimeFilterCreationBytes(
      plan: LogicalPlan,
      rawBytes: BigInt,
      hasMaterializedBytes: Boolean,
      useMaterializedThreshold: Boolean,
      conf: SQLConf): BigInt = rawBytes

  /**
   * Optional custom bloom filter sizing for runtime filter injection:
   *  - `None`: use Spark's standard [[BloomFilterAggregate]] sizing;
   *  - `Some(None)`: skip injecting the bloom filter;
   *  - `Some(Some(agg))`: inject `agg`.
   */
  def customBloomFilterAggregate(
      hash: Expression,
      creationPlan: LogicalPlan,
      creationSizeInBytes: BigInt,
      rowCount: Option[BigInt],
      applicationPlan: LogicalPlan,
      conf: SQLConf): Option[Option[BloomFilterAggregate]] = None

  def allowRuntimeFilterLikeFamily(conf: SQLConf): Boolean = false

  def allowRuntimeFilterPruneLeftAntiRight(conf: SQLConf): Boolean = false

  def extractCompositeRuntimeFilterCreationSide(
      joinPlan: LogicalPlan,
      joinType: JoinType,
      keySide: LogicalPlan,
      filterSide: LogicalPlan,
      filterSideJoinKeys: Seq[Expression],
      targetKey: Expression,
      targetInLeft: Boolean,
      conf: SQLConf)(
      hasSelectiveFilterOverScan: (LogicalPlan, Expression) => Boolean,
      hasSimpleLineage: (Expression, LogicalPlan) => Boolean): Option[BigInt] = None

  def enableHashPartialWindowGroupLimit(conf: SQLConf): Boolean = false
}

object DefaultLogicalJoinAndFilterPolicy extends LogicalJoinAndFilterPolicy
