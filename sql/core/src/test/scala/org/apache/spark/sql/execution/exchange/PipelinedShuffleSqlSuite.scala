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

package org.apache.spark.sql.execution.exchange

import java.nio.file.{Files, Path}
import java.util.concurrent.{Callable, CountDownLatch, Executors, TimeUnit}

import scala.concurrent.duration._

import org.scalatest.concurrent.Eventually

import org.apache.spark.{PipelinedShuffleDependency, SparkEnv, SparkException, SparkFunSuite}
import org.apache.spark.StreamingShuffleOutputTrackerMaster
import org.apache.spark.rdd.RDD
import org.apache.spark.shuffle.local.pipelined.ChannelShuffleRendezvous
import org.apache.spark.sql.{DataFrame, Dataset, SparkSession}
import org.apache.spark.sql.classic.{SparkSession => ClassicSparkSession}
import org.apache.spark.sql.execution.{QueryExecution, SQLExecution}
import org.apache.spark.sql.execution.adaptive.AdaptiveSparkPlanHelper
import org.apache.spark.sql.execution.joins.BroadcastHashJoinExec
import org.apache.spark.sql.execution.metric.SQLLastAttemptMetrics
import org.apache.spark.sql.execution.streaming.state.StateStore
import org.apache.spark.sql.functions.udf
import org.apache.spark.sql.internal.SQLConf
import org.apache.spark.sql.util.QueryExecutionListener
import org.apache.spark.storage.{RDDBlockId, StorageLevel}
import org.apache.spark.tags.ExtendedSQLTest

/**
 * End-to-end SQL coverage of the pipelined channel path: a batch query whose hash
 * exchange is rewritten to a pipelined shuffle (EnablePipelinedShuffle) and served by the
 * in-process channel manager (PipelinedChannelShuffleManager), run through the
 * concurrent-stage scheduler on a single executor. Self-manages its SparkSession because the
 * shuffle manager and AQE-off gate are start-up configs.
 */
class PipelinedShuffleSqlSuite extends SparkFunSuite
  with AdaptiveSparkPlanHelper with PipelinedShuffleTestSession {

  private def withPipelinedSession(body: SparkSession => Unit): Unit =
    withPipelinedSession("pipelined-shuffle-sql", aqe = false)(body)

  private def withDistributedPipelinedSession(
      adaptive: Boolean = true,
      networkBufferWaitMs: Long = 50,
      taskCpus: String = "1",
      extraConf: Map[String, String] = Map.empty)(body: SparkSession => Unit): Unit = {
    SparkSession.getActiveSession.orElse(SparkSession.getDefaultSession).foreach(_.stop())
    SparkSession.clearActiveSession()
    SparkSession.clearDefaultSession()
    val builder = SparkSession.builder()
      .master("local-cluster[2,2,1024]")
      .appName("distributed-pipelined-shuffle-sql")
      .config("spark.shuffle.manager.incremental",
        "org.apache.spark.shuffle.streaming.StreamingShuffleManager")
      .config("spark.shuffle.streaming.executorReceiveService.enabled", "true")
      .config("spark.shuffle.streaming.readerQueueMaxMemory", "64k")
      .config("spark.shuffle.streaming.sharedWriterServer.enabled", "true")
      .config("spark.shuffle.streaming.sharedConnections.enabled", "true")
      .config("spark.shuffle.streaming.elasticProducers.maxTasksPerStage", "1")
      .config("spark.shuffle.streaming.reader.waitForTerminationAcks", "false")
      .config("spark.shuffle.streaming.writer.waitForTerminationAcks", "false")
      .config("spark.shuffle.streaming.networkBufferMaxWaitTimeMs", networkBufferWaitMs.toString)
      .config("spark.task.cpus", taskCpus)
      .config("spark.sql.adaptive.enabled", adaptive.toString)
      .config("spark.sql.adaptive.pipelinedShuffle.fullPlan.enabled", "true")
      .config("spark.sql.shuffle.distributedPipelined.enabled", "true")
      .config("spark.sql.shuffle.partitions", "2")
      .config("spark.speculation", "false")
      .config("spark.ui.enabled", "false")
    extraConf.foreach { case (key, value) => builder.config(key, value) }
    val spark = builder.getOrCreate()
    val pool = Executors.newSingleThreadExecutor()
    try {
      val result = pool.submit(new Runnable {
        override def run(): Unit = body(spark)
      })
      try {
        result.get(90, TimeUnit.SECONDS)
      } catch {
        case _: java.util.concurrent.TimeoutException =>
          result.cancel(true)
          spark.sparkContext.cancelAllJobs()
          fail("Distributed pipelined shuffle did not complete within 90 seconds")
      }
    } finally {
      pool.shutdownNow()
      spark.stop()
      SparkSession.clearActiveSession()
      SparkSession.clearDefaultSession()
    }
  }

  test("reserved pipeline runs a wide source and two reader stages on two executors") {
    withDistributedPipelinedSession(adaptive = false, taskCpus = "0.5", extraConf = Map(
        "spark.shuffle.streaming.groupAdmission.enabled" -> "true",
        "spark.shuffle.streaming.groupAdmission.producerWindow" -> "1",
        "spark.shuffle.streaming.groupAdmission.timeout" -> "30s",
        "spark.shuffle.streaming.preparedInbox.readyBytes" -> "1m")) { spark =>
      import spark.implicits._
      def query: DataFrame = spark.range(0, 20000, 1, 12).repartition(2, $"id")
        .select(($"id" % 7).as("k")).groupBy($"k").count()
      spark.conf.set("spark.sql.shuffle.distributedPipelined.enabled", "false")
      val expected = query.as[(Long, Long)].collect().toSet
      spark.conf.set("spark.sql.shuffle.distributedPipelined.enabled", "true")
      val pipelined = query
      assert(pipelined.as[(Long, Long)].collect().toSet === expected)
      assert(collect(pipelined.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec if s.pipelined => s
      }.size === 2)
    }
  }

  test("reserved pipeline waits for a materialized hash join build before probe admission") {
    withDistributedPipelinedSession(adaptive = false, taskCpus = "0.5", extraConf = Map(
        "spark.shuffle.streaming.groupAdmission.enabled" -> "true",
        "spark.shuffle.streaming.groupAdmission.timeout" -> "30s")) { spark =>
      import spark.implicits._
      spark.conf.set("spark.sql.autoBroadcastJoinThreshold", "-1")
      def query: DataFrame = {
        val build = spark.range(0, 10, 1, 6).select($"id".as("k")).hint("SHUFFLE_HASH")
        val probe = spark.range(0, 10000, 1, 12).select(($"id" % 10).as("k"))
        build.join(probe, "k").groupBy($"k").count()
      }
      spark.conf.set("spark.sql.shuffle.distributedPipelined.enabled", "false")
      val expected = query.as[(Long, Long)].collect().toSet
      spark.conf.set("spark.sql.shuffle.distributedPipelined.enabled", "true")
      val pipelined = query
      assert(pipelined.as[(Long, Long)].collect().toSet === expected)
      val exchanges = collect(pipelined.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec => s
      }
      assert(exchanges.exists(_.pipelined))
      assert(exchanges.exists(!_.pipelined))
    }
  }

  test("reserved pipeline makes progress alongside a BSP backlog on two executors") {
    withDistributedPipelinedSession(adaptive = false, taskCpus = "0.5", extraConf = Map(
        "spark.scheduler.mode" -> "FAIR",
        "spark.shuffle.streaming.groupAdmission.enabled" -> "true",
        "spark.shuffle.streaming.groupAdmission.reservationDelay" -> "0ms",
        "spark.shuffle.streaming.groupAdmission.timeout" -> "30s")) { spark =>
      import spark.implicits._
      val context = spark.sparkContext
      val stages = new java.util.concurrent.ConcurrentHashMap[Int, String]()
      val bspRunning = new java.util.concurrent.atomic.AtomicInteger()
      val overlapped = new java.util.concurrent.atomic.AtomicBoolean()
      val failures = new java.util.concurrent.atomic.AtomicInteger()
      val bspStarted = new CountDownLatch(1)
      val listener = new org.apache.spark.scheduler.SparkListener {
        override def onStageSubmitted(e: org.apache.spark.scheduler.SparkListenerStageSubmitted)
            : Unit = {
          Option(e.properties).flatMap(p => Option(p.getProperty("spark.jobGroup.id")))
            .foreach(stages.put(e.stageInfo.stageId, _))
        }
        override def onTaskStart(e: org.apache.spark.scheduler.SparkListenerTaskStart): Unit = {
          if (stages.get(e.stageId) == "admission-bsp") {
            bspRunning.incrementAndGet()
            bspStarted.countDown()
          } else if (stages.get(e.stageId) == "admission-pipeline" && bspRunning.get() > 0) {
            overlapped.set(true)
          }
        }
        override def onTaskEnd(e: org.apache.spark.scheduler.SparkListenerTaskEnd): Unit = {
          if (stages.get(e.stageId) == "admission-bsp") bspRunning.decrementAndGet()
          if (e.reason != org.apache.spark.Success) failures.incrementAndGet()
        }
      }
      context.addSparkListener(listener)
      val background = Executors.newSingleThreadExecutor()
      try {
        val bsp = background.submit(new Callable[Array[(Int, Int)]] {
          override def call(): Array[(Int, Int)] = {
            context.setJobGroup("admission-bsp", "BSP backlog")
            context.setLocalProperty("spark.scheduler.pool", "bsp")
            context.parallelize(0 until 24, 24).mapPartitions { values =>
              Thread.sleep(1000)
              values.map(v => (v % 4, v))
            }.reduceByKey(_ + _, 4).collect()
          }
        })
        assert(bspStarted.await(20, TimeUnit.SECONDS))
        context.setJobGroup("admission-pipeline", "Pipelined query")
        context.setLocalProperty("spark.scheduler.pool", "pipeline")
        val query = spark.range(0, 20000, 1, 12).repartition(2, $"id")
          .select(($"id" % 7).as("k")).groupBy($"k").count()
        val expected = (0L until 20000L).groupBy(_ % 7).map { case (k, rows) =>
          k -> rows.size.toLong
        }
        assert(query.as[(Long, Long)].collect().toMap === expected)
        val expectedBsp = (0 until 24).groupBy(_ % 4).map { case (k, values) => k -> values.sum }
        assert(bsp.get(30, TimeUnit.SECONDS).toMap === expectedBsp)
        context.listenerBus.waitUntilEmpty()
        assert(overlapped.get(), "BSP tasks must still run when pipeline tasks start")
        assert(failures.get() === 0)
      } finally {
        context.clearJobGroup()
        context.setLocalProperty("spark.scheduler.pool", null)
        context.cancelJobGroup("admission-bsp")
        context.removeSparkListener(listener)
        background.shutdownNow()
      }
    }
  }

  test("the distributed opt-in does not enable the local channel transport") {
    withPipelinedSession { spark =>
      spark.conf.set("spark.sql.shuffle.localPipelined.enabled", "false")
      spark.conf.set("spark.sql.shuffle.distributedPipelined.enabled", "true")
      val df = spark.range(20).repartition(2)
      assert(collect(df.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec if s.pipelined => s
      }.isEmpty)
      assert(df.collect().sorted === (0L until 20L).toArray)
    }
  }

  test("batch repartition($k) runs end-to-end through the pipelined channel shuffle") {
    withPipelinedSession { spark =>
      import spark.implicits._
      // With both flags set the single-executor session must still use the laptop channel.
      spark.conf.set(SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key, true)
      val df = spark.range(0, 1000, 1, 2).withColumn("k", ($"id" % 10)).repartition($"k")
      assert(!df.queryExecution.executedPlan.isInstanceOf[PipelinedShuffleResultExec])

      // Single action only: a pipelined shuffle is single-shot, so collect exactly once and
      // derive everything from that one result.
      val rows = df.select($"id").as[Long].collect()
      val ids = rows.toSet

      // The rule fired and the exchange is pipelined.
      val pipelinedExchanges = collect(df.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec if s.pipelined => s
      }
      assert(pipelinedExchanges.nonEmpty,
        s"expected a pipelined ShuffleExchangeExec; plan was:\n${df.queryExecution.executedPlan}")

      // Correctness: the same 1000 ids, repartitioned, all present exactly once.
      assert(rows.length === 1000, s"expected 1000 rows, got ${rows.length}")
      assert(ids === (0L until 1000L).toSet)
    }
  }

  test("a single keyed groupBy runs end-to-end through the pipelined channel shuffle") {
    withPipelinedSession { spark =>
      import spark.implicits._
      val df = spark.range(0, 1000, 1, 2).withColumn("k", ($"id" % 7))
        .groupBy($"k").count()

      // Single action only (pipelined shuffle is single-shot).
      val counts = df.as[(Long, Long)].collect().toMap
      val pipelined = collect(df.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec if s.pipelined => s
      }
      assert(pipelined.nonEmpty,
        s"expected pipelined exchange; plan:\n${df.queryExecution.executedPlan}")
      // Each residue class 0..6 of 0..999.
      val expected = (0L until 1000L).groupBy(_ % 7).map { case (k, vs) => (k, vs.size.toLong) }
      assert(counts === expected)
    }
  }

  test("groupBy with ORDER BY (hash + range exchanges) is all-pipelined") {
    // A trailing ORDER BY adds a RANGE exchange (global sort with 4 shuffle partitions ->
    // RangePartitioning) on top of the groupBy's hash exchange. The relaxed rule pipelines
    // BOTH (a mixed pipelined/regular job would be rejected). Range is the interesting case:
    // RangePartitioner construction runs a SAMPLE job over the exchange's child -- which here
    // reads the pipelined hash shuffle -- before the main job runs, so this also exercises
    // two successive jobs over the same single-shot pipelined producer.
    withPipelinedSession { spark =>
      import spark.implicits._
      val df = spark.range(0, 1000, 1, 2).withColumn("k", ($"id" % 7))
        .groupBy($"k").count().orderBy($"k")

      val rows = df.as[(Long, Long)].collect()
      val exchanges = collect(df.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec => s
      }
      assert(exchanges.nonEmpty && exchanges.forall(_.pipelined),
        s"every exchange should be pipelined; plan:\n${df.queryExecution.executedPlan}")
      // Pin the partitioning shapes so this test can't silently stop covering range.
      val partitionings = exchanges.map(_.outputPartitioning.getClass.getSimpleName).sorted
      assert(exchanges.exists(_.outputPartitioning.isInstanceOf[
          org.apache.spark.sql.catalyst.plans.physical.RangePartitioning]),
        s"expected a RangePartitioning exchange, got: $partitionings; " +
          s"plan:\n${df.queryExecution.executedPlan}")
      // Result is correct AND globally ordered by k.
      val expected = (0L until 1000L).groupBy(_ % 7).map { case (k, vs) => (k, vs.size.toLong) }
        .toSeq.sortBy(_._1)
      assert(rows.toSeq === expected)
    }
  }

  test("repartitionByRange (pure range exchange) runs through the pipelined channel shuffle") {
    // A range exchange directly over the scan: RangePartitioner samples the scan (a job with
    // no shuffle at all), then the main job runs the pipelined range shuffle. Verifies the
    // channel transport is agnostic to the partitioner kind, and rows land range-partitioned.
    withPipelinedSession { spark =>
      import spark.implicits._
      val df = spark.range(0, 1000, 1, 2).withColumn("k", ($"id" % 100))
        .repartitionByRange($"k")
        // spark_partition_id() records which output partition each row landed in without
        // leaving the DataFrame API (Dataset.rdd would execute a separate QueryExecution).
        .select($"k", org.apache.spark.sql.functions.spark_partition_id().as("p"))

      val partitioned = df.as[(Long, Int)].collect().map { case (k, p) => (p, k) }
      val exchanges = collect(df.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec => s
      }
      assert(exchanges.nonEmpty && exchanges.forall(_.pipelined),
        s"expected a pipelined exchange; plan:\n${df.queryExecution.executedPlan}")
      assert(exchanges.exists(_.outputPartitioning.isInstanceOf[
          org.apache.spark.sql.catalyst.plans.physical.RangePartitioning]),
        s"expected RangePartitioning; plan:\n${df.queryExecution.executedPlan}")

      // No rows lost, and the partitioning is a genuine range split: key ranges of distinct
      // partitions must not overlap.
      assert(partitioned.length === 1000)
      val ranges = partitioned.groupBy(_._1).map { case (p, rows) =>
        (p, rows.map(_._2).min, rows.map(_._2).max)
      }.toSeq.sortBy(_._2)
      ranges.sliding(2).foreach {
        case Seq((p1, _, max1), (p2, min2, _)) =>
          assert(max1 <= min2, s"partitions $p1 and $p2 overlap: max($p1)=$max1 > min($p2)=$min2")
        case _ =>
      }
    }
  }

  test("distributed prepared receive replays hash input for a range exchange") {
    withDistributedPipelinedSession() { spark =>
      import spark.implicits._
      val df = spark.range(0, 1000, 1, 2).withColumn("k", ($"id" % 7))
        .groupBy($"k").count().orderBy($"k")

      val rows = df.as[(Long, Long)].collect().toSeq
      val expected = (0L until 1000L).groupBy(_ % 7).map { case (key, values) =>
        (key, values.size.toLong)
      }.toSeq.sortBy(_._1)
      val exchanges = collect(df.queryExecution.executedPlan) {
        case exchange: ShuffleExchangeExec => exchange
      }

      assert(exchanges.size >= 2 && exchanges.forall(_.pipelined))
      assert(exchanges.exists(_.outputPartitioning.isInstanceOf[
        org.apache.spark.sql.catalyst.plans.physical.RangePartitioning]))
      assert(rows === expected)
    }
  }

  test("reserved pipeline replays completed hash input for range sampling") {
    withDistributedPipelinedSession(adaptive = false, taskCpus = "0.5", extraConf = Map(
        "spark.shuffle.streaming.groupAdmission.enabled" -> "true")) { spark =>
      import spark.implicits._
      val df = spark.range(0, 1000, 1, 2).withColumn("k", ($"id" % 7))
        .groupBy($"k").count().orderBy($"k")

      val rows = df.as[(Long, Long)].collect().toSeq
      val expected = (0L until 1000L).groupBy(_ % 7).map { case (key, values) =>
        (key, values.size.toLong)
      }.toSeq.sortBy(_._1)
      val exchanges = collect(df.queryExecution.executedPlan) {
        case exchange: ShuffleExchangeExec => exchange
      }

      assert(exchanges.size >= 2 && exchanges.forall(_.pipelined))
      assert(exchanges.exists(_.outputPartitioning.isInstanceOf[
        org.apache.spark.sql.catalyst.plans.physical.RangePartitioning]))
      assert(rows === expected)
    }
  }

  test("prepared inbox spill wakes consumers before the ready-bytes threshold") {
    withDistributedPipelinedSession(adaptive = false, extraConf = Map(
        "spark.shuffle.streaming.readerQueueMaxMemory" -> "1b",
        "spark.shuffle.streaming.preparedInbox.readyBytes" -> "1m",
        "spark.shuffle.streaming.readerMaxMemory" -> "8192",
        "spark.shuffle.streaming.networkBufferSize" -> "1024",
        "spark.shuffle.compress" -> "false")) { spark =>
      // Route credit is much smaller than the optional readiness threshold. Waiting for that
      // threshold after spilling would leave producers waiting for consumers that cannot start.
      val df = spark.range(0, 20000, 1, 4).repartition(2)
      assert(df.collect().sorted.toSeq === (0L until 20000L))
      assert(collect(df.queryExecution.executedPlan) {
        case exchange: ShuffleExchangeExec if exchange.pipelined => exchange
      }.nonEmpty)
    }
  }

  test("distributed range replay uses one sampling pass for skewed hash input") {
    withDistributedPipelinedSession() { spark =>
      import spark.implicits._
      import org.apache.spark.sql.functions.{hash, lit, pmod}

      // Keep only keys assigned to one of four hash reducers. With 100k distinct groups this
      // makes RangePartitioner's ordinary sampling path classify that reducer as imbalanced and
      // launch a second sampling job. A pipelined input instead uses its first-pass reservoir so
      // the stream has a fixed two-consumer contract: range sampling, then the range exchange.
      val df = spark.range(0, 100000, 1, 4)
        .withColumn("k", $"id" % 100000)
        .filter(pmod(hash($"k"), lit(4)) === 0)
        .groupBy($"k").count()
        .orderBy($"k")

      val rows = df.as[(Long, Long)].collect().toSeq
      val exchanges = collect(df.queryExecution.executedPlan) {
        case exchange: ShuffleExchangeExec => exchange
      }

      assert(exchanges.size >= 2 && exchanges.forall(_.pipelined),
        s"expected pipelined hash and range exchanges; plan:\n${df.queryExecution.executedPlan}")
      assert(exchanges.exists(_.outputPartitioning.isInstanceOf[
        org.apache.spark.sql.catalyst.plans.physical.RangePartitioning]))
      assert(rows.nonEmpty)
      assert(rows.map(_._1) === rows.map(_._1).sorted)
      assert(rows.forall(_._2 == 1L))
    }
  }

  test("distributed prepared receive multicasts a reused shuffle") {
    withDistributedPipelinedSession(extraConf = Map(
        SQLConf.PIPELINED_SHUFFLE_MULTICAST_REUSE_ENABLED.key -> "true")) { spark =>
      import spark.implicits._
      spark.conf.set("spark.sql.autoBroadcastJoinThreshold", "-1")
      val aggregated = spark.range(0, 1000, 1, 2)
        .withColumn("k", ($"id" % 17))
        .groupBy($"k").count()
      val left = aggregated.select($"k".as("lk"), $"count".as("lc"))
      val right = aggregated.select($"k".as("rk"), $"count".as("rc"))
      val joined = left.join(right, $"lk" === $"rk").select($"lk", $"lc", $"rc")
      val result = joined.as[(Long, Long, Long)]
      val rows = result.collect().toSeq.sortBy(_._1)
      val plan = result.queryExecution.executedPlan
      val reusedShuffles = collect(plan) {
        case reused @ ReusedExchangeExec(_, _: ShuffleExchangeExec) => reused
      }
      val visibleShuffles = collect(plan) { case exchange: ShuffleExchangeExec => exchange }

      assert(reusedShuffles.nonEmpty, s"expected shuffle exchange reuse; plan:\n$plan")
      assert(visibleShuffles.nonEmpty && visibleShuffles.forall(_.pipelined),
        s"every visible shuffle must be pipelined; plan:\n$plan")
      assert(reusedShuffles.forall(
        _.child.asInstanceOf[ShuffleExchangeExec].pipelined),
        s"every reused shuffle must point at a pipelined exchange; plan:\n$plan")
      assert(reusedShuffles.forall(reused => visibleShuffles.exists(_ eq reused.child)),
        "the original and reused branches must share the same exchange instance; " +
          s"directIds=${visibleShuffles.map(_.id)}, " +
          s"reusedChildIds=${reusedShuffles.map(_.child.id)}; plan:\n$plan")

      val expected = (0L until 1000L).groupBy(_ % 17).map { case (key, values) =>
        (key, values.size.toLong, values.size.toLong)
      }.toSeq.sortBy(_._1)
      assert(rows === expected)
    }
  }

  test("prepared synchronous writers reject a group exceeding available slots") {
    withDistributedPipelinedSession(adaptive = false, extraConf = Map(
      "spark.shuffle.streaming.writer.waitForTerminationAcks" -> "true")) { spark =>
      val error = intercept[Exception] {
        spark.range(0, 10000, 1, 4).repartition(8).collect()
      }
      assert(error.toString.contains("CONCURRENT_SCHEDULER_INSUFFICIENT_SLOT"))
    }
  }

  test("prepared uncompressed writers recycle a small raw buffer pool under backpressure") {
    withDistributedPipelinedSession(extraConf = Map(
      "spark.shuffle.compress" -> "false",
      "spark.shuffle.streaming.networkBufferSize" -> "1024",
      "spark.shuffle.streaming.rawBufferPoolMaxMemory" -> "16k",
      "spark.shuffle.streaming.writerReplayMaxMemory" -> "1k",
      "spark.shuffle.streaming.readerMaxMemory" -> "1024")) { spark =>
      import spark.implicits._
      val values = spark.range(0, 20000, 1, 4).repartition(2, $"id")
        .as[Long].collect().sorted
      assert(values.toSeq === (0L until 20000L))
    }
  }

  test("prepared exchange reuse across consumer stages drains every credit window") {
    withDistributedPipelinedSession(taskCpus = "0.25", extraConf = Map(
      SQLConf.PIPELINED_SHUFFLE_MULTICAST_REUSE_ENABLED.key -> "true",
      "spark.shuffle.streaming.readerMaxMemory" -> "1024",
      "spark.shuffle.streaming.writerReplayMaxMemory" -> "16k")) { spark =>
      import spark.implicits._
      import org.apache.spark.sql.functions.sum
      spark.conf.set("spark.sql.autoBroadcastJoinThreshold", "-1")
      def query: Dataset[(Long, Long, Long)] = {
        val base = spark.range(0, 20000, 1, 4).select(($"id" % 2000).as("g"), $"id")
          .groupBy("g").agg(sum("id").as("v"))
        val left = base.select(($"g" % 7).as("k"), $"v")
          .groupBy("k").agg(sum("v").as("a"))
        val right = base.select(($"g" % 11).as("k"), $"v")
          .groupBy("k").agg(sum("v").as("b"))
        // Null-safe equality avoids different inferred is-not-null filters being pushed into
        // the common producer, which would correctly prevent exchange reuse.
        left.join(right, left("k") <=> right("k"))
          .select(left("k"), left("a"), right("b")).as[(Long, Long, Long)]
      }
      spark.conf.set("spark.sql.shuffle.localPipelined.enabled", "false")
      val expected = query.collect().toSeq.sortBy(_._1)
      spark.conf.set("spark.sql.shuffle.localPipelined.enabled", "true")
      val streamed = query
      assert(streamed.collect().toSeq.sortBy(_._1) === expected)
      assert(collect(streamed.queryExecution.executedPlan) {
        case ReusedExchangeExec(_, exchange: ShuffleExchangeExec) if exchange.pipelined => exchange
      }.nonEmpty, s"expected a reused pipelined exchange:\n${streamed.queryExecution.executedPlan}")
    }
  }

  test("sort-merge join (both sides hash-exchanged) is all-pipelined and correct") {
    // A shuffled join is the last TPC-DS transport shape not yet covered: both join inputs
    // get a hash ShuffleExchangeExec. Disable broadcast so the join is a SortMergeJoin with
    // two real shuffles; the relaxed rule pipelines both, and the concurrent-stage group
    // (two producers + the join stage) runs together.
    withPipelinedSession { spark =>
      import spark.implicits._
      spark.conf.set("spark.sql.autoBroadcastJoinThreshold", "-1")
      // Two structurally DIFFERENT inputs so exchange reuse does not collapse them into one
      // ReusedExchange (which the rule would skip). Different ranges + key expressions.
      val left = spark.range(0, 200, 1, 2).withColumn("k", ($"id" % 10))
        .select($"k", $"id".as("lv"))
      val right = spark.range(0, 120, 1, 2).withColumn("k", ($"id" % 6))
        .select($"k", $"id".as("rv"))
      val joined = left.join(right, "k")

      val rows = joined.select($"k", $"lv", $"rv").as[(Long, Long, Long)].collect()
      val exchanges = collect(joined.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec => s
      }
      assert(exchanges.length >= 2 && exchanges.forall(_.pipelined),
        s"both join inputs should be pipelined; plan:\n${joined.queryExecution.executedPlan}")

      // Ground truth: an equi-join on k over the two relations.
      val l = (0L until 200L).map(i => (i % 10, i))
      val r = (0L until 120L).map(i => (i % 6, i))
      val expected = (for ((lk, lv) <- l; (rk, rv) <- r if lk == rk) yield (lk, lv, rv)).toSet
      assert(rows.toSet === expected)
    }
  }

  test("distributed shuffled hash join materializes build and pipelines probe") {
    withDistributedPipelinedSession() { spark =>
      import spark.implicits._
      spark.conf.set("spark.sql.autoBroadcastJoinThreshold", "-1")
      spark.conf.set("spark.sql.join.forceApplyShuffledHashJoin", "true")
      val left = spark.range(0, 200, 1, 2).withColumn("k", $"id" % 10)
      val right = spark.range(0, 120, 1, 2).withColumn("k", $"id" % 6)
      val joined = left.join(right, "k")

      assert(joined.count() === 2400L)
      val exchanges = collect(joined.queryExecution.executedPlan) {
        case exchange: ShuffleExchangeExec => exchange
      }
      assert(exchanges.count(_.pipelined) === 1,
        s"the probe exchange must be pipelined; plan:\n${joined.queryExecution.executedPlan}")
      assert(exchanges.count(exchange => !exchange.pipelined) === 1,
        s"the build exchange must be regular; plan:\n${joined.queryExecution.executedPlan}")
    }
  }

  for (adaptive <- Seq(false, true); emptyBuild <- Seq(false, true)) {
    test(s"prepared receive pipelines nested probes AQE=$adaptive emptyBuild=$emptyBuild") {
      // The compact transport uses one task CPU charge for readers and producers. Leave
      // producer capacity beside four resident readers on the four-slot local cluster.
      withDistributedPipelinedSession(
          adaptive, networkBufferWaitMs = 0, taskCpus = "0.5") { spark =>
        import spark.implicits._
        spark.conf.set("spark.sql.shuffle.pipelined.nestedProbe.enabled", "true")
        spark.conf.set("spark.sql.autoBroadcastJoinThreshold", "-1")
        spark.conf.set("spark.sql.shuffle.partitions", "4")
        // Different join keys force an exchange between the joins, matching a general
        // dimension/fact chain. More input tasks than executor slots exercises admission.
        // Duplicate customer keys verify full join multiplicity, not just a top-N result.
        val customers = spark.range(0, 12, 1, 6)
          .filter(if (emptyBuild) $"id" < 0 else $"id" >= 0)
          .select(($"id" % 3).as("customerKey"))
          .hint("SHUFFLE_HASH")
        val orders = spark.range(0, 20000, 1, 8)
          .select($"id".as("orderKey"), ($"id" % 5).as("orderCustomer"))
        val first = customers.join(orders, $"customerKey" === $"orderCustomer")
          .select($"orderKey").hint("SHUFFLE_HASH")
        val lines = spark.range(0, 40000, 1, 10).select(($"id" / 2).cast("long").as("lineKey"))
        val joined = first.join(lines, $"orderKey" === $"lineKey").select($"orderKey")
        val actual = joined.as[Long].collect().toSeq.sorted
        val expected = if (emptyBuild) Seq.empty[Long] else {
          (0L until 20000L).filter(_ % 5 < 3).flatMap(k => Seq.fill(8)(k))
        }
        assert(actual === expected)
        val exchanges = collect(joined.queryExecution.executedPlan) {
          case exchange: ShuffleExchangeExec => exchange
        }.groupBy(_.pipelinedReuseKey).values.map(_.head).toSeq
        assert(exchanges.size === 4)
        assert(exchanges.count(_.pipelined) === 2,
          s"both probe exchanges must pipeline: ${joined.queryExecution.executedPlan}")
        assert(exchanges.count(!_.pipelined) === 2,
          "both immediate build boundaries must remain durable")
      }
    }
  }

  for (adaptive <- Seq(false, true)) {
    test(s"prepared receive nested probes preserve Q3 results against BSP AQE=$adaptive") {
      withDistributedPipelinedSession(
          adaptive, networkBufferWaitMs = 0, taskCpus = "0.5") { spark =>
        spark.conf.set("spark.sql.shuffle.pipelined.nestedProbe.enabled", "true")
        spark.conf.set("spark.sql.autoBroadcastJoinThreshold", "-1")
        spark.conf.set("spark.sql.shuffle.partitions", "4")
        spark.range(0, 96, 1, 6).selectExpr(
          "id as c_custkey",
          "if(id % 3 = 0, 'BUILDING', 'OTHER') as c_mktsegment")
          .createOrReplaceTempView("customer")
        spark.range(0, 20000, 1, 8).selectExpr(
          "id as o_orderkey", "id % 96 as o_custkey",
          "date_add(date '1995-03-01', cast(id % 30 as int)) as o_orderdate",
          "cast(id % 5 as int) as o_shippriority")
          .createOrReplaceTempView("orders")
        spark.range(0, 40000, 1, 10).selectExpr(
          "cast(id / 2 as long) as l_orderkey",
          "cast(id + 100 as decimal(15, 2)) as l_extendedprice",
          "cast(0.05 as decimal(15, 2)) as l_discount",
          "date_add(date '1995-03-10', cast(id % 20 as int)) as l_shipdate")
          .createOrReplaceTempView("lineitem")
        // Same join hints, predicates, aggregation, and top-N as the AWS Q3 workload.
        // Compare the complete aggregate too, so LIMIT cannot hide missing lower-ranked rows.
        val query = """
          |select /*+ SHUFFLE_HASH(co) */
          |  l_orderkey, sum(l_extendedprice * (1 - l_discount)) as revenue,
          |  o_orderdate, o_shippriority
          |from (
          |  select /*+ SHUFFLE_HASH(c) */ o_orderkey, o_orderdate, o_shippriority
          |  from customer c join orders o on c_custkey = o_custkey
          |  where c_mktsegment = 'BUILDING' and o_orderdate < date '1995-03-15'
          |) co join lineitem l on l_orderkey = o_orderkey
          |where l_shipdate > date '1995-03-15'
          |group by l_orderkey, o_orderdate, o_shippriority
          |order by revenue desc, o_orderdate
          |""".stripMargin
        for (suffix <- Seq("", " limit 10")) {
          spark.conf.set("spark.sql.shuffle.distributedPipelined.enabled", "false")
          val bsp = spark.sql(query + suffix).collect().toSeq
          assert(bsp.nonEmpty)
          spark.conf.set("spark.sql.shuffle.distributedPipelined.enabled", "true")
          val rtm = spark.sql(query + suffix)
          assert(rtm.collect().toSeq === bsp)
          val exchanges = collect(rtm.queryExecution.executedPlan) {
            case exchange: ShuffleExchangeExec => exchange
          }.groupBy(_.pipelinedReuseKey).values.map(_.head).toSeq
          // Sorting the complete result adds a range exchange; Q3's top-N does not.
          val rangeExchanges = exchanges.filter(_.outputPartitioning.isInstanceOf[
            org.apache.spark.sql.catalyst.plans.physical.RangePartitioning])
          assert(rangeExchanges.size === (if (suffix.isEmpty) 1 else 0))
          assert(rangeExchanges.forall(_.pipelined))
          assert(exchanges.count(_.pipelined) === 2 + rangeExchanges.size)
          assert(exchanges.count(!_.pipelined) === 2)
        }
      }
    }
  }

  test("global aggregate (single-partition exchange) runs through the pipelined channel") {
    // An ungrouped aggregate requires AllTuples, planned as a SinglePartition exchange: the
    // channel's numPartitions == 1 degenerate case (everything routes to queue 0).
    withPipelinedSession { spark =>
      import spark.implicits._
      val df = spark.range(0, 1000, 1, 2).agg(org.apache.spark.sql.functions.sum($"id"))

      val result = df.as[Long].collect()
      val exchanges = collect(df.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec => s
      }
      assert(exchanges.nonEmpty && exchanges.forall(_.pipelined),
        s"expected a pipelined exchange; plan:\n${df.queryExecution.executedPlan}")
      assert(exchanges.exists(_.outputPartitioning ==
          org.apache.spark.sql.catalyst.plans.physical.SinglePartition),
        s"expected a SinglePartition exchange; plan:\n${df.queryExecution.executedPlan}")
      assert(result.toSeq === Seq((0L until 1000L).sum))
    }
  }

  private def assertRegularRDD(root: RDD[_]): Unit = {
    val visited = scala.collection.mutable.Set.empty[Int]
    val pending = scala.collection.mutable.Stack[RDD[_]](root)
    while (pending.nonEmpty) {
      val rdd = pending.pop()
      if (visited.add(rdd.id)) {
        rdd.dependencies.foreach { dep =>
          assert(!dep.isInstanceOf[PipelinedShuffleDependency[_, _, _]])
          pending.push(dep.rdd)
        }
      }
    }
  }

  for (aqe <- Seq(false, true)) {
    test(s"regular fallback is reused and avoids cloning shuffle-free plans with AQE=$aqe") {
      withPipelinedSession("pipelined-fallback-reuse", aqe) { spark =>
        val plain = spark.range(10).queryExecution
        assert(plain.withRegularShuffle eq plain)
        val qe = spark.range(0, 100, 1, 2).repartition(4).queryExecution
        val regular = qe.withRegularShuffle
        assert(regular ne qe)
        assert(regular.sparkSession ne qe.sparkSession)
        assert(qe.withRegularShuffle eq regular)
      }
    }

    test(s"RDD-backed SQL actions remain regular with AQE=$aqe") {
      withPipelinedSession("pipelined-rdd-input", aqe) { spark =>
        val input = spark.sparkContext.parallelize(0 until 1000, 2)
          .map(i => (i % 4, 1L)).reduceByKey(_ + _)
        val df = spark.createDataFrame(input).toDF("k", "v").groupBy("k").sum("v")
        assert(df.collect().map(_.getLong(1)).sum === 1000L)
        assert(collect(df.queryExecution.executedPlan) {
          case s: ShuffleExchangeExec if s.pipelined => s
        }.isEmpty)
      }
    }

    test(s"recursive CTE retains regular iteration shuffles with AQE=$aqe") {
      withPipelinedSession("pipelined-recursive-cte", aqe,
          channelBatchSize = 8, channelQueueCapacity = 1) { spark =>
        spark.conf.set("spark.sql.cteRecursionAnchorRowsLimitToConvertToLocalRelation", "0")
        val df = spark.sql(
          """WITH RECURSIVE t(n) AS (
            |  SELECT /*+ REPARTITION(4) */ id FROM range(100)
            |  UNION ALL
            |  SELECT /*+ REPARTITION(4) */ n + 100 FROM t WHERE n < 200
            |) SELECT n FROM t""".stripMargin)
        assertRegularRDD(df.queryExecution.toRdd)
        assert(df.collect().map(_.getLong(0)).sorted === (0L until 300L).toArray)
      }
    }

    test(s"ordinary file scans retain regular shuffles with AQE=$aqe") {
      withPipelinedSession("pipelined-file-scan", aqe) { spark =>
        withTempDir { dir =>
          val path = new java.io.File(dir, "data")
          spark.range(100).write.parquet(path.getCanonicalPath)
          val df = spark.read.parquet(path.getCanonicalPath).repartition(4)
          assert(df.collect().map(_.getLong(0)).sorted === (0L until 100L).toArray)
          assert(collect(df.queryExecution.executedPlan) {
            case s: ShuffleExchangeExec if s.pipelined => s
          }.isEmpty)
        }
      }
    }

    test(s"typed and Python RDD exports retain regular shuffle lineage with AQE=$aqe") {
      withPipelinedSession("pipelined-rdd-exports", aqe) { spark =>
        import spark.implicits._
        val df = spark.range(0, 4000, 1, 2).repartition(4)
        assert(df.collect().length === 4000)
        val typed = df.groupByKey(_ % 4).mapGroups { (key, rows) =>
          (key, rows.size.toLong)
        }
        val rdd = typed.rdd
        assertRegularRDD(rdd)
        assert(rdd.coalesce(1).collect().map(_._2).sum === 4000L)
        val pythonRDD = df.asInstanceOf[org.apache.spark.sql.classic.Dataset[Long]]
          .javaToPython.rdd
        assertRegularRDD(pythonRDD)
        assert(pythonRDD.coalesce(1).count() > 0)
        val fromRDD = spark.createDataFrame(rdd).repartition(4).rdd
        assertRegularRDD(fromRDD)
        assert(fromRDD.coalesce(1).count() === 4L)
      }
    }

    test(s"lazy checkpoints retain regular shuffle lineage with AQE=$aqe") {
      withPipelinedSession("pipelined-checkpoint", aqe) { spark =>
        withTempDir { dir =>
          spark.sparkContext.setCheckpointDir(dir.getCanonicalPath)
          for (reliable <- Seq(false, true)) {
            val df = spark.range(0, 4000, 1, 2).repartition(4)
            assert(df.collect().length === 4000)
            val checkpointed = if (reliable) {
              df.checkpoint(eager = false)
            } else {
              df.localCheckpoint(eager = false)
            }
            val rdd = checkpointed.rdd
            assertRegularRDD(rdd)
            assert(rdd.coalesce(1).count() === 4000L)
            assert(checkpointed.collect().sorted === (0L until 4000L).toArray)
          }
        }
      }
    }

    test(s"SQL cursor computes its producer once with AQE=$aqe") {
      withPipelinedSession("pipelined-cursor", aqe) { spark =>
        spark.conf.set("spark.sql.scripting.enabled", "true")
        spark.conf.set("spark.sql.scripting.cursorEnabled", "true")
        spark.conf.set("spark.sql.classic.shuffleDependency.fileCleanup.enabled", "false")
        val evaluated = spark.sparkContext.longAccumulator("cursor producer rows")
        spark.udf.register("record_cursor_row", (id: Long) => {
          evaluated.add(1)
          id
        })
        val result = spark.sql(
          """BEGIN
            |  DECLARE v BIGINT;
            |  DECLARE total BIGINT DEFAULT 0;
            |  DECLARE i INT DEFAULT 0;
            |  DECLARE c CURSOR FOR
            |    SELECT /*+ REPARTITION(4) */ record_cursor_row(id) FROM range(100);
            |  OPEN c;
            |  WHILE i < 100 DO
            |    FETCH c INTO v;
            |    SET total = total + v;
            |    SET i = i + 1;
            |  END WHILE;
            |  CLOSE c;
            |  VALUES (total);
            |END""".stripMargin)
        assert(result.collect().head.getLong(0) === (0L until 100L).sum)
        assert(evaluated.value === 100L)
      }
    }

    test(s"Dataset.rdd supports narrow and shuffle consumers with AQE=$aqe") {
      withPipelinedSession("pipelined-rdd-boundary", aqe) { spark =>
        val rdd = spark.range(0, 4000, 1, 2).repartition(4).toDF().rdd
        // Assert eligibility before executing a shape that would hang with the channel.
        assertRegularRDD(rdd)
        assert(rdd.coalesce(2).count() === 4000L)
        assert(rdd.union(rdd).count() === 8000L)
        assert(rdd.zip(rdd).count() === 4000L)
        val grouped = rdd.map(r => (r.getLong(0) % 2, 1L)).reduceByKey(_ + _)
        assert(grouped.collect().toMap === Map(0L -> 2000L, 1L -> 2000L))
        assert(rdd.repartition(2).count() === 4000L)
      }
    }

    test(s"cache construction and partial eviction use regular shuffles with AQE=$aqe") {
      withPipelinedSession("pipelined-cache", aqe,
          channelBatchSize = 8, channelQueueCapacity = 1) { spark =>
        import spark.implicits._
        val evaluated = spark.sparkContext.longAccumulator("cached rows evaluated")
        val record = org.apache.spark.sql.functions.udf { id: Long =>
          evaluated.add(1)
          id
        }
        val df = spark.range(0, 4000, 1, 2).repartition(4)
          .select(record($"id").as("id")).as[Long].persist(StorageLevel.MEMORY_ONLY)
        try {
          val classicDf = df.asInstanceOf[org.apache.spark.sql.classic.Dataset[_]]
          val cached = spark.sharedState.cacheManager.lookupCachedData(classicDf).get
            .cachedRepresentation.cacheBuilder
          assert(collect(cached.cachedPlan) {
            case s: ShuffleExchangeExec if s.pipelined => s
          }.isEmpty)
          val expected = (0L until 4000L).toArray
          assert(df.collect().sorted === expected)
          assert(evaluated.value === 4000L)
          val buffers = cached.cachedColumnBuffers
          assert(buffers.getNumPartitions === 4)
          SparkEnv.get.blockManager.removeBlock(RDDBlockId(buffers.id, 0))
          assert(df.collect().sorted === expected)
          assert(evaluated.value === 5000L, "only the evicted partition must be recomputed")
          assert(df.collect().sorted === expected)
          assert(evaluated.value === 5000L)
          val consumer = df.repartition(2)
          assert(consumer.collect().sorted === expected)
          assert(collect(consumer.queryExecution.executedPlan) {
            case s: ShuffleExchangeExec if s.pipelined => s
          }.isEmpty)
        } finally {
          df.unpersist(blocking = true)
        }
      }
    }

    test(s"toLocalIterator uses regular output across jobs with AQE=$aqe") {
      withPipelinedSession("pipelined-local-iterator", aqe) { spark =>
        import scala.jdk.CollectionConverters._
        import spark.implicits._
        spark.conf.set("spark.sql.classic.shuffleDependency.fileCleanup.enabled", "false")
        val expected = (0L until 1000L).toArray
        for (collectFirst <- Seq(false, true)) {
          val evaluated = spark.sparkContext.longAccumulator("producer rows")
          val recordEvaluation = org.apache.spark.sql.functions.udf { id: Long =>
            evaluated.add(1)
            id
          }
          val df = spark.range(0, 1000, 1, 2).select(recordEvaluation($"id").as("id"))
            .repartition(4).as[Long]
          val initialRuns = if (collectFirst) {
            assert(df.collect().sorted === expected)
            1
          } else {
            0
          }
          for (run <- 1 to 3) {
            val iterator = df.toLocalIterator()
            assert(spark.conf.get("spark.sql.shuffle.localPipelined.enabled") === "true")
            assert(iterator.asScala.toArray.sorted === expected)
            // Four output-partition jobs reuse regular shuffle output: the producer runs once.
            assert(evaluated.value === (initialRuns + 1) * 1000L)
          }
          assert(df.collect().sorted === expected)
          assert(evaluated.value === (initialRuns + 2) * 1000L)
          val exchanges = collect(df.queryExecution.executedPlan) {
            case s: ShuffleExchangeExec if s.pipelined => s
          }
          assert(exchanges.nonEmpty, "collect must still use the original pipelined plan")
          exchanges.foreach { s =>
            assert(!ChannelShuffleRendezvous.holdsShuffle(s.shuffleDependency.shuffleId))
          }
        }
      }
    }

    test(s"capacity fallback preserves explicit repartition width with AQE=$aqe") {
      withPipelinedSession("pipelined-explicit-width", aqe, cores = 8) { spark =>
        val df = spark.range(0, 1000, 1, 2).repartition(200)
        assert(df.collect().sorted === (0L until 1000L).toArray)
        val exchanges = collect(df.queryExecution.executedPlan) { case s: ShuffleExchangeExec => s }
        assert(exchanges.nonEmpty)
        assert(exchanges.forall(!_.pipelined))
        assert(exchanges.exists(_.outputPartitioning.numPartitions == 200))
      }
    }

    test(s"capacity accounts for all stages of the group with AQE=$aqe") {
      withPipelinedSession("pipelined-group-width", aqe, cores = 8) { spark =>
        import spark.implicits._
        spark.conf.set("spark.sql.shuffle.partitions", "6")
        val grouped = spark.range(0, 1000, 1, 2).groupBy(($"id" % 7).as("k")).count()
        assert(grouped.collect().map(_.getLong(1)).sum === 1000L)
        assert(collect(grouped.queryExecution.executedPlan) {
          case s: ShuffleExchangeExec if s.pipelined => s
        }.nonEmpty, "two producer tasks plus six consumer tasks fit exactly")

        val total = grouped.agg(org.apache.spark.sql.functions.max("count"))
        assert(total.collect().head.getLong(0) === 143L)
        val exchanges = collect(total.queryExecution.executedPlan) {
          case s: ShuffleExchangeExec => s
        }
        assert(exchanges.size >= 2)
        assert(exchanges.forall(!_.pipelined), "the full group needs 2 + 6 + 1 slots")
      }
    }
  }

  test("concurrent non-AQE actions on one pipelined Dataset fail without affecting its owner") {
    withPipelinedSession { spark =>
      import spark.implicits._
      spark.conf.set("spark.sql.classic.shuffleDependency.fileCleanup.enabled", "true")
      PipelinedShuffleSqlSuite.started = new CountDownLatch(1)
      PipelinedShuffleSqlSuite.release = new CountDownLatch(1)
      val waitForRelease = org.apache.spark.sql.functions.udf(
        PipelinedShuffleSqlSuite.waitForRelease _)
      val df = spark.range(0, 1000, 1, 2).select(waitForRelease($"id").as("id"))
        .repartition(4).as[Long]
      val pool = Executors.newSingleThreadExecutor()
      val first = pool.submit(new Callable[Array[Long]] {
        override def call(): Array[Long] = df.collect()
      })
      try {
        assert(PipelinedShuffleSqlSuite.started.await(30, TimeUnit.SECONDS))
        val error = intercept[Exception] { df.collect() }
        val messages = Iterator.iterate(error: Throwable)(_.getCause).takeWhile(_ != null)
          .map(_.getMessage).mkString(" ")
        assert(messages.contains("PIPELINED_SHUFFLE_CROSS_JOB_REUSE"))
        PipelinedShuffleSqlSuite.release.countDown()
        assert(first.get(30, TimeUnit.SECONDS).sorted === (0L until 1000L).toArray)
        assert(df.collect().sorted === (0L until 1000L).toArray)
      } finally {
        PipelinedShuffleSqlSuite.release.countDown()
        spark.sparkContext.cancelAllJobs()
        pool.shutdownNow()
      }
    }
  }

  test("default shuffle width falls back to regular execution in local mode") {
    withPipelinedSession("pipelined-default-width", aqe = false, cores = 8) { spark =>
      import spark.implicits._
      spark.conf.unset("spark.sql.shuffle.partitions")
      assert(spark.conf.get("spark.sql.shuffle.partitions") === "200")
      val df = spark.range(0, 1000, 1, 2).groupBy(($"id" % 7).as("k")).count()
      assert(df.collect().map(_.getLong(1)).sum === 1000L)
      assert(collect(df.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec if s.pipelined => s
      }.isEmpty)
    }
  }

  test("cross-subquery exchange reuse cannot create a shared pipelined exchange") {
    // The no-reuse gate checks subquery plans too (collectWithSubqueries). Probing every
    // SQL route to a reused PIPELINED exchange showed each is closed by a different layer,
    // and this test pins the observed facts so a change in any layer surfaces here:
    //   1. Same-tree reuse: the gate skips the plan (also covered by the join/q68 shapes).
    //   2. Main-vs-subquery reuse: never fires -- each subquery runs its own preparation
    //      pass (PlanSubqueries -> prepareExecutedPlan, which includes
    //      EnablePipelinedShuffle), so its exchanges are already pipelined=true when the
    //      outer ReuseExchangeAndSubquery compares canonical forms against the outer
    //      not-yet-pipelined exchange: no match.
    //   3. Subquery-vs-subquery duplication: collapsed into ONE subquery by
    //      MergeScalarSubqueries / subquery reuse before exchange reuse is considered.
    withPipelinedSession { spark =>
      import spark.implicits._
      spark.range(0, 1000, 1, 2).withColumn("k", ($"id" % 7)).createOrReplaceTempView("t")

      // Main plan and subquery share an identical inner groupBy (route 2).
      val df = spark.sql("""
        SELECT k, COUNT(*) AS c FROM t GROUP BY k
        HAVING COUNT(*) > (SELECT AVG(c2) FROM (SELECT COUNT(*) AS c2 FROM t GROUP BY k) s)
      """)
      // Two DIFFERENT subqueries share an identical inner groupBy (routes 2 + 3).
      val df2 = spark.sql("""
        SELECT k, COUNT(*) AS c FROM t GROUP BY k
        HAVING COUNT(*) > (SELECT AVG(c2) FROM (SELECT COUNT(*) AS c2 FROM t GROUP BY k) a)
           AND COUNT(*) <= (SELECT MAX(c3) FROM (SELECT COUNT(*) AS c3 FROM t GROUP BY k) b)
      """)

      Seq(df, df2).foreach { d =>
        val plan = d.queryExecution.executedPlan
        // No reused exchange materializes anywhere (main tree or subqueries)...
        assert(plan.collectWithSubqueries { case r: ReusedExchangeExec => r }.isEmpty,
          s"unexpected reused exchange; plan:\n$plan")
        // ... so the gate does not fire and the plan (and its independently-prepared
        // subqueries) pipeline.
        assert(collect(plan) { case s: ShuffleExchangeExec if s.pipelined => s }.nonEmpty,
          s"main plan should be pipelined; plan:\n$plan")
        assert(plan.collectWithSubqueries {
            case s: ShuffleExchangeExec if s.pipelined => s
          }.size > collect(plan) { case s: ShuffleExchangeExec => s }.size,
          s"subquery exchanges should be pipelined by their own preparation; plan:\n$plan")
      }

      // Both execute correctly: 1000 = 7*142 + 6, so keys 0..5 have 143 rows (> avg
      // 142.86) and key 6 has 142.
      assert(df.collect().length === 6)
      assert(df2.collect().length === 6)
    }
  }

  test("distributed prepared receive replays an exchange reused by a scalar subquery") {
    // The scalar subquery executes as an earlier Spark job. Its grouping exchange is also used by
    // the outer query, so the first generation must remain replayable after the subquery finishes.
    // This is the same sequential reuse shape as TPC-H Q11.
    withDistributedPipelinedSession(adaptive = false) { spark =>
      import spark.implicits._
      spark.range(0, 1000, 1, 2).withColumn("k", ($"id" % 7)).createOrReplaceTempView("t")

      val df = spark.sql("""
        SELECT k, COUNT(*) AS c FROM t GROUP BY k
        HAVING COUNT(*) > (SELECT AVG(c2) FROM (SELECT COUNT(*) AS c2 FROM t GROUP BY k) s)
      """)
      // Execute first so AQE has installed the final plan and its reuse nodes.
      val rows = df.collect()
      val plan = df.queryExecution.executedPlan
      val reused = collectWithSubqueries(plan) {
        case r @ ReusedExchangeExec(_, _: ShuffleExchangeExec) => r
      }
      val directShuffles = collectWithSubqueries(plan) {
        case exchange: ShuffleExchangeExec => exchange
      }
      assert(reused.nonEmpty, s"expected cross-subquery shuffle reuse; plan:\n$plan")
      assert(directShuffles.nonEmpty && directShuffles.forall(_.pipelined),
        s"every direct shuffle must be pipelined; plan:\n$plan")
      assert(reused.forall(_.child.asInstanceOf[ShuffleExchangeExec].pipelined),
        s"every reused shuffle must point at a pipelined exchange; plan:\n$plan")

      // 1000 = 7*142 + 6, so keys 0..5 have 143 rows (> average 142.86).
      assert(rows.length === 6)
    }
  }

  test("a reader RDD reports the reduce partition its index reads, not the index itself") {
    // The scheduler derives a pipelined producer's live reduce-partition set from the result
    // partitions a partial read runs, so it must know how a reader partition index maps to a REDUCE
    // index. Equal partition counts do not imply identity (a skew-split plus a coalesce has the
    // same
    // count and a different mapping), and a wrong answer here is not a hang but SILENTLY dropped
    // records. So the mapping is asked of the reader RDD. This pins the three spec shapes.
    withPipelinedSession { spark =>
      import org.apache.spark.sql.execution.{CoalescedPartitionSpec, PartialReducerPartitionSpec,
        ShuffledRowRDD}
      import spark.implicits._
      val df = spark.range(0, 1000, 1, 2).withColumn("k", ($"id" % 4)).repartition($"k")
      val exchange = collect(df.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec => s
      }.head
      val dep = exchange.shuffleDependency

      // width-1 coalesced spec: names exactly one reducer, in spec order (NOT the partition index).
      val widthOne = new ShuffledRowRDD(dep, exchange.metrics,
        Array(CoalescedPartitionSpec(3, 4), CoalescedPartitionSpec(1, 2)))
      assert(widthOne.reducePartitionIndex(0) === Some(3),
        "partition 0 reads reducer 3 here, so the mapping must not return the index")
      assert(widthOne.reducePartitionIndex(1) === Some(1))

      // a coalesced RANGE covers several reducers: no single reduce id -> uncomputable.
      val ranged = new ShuffledRowRDD(dep, exchange.metrics,
        Array(CoalescedPartitionSpec(0, 2), CoalescedPartitionSpec(2, 4)))
      assert(ranged.reducePartitionIndex(0).isEmpty,
        "a multi-reducer range has no single reduce partition")

      // a skew-split spec names its reducer explicitly.
      val split = new ShuffledRowRDD(dep, exchange.metrics,
        Array(PartialReducerPartitionSpec(2, 0, 1, 0L)))
      assert(split.reducePartitionIndex(0) === Some(2))

      // out-of-range index is uncomputable rather than an exception.
      assert(widthOne.reducePartitionIndex(99).isEmpty)
    }
  }

  test("a streaming query is left untouched in a feature-on session") {
    // IncrementalExecution.preparations inherits QueryExecution's list, so this batch-only rule
    // would otherwise run on streaming plans and flip every micro-batch exchange (state-store
    // shuffles, the static side of a stream-static join) to pipelined -- before
    // MarkPipelinedShuffleForRealTimeMode gets to make that decision, and against what it
    // deliberately does for the static side (leaving it regular so the gang does not demand slots
    // for stages that must finish first). The streaming engine owns that marking.
    withPipelinedSession { spark =>
      import spark.implicits._
      import org.apache.spark.sql.execution.streaming.runtime.MemoryStream
      implicit val ctx = spark.sqlContext
      val input = MemoryStream[Int]
      val agg = input.toDF().selectExpr("value % 10 AS k").groupBy($"k").count()
      try {
        val q = agg.writeStream.format("memory").queryName("pipelined_stream_probe")
          .outputMode("complete").start()
        try {
          input.addData(1 to 200: _*)
          q.processAllAvailable()
          val plan = q.asInstanceOf[
              org.apache.spark.sql.execution.streaming.runtime.StreamingQueryWrapper]
            .streamingQuery.lastExecution.executedPlan
          val flipped = collect(plan) { case s: ShuffleExchangeExec if s.pipelined => s }
          val all = collect(plan) { case s: ShuffleExchangeExec => s }
          assert(all.nonEmpty,
            s"precondition: the streaming plan should contain a state-store shuffle; plan:\n$plan")
          assert(flipped.isEmpty,
            s"a streaming plan must not be rewritten by the batch rule; plan:\n$plan")
        } finally {
          q.stop()
          spark.sql("DROP VIEW IF EXISTS pipelined_stream_probe")
        }
      } finally {
        // Match StreamTest's cleanup even if starting or stopping the query fails.
        StateStore.stop()
      }
      assert(!StateStore.isMaintenanceRunning,
        "The streaming probe must not leave StateStore maintenance running")
    }
  }

  test("coalesce over a shuffle falls back to a regular (non-pipelined) shuffle") {
    // A CoalesceExec (user .coalesce(n), a narrow no-shuffle partition reduction) reading from a
    // shuffle makes ONE reduce task drain SEVERAL reduce partitions sequentially -- a core
    // CoalescedRDD over the ShuffledRowRDD. The channel transport cannot serve that: the map-side
    // writer interleaves all partitions on one thread and parks on a full bounded queue, so a
    // reader draining partition `start` to completion before touching `start + 1` deadlocks the
    // parked writer, with no timeout escape. `coalesce`'s API contract is a narrow dependency that
    // merges adjacent partitions, which we cannot honor by re-hashing to `n` partitions either. So
    // EnablePipelinedShuffle leaves the WHOLE plan regular when any shuffle is read by a coalesce
    // (leaving only that exchange regular would put a pipelined exchange below a regular boundary,
    // which the scheduler rejects). The query still runs correctly, just not pipelined. Guard with
    // a deadline so a regression (a coalesce that DID go pipelined and hung) surfaces as a failure,
    // not a hung suite.
    val pool = Executors.newSingleThreadExecutor()
    val fut = pool.submit(new Runnable {
      override def run(): Unit = withPipelinedSession { spark =>
        import spark.implicits._
        // Enough rows that, had this gone pipelined, the writer would fill a bounded queue and
        // park -- so a regression is a real deadlock, not a too-small case that happens to fit.
        val df = spark.range(0, 2000000L, 1, 4).withColumn("k", ($"id" % 10))
          .groupBy($"k").count().coalesce(2)
        val n = df.collect().length
        require(n == 10, s"expected 10 groups, got $n")

        // The fallback fired: NO exchange in the plan is pipelined.
        val pipelined = collect(df.queryExecution.executedPlan) {
          case s: ShuffleExchangeExec if s.pipelined => s
        }
        require(pipelined.isEmpty,
          s"coalesce over a shuffle must leave the plan regular; found a pipelined exchange in:" +
            s"\n${df.queryExecution.executedPlan}")
      }
    })
    try {
      fut.get(90, TimeUnit.SECONDS)
    } catch {
      case _: java.util.concurrent.TimeoutException =>
        fut.cancel(true)
        fail("coalesce over a pipelined shuffle hung: the shuffle was pipelined despite a " +
          "coalesce reading it, and the coalesced multi-partition read deadlocked the writer")
    } finally {
      pool.shutdownNow()
    }
  }

  /**
   * Run `body` on a fresh pipelined session under a deadline, failing (not hanging the suite) on
   * timeout. Used by the unsupported-consumer fallback tests, where a regression is a deadlock or
   * a hard-fail rather than a wrong answer.
   */
  private def withDeadline(seconds: Int, onTimeout: String)(
      body: SparkSession => Unit): Unit = {
    val pool = Executors.newSingleThreadExecutor()
    val fut = pool.submit(new Runnable {
      override def run(): Unit = withPipelinedSession(body)
    })
    try {
      fut.get(seconds.toLong, TimeUnit.SECONDS)
    } catch {
      case _: java.util.concurrent.TimeoutException =>
        fut.cancel(true)
        fail(onTimeout)
    } finally {
      pool.shutdownNow()
    }
  }

  private def assertNotPipelined(df: org.apache.spark.sql.DataFrame, why: String): Unit = {
    val pipelined = collect(df.queryExecution.executedPlan) {
      case s: ShuffleExchangeExec if s.pipelined => s
    }
    require(pipelined.isEmpty, s"$why; found a pipelined exchange in:" +
      s"\n${df.queryExecution.executedPlan}")
  }

  test("coalesce over a union of shuffles falls back to regular (binary-child guard)") {
    // A CoalesceExec above a UnionExec (a BinaryExecNode) whose branches contain shuffles: the
    // guard walk must descend through the union's children, not only unary ones. With the old
    // unary-only walk both branch exchanges flip, and CoalescedRDD's task then drains SEVERAL
    // reduce partitions of the SAME pipelined shuffle in order while the single-threaded writer
    // parks on a later partition's full queue -- a hang with no timeout escape.
    //
    // Two details are load-bearing for this to reproduce the hazard at all (an earlier version of
    // this test had neither and passed even with the buggy guard):
    //   - the branches must be STRUCTURALLY DIFFERENT shuffles (groupBy vs repartition). Two
    //     identical branches canonicalize alike, exchange reuse collapses them, and the rule's
    //     reuse gate then bails out first -- leaving the plan regular for the wrong reason.
    //   - each reduce partition needs more rows than a queue holds (queueCapacity 64 batches x
    //     batchSize 1024 ~= 65K rows), or the writer never parks and nothing deadlocks.
    withDeadline(90,
      "coalesce over a union of pipelined shuffles hung: the guard missed the union's shuffle " +
        "children and the coalesced read deadlocked the writer") { spark =>
      import spark.implicits._
      val a = spark.range(0, 2000000L, 1, 4).withColumn("k", ($"id" % 1000))
        .groupBy($"k").count().select($"k")
      val b = spark.range(0, 2000000L, 1, 4).withColumn("k2", ($"id" % 1000))
        .repartition($"k2").select($"k2".as("k"))
      val df = a.union(b).coalesce(2)
      val n = df.count()
      require(n == 1000L + 2000000L, s"expected ${1000L + 2000000L} rows, got $n")
      assertNotPipelined(df, "coalesce over a union must leave the plan regular")
    }
  }

  test("crossJoin over a shuffle falls back to regular (N-to-1 cartesian read)") {
    // A CartesianProductExec reads its child once PER right partition, so N reduce tasks would mint
    // N readers on one rendezvous queue -- rows/markers split and the writer is abandoned mid-run.
    // The guard must leave a shuffle read by a cartesian product regular.
    withDeadline(90,
      "crossJoin over a pipelined shuffle hung or corrupted: the shuffle was pipelined and the " +
        "N-to-1 cartesian read split it across concurrent readers") { spark =>
      import spark.implicits._
      spark.conf.set("spark.sql.autoBroadcastJoinThreshold", "-1")
      val left = spark.range(0, 100000L, 1, 4).withColumn("k", ($"id" % 10)).repartition($"k")
      val right = spark.range(0, 20L, 1, 2)
      val df = left.crossJoin(right)
      val n = df.count()
      require(n == 100000L * 20L, s"expected ${100000L * 20L} rows, got $n")
      assertNotPipelined(df, "a shuffle read by a cartesian product must stay regular")
    }
  }

  test("a limit operator that builds a hidden shuffle in doExecute stays regular") {
    // CollectLimitExec/CollectTailExec/TakeOrderedAndProjectExec build a regular (pipelined=false)
    // shuffle inside doExecute, invisible to the plan walk. A flipped exchange below one of them
    // would sit under an unmaterialized regular boundary and the job would hard-fail at submission.
    // .collect() on a limit takes executeTake and dodges doExecute; a non-root position (feeding a
    // write) forces doExecute. Marking these operators blocking keeps the exchange below regular.
    withDeadline(90,
      "a limit operator's hidden shuffle made the job hard-fail: the exchange below it was " +
        "pipelined and landed under an unmaterialized regular boundary") { spark =>
      import spark.implicits._
      withTempDir { dir =>
        val out = new java.io.File(dir, "limit-out").getAbsolutePath
        val df = spark.range(0, 1000000L, 1, 4).withColumn("k", ($"id" % 100))
          .groupBy($"k").count().orderBy($"count").limit(5)
        // .write forces TakeOrderedAndProjectExec.doExecute (its hidden SinglePartition shuffle),
        // rather than the executeTake path .collect() would take.
        df.write.parquet(out)
        val readBack = spark.read.parquet(out).count()
        require(readBack == 5L, s"expected 5 rows written, got $readBack")
        assertNotPipelined(df, "an exchange below a hidden-shuffle limit op must stay regular")
      }
    }
  }

  test("short-circuited multi-partition LIMIT 0 and empty-build join allocate zero reader memory") {
    SparkSession.getActiveSession.orElse(SparkSession.getDefaultSession).foreach(_.stop())
    SparkSession.clearActiveSession()
    SparkSession.clearDefaultSession()
    PipelinedShuffleSqlSuite.resetReaderStats()
    val spark = SparkSession.builder()
      .master("local[16]")
      .appName("lazy-streaming-reader-sql-short-circuit")
      .config("spark.shuffle.manager.incremental",
        classOf[TrackingStreamingShuffleManager].getName)
      .config("spark.shuffle.streaming.executorReceiveService.enabled", "false")
      .config("spark.shuffle.streaming.sharedWriterServer.enabled", "true")
      .config("spark.shuffle.streaming.sharedConnections.enabled", "true")
      .config("spark.shuffle.streaming.writer.waitForTerminationAcks", "false")
      .config("spark.shuffle.streaming.reader.waitForTerminationAcks", "false")
      .config("spark.shuffle.streaming.writerReplayMaxMemory", "64m")
      .config("spark.shuffle.streaming.readerMaxMemory", (64 << 20).toString)
      .config("spark.memory.offHeap.enabled", "true")
      .config("spark.memory.offHeap.size", "1g")
      .config("spark.task.cpus", "0.25")
      .config("spark.sql.shuffle.distributedPipelined.enabled", "true")
      .config("spark.sql.adaptive.enabled", "false")
      .config("spark.sql.codegen.wholeStage", "false")
      .config("spark.sql.shuffle.partitions", "8")
      .config("spark.ui.enabled", "false")
      .getOrCreate()
    try {
      import spark.implicits._
      val neverTrue = udf((v: Long) => v < 0L).asNondeterministic()

      // Case 1: Empty-build BroadcastHashJoin over an 8-partition pipelined ShuffleExchangeExec.
      // Non-codegen HashJoin.innerJoin short-circuits on EmptyHashedRelation without pulling
      // streamIter.hasNext(), so all 8 StreamingShuffleReaders must stay completely idle.
      PipelinedShuffleSqlSuite.resetReaderStats()
      val probe = spark.range(0, 4000, 1, 4)
        .select($"id", ($"id" % 256).as("k"))
        .repartition(8, $"k")
      val emptyBuild = spark.range(0, 32, 1, 2).filter(neverTrue($"id"))
        .select($"id".as("k")).hint("BROADCAST")
      val emptyJoined = probe.join(emptyBuild, "k")
      assert(emptyJoined.collect().isEmpty)
      assert(collect(emptyJoined.queryExecution.executedPlan) {
        case s: ShuffleExchangeExec if s.pipelined => s
      }.size === 1)
      assert(PipelinedShuffleSqlSuite.readersCreated.get() === 8)
      assert(PipelinedShuffleSqlSuite.readersStarted.get() === 0)
      assert(PipelinedShuffleSqlSuite.peakReaderMemoryBytes.get() === 0L)
      assert(PipelinedShuffleSqlSuite.totalReaderConnections.get() === 0)

      // Case 2: Physical LocalLimitExec(0) above an 8-partition pipelined ShuffleExchangeExec.
      PipelinedShuffleSqlSuite.resetReaderStats()
      val exchangedPlan = probe.queryExecution.executedPlan
      val limitZeroRows = org.apache.spark.sql.execution.LocalLimitExec(0, exchangedPlan)
        .executeCollect()
      assert(limitZeroRows.isEmpty)
      assert(PipelinedShuffleSqlSuite.readersCreated.get() === 8)
      assert(PipelinedShuffleSqlSuite.readersStarted.get() === 0)
      assert(PipelinedShuffleSqlSuite.peakReaderMemoryBytes.get() === 0L)
      assert(PipelinedShuffleSqlSuite.totalReaderConnections.get() === 0)

      // Case 3: ShuffledHashJoin aborted during build(buildIter) before probe streamIter.hasNext()
      // is ever pulled. Build uses a regular (non-pipelined) exchange with 256 distinct keys so
      // every hash bucket 0..7 is non-empty and fails inside build(buildIter) before probing.
      PipelinedShuffleSqlSuite.resetReaderStats()
      spark.conf.set("spark.sql.autoBroadcastJoinThreshold", "-1")
      try {
        val baseBuild = spark.range(0, 256, 1, 2)
          .select($"id".as("k"), $"id".as("b"))
          .hint("SHUFFLE_HASH")
        val plannedShj = probe.join(baseBuild, "k").queryExecution.executedPlan
        val shjAbortPlan = plannedShj.transformUp {
          case shj: org.apache.spark.sql.execution.joins.ShuffledHashJoinExec =>
            val probeShuffle = collect(shj.left) {
              case s: ShuffleExchangeExec if s.pipelined => s
            }.head
            PipelinedShuffleSqlSuite.trackedShuffleId = Some(probeShuffle.shuffleId)
            val divZero = org.apache.spark.sql.catalyst.expressions.IntegralDivide(
              shj.right.output.last,
              org.apache.spark.sql.catalyst.expressions.Literal(0L),
              org.apache.spark.sql.catalyst.expressions.EvalMode.ANSI)
            val cond = org.apache.spark.sql.catalyst.expressions.GreaterThan(
              divZero,
              org.apache.spark.sql.catalyst.expressions.Literal(-1L))
            shj.copy(right = org.apache.spark.sql.execution.FilterExec(cond, shj.right))
        }
        intercept[Exception] {
          shjAbortPlan.executeCollect()
        }
        assert(PipelinedShuffleSqlSuite.readersCreated.get() === 8)
        assert(PipelinedShuffleSqlSuite.readersStarted.get() === 0)
        assert(PipelinedShuffleSqlSuite.peakReaderMemoryBytes.get() === 0L)
        assert(PipelinedShuffleSqlSuite.totalReaderConnections.get() === 0)
      } finally {
        spark.conf.set("spark.sql.autoBroadcastJoinThreshold", "10m")
      }

      // Case 4: Normal non-empty execution starts all 9 readers (8 probe + 1 SinglePartition
      // global count), acquires memory, and reads 100%.
      PipelinedShuffleSqlSuite.resetReaderStats()
      val nonEmptyBuild = spark.range(0, 256, 1, 2).select($"id".as("k")).hint("BROADCAST")
      val fullJoined = probe.join(nonEmptyBuild, "k")
      assert(fullJoined.count() === 4000L)
      assert(PipelinedShuffleSqlSuite.readersCreated.get() === 9)
      assert(PipelinedShuffleSqlSuite.readersStarted.get() === 9)
      assert(PipelinedShuffleSqlSuite.peakReaderMemoryBytes.get() === (64L << 20))
      assert(PipelinedShuffleSqlSuite.totalReaderConnections.get() > 0)
    } finally {
      spark.stop()
      SparkSession.clearActiveSession()
      SparkSession.clearDefaultSession()
    }
  }

  test("concurrent FAIR pools execute pipelined SQL without executor slot deadlock") {
    withDistributedPipelinedSession(extraConf = Map(
        "spark.scheduler.mode" -> "FAIR",
        "spark.sql.shuffle.partitions" -> "2")) { spark =>
      import spark.implicits._
      val dir = java.nio.file.Files.createTempDirectory("spark-fair-sql")
      val pool = java.util.concurrent.Executors.newFixedThreadPool(4)
      implicit val ec: scala.concurrent.ExecutionContext =
        scala.concurrent.ExecutionContext.fromExecutor(pool)
      val gate = new java.util.concurrent.CyclicBarrier(4)
      try {
        val inPath = dir.resolve("in").toString
        spark.range(0, 6000, 1, 4)
          .selectExpr("id % 23 as k", "id as v")
          .write.parquet(inPath)
        val futures = (0 until 4).map { idx =>
          scala.concurrent.Future {
            val s = spark.newSession()
            s.sparkContext.setLocalProperty("spark.scheduler.pool", s"fair-sql-$idx")
            try {
              gate.await(30, java.util.concurrent.TimeUnit.SECONDS)
              val rows = s.read.parquet(inPath)
                .where($"v" >= idx)
                .repartition(2, $"k")
                .groupBy($"k")
                .sum("v")
                .collect()
              rows.length
            } finally {
              s.sparkContext.setLocalProperty("spark.scheduler.pool", null)
            }
          }
        }
        val counts = scala.concurrent.Await.result(
          scala.concurrent.Future.sequence(futures),
          scala.concurrent.duration.Duration(90, java.util.concurrent.TimeUnit.SECONDS))
        assert(counts === Seq(23, 23, 23, 23))
      } finally {
        pool.shutdownNow()
        org.apache.spark.util.Utils.deleteRecursively(dir.toFile)
      }
    }
  }

  test("pure Parquet sink and ReusedExchange CTE and high fan-out fall back cleanly") {
    withDistributedPipelinedSession(extraConf = Map(
        "spark.sql.autoBroadcastJoinThreshold" -> "-1")) { spark =>
      import spark.implicits._
      val dir = java.nio.file.Files.createTempDirectory("spark-cost-gate")
      try {
        val inPath = dir.resolve("in").toString
        val dimPath = dir.resolve("dim").toString
        spark.range(0, 4000, 1, 4)
          .selectExpr("id % 19 as k", "id * 2 as v")
          .write.parquet(inPath)
        spark.range(0, 19, 1, 2)
          .selectExpr("id as dk", "id + 5 as w")
          .write.parquet(dimPath)

        @volatile var lastPlan: org.apache.spark.sql.execution.SparkPlan = null
        val listener = new QueryExecutionListener {
          override def onSuccess(
              funcName: String,
              qe: QueryExecution,
              durationNs: Long): Unit = {
            lastPlan = qe.executedPlan
          }
          override def onFailure(
              funcName: String,
              qe: QueryExecution,
              error: Exception): Unit = {}
        }
        spark.listenerManager.register(listener)
        try {
          val sinkOut = dir.resolve("sink_out").toString
          spark.read.parquet(inPath)
            .repartition(2, $"k")
            .selectExpr("k", "v + 1 as v1")
            .write.mode("overwrite").parquet(sinkOut)
          spark.sparkContext.listenerBus.waitUntilEmpty(10000)
          assert(lastPlan != null)
          assert(collect(lastPlan) { case s: ShuffleExchangeExec if s.pipelined => s }.isEmpty)
          assert(spark.read.parquet(sinkOut).count() === 4000L)

          spark.read.parquet(inPath).createOrReplaceTempView("t_in")
          val cteDf = spark.sql(
            """WITH g AS (SELECT k, sum(v) AS sv FROM t_in WHERE k IS NOT NULL GROUP BY k)
              |SELECT a.k, a.sv + b.sv FROM g a JOIN g b ON a.k = b.k""".stripMargin)
          assert(cteDf.collect().length === 19)
          assert(collect(cteDf.queryExecution.executedPlan) {
            case r: ReusedExchangeExec => r
          }.nonEmpty)

          val wideDf = spark.read.parquet(inPath).repartition(256, $"k")
          assert(wideDf.count() === 4000L)
          assert(collect(wideDf.queryExecution.executedPlan) {
            case s: ShuffleExchangeExec if s.pipelined => s
          }.isEmpty)

          val eligDf = spark.read.parquet(inPath)
            .join(spark.read.parquet(dimPath), $"k" === $"dk")
            .groupBy($"k")
            .agg(org.apache.spark.sql.functions.sum($"v" + $"w"))
          assert(eligDf.collect().length === 19)
          assert(collect(eligDf.queryExecution.executedPlan) {
            case s: ShuffleExchangeExec if s.pipelined => s
          }.nonEmpty)
        } finally {
          spark.listenerManager.unregister(listener)
        }
      } finally {
        org.apache.spark.util.Utils.deleteRecursively(dir.toFile)
      }
    }
  }
}

private[exchange] class TrackingStreamingShuffleManager
  extends org.apache.spark.shuffle.streaming.StreamingShuffleManager {

  override def getReader[K, C](
      handle: org.apache.spark.shuffle.ShuffleHandle,
      startMapIndex: Int,
      endMapIndex: Int,
      startPartition: Int,
      endPartition: Int,
      context: org.apache.spark.TaskContext,
      metrics: org.apache.spark.shuffle.ShuffleReadMetricsReporter)
      : org.apache.spark.shuffle.ShuffleReader[K, C] = {
    val reader = super.getReader[K, C](
      handle, startMapIndex, endMapIndex, startPartition, endPartition, context, metrics)
    if (PipelinedShuffleSqlSuite.trackedShuffleId.forall(_ == handle.shuffleId)) {
      PipelinedShuffleSqlSuite.readersCreated.incrementAndGet()
      // Registered after StreamingShuffleReader's own listener, so LIFO completion order runs this
      // observer BEFORE cleanupResources() frees memoryConsumer or closes clientMap!
      context.addTaskCompletionListener[Unit] { _ =>
        val streamingReader =
          reader.asInstanceOf[org.apache.spark.shuffle.streaming.StreamingShuffleReader[K, C]]
        val memField = streamingReader.getClass.getDeclaredFields
          .find(f => f.getName == "memoryConsumer" || f.getName.endsWith("$$memoryConsumer")).get
        memField.setAccessible(true)
        val used = memField.get(streamingReader)
          .asInstanceOf[org.apache.spark.memory.MemoryConsumer].getUsed()
        PipelinedShuffleSqlSuite.peakReaderMemoryBytes.accumulateAndGet(used, Math.max)
        val startedField = streamingReader.getClass.getDeclaredFields
          .find(f => f.getName == "discoveryStarted" ||
            f.getName.endsWith("$$discoveryStarted")).get
        startedField.setAccessible(true)
        val started = startedField.get(streamingReader)
          .asInstanceOf[java.util.concurrent.atomic.AtomicBoolean].get()
        if (started) {
          PipelinedShuffleSqlSuite.readersStarted.incrementAndGet()
        }
        val conns = streamingReader.getClass.getMethods
          .find(_.getName.endsWith("clientMap")).get
          .invoke(streamingReader)
          .asInstanceOf[java.util.concurrent.ConcurrentHashMap[_, _]].size()
        PipelinedShuffleSqlSuite.totalReaderConnections.addAndGet(conns)
      }
    }
    reader
  }
}

private object PipelinedShuffleSqlSuite {
  @volatile var started = new CountDownLatch(1)
  @volatile var release = new CountDownLatch(1)
  @volatile var trackedShuffleId: Option[Int] = None
  val readersCreated = new java.util.concurrent.atomic.AtomicInteger(0)
  val readersStarted = new java.util.concurrent.atomic.AtomicInteger(0)
  val peakReaderMemoryBytes = new java.util.concurrent.atomic.AtomicLong(0L)
  val totalReaderConnections = new java.util.concurrent.atomic.AtomicInteger(0)

  def resetReaderStats(): Unit = {
    trackedShuffleId = None
    readersCreated.set(0)
    readersStarted.set(0)
    peakReaderMemoryBytes.set(0L)
    totalReaderConnections.set(0)
  }

  def waitForRelease(id: Long): Long = {
    started.countDown()
    require(release.await(30, TimeUnit.SECONDS), "Timed out waiting for concurrent action")
    id
  }
}

@ExtendedSQLTest
class DistributedPipelinedShuffleSuite extends SparkFunSuite with Eventually {
  private def singleSource(
      partitions: Int,
      exchanges: Int,
      innerHint: String = "REPARTITION"): String = {
    val source = s"SELECT id, producer(id) AS writer FROM range(0, 20000, 1, $partitions)"
    val prefix = (1 until exchanges).foldLeft(source) { (input, salt) =>
      s"""SELECT id, producer(observe(writer, id)) AS writer FROM (
         |  SELECT /*+ $innerHint(2, bucket) */ id, writer, hash(writer, id, $salt) AS bucket
         |  FROM ($input))""".stripMargin
    }
    s"SELECT observe(writer, id) AS id FROM (SELECT /*+ REPARTITION(2, id) */ * FROM ($prefix))"
  }

  for (count <- Seq(2, 4)) {
    test(s"$count pipelined shuffles drain a remote row before the source finishes") {
      checkFullInput(singleSource(2, count), pipelinedExchanges = count)
    }
  }

  private val inputs = Seq(
    "right build" ->
      """SELECT /*+ SHUFFLE_HASH(b) */ observe(p.writer, p.id) AS id, b.id AS matched
        |FROM (SELECT id, producer(id) AS writer FROM range(0, 20000, 1, 2)) p
        |LEFT JOIN range(0, 100, 1, 2) b ON p.id % 101 = b.id""",
    "left build" ->
      """SELECT /*+ SHUFFLE_HASH(b) */ observe(p.writer, p.id) AS id, b.id AS matched
        |FROM range(0, 100, 1, 2) b RIGHT JOIN
        |  (SELECT id, producer(id) AS writer FROM range(0, 20000, 1, 2)) p
        |ON p.id % 101 = b.id""")

  inputs.foreach { case (name, sqlText) =>
    test(s"$name drains a remote row before the last producer finishes") {
      checkFullInput(sqlText.stripMargin, pipelinedExchanges = 1,
        rightBuild = name == "right build")
    }
  }

  private def withCluster(cores: Int)(body: ClassicSparkSession => Unit): Unit = {
    val spark = ClassicSparkSession.builder().master(s"local-cluster[2,$cores,1536]")
      .appName(getClass.getSimpleName)
      .config("spark.executor.cores", cores.toString)
      .config("spark.executor.memory", "1g")
      .config("spark.scheduler.pipelinedGroup.slotCheck.enabled", "true")
      .config(SQLConf.ADAPTIVE_EXECUTION_ENABLED.key, "false")
      .config(SQLConf.SHUFFLE_PARTITIONS.key, "2")
      .config(SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key, "true")
      .getOrCreate()
    try {
      val sc = spark.sparkContext
      eventually(timeout(60.seconds)) {
        val profile = sc.resourceProfileManager.defaultResourceProfile
        assert(sc.maxNumConcurrentTasks(profile) == 2 * cores)
      }
      body(spark)
    } finally {
      spark.stop()
    }
  }

  test("cluster batch and laptop flags together use the distributed transport for a file scan") {
    withCluster(2) { spark =>
      withTempDir { dir =>
        spark.conf.set(SQLConf.LOCAL_PIPELINED_SHUFFLE_ENABLED.key, true)
        val path = dir.toPath.resolve("input").toString
        spark.range(0, 12, 1, 2).write.parquet(path)
        val data = spark.read.parquet(path)
        val metric = SQLLastAttemptMetrics.createMetric(spark.sparkContext, "last row count")
        val counted = udf { id: Long =>
          metric.add(1)
          id
        }.asNondeterministic()
        val query = data.repartition(2, data("id")).select(counted(data("id")))
        val qe = query.queryExecution
        assert(qe.executedPlan.isInstanceOf[PipelinedShuffleResultExec])
        spark.conf.set(SQLConf.ADAPTIVE_EXECUTION_ENABLED.key, true)
        SQLExecution.withNewExecutionId(qe, Some("collect iterator")) {
          val (count, rows) = qe.executedPlan.executeCollectIterator()
          assert(count == 12 && rows.map(_.getLong(0)).toList.sorted == (0L until 12L))
          val id = spark.sparkContext.getLocalProperty(SQLExecution.EXECUTION_ID_KEY).toLong
          val executed = SQLExecution.getQueryExecution(id)
          assert(metric.lastAttemptValueForQueryExecution(executed).contains(12L))
          val Seq(exchange) = executed.executedPlan.collect { case s: ShuffleExchangeExec => s }
          assert(exchange.shuffleDependency.isInstanceOf[PipelinedShuffleDependency[_, _, _]])
        }
        assert(metric.lastAttemptValueForDataset(query).contains(12L))
        assert(data.repartition(2, data("id")).queryExecution.executedPlan.nodeName ==
          "AdaptiveSparkPlan")
      }
    }
  }

  private def checkFullInput(
      sqlText: String,
      pipelinedExchanges: Int,
      rightBuild: Boolean = false): Unit = {
    withTempDir { dir =>
      val marker = dir.toPath.resolve("remote-reader").toString
      withCluster(pipelinedExchanges + 1) { spark =>
        val sc = spark.sparkContext
        // The writer cannot finish until a different executor decodes a row.
        val writer = udf { (id: Long) =>
          if (id == 19999) {
            val deadline = 60.seconds.fromNow
            while (!Files.exists(Path.of(marker)) && deadline.hasTimeLeft()) Thread.sleep(20)
            require(Files.exists(Path.of(marker)), "remote reader did not consume an early row")
          }
          SparkEnv.get.executorId
        }.asNondeterministic()
        val reader = udf { (producer: String, id: Long) =>
          if (id == 0 && Files.deleteIfExists(Path.of(marker + ".fail"))) {
            throw new IllegalStateException("injected reader failure")
          }
          val executor = SparkEnv.get.executorId
          if (producer != executor && !Files.exists(Path.of(marker))) {
            Files.writeString(Path.of(marker), s"$producer -> $executor, row $id")
          }
          id
        }.asNondeterministic()
        spark.udf.register("producer", writer)
        spark.udf.register("observe", reader)
        @volatile var observed: Seq[ShuffleExchangeExec] = Nil
        spark.listenerManager.register(new QueryExecutionListener {
          override def onSuccess(name: String, qe: QueryExecution, nanos: Long): Unit =
            observed = qe.executedPlan.collect { case s: ShuffleExchangeExec => s }
          override def onFailure(name: String, qe: QueryExecution, error: Exception): Unit =
            observed = qe.executedPlan.collect { case s: ShuffleExchangeExec => s }
        })
        val query = spark.sql(sqlText)
        sc.setJobGroup("full-input", "run both shuffle stages in one job")
        val actual = query.collect().sortBy(_.getLong(0))
        sc.clearJobGroup()
        sc.listenerBus.waitUntilEmpty(30000)
        assert(sc.statusTracker.getJobIdsForGroup("full-input").length == 1)
        assert(actual.iterator.map(_.getLong(0)).sameElements(0L until 20000L))
        if (pipelinedExchanges == 1) {
          assert(observed.size == 2)
          actual.zipWithIndex.foreach { case (row, id) =>
            if (id % 101 == 100) assert(row.isNullAt(1)) else assert(row.getLong(1) == id % 101)
          }
        } else {
          assert(observed.size == pipelinedExchanges)
        }
        val active = observed.filter(_.pipelined)
        assert(active.size == pipelinedExchanges)
        val tracker = SparkEnv.get.streamingShuffleOutputTracker.get
          .asInstanceOf[StreamingShuffleOutputTrackerMaster]
        active.foreach { exchange =>
          assert(exchange.shuffleDependency.isInstanceOf[PipelinedShuffleDependency[_, _, _]])
          assert(!tracker.containsShuffle(exchange.shuffleId))
        }
        info(s"Shuffles ${active.map(_.shuffleId)}: ${Files.readString(Path.of(marker))}")
        if (pipelinedExchanges == 2) {
          val fail = Files.createFile(Path.of(marker + ".fail"))
          intercept[SparkException](query.collect())
          assert(!Files.exists(fail))
          sc.listenerBus.waitUntilEmpty(30000)
          val failed = observed.filter(_.pipelined).map(_.shuffleId)
          assert(failed.size == 2 && !failed.exists(tracker.containsShuffle))
          assert(query.collect().sortBy(_.getLong(0)).sameElements(actual))
          sc.listenerBus.waitUntilEmpty(30000)
          val retried = observed.filter(_.pipelined).map(_.shuffleId)
          assert(retried.size == 2 && retried.intersect(failed).isEmpty)
          assert(!retried.exists(tracker.containsShuffle))
          for (sql <- Seq(singleSource(3, 2), singleSource(2, 2, "REPARTITION_BY_RANGE"))) {
            assert(spark.sql(sql).collect().sortBy(_.getLong(0)).sameElements(actual))
            sc.listenerBus.waitUntilEmpty(30000)
            assert(observed.size == 2 && !observed.exists(_.pipelined))
          }
        }

        val top = query.orderBy("id").limit(3)
        val qe = top.queryExecution
        assert(qe.withRegularShuffle.executedPlan eq qe.executedPlan.children.head)
        assert(top.toLocalIterator().next().getLong(0) == 0L)
        sc.listenerBus.waitUntilEmpty(30000)
        assert(observed.nonEmpty && !observed.exists(_.pipelined))
        assert(top.take(1).head.getLong(0) == 0L)
        assert(top.collect().map(_.getLong(0)).toSeq == Seq(0L, 1L, 2L))
        sc.listenerBus.waitUntilEmpty(30000)
        assert(observed.count(_.pipelined) == pipelinedExchanges)

        if (rightBuild) {
          val broadcast = spark.sql(
            """SELECT /*+ REPARTITION(2, id) */ id, matched FROM (
              |  SELECT /*+ BROADCAST(b) */ a.id, b.id AS matched FROM range(0, 8, 1, 2) a
              |  LEFT JOIN range(0, 4, 1, 2) b ON a.id = b.id)""".stripMargin)
          val broadcastPlan = broadcast.queryExecution.executedPlan
          assert(broadcastPlan.exists(_.isInstanceOf[BroadcastHashJoinExec]))
          val rows = broadcast.collect().sortBy(_.getLong(0))
          assert(rows.map(_.getLong(0)).toSeq == (0L until 8L))
          assert(rows.take(4).forall(r => r.getLong(0) == r.getLong(1)))
          assert(rows.drop(4).forall(_.isNullAt(1)))
          sc.listenerBus.waitUntilEmpty(30000)
          assert(observed.size == 1 && observed.head.pipelined)
          val reused = spark.sql("SELECT /*+ MERGE(a, b) */ a.id FROM range(0, 8, 1, 2) a " +
            "JOIN range(0, 8, 1, 2) b ON a.id % 17 = b.id % 17")
          assert(reused.queryExecution.executedPlan.exists(_.isInstanceOf[ReusedExchangeExec]))
          assert(reused.collect().map(_.getLong(0)).sorted.toSeq == (0L until 8L))
          sc.listenerBus.waitUntilEmpty(30000)
          assert(observed.nonEmpty && !observed.exists(_.pipelined))
          val inner = spark.sql("SELECT /*+ SHUFFLE_HASH(b) */ a.id FROM range(0, 8, 1, 2) a " +
            "JOIN range(0, 4, 1, 2) b ON a.id % 5 = b.id")
          val innerPlan = inner.queryExecution.executedPlan
          assert(innerPlan.collect { case s: ShuffleExchangeExec => s }.size == 2)
          assert(!innerPlan.isInstanceOf[PipelinedShuffleResultExec])
          // The merge join has an empty buffered partition. Its streamed sort must still drain
          // every row. The aggregate's input shuffle and the join sibling are ordinary prefixes.
          for (codegen <- Seq(true, false)) {
            spark.conf.set(SQLConf.WHOLESTAGE_CODEGEN_ENABLED.key, codegen)
            val nested = spark.sql(
              """SELECT /*+ MERGE(p, b) */ p.k
                |FROM (SELECT id % 7 AS k, COUNT(*) AS n FROM range(0, 20, 1, 2)
                |      GROUP BY id % 7) p
                |JOIN range(3, 4, 1, 2) b ON p.n = b.id
                |ORDER BY p.k DESC LIMIT 3""".stripMargin)
            assert(nested.collect().map(_.getLong(0)).toSeq == Seq(5L, 4L, 3L))
            sc.listenerBus.waitUntilEmpty(30000)
            assert(observed.size >= 3)
            assert(observed.count(_.pipelined) == 1)
          }
          spark.conf.unset(SQLConf.WHOLESTAGE_CODEGEN_ENABLED.key)
        }
        spark.conf.set(SQLConf.DISTRIBUTED_PIPELINED_SHUFFLE_ENABLED.key, false)
        assert(query.collect().sortBy(_.getLong(0)).sameElements(actual))
        sc.listenerBus.waitUntilEmpty(30000)
        assert(observed.count(_.pipelined) == pipelinedExchanges)
        assert(spark.sql(sqlText).collect().sortBy(_.getLong(0)).sameElements(actual))
        sc.listenerBus.waitUntilEmpty(30000)
        assert(observed.nonEmpty && !observed.exists(_.pipelined))
      }
    }
  }
}
