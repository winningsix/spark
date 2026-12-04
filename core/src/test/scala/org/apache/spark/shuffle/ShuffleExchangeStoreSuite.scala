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

package org.apache.spark.shuffle

import org.apache.spark.{LocalSparkContext, SparkConf, SparkContext, SparkEnv, SparkFunSuite}
import org.apache.spark.storage.{ShuffleBlockBatchId, ShuffleBlockId}

class ShuffleExchangeStoreSuite extends SparkFunSuite with LocalSparkContext {

  test("in-memory exchange store serves single and batch blocks without disk files and frees") {
    val conf = new SparkConf()
      .setMaster("local[4]")
      .setAppName("ShuffleExchangeStoreSuite")
      .set("spark.ui.enabled", "false")
      .set("spark.shuffle.exchangeStore.enabled", "true")
      .set("spark.shuffle.exchangeStore.maxMemory", "64m")
    sc = new SparkContext(conf)

    val resolver = SparkEnv.get.blockingShuffleManager
      .asInstanceOf[org.apache.spark.shuffle.sort.SortShuffleManager]
      .shuffleBlockResolver
    val store = resolver.exchangeStore
    assert(store.isEnabled)

    // Test BypassMergeSort path (<= 200 partitions) and UnsafeShuffleWriter (> 200 partitions)
    for (numParts <- Seq(8, 220)) {
      val rdd = sc.parallelize(0 until 5000, 4).map(x => (x % numParts, s"val_$x"))
      val reduced = rdd.reduceByKey(_ + _, numParts).collect().toMap
      assert(reduced.size === numParts)
    }

    // Direct unit check of chunk boundary reads + O(1) shuffle removal
    val buf = store.createBuffer()
    val p0 = Array.tabulate[Byte](700 * 1024)(i => (i & 0x7f).toByte)
    val p1 = Array.tabulate[Byte](700 * 1024)(i => ((i + 17) & 0x7f).toByte)
    buf.write(p0, 0, p0.length)
    buf.write(p1, 0, p1.length)
    val lengths = Array(p0.length.toLong, p1.length.toLong)
    resolver.commitToMemoryOrDisk(9999, 1L, lengths, Array.emptyLongArray, buf)

    assert(store.currentUsedBytes >= (p0.length + p1.length))
    // NVMe diskBlockManager dir should NOT have any .data or .index file
    assert(!SparkEnv.get.blockManager.diskBlockManager
      .getFile("shuffle_9999_1_0.data").exists())
    assert(!SparkEnv.get.blockManager.diskBlockManager
      .getFile("shuffle_9999_1_0.index").exists())

    val b0 = resolver.getBlockData(ShuffleBlockId(9999, 1L, 0), None)
    assert(b0.size() === p0.length)
    val bBatch = resolver.getBlockData(ShuffleBlockBatchId(9999, 1L, 0, 2), None)
    assert(bBatch.size() === p0.length + p1.length)
    val readAll = bBatch.createInputStream().readAllBytes()
    assert(readAll.sameElements(p0 ++ p1))

    resolver.removeShuffleFromMemory(9999)
    assert(store.getExistingLengthsAndChecksums(9999, 1L).isEmpty)
  }

  test("heap fallback mode serves multi-chunk batches when shm is disabled") {
    val conf = new SparkConf()
      .setMaster("local[2]")
      .setAppName("ShuffleExchangeStoreHeap")
      .set("spark.ui.enabled", "false")
      .set("spark.shuffle.exchangeStore.enabled", "true")
      .set("spark.shuffle.exchangeStore.preferHeap", "true")
      .set("spark.shuffle.exchangeStore.maxMemory", "64m")
    sc = new SparkContext(conf)

    val resolver = SparkEnv.get.blockingShuffleManager
      .asInstanceOf[org.apache.spark.shuffle.sort.SortShuffleManager]
      .shuffleBlockResolver
    assert(!resolver.exchangeStore.hasShmTier)
    val actual = sc.parallelize(0 until 8000, 4).map(x => (x % 12, x))
      .reduceByKey(_ + _, 12).collect().toMap
    val expected = (0 until 8000).groupBy(_ % 12).view.mapValues(_.sum).toMap
    assert(actual === expected)
  }

  test("exchange store falls back to disk seamlessly when maxMemory budget is exceeded") {
    val conf = new SparkConf()
      .setMaster("local[2]")
      .setAppName("ShuffleExchangeStoreFallback")
      .set("spark.ui.enabled", "false")
      .set("spark.shuffle.exchangeStore.enabled", "true")
      .set("spark.shuffle.exchangeStore.maxMemory", "32k")
      .set("spark.shuffle.exchangeStore.maxMapOutputSize", "16k")
    sc = new SparkContext(conf)

    val expected = (0 until 10000).groupBy(_ % 16).view.mapValues(_.sum).toMap
    val actual = sc.parallelize(0 until 10000, 4).map(x => (x % 16, x))
      .reduceByKey(_ + _, 16).collect().toMap
    assert(actual === expected)

    // Verify hostLocal `dirs = Some(...)` resolution without SHM prefix resolves data + index
    val resolver = SparkEnv.get.blockingShuffleManager
      .asInstanceOf[org.apache.spark.shuffle.sort.SortShuffleManager]
      .shuffleBlockResolver
    val tmpDir = org.apache.spark.util.Utils.createTempDir()
    try {
      val extResolver = new IndexShuffleBlockResolver(
        conf.clone().set("spark.shuffle.exchangeStore.enabled", "false"),
        SparkEnv.get.blockManager)
      val payload = Array[Byte](1, 2, 3, 4, 5)
      val dataTmp = new java.io.File(tmpDir, "tmp.data")
      java.nio.file.Files.write(dataTmp.toPath, payload)
      extResolver.writeMetadataFileAndCommit(7777, 42L, Array(5L), Array.emptyLongArray, dataTmp)
      val localDirs = SparkEnv.get.blockManager.diskBlockManager.localDirsString
      val fetched = resolver.getBlockData(ShuffleBlockId(7777, 42L, 0), Some(localDirs))
      assert(fetched.createInputStream().readAllBytes().sameElements(payload))
      extResolver.removeDataByMap(7777, 42L)
    } finally {
      org.apache.spark.util.Utils.deleteRecursively(tmpDir)
    }
  }
}
