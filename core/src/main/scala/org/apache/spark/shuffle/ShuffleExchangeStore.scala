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

import java.io.{BufferedOutputStream, DataOutputStream, File, FileOutputStream, InputStream, OutputStream}
import java.nio.ByteBuffer
import java.nio.file.Files
import java.util.{Collections, UUID, WeakHashMap}
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

import scala.collection.mutable.ArrayBuffer
import scala.util.control.NonFatal

import io.netty.buffer.Unpooled

import org.apache.spark.SparkConf
import org.apache.spark.network.buffer.{ManagedBuffer, NioManagedBuffer}
import org.apache.spark.network.shuffle.ExecutorDiskUtils
import org.apache.spark.storage.BlockManager
import org.apache.spark.util.{ShutdownHookManager, Utils}

/**
 * Memory-first tiered shuffle exchange store for regular (cut-boundary) shuffles.
 *
 * Prefers a POSIX shared-memory `tmpfs` hot tier (`/dev/shm`) when available so cross-executor
 * `hostLocal` reads and remote Netty `sendfile()` zero-copy transfers work with zero Java heap
 * GC overhead and zero NVMe block-device writes. Falls back to `1 MiB` JVM memory chunks when
 * `tmpfs` is unavailable, and seamlessly spills overflowing map outputs to local NVMe disk.
 */
private[spark] final class ShuffleExchangeStore(bm: BlockManager, conf: SparkConf) {
  import ShuffleExchangeStore._

  val isEnabled: Boolean = isConfigured(conf)

  private val preferHeap: Boolean =
    conf.getBoolean("spark.shuffle.exchangeStore.preferHeap", false)

  val shmRootDir: Option[File] = if (!isEnabled || preferHeap) {
    None
  } else {
    initShmDir(conf, if (bm != null) bm.subDirsPerLocalDir else 64)
  }

  val hasShmTier: Boolean = shmRootDir.isDefined

  private val shmFileStore = shmRootDir.flatMap { dir =>
    try {
      Some(Files.getFileStore(dir.toPath))
    } catch {
      case NonFatal(_) => None
    }
  }

  val maxStoreBytes: Long = {
    val explicitOpt = conf.getOption("spark.shuffle.exchangeStore.maxMemory")
      .map(Utils.byteStringAsBytes)
    explicitOpt.getOrElse {
      if (hasShmTier) {
        val totalShm = shmFileStore.map(_.getTotalSpace).getOrElse(8L * 1024 * 1024 * 1024)
        math.min(16L * 1024 * 1024 * 1024, math.max(512L * 1024 * 1024, totalShm / 32))
      } else {
        val frac = conf.getDouble("spark.shuffle.exchangeStore.maxMemoryFraction", 0.22)
        math.max(64L * 1024 * 1024, (Runtime.getRuntime.maxMemory().toDouble * frac).toLong)
      }
    }
  }

  val maxMapOutputBytes: Long = conf.getOption("spark.shuffle.exchangeStore.maxMapOutputSize")
    .map(Utils.byteStringAsBytes)
    .getOrElse(if (hasShmTier) 256L * 1024 * 1024 else 128L * 1024 * 1024)

  private val minFreeHeapReserveBytes: Long = {
    val frac = conf.getDouble("spark.shuffle.exchangeStore.minFreeHeapFraction", 0.18)
    (Runtime.getRuntime.maxMemory().toDouble * frac).toLong
  }

  private val usedBytes = new AtomicLong(0L)
  private val heapShuffles =
    new ConcurrentHashMap[Int, ConcurrentHashMap[Long, StoredMapOutput]]()
  private val shmShuffles =
    new ConcurrentHashMap[Int, ConcurrentHashMap[Long, ShmMapMeta]]()

  def currentUsedBytes: Long = usedBytes.get()

  def shmHostLocalDirEntry: Option[String] =
    shmRootDir.map(d => SHM_DIR_PREFIX + d.getAbsolutePath)

  /** Heap buffering is only used when `/dev/shm` tmpfs is unavailable or explicitly bypassed. */
  def canStartBuffering(estimatedBytes: Long = 0L): Boolean = {
    isEnabled &&
      !hasShmTier &&
      estimatedBytes <= maxMapOutputBytes &&
      usedBytes.get() + math.max(0L, estimatedBytes) <= maxStoreBytes &&
      hasBackingHeadroom(math.max(CHUNK_SIZE.toLong, estimatedBytes))
  }

  def canUseShmForTemp(estimatedBytes: Long = 0L): Boolean = {
    isEnabled &&
      hasShmTier &&
      usedBytes.get() + math.max(0L, estimatedBytes) <= maxStoreBytes &&
      hasBackingHeadroom(math.max(CHUNK_SIZE.toLong, estimatedBytes))
  }

  def isInShmDir(file: File): Boolean = {
    file != null && shmRootDir.exists { root =>
      file.getAbsolutePath.startsWith(root.getAbsolutePath + File.separator)
    }
  }

  def prepareShmCommit(
      lengths: Array[Long],
      checksums: Array[Long],
      dataBlockName: String,
      indexBlockName: String,
      checksumFileNameOpt: Option[String]): Option[PreparedShmCommit] = {
    if (!isEnabled || !hasShmTier) return None
    val total = lengths.sum
    val offsets = new Array[Long](lengths.length + 1)
    var i = 0
    var running = 0L
    while (i < lengths.length) {
      offsets(i) = running
      running += lengths(i)
      i += 1
    }
    offsets(lengths.length) = running
    val metaBytes = offsets.length * 8L +
      (if (checksums != null) checksums.length * 8L else 0L)
    val reserveBytes = total + metaBytes
    if (!tryReserve(reserveBytes)) return None
    try {
      val dataFile = resolveShmFile(dataBlockName).get
      val indexFile = resolveShmFile(indexBlockName).get
      dataFile.getParentFile.mkdirs()
      indexFile.getParentFile.mkdirs()
      val indexTmp =
        new File(indexFile.getParentFile, s"${indexFile.getName}.${tempSeq.incrementAndGet()}")
      writeLongsToTemp(offsets, indexTmp)
      val csPairOpt = if (checksums != null && checksums.nonEmpty) {
        checksumFileNameOpt.map { csName =>
          val csFile = resolveShmFile(csName).get
          csFile.getParentFile.mkdirs()
          val csTmp =
            new File(csFile.getParentFile, s"${csFile.getName}.${tempSeq.incrementAndGet()}")
          writeLongsToTemp(checksums, csTmp)
          (csTmp, csFile)
        }
      } else {
        None
      }
      Some(PreparedShmCommit(reserveBytes, dataFile, indexTmp, indexFile, csPairOpt))
    } catch {
      case NonFatal(_) =>
        usedBytes.addAndGet(-reserveBytes)
        None
    }
  }

  def finishShmCommit(
      shuffleId: Int,
      mapId: Long,
      lengths: Array[Long],
      checksums: Array[Long],
      dataTmp: File,
      prep: PreparedShmCommit): Boolean = {
    try {
      val mapTable = shmShuffles.computeIfAbsent(shuffleId, _ => new ConcurrentHashMap())
      val existing = mapTable.get(mapId)
      if (existing != null) {
        prep.abort()
        if (dataTmp != null && dataTmp.exists()) dataTmp.delete()
        usedBytes.addAndGet(-prep.reserveBytes)
        System.arraycopy(existing.lengths, 0, lengths, 0, lengths.length)
        if (checksums != null && checksums.nonEmpty &&
            existing.checksums.length == checksums.length) {
          System.arraycopy(existing.checksums, 0, checksums, 0, checksums.length)
        }
        return true
      }
      val csClone = if (checksums != null && checksums.nonEmpty) {
        checksums.clone()
      } else {
        Array.emptyLongArray
      }
      Files.move(
        prep.indexTmp.toPath,
        prep.indexFile.toPath,
        java.nio.file.StandardCopyOption.REPLACE_EXISTING)
      prep.csPairOpt.foreach { case (csTmp, csFile) =>
        Files.move(csTmp.toPath, csFile.toPath, java.nio.file.StandardCopyOption.REPLACE_EXISTING)
      }
      if (dataTmp != null && dataTmp.exists()) {
        Files.move(
          dataTmp.toPath,
          prep.dataFile.toPath,
          java.nio.file.StandardCopyOption.REPLACE_EXISTING)
      }
      val meta = ShmMapMeta(
        prep.reserveBytes, lengths.clone(), csClone,
        prep.dataFile, prep.indexFile, prep.csPairOpt.map(_._2))
      mapTable.put(mapId, meta)
      true
    } catch {
      case NonFatal(_) =>
        prep.abort()
        usedBytes.addAndGet(-prep.reserveBytes)
        false
    }
  }

  def createBuffer(): InMemoryMapOutputBuffer = new InMemoryMapOutputBuffer()

  private def hasBackingHeadroom(requiredBytes: Long): Boolean = {
    if (hasShmTier) {
      shmFileStore.forall { fs =>
        try {
          val usable = fs.getUsableSpace
          val reserve = fs.getTotalSpace / 5
          usable >= requiredBytes + reserve
        } catch {
          case NonFatal(_) => false
        }
      }
    } else {
      val rt = Runtime.getRuntime
      val usedHeap = rt.totalMemory() - rt.freeMemory()
      val availableHeap = rt.maxMemory() - usedHeap
      availableHeap >= requiredBytes + minFreeHeapReserveBytes
    }
  }

  private def tryReserve(bytes: Long): Boolean = {
    if (bytes < 0L || bytes > maxMapOutputBytes || !hasBackingHeadroom(bytes)) {
      return false
    }
    var done = false
    var reserved = false
    while (!done) {
      val cur = usedBytes.get()
      if (cur + bytes > maxStoreBytes) {
        done = true
        reserved = false
      } else if (usedBytes.compareAndSet(cur, cur + bytes)) {
        done = true
        reserved = true
      }
    }
    reserved
  }

  def isStoredInShm(shuffleId: Int, mapId: Long): Boolean = {
    val t = shmShuffles.get(shuffleId)
    t != null && t.containsKey(mapId)
  }

  def resolveShmFile(blockName: String): Option[File] = {
    shmRootDir.map { root =>
      val subDirs = if (bm != null) bm.subDirsPerLocalDir else 64
      new File(ExecutorDiskUtils.getFilePath(Array(root.getAbsolutePath), subDirs, blockName))
    }
  }

  def getExistingLengthsAndChecksums(
      shuffleId: Int,
      mapId: Long): Option[(Array[Long], Array[Long])] = {
    val shmTable = shmShuffles.get(shuffleId)
    if (shmTable != null) {
      val m = shmTable.get(mapId)
      if (m != null) return Some((m.lengths, m.checksums))
    }
    val heapTable = heapShuffles.get(shuffleId)
    if (heapTable == null) return None
    Option(heapTable.get(mapId)).map(e => (e.lengths, e.checksums))
  }

  def tryCommit(
      shuffleId: Int,
      mapId: Long,
      buf: InMemoryMapOutputBuffer,
      lengths: Array[Long],
      checksums: Array[Long],
      dataBlockName: String,
      indexBlockName: String,
      checksumFileNameOpt: Option[String]): Boolean = {
    if (!isEnabled) return false
    val total = buf.totalBytes
    val offsets = new Array[Long](lengths.length + 1)
    var i = 0
    var running = 0L
    while (i < lengths.length) {
      offsets(i) = running
      running += lengths(i)
      i += 1
    }
    offsets(lengths.length) = running
    if (running != total) return false
    val metaBytes = offsets.length * 8L +
      (if (checksums != null) checksums.length * 8L else 0L)
    val reserveBytes = total + (if (hasShmTier) metaBytes else 0L)
    if (!tryReserve(reserveBytes)) return false

    if (hasShmTier) {
      try {
        val dataFile = resolveShmFile(dataBlockName).get
        val indexFile = resolveShmFile(indexBlockName).get
        dataFile.getParentFile.mkdirs()
        indexFile.getParentFile.mkdirs()
        val dataTmp = new File(dataFile.getParentFile, s"${dataFile.getName}.${UUID.randomUUID()}")
        val indexTmp =
          new File(indexFile.getParentFile, s"${indexFile.getName}.${UUID.randomUUID()}")
        buf.writeToFile(dataTmp)
        writeLongsAtomically(offsets, indexTmp, indexFile)
        if (dataFile.exists()) dataFile.delete()
        if (!dataTmp.renameTo(dataFile)) {
          dataTmp.delete()
          indexFile.delete()
          usedBytes.addAndGet(-reserveBytes)
          return false
        }
        val csClone = if (checksums != null && checksums.nonEmpty) {
          checksumFileNameOpt.foreach { csName =>
            val csFile = resolveShmFile(csName).get
            csFile.getParentFile.mkdirs()
            val csTmp = new File(csFile.getParentFile, s"${csFile.getName}.${UUID.randomUUID()}")
            writeLongsAtomically(checksums, csTmp, csFile)
          }
          checksums.clone()
        } else {
          Array.emptyLongArray
        }
        val meta = ShmMapMeta(
          reserveBytes, lengths.clone(), csClone, dataFile, indexFile,
          checksumFileNameOpt.flatMap(resolveShmFile))
        val mapTable = shmShuffles.computeIfAbsent(shuffleId, _ => new ConcurrentHashMap())
        val prev = mapTable.putIfAbsent(mapId, meta)
        if (prev != null) {
          usedBytes.addAndGet(-reserveBytes)
          System.arraycopy(prev.lengths, 0, lengths, 0, lengths.length)
          if (checksums != null && checksums.nonEmpty &&
              prev.checksums.length == checksums.length) {
            System.arraycopy(prev.checksums, 0, checksums, 0, checksums.length)
          }
        }
        buf.discard()
        return true
      } catch {
        case NonFatal(_) =>
          usedBytes.addAndGet(-reserveBytes)
          return false
      }
    }

    val chunks = buf.freezeChunks()
    val copiedLengths = lengths.clone()
    val copiedChecksums = if (checksums != null && checksums.nonEmpty) {
      checksums.clone()
    } else {
      Array.emptyLongArray
    }
    val entry = StoredMapOutput(chunks, total, offsets, copiedLengths, copiedChecksums)
    val mapTable = heapShuffles.computeIfAbsent(shuffleId, _ => new ConcurrentHashMap())
    val prev = mapTable.putIfAbsent(mapId, entry)
    if (prev != null) {
      usedBytes.addAndGet(-total)
      System.arraycopy(prev.lengths, 0, lengths, 0, lengths.length)
      if (checksums != null && checksums.nonEmpty && prev.checksums.length == checksums.length) {
        System.arraycopy(prev.checksums, 0, checksums, 0, checksums.length)
      }
    }
    true
  }

  private def writeLongsToTemp(values: Array[Long], tmp: File): Unit = {
    val out = new DataOutputStream(new BufferedOutputStream(new FileOutputStream(tmp), 4096))
    try {
      var i = 0
      while (i < values.length) {
        out.writeLong(values(i))
        i += 1
      }
    } finally {
      out.close()
    }
  }

  private def writeLongsAtomically(values: Array[Long], tmp: File, target: File): Unit = {
    writeLongsToTemp(values, tmp)
    if (target.exists()) target.delete()
    if (!tmp.renameTo(target)) {
      tmp.delete()
      throw new java.io.IOException(s"Failed to rename $tmp to $target")
    }
  }

  def getHeapBlockData(
      shuffleId: Int,
      mapId: Long,
      startReduceId: Int,
      endReduceId: Int): Option[ManagedBuffer] = {
    val mapTable = heapShuffles.get(shuffleId)
    if (mapTable == null) return None
    val entry = mapTable.get(mapId)
    if (entry == null) return None
    val startOffset = entry.offsets(startReduceId)
    val endOffset = entry.offsets(endReduceId)
    val len = endOffset - startOffset
    if (len <= 0L) {
      Some(EMPTY_MANAGED_BUFFER)
    } else {
      val startChunk = (startOffset >>> CHUNK_SHIFT).toInt
      val endChunk = ((endOffset - 1L) >>> CHUNK_SHIFT).toInt
      if (startChunk == endChunk && len <= Int.MaxValue) {
        val offInChunk = (startOffset & CHUNK_MASK).toInt
        Some(new NioManagedBuffer(
          ByteBuffer.wrap(entry.chunks(startChunk), offInChunk, len.toInt)))
      } else {
        Some(new ChunkedBytesManagedBuffer(entry.chunks, startOffset, len))
      }
    }
  }

  def removeMapOutput(shuffleId: Int, mapId: Long): Boolean = {
    val shmTable = shmShuffles.get(shuffleId)
    if (shmTable != null) {
      val removedShm = shmTable.remove(mapId)
      if (removedShm != null) {
        removedShm.deleteFiles()
        usedBytes.addAndGet(-removedShm.reservedBytes)
        return true
      }
    }
    val mapTable = heapShuffles.get(shuffleId)
    if (mapTable == null) return false
    val removed = mapTable.remove(mapId)
    if (removed != null) {
      usedBytes.addAndGet(-removed.totalBytes)
      true
    } else {
      false
    }
  }

  def removeShuffle(shuffleId: Int): Unit = {
    val shmTable = shmShuffles.remove(shuffleId)
    if (shmTable != null) {
      var freedShm = 0L
      val it = shmTable.values().iterator()
      while (it.hasNext) {
        val m = it.next()
        m.deleteFiles()
        freedShm += m.reservedBytes
      }
      if (freedShm > 0L) usedBytes.addAndGet(-freedShm)
      shmTable.clear()
    }
    val mapTable = heapShuffles.remove(shuffleId)
    if (mapTable != null) {
      var freed = 0L
      val it = mapTable.values().iterator()
      while (it.hasNext) {
        freed += it.next().totalBytes
      }
      if (freed > 0L) {
        usedBytes.addAndGet(-freed)
      }
      mapTable.clear()
    }
  }

  def clearAll(): Unit = {
    val it1 = shmShuffles.keySet().iterator()
    while (it1.hasNext) removeShuffle(it1.next())
    val it2 = heapShuffles.keySet().iterator()
    while (it2.hasNext) removeShuffle(it2.next())
    shmRootDir.foreach { dir =>
      try {
        Utils.deleteRecursively(dir)
      } catch {
        case NonFatal(_) =>
      }
    }
  }
}

private[spark] object ShuffleExchangeStore {
  final val CHUNK_SHIFT: Int = 20
  final val CHUNK_SIZE: Int = 1 << CHUNK_SHIFT // 1 MiB
  final val CHUNK_MASK: Long = (CHUNK_SIZE - 1).toLong
  final val SHM_DIR_PREFIX: String = "shm:"
  private val tempSeq = new AtomicLong(0L)

  final case class PreparedShmCommit(
      reserveBytes: Long,
      dataFile: File,
      indexTmp: File,
      indexFile: File,
      csPairOpt: Option[(File, File)]) {
    def abort(): Unit = {
      if (indexTmp.exists()) indexTmp.delete()
      csPairOpt.foreach { case (csTmp, _) => if (csTmp.exists()) csTmp.delete() }
    }
  }

  private val EMPTY_MANAGED_BUFFER = new NioManagedBuffer(ByteBuffer.allocate(0))

  private val storesByBlockManager =
    Collections.synchronizedMap(new WeakHashMap[BlockManager, ShuffleExchangeStore]())

  def isConfigured(conf: SparkConf): Boolean = {
    if (conf == null || conf.getBoolean("spark.shuffle.service.enabled", false)) {
      return false
    }
    conf.getOption("spark.shuffle.exchangeStore.enabled") match {
      case Some(v) => v.trim.toBoolean
      case None =>
        val mgr = conf.get("spark.shuffle.manager", "sort")
        val isBuiltInSort = mgr == "sort" ||
          mgr == "org.apache.spark.shuffle.sort.SortShuffleManager"
        isBuiltInSort && conf.getBoolean("spark.sql.shuffle.distributedPipelined.enabled", false)
    }
  }

  private def initShmDir(conf: SparkConf, subDirs: Int): Option[File] = {
    val basePath = conf.get("spark.shuffle.exchangeStore.shmDir", "/dev/shm")
    val base = new File(basePath)
    if (!base.isDirectory || !base.canWrite) return None
    try {
      val fs = Files.getFileStore(base.toPath)
      if (fs.getUsableSpace < 256L * 1024 * 1024) return None
      val root = new File(base, s"spark-exstore-${UUID.randomUUID()}")
      if (!root.mkdirs()) return None
      var i = 0
      while (i < subDirs) {
        new File(root, "%02x".format(i)).mkdir()
        i += 1
      }
      ShutdownHookManager.registerShutdownDeleteDir(root)
      Some(root)
    } catch {
      case NonFatal(_) => None
    }
  }

  def splitHostLocalDirs(dirs: Array[String]): (Option[String], Array[String]) = {
    if (dirs == null || dirs.isEmpty) return (None, dirs)
    val last = dirs(dirs.length - 1)
    if (last != null && last.startsWith(SHM_DIR_PREFIX)) {
      val shm = last.substring(SHM_DIR_PREFIX.length)
      val diskDirs = java.util.Arrays.copyOf(dirs, dirs.length - 1)
      (Some(shm), diskDirs)
    } else {
      (None, dirs)
    }
  }

  def forBlockManager(bm: BlockManager, conf: SparkConf): ShuffleExchangeStore = {
    storesByBlockManager.synchronized {
      var store = storesByBlockManager.get(bm)
      if (store == null) {
        store = new ShuffleExchangeStore(bm, conf)
        storesByBlockManager.put(bm, store)
      }
      store
    }
  }

  private final case class ShmMapMeta(
      reservedBytes: Long,
      lengths: Array[Long],
      checksums: Array[Long],
      dataFile: File,
      indexFile: File,
      checksumFile: Option[File]) {
    def deleteFiles(): Unit = {
      if (dataFile.exists()) dataFile.delete()
      if (indexFile.exists()) indexFile.delete()
      checksumFile.foreach(f => if (f.exists()) f.delete())
    }
  }

  private final case class StoredMapOutput(
      chunks: Array[Array[Byte]],
      totalBytes: Long,
      offsets: Array[Long],
      lengths: Array[Long],
      checksums: Array[Long])

  final class InMemoryMapOutputBuffer extends OutputStream {
    private val fullChunks = new ArrayBuffer[Array[Byte]](8)
    private var curChunk: Array[Byte] = _
    private var curPos: Int = 0
    private var written: Long = 0L
    private var markPos: Long = 0L

    def totalBytes: Long = written

    def markPartitionStart(): Unit = {
      markPos = written
    }

    def bytesSinceMark(): Long = written - markPos

    private def ensureChunk(): Unit = {
      if (curChunk == null) {
        curChunk = new Array[Byte](CHUNK_SIZE)
        curPos = 0
      } else if (curPos == CHUNK_SIZE) {
        fullChunks += curChunk
        curChunk = new Array[Byte](CHUNK_SIZE)
        curPos = 0
      }
    }

    override def write(b: Int): Unit = {
      ensureChunk()
      curChunk(curPos) = b.toByte
      curPos += 1
      written += 1L
    }

    override def write(b: Array[Byte], off: Int, len: Int): Unit = {
      if (len <= 0) return
      var srcPos = off
      var rem = len
      while (rem > 0) {
        ensureChunk()
        val copyLen = math.min(rem, CHUNK_SIZE - curPos)
        System.arraycopy(b, srcPos, curChunk, curPos, copyLen)
        curPos += copyLen
        srcPos += copyLen
        rem -= copyLen
        written += copyLen.toLong
      }
    }

    def appendFrom(other: InMemoryMapOutputBuffer): Long = {
      val before = written
      var i = 0
      while (i < other.fullChunks.length) {
        val c = other.fullChunks(i)
        write(c, 0, c.length)
        i += 1
      }
      if (other.curChunk != null && other.curPos > 0) {
        write(other.curChunk, 0, other.curPos)
      }
      written - before
    }

    def freezeChunks(): Array[Array[Byte]] = {
      if (written == 0L) {
        curChunk = null
        return Array.empty
      }
      if (curChunk != null && curPos > 0) {
        val tail = if (curPos == CHUNK_SIZE) {
          curChunk
        } else {
          java.util.Arrays.copyOf(curChunk, curPos)
        }
        fullChunks += tail
      }
      curChunk = null
      curPos = 0
      fullChunks.toArray
    }

    def writeToStream(out: OutputStream): Unit = {
      var i = 0
      while (i < fullChunks.length) {
        val c = fullChunks(i)
        out.write(c, 0, c.length)
        i += 1
      }
      if (curChunk != null && curPos > 0) {
        out.write(curChunk, 0, curPos)
      }
    }

    def writeToFile(file: File): Unit = {
      val fos = new BufferedOutputStream(new FileOutputStream(file), 64 * 1024)
      try {
        writeToStream(fos)
      } finally {
        fos.close()
      }
    }

    def discard(): Unit = {
      fullChunks.clear()
      curChunk = null
      curPos = 0
      written = 0L
    }
  }

  private final class ChunkedBytesManagedBuffer(
      chunks: Array[Array[Byte]],
      startOffset: Long,
      length: Long) extends ManagedBuffer {

    override def size(): Long = length

    private def toByteBuffers: Array[ByteBuffer] = {
      val bufs = new ArrayBuffer[ByteBuffer](4)
      var pos = startOffset
      var rem = length
      while (rem > 0L) {
        val cIdx = (pos >>> CHUNK_SHIFT).toInt
        val off = (pos & CHUNK_MASK).toInt
        val chunk = chunks(cIdx)
        val avail = (chunk.length - off).toLong
        val take = math.min(rem, avail).toInt
        bufs += ByteBuffer.wrap(chunk, off, take)
        pos += take.toLong
        rem -= take.toLong
      }
      bufs.toArray
    }

    override def nioByteBuffer(): ByteBuffer = {
      val bufs = toByteBuffers
      if (bufs.length == 1) {
        bufs(0)
      } else {
        require(length <= Int.MaxValue, s"Buffer too large for single ByteBuffer: $length")
        val merged = ByteBuffer.allocate(length.toInt)
        bufs.foreach(merged.put)
        merged.flip()
        merged
      }
    }

    override def createInputStream(): InputStream =
      new ChunkedBytesInputStream(chunks, startOffset, length)

    override def retain(): ManagedBuffer = this

    override def release(): ManagedBuffer = this

    override def convertToNetty(): AnyRef = Unpooled.wrappedBuffer(toByteBuffers: _*)

    override def convertToNettyForSsl(): AnyRef = convertToNetty()
  }

  private final class ChunkedBytesInputStream(
      chunks: Array[Array[Byte]],
      startOffset: Long,
      length: Long) extends InputStream {
    private var pos: Long = startOffset
    private var rem: Long = length

    override def available(): Int = math.min(Int.MaxValue.toLong, rem).toInt

    override def read(): Int = {
      if (rem <= 0L) return -1
      val cIdx = (pos >>> CHUNK_SHIFT).toInt
      val off = (pos & CHUNK_MASK).toInt
      val b = chunks(cIdx)(off) & 0xff
      pos += 1L
      rem -= 1L
      b
    }

    override def read(dst: Array[Byte], dstOff: Int, dstLen: Int): Int = {
      if (dstLen == 0) return 0
      if (rem <= 0L) return -1
      var copied = 0
      var outPos = dstOff
      var toRead = math.min(dstLen.toLong, rem).toInt
      while (toRead > 0) {
        val cIdx = (pos >>> CHUNK_SHIFT).toInt
        val off = (pos & CHUNK_MASK).toInt
        val chunk = chunks(cIdx)
        val take = math.min(toRead, chunk.length - off)
        System.arraycopy(chunk, off, dst, outPos, take)
        pos += take.toLong
        rem -= take.toLong
        outPos += take
        copied += take
        toRead -= take
      }
      copied
    }
  }
}
