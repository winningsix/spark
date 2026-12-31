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

package org.apache.spark.scheduler

import java.nio.ByteBuffer
import java.util.{Properties, TimerTask}
import java.util.concurrent.{ConcurrentHashMap, TimeUnit}
import java.util.concurrent.atomic.AtomicLong

import scala.collection.mutable
import scala.collection.mutable.{ArrayBuffer, HashMap, HashSet}
import scala.util.Random

import com.google.common.cache.CacheBuilder

import org.apache.spark._
import org.apache.spark.InternalAccumulator.{input, shuffleRead}
import org.apache.spark.TaskState.TaskState
import org.apache.spark.errors.SparkCoreErrors
import org.apache.spark.executor.ExecutorMetrics
import org.apache.spark.internal.{config, Logging, LogKeys}
import org.apache.spark.internal.LogKeys._
import org.apache.spark.internal.config._
import org.apache.spark.resource.ResourceProfile
import org.apache.spark.rpc.RpcEndpoint
import org.apache.spark.scheduler.SchedulingMode.SchedulingMode
import org.apache.spark.scheduler.TaskLocality.TaskLocality
import org.apache.spark.scheduler.cluster.CoarseGrainedSchedulerBackend
import org.apache.spark.shuffle.streaming.{PipelinedGroupAdmission, StreamingShuffleGroupAdmission,
  StreamingShuffleSchedulingPolicy, StreamingShuffleTaskResources}
import org.apache.spark.storage.BlockManagerId
import org.apache.spark.util.{AccumulatorV2, Clock, SystemClock, ThreadUtils, Utils}

/**
 * Schedules tasks for multiple types of clusters by acting through a SchedulerBackend.
 * It can also work with a local setup by using a `LocalSchedulerBackend` and setting
 * isLocal to true. It handles common logic, like determining a scheduling order across jobs, waking
 * up to launch speculative tasks, etc.
 *
 * Clients should first call initialize() and start(), then submit task sets through the
 * submitTasks method.
 *
 * THREADING: [[SchedulerBackend]]s and task-submitting clients can call this class from multiple
 * threads, so it needs locks in public API methods to maintain its state. In addition, some
 * [[SchedulerBackend]]s synchronize on themselves when they want to send events here, and then
 * acquire a lock on us, so we need to make sure that we don't try to lock the backend while
 * we are holding a lock on ourselves.  This class is called from many threads, notably:
 *   * The DAGScheduler Event Loop
 *   * The RPCHandler threads, responding to status updates from Executors
 *   * Periodic revival of all offers from the CoarseGrainedSchedulerBackend, to accommodate delay
 *      scheduling
 *   * task-result-getter threads
 *
 * CAUTION: Any non fatal exception thrown within Spark RPC framework can be swallowed.
 * Thus, throwing exception in methods like resourceOffers, statusUpdate won't fail
 * the application, but could lead to undefined behavior. Instead, we shall use method like
 * TaskSetManger.abort() to abort a stage and then fail the application (SPARK-31485).
 *
 * Delay Scheduling:
 *  Delay scheduling is an optimization that sacrifices job fairness for data locality in order to
 *  improve cluster and workload throughput. One useful definition of "delay" is how much time
 *  has passed since the TaskSet was using its fair share of resources. Since it is impractical to
 *  calculate this delay without a full simulation, the heuristic used is the time since the
 *  TaskSetManager last launched a task and has not rejected any resources due to delay scheduling
 *  since it was last offered its "fair share". A "fair share" offer is when [[resourceOffers]]'s
 *  parameter "isAllFreeResources" is set to true. A "delay scheduling reject" is when a resource
 *  is not utilized despite there being pending tasks (implemented inside [[TaskSetManager]]).
 *  The legacy heuristic only measured the time since the [[TaskSetManager]] last launched a task,
 *  and can be re-enabled by setting spark.locality.wait.legacyResetOnTaskLaunch to true.
 */
private[spark] class TaskSchedulerImpl(
    val sc: SparkContext,
    val maxTaskFailures: Int,
    isLocal: Boolean = false,
    clock: Clock = new SystemClock)
  extends TaskScheduler with Logging {

  import TaskSchedulerImpl._

  def this(sc: SparkContext) = {
    this(sc, sc.conf.get(config.TASK_MAX_FAILURES))
  }

  // Created in initialize(), from the backend that may also be the ExecutorAllocationClient used
  // to kill excluded executors. SparkContext.schedulerBackend can't be used here because the
  // backend starts making offers before SparkContext assigns it.
  @volatile private[scheduler] var healthTrackerOpt: Option[HealthTracker] = None

  val conf = sc.conf

  // How often to check for speculative tasks
  val SPECULATION_INTERVAL_MS = conf.get(SPECULATION_INTERVAL)

  // Duplicate copies of a task will only be launched if the original copy has been running for
  // at least this amount of time. This is to avoid the overhead of launching speculative copies
  // of tasks that are very short.
  val MIN_TIME_TO_SPECULATION = conf.get(SPECULATION_MIN_THRESHOLD)

  private[scheduler] val efficientTaskCalcualtionEnabled = conf.get(SPECULATION_ENABLED) &&
    conf.get(SPECULATION_EFFICIENCY_ENABLE)

  private val speculationScheduler =
    ThreadUtils.newDaemonSingleThreadScheduledExecutor("task-scheduler-speculation")

  // Threshold above which we warn user initial TaskSet may be starved
  val STARVATION_TIMEOUT_MS = conf.getTimeAsMs("spark.starvation.timeout", "15s")

  // CPUs to request per task, in the internal exact BigDecimal representation so that fractional
  // values (e.g. 0.2) are accounted exactly. spark.task.cpus is a decimalConf, so conf.get returns
  // the exact BigDecimal the user configured.
  val CPUS_PER_TASK = conf.get(config.CPUS_PER_TASK)

  // TaskSetManagers are not thread safe, so any access to one should be synchronized
  // on this class.  Protected by `this`
  private val taskSetsByStageIdAndAttempt = new HashMap[Int, HashMap[Int, TaskSetManager]]

  // A peer can retire the TaskSetManager while an indirect result is still being fetched.
  // Keep loss information until DAGScheduler removes the stage, not just until taskSetFinished.
  private class PipelinedStageState {
    var executorLost = false
    val pendingResults = new HashMap[Long, String] // FINISHED or FAILED awaiting the getter
    val fetchingResults = new HashMap[Long, String] // task ID -> executor ID
    val deferredFailures = new ArrayBuffer[StageFailed]

    def hasPendingResultOnLostExecutor: Boolean =
      pendingResults.valuesIterator.exists(isLostExecutor)

    def postDeferredFailures(): Unit = {
      if (deferredFailures.nonEmpty) {
        deferredFailures.foreach(dagScheduler.eventProcessLoop.post)
        deferredFailures.clear()
      }
    }

    def releaseDeferredFailures(): Unit = {
      if (deferredFailures.nonEmpty && (executorLost || !hasPendingResultOnLostExecutor)) {
        postDeferredFailures()
      }
    }
  }
  private val pipelinedStages = new HashMap[Int, PipelinedStageState]

  // keyed by taskset
  // value is true if the task set has not rejected any resources due to locality
  // since the timer was last reset
  private val noRejectsSinceLastReset = new mutable.HashMap[TaskSet, Boolean]()
  private val legacyLocalityWaitReset = conf.get(LEGACY_LOCALITY_WAIT_RESET)

  // Protected by `this`
  private[scheduler] val taskIdToTaskSetManager = new ConcurrentHashMap[Long, TaskSetManager]
  // Protected by `this`
  val taskIdToExecutorId = new HashMap[Long, String]

  @volatile private var hasReceivedTask = false
  @volatile private var hasLaunchedTask = false
  private val starvationTimer = ThreadUtils.newDaemonSingleThreadScheduledExecutor(
    "task-starvation-timer")

  // Incrementing task IDs
  val nextTaskId = new AtomicLong(0)

  // IDs of the tasks running on each executor
  private val executorIdToRunningTaskIds = new HashMap[String, HashSet[Long]]

  // We add executors here when we first get decommission notification for them. Executors can
  // continue to run even after being asked to decommission, but they will eventually exit.
  val executorsPendingDecommission = new HashMap[String, ExecutorDecommissionState]

  // Keep removed executors due to decommission, so getExecutorDecommissionState
  // still return correct value even after executor is lost
  val executorsRemovedByDecom =
    CacheBuilder.newBuilder()
      .maximumSize(conf.get(SCHEDULER_MAX_RETAINED_REMOVED_EXECUTORS))
      .build[String, ExecutorDecommissionState]()

  def runningTasksByExecutors: Map[String, Int] = synchronized {
    executorIdToRunningTaskIds.toMap.transform((_, v) => v.size)
  }

  /**
   * The number of outstanding tasks for the given resource profile that belong to work OTHER than
   * the stages in `excludeStageIds`. "Outstanding" is the not-yet-completed demand of each task set
   * -- running plus enqueued (`numTasks - tasksSuccessful`) -- not just the tasks actively running,
   * so a neighbor's queued backlog is charged against capacity too. Tasks running on executors
   * whose slots are not counted are the exception described below. Used by the pipelined-group
   * slot admission check (see DAGScheduler): it compares the group's demand against the slots left
   * free after accounting for everything else in the SAME resource profile, so it excludes the
   * group's own members (whose tasks would otherwise be charged against the group's own admission).
   *
   * Computed from the TaskSetManagers so it is resource-profile-scoped, skips a zombie
   * (superseded or cancelled) attempt's unlaunched tasks so a retried stage is not double-counted
   * while still charging any zombie tasks that remain actively running on alive executors, and is
   * taken under a single lock so the count is one consistent snapshot (the per-profile total, the
   * excluded members and executor eligibility are read together).
   *
   * A task running on a decommissioning executor, or on an executor excluded by the application
   * (for a coarse-grained backend), is not counted. The backend leaves those slots out of the
   * capacity for pipelined admission, so the task holds none of the counted slots. The task is
   * counted again if its executor becomes eligible or its work still has to be done after the
   * task fails, is killed, or its executor is lost. When its stage is
   * retried, its work is counted again as a task of the new attempt. The work then needs a slot
   * on another executor, and a pipelined group that was admitted while the task was left out
   * competes with it for that slot; this is accepted. A task that finishes there is also counted
   * again until its result has been handled, which errs toward a rejection. This assumes that no
   * task has a second running copy within its task set. That holds because this count is used
   * only by the pipelined-group admission, which runs only while speculation, an application-wide
   * setting, is off.
   */
  private[scheduler] def outstandingTasksForOtherWorkInProfile(
      resourceProfileId: Int, excludeStageIds: Set[Int]): Int = synchronized {
    val checkExclusions = backend.isInstanceOf[CoarseGrainedSchedulerBackend]
    val unavailable = executorIdToRunningTaskIds.keysIterator.filter { execId =>
      !isExecutorAlive(execId) || (checkExclusions && executorIdToHost.get(execId).exists { host =>
        isExecutorExcludedForApplication(execId, host)
      })
    }.toSet
    def occupiesSlot(execId: String): Boolean =
      isExecutorAlive(execId) && !unavailable.contains(execId)
    taskSetsByStageIdAndAttempt.iterator.flatMap { case (stageId, attempts) =>
      if (excludeStageIds.contains(stageId)) {
        Iterator.empty
      } else {
        attempts.valuesIterator
          .filter(_.taskSet.resourceProfileId == resourceProfileId)
          .map { tsm =>
            if (tsm.isZombie) {
              // Skip a zombie attempt's unlaunched tasks (a live retry, if any, already accounts
              // for them, and a cancelled attempt will never launch them), but still charge tasks
              // that still occupy a counted slot (e.g. a cancelled task that ignored kill).
              tsm.runningTasksOnAlive(occupiesSlot)
            } else {
              math.max(0,
                tsm.numTasks - tsm.tasksSuccessful - tsm.unfinishedTasksRunningOn(unavailable)) +
                tsm.succeededTasksRunningOnAlive(occupiesSlot)
            }
          }
      }
    }.sum
  }

  /** Must be called while holding the task scheduler lock. */
  private[scheduler] def isExecutorExcludedForApplication(execId: String, host: String): Boolean =
    healthTrackerOpt.exists { tracker =>
      tracker.isNodeExcluded(host) || tracker.isExecutorExcluded(execId)
    }

  /**
   * Whether any live task set belongs to a pipelined group (see `TaskSet.isPipelined`). Such a
   * group's shuffle data is transient and lives only on its executors, so a caller about to
   * disturb the executors needs to know that a group is running.
   *
   * Zombie (superseded) attempts are skipped: their tasks are no longer scheduled, so a stale
   * pipelined attempt left in the map must not make the scheduler look like it still has a
   * pipelined group in flight. Matches the !isZombie filtering used elsewhere on this map.
   *
   * Best-effort: this reports what the TASK scheduler currently holds, which is narrower than "a
   * pipelined job is active". It is false before the group's first task set is submitted, and
   * false again once the last member's TaskSetManager has gone zombie but the DAGScheduler has
   * not yet processed the final completion event.
   *
   * Synchronized like every other access to this map, so it is safe to call from any thread --
   * including off the DAGScheduler event loop (e.g. SparkContext, on a user thread).
   */
  private[spark] def hasPipelinedTaskSets: Boolean = synchronized {
    taskSetsByStageIdAndAttempt.values.exists(_.values.exists { tsm =>
      !tsm.isZombie && tsm.taskSet.isPipelined
    })
  }

  // The set of executors we have on each host; this is used to compute hostsAlive, which
  // in turn is used to decide when we can attain data locality on a given host
  protected val hostToExecutors = new HashMap[String, HashSet[String]]

  protected val hostsByRack = new HashMap[String, HashSet[String]]

  protected val executorIdToHost = new HashMap[String, String]

  private val abortTimer = ThreadUtils.newDaemonSingleThreadScheduledExecutor("task-abort-timer")
  // Exposed for testing
  val unschedulableTaskSetToExpiryTime = new HashMap[TaskSetManager, Long]

  // Listener object to pass upcalls into
  var dagScheduler: DAGScheduler = null

  var backend: SchedulerBackend = null

  val mapOutputTracker = SparkEnv.get.mapOutputTracker.asInstanceOf[MapOutputTrackerMaster]

  private var schedulableBuilder: SchedulableBuilder = null
  // default scheduler is FIFO
  val schedulingMode: SchedulingMode = conf.get(SCHEDULER_MODE)

  private def taskCpusForManager(manager: TaskSetManager): BigDecimal = {
    val prof = sc.resourceProfileManager.resourceProfileFromId(manager.taskSet.resourceProfileId)
    StreamingShuffleTaskResources.taskCpus(
      conf, manager.taskSet, ResourceProfile.getTaskCpusOrDefaultForProfile(prof, conf))
  }

  private val executorTotalCpus = new HashMap[String, BigDecimal]
  private val readerAllMappersDoneAtMs = new HashMap[(Int, Int), Long]
  private val consumerStripeEscapeMs: Long =
    conf.getLong("spark.shuffle.streaming.consumerStripeEscapeMs", 3000L).max(0L)

  private[scheduler] def knownExecutorTotalCpusSize: Int = synchronized {
    executorTotalCpus.size
  }

  private[scheduler] def knownReaderStripeTimersSize: Int = synchronized {
    readerAllMappersDoneAtMs.size
  }

  private def executorRunningCpusLocked(executorId: String): BigDecimal = {
    var sum = BigDecimal(0)
    executorIdToRunningTaskIds.get(executorId).foreach { tids =>
      tids.foreach { tid =>
        val tsm = taskIdToTaskSetManager.get(tid)
        if (tsm != null && tsm.runningTasksSet.contains(tid)) {
          sum += taskCpusForManager(tsm)
        }
      }
    }
    sum
  }

  private def executorStreamingConsumerCpusLocked(executorId: String): BigDecimal = {
    var sum = BigDecimal(0)
    executorIdToRunningTaskIds.get(executorId).foreach { tids =>
      tids.foreach { tid =>
        val tsm = taskIdToTaskSetManager.get(tid)
        if (tsm != null && tsm.runningTasksSet.contains(tid) &&
            tsm.taskSet.isPipelinedShuffleReader) {
          sum += taskCpusForManager(tsm)
        }
      }
    }
    sum
  }

  private[scheduler] def activeStreamingConsumerCpusOnExecutor(executorId: String): BigDecimal =
    synchronized {
      executorStreamingConsumerCpusLocked(executorId)
    }

  private def executorNonAdmittedRunningCpusLocked(
      admittedStages: Set[Int],
      executorId: String): BigDecimal = {
    var sum = BigDecimal(0)
    executorIdToRunningTaskIds.get(executorId).foreach { tids =>
      tids.foreach { tid =>
        val tsm = taskIdToTaskSetManager.get(tid)
        if (tsm != null && tsm.runningTasksSet.contains(tid) &&
            !admittedStages.contains(tsm.stageId) &&
            !pipelinedAdmission.admitted(tsm.stageId)) {
          sum += taskCpusForManager(tsm)
        }
      }
    }
    sum
  }

  private def isUnreservedBatchPipelined(manager: TaskSetManager): Boolean = {
    val ts = manager.taskSet
    ts.isPipelined &&
      (ts.isPipelinedShuffleReader || ts.isPipelinedShuffleProducer) &&
      !pipelinedAdmission.contains(manager.stageId) &&
      !Option(ts.properties).exists(
        _.getProperty(StructuredStreamingIdAwareSchedulerLogging.QUERY_ID_KEY) != null)
  }

  private case class UnreservedStreamingPlan(
      eligibleTaskSets: Seq[TaskSetManager],
      componentByStage: Map[Int, Int],
      admittedComponentCount: Int,
      minProducerCpus: BigDecimal)

  private case class StreamingOfferContext(
      unreservedPlan: Option[UnreservedStreamingPlan] = None,
      multiWaveResident: Boolean = false,
      activePureProdCount: Int = 1,
      activeExecutorHosts: Map[String, String] = Map.empty,
      producersByShuffle: Map[Int, Seq[TaskSetManager]] = Map.empty)

  private val defaultStreamingOfferCtx = StreamingOfferContext()

  private def buildUnreservedStreamingPlan(
      sortedTaskSets: Seq[TaskSetManager],
      activeExecutors: Iterable[String]): UnreservedStreamingPlan = {
    val schedulableUnreserved = sortedTaskSets.filter { tsm =>
      tsm.isActiveForScheduling && isUnreservedBatchPipelined(tsm)
    }
    if (schedulableUnreserved.isEmpty) {
      return UnreservedStreamingPlan(sortedTaskSets, Map.empty, 0, BigDecimal(0))
    }
    // Include active TaskSetManagers whose tasks are all currently running (e.g. resident
    // readers omitted from Pool.getSortedTaskSetQueue once hasPendingTasks becomes false).
    val seenStages = new HashSet[Int]
    val unreserved = new ArrayBuffer[TaskSetManager]
    schedulableUnreserved.foreach { tsm =>
      if (seenStages.add(tsm.stageId)) unreserved += tsm
    }
    taskSetsByStageIdAndAttempt.valuesIterator.flatMap(_.valuesIterator).foreach { tsm =>
      if (tsm.isActiveForScheduling && tsm.numCompletedTasks < tsm.numTasks &&
          isUnreservedBatchPipelined(tsm) && seenStages.add(tsm.stageId)) {
        unreserved += tsm
      }
    }
    val parent = new HashMap[Int, Int]
    def find(x: Int): Int = {
      val p = parent.getOrElse(x, x)
      if (p == x) x else { val r = find(p); parent(x) = r; r }
    }
    def union(a: Int, b: Int): Unit = {
      val ra = find(a)
      val rb = find(b)
      if (ra != rb) parent(ra) = rb
    }
    val stageByShuffle = new HashMap[Int, Int]
    val stageByExecId = new HashMap[String, Int]
    unreserved.foreach { tsm =>
      val sid = tsm.stageId
      parent.getOrElseUpdate(sid, sid)
      (tsm.taskSet.shuffleId.toSeq ++ tsm.taskSet.pipelinedReaderShuffleIds).foreach { shufId =>
        stageByShuffle.get(shufId) match {
          case Some(otherSid) => union(sid, otherSid)
          case None => stageByShuffle(shufId) = sid
        }
      }
      Option(tsm.taskSet.properties).flatMap { props =>
        Option(props.getProperty("spark.sql.execution.root.id"))
          .orElse(Option(props.getProperty("spark.sql.execution.id")))
      }.foreach { eid =>
        stageByExecId.get(eid) match {
          case Some(otherSid) => union(sid, otherSid)
          case None => stageByExecId(eid) = sid
        }
      }
    }
    val compByStage = unreserved.iterator.map(tsm => tsm.stageId -> find(tsm.stageId)).toMap
    val orderedComps = unreserved.map(tsm => compByStage(tsm.stageId)).distinct
    if (orderedComps.size <= 1) {
      val minProd = unreserved.iterator.filter { m =>
        m.taskSet.isPipelinedShuffleProducer && m.numCompletedTasks < m.numTasks
      }.map(taskCpusForManager).minOption.getOrElse(BigDecimal(0))
      return UnreservedStreamingPlan(sortedTaskSets, compByStage, orderedComps.size, minProd)
    }
    val membersByComp = unreserved.toSeq.groupBy(tsm => compByStage(tsm.stageId))
    def compDemand(members: Seq[TaskSetManager]): BigDecimal = {
      val readerDemand = members.iterator.filter(_.taskSet.isPipelinedShuffleReader).map { r =>
        taskCpusForManager(r) * math.max(0, r.numTasks - r.numCompletedTasks)
      }.sum
      val prodDemand = members.iterator.filter { p =>
        p.taskSet.isPipelinedShuffleProducer && !p.taskSet.isPipelinedShuffleReader &&
          p.numCompletedTasks < p.numTasks
      }.map(taskCpusForManager).sum
      readerDemand + prodDemand
    }
    val totalClusterCpus = activeExecutors.iterator.map { execId =>
      (executorTotalCpus.getOrElse(execId, BigDecimal(0)) -
        pipelinedAdmission.allReservedCpus(execId)).max(BigDecimal(0))
    }.sum
    val admittedComps = new HashSet[Int]
    var activeDemand = BigDecimal(0)
    // Already-running components retain priority so their producers finish draining readers.
    orderedComps.foreach { cid =>
      val members = membersByComp(cid)
      if (members.exists(_.runningTasks > 0)) {
        admittedComps += cid
        activeDemand += compDemand(members)
      }
    }
    orderedComps.foreach { cid =>
      if (!admittedComps.contains(cid)) {
        val demand = compDemand(membersByComp(cid))
        if (admittedComps.isEmpty ||
            (totalClusterCpus > 0 && activeDemand + demand <= totalClusterCpus)) {
          admittedComps += cid
          activeDemand += demand
        }
      }
    }
    val filtered = sortedTaskSets.filter { tsm =>
      !compByStage.contains(tsm.stageId) || admittedComps.contains(compByStage(tsm.stageId))
    }
    val minProd = unreserved.iterator.filter { m =>
      admittedComps.contains(compByStage(m.stageId)) &&
        m.taskSet.isPipelinedShuffleProducer && m.numCompletedTasks < m.numTasks
    }.map(taskCpusForManager).minOption.getOrElse(BigDecimal(0))
    UnreservedStreamingPlan(filtered, compByStage, admittedComps.size, minProd)
  }

  private[scheduler] lazy val pipelinedAdmission =
    new StreamingShuffleGroupAdmission(conf,
      manager => taskCpusForManager(manager),
      (manager, executorId) => runningOnExecutor(manager, executorId),
      (admittedStages, executorId) => executorNonAdmittedRunningCpusLocked(
        admittedStages, executorId))

  // Per task set, running and assigned (running + succeeded) task counts by executor.
  // Recompute only when launch / running / success counters change.
  private val statsByExecutor =
    new java.util.WeakHashMap[TaskSetManager,
      ((Int, Int, Int), Map[String, Int], Map[String, Int])]()

  private def executorTaskStats(
      manager: TaskSetManager): (Map[String, Int], Map[String, Int]) = {
    val key = (manager.taskInfos.size, manager.runningTasksSet.size, manager.numCompletedTasks)
    val cached = statsByExecutor.get(manager)
    if (cached != null && cached._1 == key) {
      (cached._2, cached._3)
    } else {
      val running = new HashMap[String, Int]
      val assigned = new HashMap[String, Int]
      val runningIndices = new HashSet[Int]
      manager.runningTasksSet.foreach { tid =>
        val info = manager.taskInfos(tid)
        val execId = info.executorId
        running(execId) = running.getOrElse(execId, 0) + 1
        if (!manager.successful(info.index) && runningIndices.add(info.index)) {
          assigned(execId) = assigned.getOrElse(execId, 0) + 1
        }
      }
      var idx = 0
      while (idx < manager.numTasks) {
        if (manager.successful(idx)) {
          val succeededInfo = manager.taskAttempts(idx).find { info =>
            info.finished && !info.failed && !info.killed
          }
          succeededInfo.foreach { info =>
            val execId = info.executorId
            assigned(execId) = assigned.getOrElse(execId, 0) + 1
          }
        }
        idx += 1
      }
      val rMap = running.toMap
      val aMap = assigned.toMap
      statsByExecutor.put(manager, (key, rMap, aMap))
      (rMap, aMap)
    }
  }

  private def runningOnExecutor(manager: TaskSetManager, executorId: String): Int =
    executorTaskStats(manager)._1.getOrElse(executorId, 0)

  private def assignedOnExecutor(manager: TaskSetManager, executorId: String): Int =
    executorTaskStats(manager)._2.getOrElse(executorId, 0)

  // A transport with bounded executor-resident output can serve late readers. Callbacks run
  // under the scheduler lock and must be non-blocking (no RPC or external monitors).
  private var pendingResidentOutput: Int => Boolean = _ => false
  private val emptyShuffleIds = Array.emptyIntArray
  private var residentBuildBlockerIds: Int => Array[Int] = _ => emptyShuffleIds
  private var residentWaveShuffle: Int => Boolean = _ => false
  private var residentDrainNeeded: Int => Boolean = _ => false

  private val explicitResidentProducerLimit: Option[Int] =
    conf.getOption("spark.shuffle.streaming.resident.maxPureProducersPerExecutor").map { v =>
      val parsed = v.trim.toInt
      require(parsed > 0, "Resident producer limit must be positive")
      parsed
    }

  private def residentProducerLimitForExecutor(
      execTotalCpus: BigDecimal,
      taskCpus: BigDecimal,
      activePureProdCount: Int,
      isWaveProducer: Boolean): Int = {
    val execSlots = if (taskCpus > 0) {
      math.max(1, (execTotalCpus / taskCpus).toInt)
    } else {
      8
    }
    explicitResidentProducerLimit match {
      case Some(Int.MaxValue) => Int.MaxValue
      case Some(explicit) =>
        if (activePureProdCount >= 2) {
          math.min(explicit, math.max(4, execSlots / activePureProdCount))
        } else {
          explicit
        }
      case None =>
        if (activePureProdCount >= 2) {
          math.max(4, execSlots / activePureProdCount)
        } else if (isWaveProducer) {
          execSlots
        } else if (execSlots >= 24) {
          (execSlots * 3) / 4
        } else {
          math.max(2, execSlots / 2)
        }
    }
  }

  private[spark] def installResidentShuffleWaves(pending: Int => Boolean): Unit = synchronized {
    pendingResidentOutput = pending
  }

  private[spark] def installResidentShuffleWaves(
      pending: Int => Boolean,
      buildBlockerIds: Int => Array[Int]): Unit = synchronized {
    pendingResidentOutput = pending
    residentBuildBlockerIds = buildBlockerIds
  }

  private[spark] def installResidentShuffleWaves(
      pending: Int => Boolean,
      buildBlockerIds: Int => Array[Int],
      waveShuffle: Int => Boolean): Unit = synchronized {
    pendingResidentOutput = pending
    residentBuildBlockerIds = buildBlockerIds
    residentWaveShuffle = waveShuffle
  }

  private[spark] def installResidentShuffleWaves(
      pending: Int => Boolean,
      buildBlockerIds: Int => Array[Int],
      waveShuffle: Int => Boolean,
      drainNeeded: Int => Boolean): Unit = synchronized {
    pendingResidentOutput = pending
    residentBuildBlockerIds = buildBlockerIds
    residentWaveShuffle = waveShuffle
    residentDrainNeeded = drainNeeded
  }

  private[spark] def reviveResidentOffers(): Unit = {
    if (backend != null) {
      backend.reviveOffers()
    }
  }

  private lazy val pipelinedScheduling = new StreamingShuffleSchedulingPolicy(
    conf, abortTimer, () => backend.reviveOffers(), Some(pipelinedAdmission))

  private var pipelinedAdmissionTimerStarted = false

  val rootPool: Pool = new Pool("", schedulingMode, 0, 0)

  // This is a var so that we can reset it for testing purposes.
  private[spark] var taskResultGetter = new TaskResultGetter(sc.env, this)

  private lazy val barrierSyncTimeout = conf.get(config.BARRIER_SYNC_TIMEOUT)

  private[scheduler] var barrierCoordinator: RpcEndpoint = null

  protected val defaultRackValue: Option[String] = None

  private def maybeInitBarrierCoordinator(): Unit = {
    if (barrierCoordinator == null) {
      barrierCoordinator = new BarrierCoordinator(barrierSyncTimeout, sc.listenerBus,
        sc.env.rpcEnv)
      sc.env.rpcEnv.setupEndpoint("barrierSync", barrierCoordinator)
      logInfo("Registered BarrierCoordinator endpoint")
    }
  }

  override def setDAGScheduler(dagScheduler: DAGScheduler): Unit = {
    this.dagScheduler = dagScheduler
  }

  def initialize(backend: SchedulerBackend): Unit = {
    this.backend = backend
    healthTrackerOpt = maybeCreateHealthTracker(sc, backend)
    pipelinedScheduling.initialize()
    schedulableBuilder = {
      schedulingMode match {
        case SchedulingMode.FIFO =>
          new FIFOSchedulableBuilder(rootPool)
        case SchedulingMode.FAIR =>
          new FairSchedulableBuilder(rootPool, sc)
        case _ =>
          throw new IllegalArgumentException(s"Unsupported $SCHEDULER_MODE_PROPERTY: " +
          s"$schedulingMode")
      }
    }
    schedulableBuilder.buildPools()
  }

  def newTaskId(): Long = nextTaskId.getAndIncrement()

  override def start(): Unit = {
    backend.start()

    if (!isLocal && conf.get(SPECULATION_ENABLED)) {
      logInfo("Starting speculative execution thread")
      speculationScheduler.scheduleWithFixedDelay(
        () => Utils.tryOrStopSparkContext(sc) { checkSpeculatableTasks() },
        SPECULATION_INTERVAL_MS, SPECULATION_INTERVAL_MS, TimeUnit.MILLISECONDS)
    }
  }

  override def postStartHook(): Unit = {
    waitBackendReady()
  }

  override def registerPipelinedGroups(
      groups: Seq[PipelinedGroupAdmission]): Unit = synchronized {
    pipelinedAdmission.register(groups)
    if (!pipelinedAdmissionTimerStarted) {
      pipelinedAdmissionTimerStarted = true
      abortTimer.scheduleAtFixedRate(new Runnable {
        override def run(): Unit = {
          TaskSchedulerImpl.this.synchronized {
            pipelinedAdmission.expire(clock.getTimeMillis())
          }
          backend.reviveOffers()
        }
      }, 1, 1, TimeUnit.SECONDS)
    }
  }

  override def releasePipelinedGroups(jobId: Int): Unit = {
    synchronized { pipelinedAdmission.releaseJob(jobId) }
    backend.reviveOffers()
  }

  override def submitTasks(taskSet: TaskSet): Unit = {
    val tasks = taskSet.tasks
    logInfo(log"Adding task set " + taskSet.logId +
      log" with ${MDC(LogKeys.NUM_TASKS, tasks.length)} tasks resource profile " +
      log"${MDC(LogKeys.RESOURCE_PROFILE_ID, taskSet.resourceProfileId)}")
    this.synchronized {
      val manager = createTaskSetManager(taskSet, maxTaskFailures)
      val stage = taskSet.stageId
      if (taskSet.isPipelined) {
        pipelinedStages(stage) = new PipelinedStageState
      }
      val stageTaskSets =
        taskSetsByStageIdAndAttempt.getOrElseUpdate(stage, new HashMap[Int, TaskSetManager])

      // Mark all the existing TaskSetManagers of this stage as zombie, as we are adding a new one.
      // This is necessary to handle a corner case. Let's say a stage has 10 partitions and has 2
      // TaskSetManagers: TSM1(zombie) and TSM2(active). TSM1 has a running task for partition 10
      // and it completes. TSM2 finishes tasks for partition 1-9, and thinks he is still active
      // because partition 10 is not completed yet. However, DAGScheduler gets task completion
      // events for all the 10 partitions and thinks the stage is finished. If it's a shuffle stage
      // and somehow it has missing map outputs, then DAGScheduler will resubmit it and create a
      // TSM3 for it. As a stage can't have more than one active task set managers, we must mark
      // TSM2 as zombie (it actually is).
      stageTaskSets.foreach { case (_, ts) =>
        ts.isZombie = true
      }
      stageTaskSets(taskSet.stageAttemptId) = manager
      schedulableBuilder.addTaskSetManager(manager, manager.taskSet.properties)
      pipelinedAdmission.submitted(manager)

      if (!isLocal && !hasReceivedTask) {
        starvationTimer.scheduleAtFixedRate(new TimerTask() {
          override def run(): Unit = {
            if (!hasLaunchedTask) {
              logWarning("Initial job has not accepted any resources; " +
                "check your cluster UI to ensure that workers are registered " +
                "and have sufficient resources")
            } else {
              this.cancel()
            }
          }
        }, STARVATION_TIMEOUT_MS, STARVATION_TIMEOUT_MS, TimeUnit.MILLISECONDS)
      }
      hasReceivedTask = true
    }
    backend.reviveOffers()
  }

  // Label as private[scheduler] to allow tests to swap in different task set managers if necessary
  private[scheduler] def createTaskSetManager(
      taskSet: TaskSet,
      maxTaskFailures: Int): TaskSetManager = {
    if (isStreamingTaskSet(taskSet)) {
      streamingTaskSetManager(taskSet, maxTaskFailures)
    } else {
      new TaskSetManager(this, taskSet, maxTaskFailures, healthTrackerOpt, clock)
    }
  }

  // Create task set manager for streaming tasks sets which
  // will include query and batch Id in the logs
  private def streamingTaskSetManager(taskSet: TaskSet, maxTaskFailures: Int): TaskSetManager = {
    new TaskSetManager(this, taskSet, maxTaskFailures, healthTrackerOpt, clock)
      with StructuredStreamingIdAwareSchedulerLogging {
        override protected def properties: Properties = this.taskSet.properties
        override protected val streamingIdAwareLoggingEnabled: Boolean =
          conf.get(STREAMING_ID_AWARE_SCHEDULER_LOGGING_ENABLED)
        override protected val streamingQueryIdLength: Int =
          conf.get(STREAMING_ID_AWARE_SCHEDULER_LOGGING_QUERY_ID_LENGTH)
        // ensure log name matches the non-streaming version
        override protected def logName: String = classOf[TaskSetManager].getName
      }
  }

  private def isStreamingTaskSet(taskSet: TaskSet): Boolean =
    taskSet.properties != null &&
      taskSet.properties.getProperty(
        StructuredStreamingIdAwareSchedulerLogging.QUERY_ID_KEY) != null

  // Kill all the tasks in all the stage attempts of the same stage Id. Note stage attempts won't
  // be aborted but will be marked as zombie. The stage attempt will be finished and cleaned up
  // once all the tasks has been finished. The stage attempt could be aborted after the call of
  // `killAllTaskAttempts` if required.
  override def killAllTaskAttempts(
      stageId: Int,
      interruptThread: Boolean,
      reason: String): Unit = synchronized {
    logInfo(log"Canceling stage ${MDC(LogKeys.STAGE_ID, stageId)}")
    pipelinedAdmission.cancelStage(stageId)
    // Kill all running tasks for the stage.
    logInfo(log"Killing all running tasks in stage ${MDC(LogKeys.STAGE_ID, stageId)}: " +
      log"${MDC(LogKeys.REASON, reason)}")
    taskSetsByStageIdAndAttempt.get(stageId).foreach { attempts =>
      attempts.foreach { case (_, tsm) =>
        // There are two possible cases here:
        // 1. The task set manager has been created and some tasks have been scheduled.
        //    In this case, send a kill signal to the executors to kill the task.
        // 2. The task set manager has been created but no tasks have been scheduled. In this case,
        //    simply continue.
        tsm.runningTasksSet.foreach { tid =>
          taskIdToExecutorId.get(tid).foreach { execId =>
            backend.killTask(tid, execId, interruptThread, s"Stage cancelled: $reason")
          }
        }
        pipelinedScheduling.releaseStage(stageId, tsm.taskSet.stageAttemptId)
        readerAllMappersDoneAtMs -= ((stageId, tsm.taskSet.stageAttemptId))
        tsm.suspend()
        logInfo(log"Stage ${MDC(LogKeys.STAGE_ID, stageId)}." +
          log"${MDC(LogKeys.STAGE_ATTEMPT_ID, tsm.taskSet.stageAttemptId)} was cancelled")
      }
    }
  }

  override def killTaskAttempt(
      taskId: Long,
      interruptThread: Boolean,
      reason: String): Boolean = synchronized {
    logInfo(log"Killing task ${MDC(LogKeys.TASK_ID, taskId)}: ${MDC(LogKeys.REASON, reason)}")
    val execId = taskIdToExecutorId.get(taskId)
    if (execId.isDefined) {
      backend.killTask(taskId, execId.get, interruptThread, reason)
      true
    } else {
      logWarning(log"Could not kill task ${MDC(TASK_ID, taskId)} " +
        log"because no task with that ID was found.")
      false
    }
  }

  override def notifyPartitionCompletion(stageId: Int, partitionId: Int): Unit = {
    taskResultGetter.enqueuePartitionCompletionNotification(stageId, partitionId)
  }

  /**
   * Called to indicate that all task attempts (including speculated tasks) associated with the
   * given TaskSetManager have completed, so state associated with the TaskSetManager should be
   * cleaned up.
   */
  def taskSetFinished(manager: TaskSetManager): Unit = synchronized {
    taskSetsByStageIdAndAttempt.get(manager.taskSet.stageId).foreach { taskSetsForStage =>
      taskSetsForStage -= manager.taskSet.stageAttemptId
      if (taskSetsForStage.isEmpty) {
        taskSetsByStageIdAndAttempt -= manager.taskSet.stageId
      }
    }
    pipelinedAdmission.finishStage(manager)
    pipelinedScheduling.releaseStage(manager.taskSet.stageId, manager.taskSet.stageAttemptId)
    readerAllMappersDoneAtMs -= ((manager.taskSet.stageId, manager.taskSet.stageAttemptId))
    noRejectsSinceLastReset -= manager.taskSet
    manager.parent.removeSchedulable(manager)
    logInfo(log"Removed TaskSet " + manager.taskSet.logId +
      log" whose tasks have all completed, from pool ${MDC(LogKeys.POOL_NAME, manager.parent.name)}"
    )
  }

  /**
   * Offers resources to a single [[TaskSetManager]] at a given max allowed [[TaskLocality]].
   *
   * @param taskSet task set manager to offer resources to
   * @param maxLocality max locality to allow when scheduling
   * @param shuffledOffers shuffled resource offers to use for scheduling,
   *                       remaining resources are tracked by below fields as tasks are scheduled
   * @param availableCpus  remaining cpus per offer,
   *                       value at index 'i' corresponds to shuffledOffers[i]
   * @param availableResources remaining resources per offer,
   *                           value at index 'i' corresponds to shuffledOffers[i]
   * @param tasks tasks scheduled per offer, value at index 'i' corresponds to shuffledOffers[i]
   * @return tuple of (no delay schedule rejects?, option of min locality of launched task)
   */
  // Elastic pipelined shuffle flow control: a pure producer may only use capacity beyond what its
  // not-yet-launched direct readers need. Readers launch when their prepared inbox receives data;
  // if producers took every slot first, full inboxes would block the producers while the readers
  // that drain them could never start. Charged at each reader's own task CPUs, so fractional
  // readers leave producers almost the whole cluster while still guaranteeing liveness.
  private val elasticReaderReserveEnabled =
    conf.get(config.STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED) &&
      conf.getBoolean("spark.shuffle.streaming.elasticProducers.readerReserve", false)

  private def elasticReaderReserveCpus(
      producer: TaskSetManager,
      taskSets: Iterable[TaskSetManager]): BigDecimal = {
    val ts = producer.taskSet
    if (!elasticReaderReserveEnabled || !ts.isPipelinedShuffleProducer ||
        ts.isPipelinedShuffleReader || pipelinedAdmission.contains(producer.stageId)) {
      return BigDecimal(0)
    }
    ts.shuffleId match {
      case Some(shuffleId) =>
        val allActive = taskSetsByStageIdAndAttempt.valuesIterator.flatMap(_.valuesIterator)
          .filter(r => r.isActiveForScheduling && r.numCompletedTasks < r.numTasks).toSeq
        val candidatePool = (taskSets.iterator ++ allActive.iterator).toSeq.distinct
        val directReaders = candidatePool.filter { r =>
          r.isActiveForScheduling && r.taskSet.isPipelinedShuffleReader &&
            r.taskSet.pipelinedReaderShuffleIds.contains(shuffleId)
        }
        // submitTasks(producer) can trigger an offer before DAGScheduler submits the co-scheduled
        // reader. Do not let producers take the cluster in that window: hold them until a reader
        // task set is visible (it follows within the same submission).
        if (directReaders.isEmpty) return BigDecimal(Int.MaxValue)
        val scheduledSet = taskSets.toSet
        val allAdmittedReaders = candidatePool.filter { r =>
          r.isActiveForScheduling && r.taskSet.isPipelinedShuffleReader &&
            !pipelinedAdmission.contains(r.stageId) &&
            (r.taskSet.pipelinedReaderShuffleIds.contains(shuffleId) ||
              r.runningTasks > 0 || scheduledSet.contains(r))
        }
        allAdmittedReaders.map { r =>
          val cpus = taskCpusForManager(r)
          val pending = math.max(0, r.numTasks - r.numCompletedTasks - r.runningTasks)
          cpus * pending
        }.sum
      case None => BigDecimal(0)
    }
  }

  private def streamingConsumerSlotAllowed(
      taskSet: TaskSetManager,
      execId: String,
      offerIdx: Int,
      taskCpus: BigDecimal,
      availableCpus: Array[BigDecimal],
      unreservedPlan: Option[UnreservedStreamingPlan]): Boolean = {
    if (pipelinedAdmission.admitted(taskSet.stageId) ||
        !isUnreservedBatchPipelined(taskSet) ||
        !taskSet.taskSet.isPipelinedShuffleReader) {
      return true
    }
    unreservedPlan match {
      case Some(plan) if plan.minProducerCpus > 0 =>
        val myComp = plan.componentByStage.get(taskSet.stageId)
        val execCap = executorTotalCpus.getOrElse(execId, availableCpus(offerIdx))
        val curReadersOnExec = executorStreamingConsumerCpusLocked(execId)
        val otherPoolHasReadersOnExec = executorIdToRunningTaskIds.get(execId).exists { tids =>
          tids.exists { tid =>
            val otherTsm = taskIdToTaskSetManager.get(tid)
            otherTsm != null && otherTsm.runningTasksSet.contains(tid) &&
              otherTsm.taskSet.isPipelinedShuffleReader &&
              (pipelinedAdmission.admitted(otherTsm.stageId) ||
                plan.componentByStage.get(otherTsm.stageId) != myComp)
          }
        }
        val saturatesSharedExecutor =
          (otherPoolHasReadersOnExec || plan.admittedComponentCount >= 2) &&
            execCap >= taskCpus + plan.minProducerCpus &&
            curReadersOnExec + taskCpus > execCap - plan.minProducerCpus
        !saturatesSharedExecutor
      case _ =>
        true
    }
  }

  private def eligibleReaderExecutors(
      taskSet: TaskSetManager,
      activeExecutorHosts: Map[String, String],
      shuffledOffers: Seq[WorkerOffer]): IndexedSeq[String] = {
    val rpId = taskSet.taskSet.resourceProfileId
    val offerRp = shuffledOffers.iterator.map(o => o.executorId -> o.resourceProfileId).toMap
    activeExecutorHosts.iterator.collect {
      case (eid, host)
          if !taskSet.taskSetExcludelistHelperOpt.exists { el =>
            el.isExecutorExcludedForTaskSet(eid) || el.isNodeExcludedForTaskSet(host)
          } && executorIdToRunningTaskIds.contains(eid) &&
            offerRp.get(eid).forall(erp => sc.resourceProfileManager.canBeScheduled(rpId, erp)) =>
        eid
    }.toIndexedSeq.sorted
  }

  private def hasUnlaunchedUpstreamProducers(
      reader: TaskSetManager,
      producersByShuffle: Map[Int, Seq[TaskSetManager]]): Boolean = {
    reader.taskSet.pipelinedReaderShuffleIds.exists { sid =>
      pendingResidentOutput(sid) && {
        val prods = producersByShuffle.getOrElse(sid, Nil)
        prods.isEmpty || prods.exists { p =>
          (p.numTasks - p.numCompletedTasks - p.runningTasks) > 0
        }
      }
    }
  }

  private def streamingConsumerStripeAllowed(
      taskSet: TaskSetManager,
      execId: String,
      taskCpus: BigDecimal,
      shuffledOffers: Seq[WorkerOffer],
      availableCpus: Array[BigDecimal],
      eligibleExecs: IndexedSeq[String],
      waitingReader: Boolean,
      unreservedPlan: Option[UnreservedStreamingPlan]): Boolean = {
    if (eligibleExecs.size < 2 || taskSet.numTasks < 2 || taskSet.isBarrier ||
        pipelinedAdmission.admitted(taskSet.stageId) ||
        !isUnreservedBatchPipelined(taskSet) ||
        !taskSet.taskSet.isPipelinedShuffleReader) {
      return true
    }
    if (!eligibleExecs.contains(execId)) {
      return true
    }
    def capOf(eid: String): BigDecimal =
      executorTotalCpus.getOrElse(eid, BigDecimal(1)).max(BigDecimal(1))
    val totalCap = eligibleExecs.map(capOf).sum
    if (totalCap <= 0) return true
    def shareOf(eid: String): Int = {
      (BigDecimal(taskSet.numTasks) * capOf(eid) / totalCap)
        .setScale(0, BigDecimal.RoundingMode.CEILING)
        .toInt
        .max(1)
    }
    val myShare = shareOf(execId)
    val myAssigned = assignedOnExecutor(taskSet, execId)
    if (myAssigned < myShare) {
      // Keep multi-wave launches balanced across executors within one executor wave width.
      val minAssigned = eligibleExecs.map(e => assignedOnExecutor(taskSet, e)).min
      val execWaveWidth = if (taskCpus > 0) {
        math.max(1, (capOf(execId) / taskCpus).toInt)
      } else {
        8
      }
      if (myAssigned < minAssigned + execWaveWidth) {
        return true
      }
      val underWaveHasFree = shuffledOffers.indices.exists { idx =>
        val other = shuffledOffers(idx).executorId
        other != execId && eligibleExecs.contains(other) &&
          assignedOnExecutor(taskSet, other) < myAssigned &&
          availableCpus(idx) >= taskCpus
      }
      if (!underWaveHasFree && !waitingReader) {
        val nowMs = clock.getTimeMillis()
        val doneAt = readerAllMappersDoneAtMs.getOrElseUpdate(
          (taskSet.stageId, taskSet.taskSet.stageAttemptId), nowMs)
        val myComp = unreservedPlan.flatMap(_.componentByStage.get(taskSet.stageId))
        val siblingRunningReaders = myComp.isDefined && eligibleExecs.exists { other =>
          other != execId && assignedOnExecutor(taskSet, other) < shareOf(other) &&
            executorIdToRunningTaskIds.get(other).exists { tids =>
              tids.exists { tid =>
                val tsm = taskIdToTaskSetManager.get(tid)
                tsm != null && tsm.runningTasksSet.contains(tid) &&
                  tsm.taskSet.isPipelinedShuffleReader &&
                  unreservedPlan.flatMap(_.componentByStage.get(tsm.stageId)) == myComp
              }
            }
        }
        return !siblingRunningReaders && (nowMs - doneAt >= consumerStripeEscapeMs)
      }
      return !underWaveHasFree && !waitingReader
    }
    if (waitingReader) {
      return false
    }
    val underQuotaExecs = eligibleExecs.filter { other =>
      other != execId && assignedOnExecutor(taskSet, other) < shareOf(other)
    }
    if (underQuotaExecs.isEmpty) {
      return true
    }
    val underQuotaSet = underQuotaExecs.toSet
    val underQuotaHasFree = shuffledOffers.indices.exists { idx =>
      underQuotaSet.contains(shuffledOffers(idx).executorId) && availableCpus(idx) >= taskCpus
    }
    if (underQuotaHasFree) {
      return false
    }
    val allUnderQuotaPinnedByLiveProducers = underQuotaExecs.forall { other =>
      (capOf(other) - executorRunningCpusLocked(other) < taskCpus) &&
        executorIdToRunningTaskIds.get(other).exists { tids =>
          tids.exists { tid =>
            val tsm = taskIdToTaskSetManager.get(tid)
            tsm != null && tsm.runningTasksSet.contains(tid) &&
              tsm.taskSet.isPipelinedShuffleProducer &&
              !tsm.taskSet.shuffleId.exists(pendingResidentOutput)
          }
        }
    }
    if (allUnderQuotaPinnedByLiveProducers) {
      return true
    }
    val nowMs = clock.getTimeMillis()
    val doneAt = readerAllMappersDoneAtMs.getOrElseUpdate(
      (taskSet.stageId, taskSet.taskSet.stageAttemptId), nowMs)
    val myComp = unreservedPlan.flatMap(_.componentByStage.get(taskSet.stageId))
    val underQuotaRunningSameComp = myComp.isDefined && underQuotaExecs.exists { other =>
      executorIdToRunningTaskIds.get(other).exists { tids =>
        tids.exists { tid =>
          val tsm = taskIdToTaskSetManager.get(tid)
          tsm != null && tsm.runningTasksSet.contains(tid) &&
            tsm.taskSet.isPipelinedShuffleReader &&
            unreservedPlan.flatMap(_.componentByStage.get(tsm.stageId)) == myComp
        }
      }
    }
    !underQuotaRunningSameComp && (nowMs - doneAt >= consumerStripeEscapeMs)
  }

  private def resourceOfferSingleTaskSet(
      taskSet: TaskSetManager,
      maxLocality: TaskLocality,
      shuffledOffers: Seq[WorkerOffer],
      availableCpus: Array[BigDecimal],
      availableResources: Array[ExecutorResourcesAmounts],
      tasks: IndexedSeq[ArrayBuffer[TaskDescription]],
      soleActivePureProducer: Boolean,
      readerReserveCpus: BigDecimal = BigDecimal(0),
      loanOffer: Boolean = false,
      streamingCtx: StreamingOfferContext = defaultStreamingOfferCtx)
    : (Boolean, Option[TaskLocality]) = {
    val unreservedPlan = streamingCtx.unreservedPlan
    val multiWaveResident = streamingCtx.multiWaveResident
    val activePureProdCount = streamingCtx.activePureProdCount
    if (!pipelinedScheduling.preTaskReaderTaskSetReady(taskSet)) return (true, None)
    val waitingReader = !taskSet.taskSet.pipelinedGroupAdmissionRequired &&
      taskSet.taskSet.pipelinedReaderShuffleIds.exists(pendingResidentOutput)
    val isWaveReader = waitingReader &&
      (multiWaveResident || taskSet.taskSet.pipelinedReaderShuffleIds.exists(residentWaveShuffle))
    val hasUnlaunchedProds = !loanOffer && isWaveReader &&
      hasUnlaunchedUpstreamProducers(taskSet, streamingCtx.producersByShuffle)
    val drainModeActive = hasUnlaunchedProds &&
      taskSet.taskSet.pipelinedReaderShuffleIds.exists(residentDrainNeeded)
    if (hasUnlaunchedProds && !drainModeActive) {
      return (true, None)
    }
    var noDelayScheduleRejects = true
    var minLaunchedLocality: Option[TaskLocality] = None
    // Resolve the task cpus once per (task set, locality) round; the per-offer probes below
    // would otherwise re-derive it for every slot.
    val taskSetProf = sc.resourceProfileManager
      .resourceProfileFromId(taskSet.taskSet.resourceProfileId)
    val profileTaskCpus = ResourceProfile.getTaskCpusOrDefaultForProfile(taskSetProf, conf)
    val taskCpus = StreamingShuffleTaskResources.taskCpus(
      conf, taskSet.taskSet, profileTaskCpus)
    val limitProducer = !explicitResidentProducerLimit.contains(Int.MaxValue) &&
      !taskSet.taskSet.pipelinedGroupAdmissionRequired &&
      taskSet.taskSet.isPipelinedShuffleProducer && !taskSet.taskSet.isPipelinedShuffleReader &&
      taskSet.taskSet.shuffleId.exists(pendingResidentOutput)
    val isWaveProducer = limitProducer &&
      (multiWaveResident || taskSet.taskSet.shuffleId.exists(residentWaveShuffle))
    val stripeEligibleExecs =
      if (!loanOffer && !taskSet.isBarrier && isUnreservedBatchPipelined(taskSet) &&
          taskSet.taskSet.isPipelinedShuffleReader &&
          streamingCtx.activeExecutorHosts.size >= 2) {
        eligibleReaderExecutors(taskSet, streamingCtx.activeExecutorHosts, shuffledOffers)
      } else {
        IndexedSeq.empty[String]
      }
    // nodes and executors that are excluded for the entire application have already been
    // filtered out by this point
    for (i <- shuffledOffers.indices) {
      val execId = shuffledOffers(i).executorId
      val host = shuffledOffers(i).host
      val taskSetRpID = taskSet.taskSet.resourceProfileId
      val execTotalCpus = executorTotalCpus.getOrElse(execId, availableCpus(i))

      // check whether the task can be scheduled to the executor base on resource profile.
      val admissionAllowed = if (loanOffer) {
        pipelinedAdmission.loanLaunchAllowed(taskSet, execId, availableCpus(i))
      } else {
        pipelinedAdmission.launchAllowed(taskSet, execId, availableCpus(i)) &&
          streamingConsumerSlotAllowed(
            taskSet, execId, i, taskCpus, availableCpus, unreservedPlan) &&
          streamingConsumerStripeAllowed(
            taskSet, execId, taskCpus, shuffledOffers, availableCpus,
            stripeEligibleExecs, waitingReader, unreservedPlan)
      }
      // Leave at least one slot per executor while upstream mappers are still completing so any
      // final-wave map retry can always acquire a slot; non-wave readers preserve 25% for maps.
      val roomForProducer = if (!waitingReader) {
        true
      } else if (drainModeActive) {
        val execSlots = if (profileTaskCpus > 0) (execTotalCpus / profileTaskCpus).toInt else 0
        val drainCap = if (execSlots >= 8 && taskSet.numTasks <= math.max(8, execSlots / 2)) {
          math.max(1, math.min(4, execSlots / 8))
        } else {
          0
        }
        drainCap > 0 && runningOnExecutor(taskSet, execId) < drainCap &&
          availableCpus(i) >= taskCpus + profileTaskCpus
      } else if (isWaveReader) {
        availableCpus(i) >= taskCpus + profileTaskCpus
      } else {
        val targetProdSlots = math.max(1, (execTotalCpus / (profileTaskCpus * 4)).toInt)
        val runningProds = streamingCtx.producersByShuffle.valuesIterator.flatten
          .foldLeft(0)((acc, pm) => acc + runningOnExecutor(pm, execId))
        val remainingReserveSlots = math.max(1, targetProdSlots - runningProds)
        val minProdReserve = profileTaskCpus * BigDecimal(remainingReserveSlots)
        availableCpus(i) >= taskCpus + minProdReserve
      }
      val maxPureProdPerExec = if (limitProducer) {
        residentProducerLimitForExecutor(
          execTotalCpus, taskCpus, activePureProdCount, isWaveProducer)
      } else {
        Int.MaxValue
      }
      if (admissionAllowed && roomForProducer &&
          (!limitProducer || runningOnExecutor(taskSet, execId) < maxPureProdPerExec) &&
          pipelinedScheduling.elasticProducerLaunchAllowed(taskSet, soleActivePureProducer) &&
          (loanOffer || readerReserveCpus <= 0 ||
            availableCpus.sum - taskCpus >= readerReserveCpus) &&
          sc.resourceProfileManager
        .canBeScheduled(taskSetRpID, shuffledOffers(i).resourceProfileId)) {
        val taskResAssignmentsOpt = resourcesMeetTaskRequirements(taskSet, taskCpus,
          availableCpus(i), availableResources(i))
        // A fractional GPU resource can be scarcer than CPU. Leave one compatible
        // allocation for any final-wave upstream writer retry while output is pending.
        taskResAssignmentsOpt.filter { assigned =>
          if (!waitingReader || assigned.isEmpty) {
            true
          } else {
            val resources = availableResources(i)
            resources.acquire(assigned)
            try {
              resources.assignAddressesCustomResources(taskSetProf).isDefined
            } finally {
              resources.release(assigned)
            }
          }
        }.foreach { taskResAssignments =>
          try {
            val execRank = if (stripeEligibleExecs.size >= 2) {
              stripeEligibleExecs.indexOf(execId)
            } else {
              -1
            }
            val useModuloFilter = execRank >= 0 && {
              val nExec = stripeEligibleExecs.size
              var k = execRank
              var found = false
              while (k < taskSet.numTasks && !found) {
                if (taskSet.isTaskPendingForOffer(k) &&
                    pipelinedScheduling.preTaskReaderIndexAllowed(taskSet, execId, k) &&
                    taskSet.canPrepareReaderOnExecutor(k, execId, host)) {
                  found = true
                }
                k += nExec
              }
              found
            }
            val (taskDescOption, didReject, index) =
              taskSet.resourceOffer(
                execId,
                host,
                maxLocality,
                taskCpus,
                taskResAssignments,
                taskIndex =>
                  (!useModuloFilter || (taskIndex % stripeEligibleExecs.size == execRank)) &&
                    pipelinedScheduling.preTaskReaderIndexAllowed(taskSet, execId, taskIndex))
            if (taskDescOption.isDefined && index >= 0) {
              pipelinedScheduling.readerTaskLaunched(taskSet, execId, index)
            }
            noDelayScheduleRejects &= !didReject
            for (task <- taskDescOption) {
              val (locality, resources) = if (task != null) {
                tasks(i) += task
                addRunningTask(task.taskId, execId, taskSet)
                (taskSet.taskInfos(task.taskId).taskLocality, task.resources)
              } else {
                assert(taskSet.isBarrier, "TaskDescription can only be null for barrier task")
                val barrierTask = taskSet.barrierPendingLaunchTasks(index)
                barrierTask.assignedOfferIndex = i
                barrierTask.assignedCores = taskCpus
                (barrierTask.taskLocality, barrierTask.assignedResources)
              }

              minLaunchedLocality = minTaskLocality(minLaunchedLocality, Some(locality))
              availableCpus(i) = availableCpus(i) - taskCpus
              assert(availableCpus(i).signum >= 0)
              availableResources(i).acquire(resources)
            }
          } catch {
            case e: TaskNotSerializableException =>
              // scalastyle:off line.size.limit
              logError(log"Resource offer failed, task set " +
                log"${MDC(LogKeys.TASK_SET_NAME, taskSet.name)} was not serializable")
              // scalastyle:on
              // Do not offer resources for this task, but don't throw an error to allow other
              // task sets to be submitted.
              return (noDelayScheduleRejects, minLaunchedLocality)
          }
        }
      }
    }
    (noDelayScheduleRejects, minLaunchedLocality)
  }

  /**
   * Add the running task to TaskScheduler's related structures
   */
  private def addRunningTask(tid: Long, execId: String, taskSet: TaskSetManager): Unit = {
    taskIdToTaskSetManager.put(tid, taskSet)
    taskIdToExecutorId(tid) = execId
    executorIdToRunningTaskIds(execId).add(tid)
  }

  /**
   * Check whether the resources from the WorkerOffer are enough to run at least one task.
   * Returns None if the resources don't meet the task requirements, otherwise returns
   * the task resource assignments to give to the next task. Note that the assignments maybe
   * be empty if no custom resources are used.
   */
  private def resourcesMeetTaskRequirements(
      taskSet: TaskSetManager,
      taskCpus: BigDecimal,
      availCpus: BigDecimal,
      availWorkerResources: ExecutorResourcesAmounts): Option[Map[String, Map[String, Long]]] = {
    val rpId = taskSet.taskSet.resourceProfileId
    val taskSetProf = sc.resourceProfileManager.resourceProfileFromId(rpId)
    // check if the ResourceProfile has cpus first since that is the common case. Both values are in
    // the internal exact BigDecimal representation, so this comparison is exact regardless of
    // whether spark.task.cpus is fractional (e.g. 0.2).
    if (availCpus < taskCpus) return None
    // only look at the resource other than cpus
    availWorkerResources.assignAddressesCustomResources(taskSetProf)
  }

  private def minTaskLocality(
      l1: Option[TaskLocality],
      l2: Option[TaskLocality]) : Option[TaskLocality] = {
    if (l1.isEmpty) {
      l2
    } else if (l2.isEmpty) {
      l1
    } else if (l1.get < l2.get) {
      l1
    } else {
      l2
    }
  }

  /**
   * Validate parked donor tasks reported by `executorId` and return how many valid parked donors
   * belong to admitted pipelined groups plus the union of stage IDs eligible to borrow their slots.
   */
  private[spark] def parkedLoanAllowance(
      executorId: String,
      taskIds: Seq[Long]): (Int, Set[Int]) = synchronized {
    if (!pipelinedAdmission.enabled || executorsPendingDecommission.contains(executorId)) {
      return (0, Set.empty)
    }
    var count = 0
    val stages = scala.collection.mutable.HashSet.empty[Int]
    taskIds.distinct.foreach { taskId =>
      if (taskIdToExecutorId.get(taskId).contains(executorId)) {
        val manager = taskIdToTaskSetManager.get(taskId)
        if (manager != null && manager.isActiveForScheduling &&
            pipelinedAdmission.admitted(manager.stageId)) {
          val groupStages = pipelinedAdmission.loanStages(manager.stageId)
          if (groupStages.nonEmpty) {
            count += 1
            stages ++= groupStages
          }
        }
      }
    }
    (count, stages.toSet)
  }

  /** Return unlaunched ready-start reader slots on `executorId` eligible for producer loans. */
  private[spark] def readyStartLoanAllowance(executorId: String): (Int, Set[Int]) = synchronized {
    if (!pipelinedAdmission.enabled || executorsPendingDecommission.contains(executorId)) {
      (0, Set.empty)
    } else {
      pipelinedAdmission.unlaunchedReadyStartLoans(executorId)
    }
  }

  /**
   * Offer slots temporarily vacated by parked or unlaunched ready-start readers:
   * Tier 0: producers in the lending group(s) (`allowedStageIds`),
   * Tier 1: producers in other admitted pipelined groups,
   * Tier 2: regular non-pipelined stages (all bounded by executor StreamingTaskPermitPool).
   */
  private[spark] def resourceOffersForLoan(
      offers: IndexedSeq[WorkerOffer],
      allowedStageIds: Set[Int]): Seq[Seq[TaskDescription]] = synchronized {
    if (offers.isEmpty || allowedStageIds.isEmpty || !pipelinedAdmission.enabled) {
      return Seq.empty
    }
    val tasks = offers.map(o => new ArrayBuffer[TaskDescription](o.cores.toInt.max(1)))
    val availableResources = offers.map(_.resources).toArray
    val availableCpus = offers.map(_.cores).toArray
    val eligible = rootPool.getSortedTaskSetQueue.toSeq.filter { ts =>
      ts.isActiveForScheduling && !ts.taskSet.isPipelinedShuffleReader && !ts.isBarrier &&
        (allowedStageIds.contains(ts.stageId) ||
          pipelinedAdmission.admitted(ts.stageId) ||
          (!pipelinedAdmission.contains(ts.stageId) &&
            !ts.taskSet.pipelinedGroupAdmissionRequired))
    }
    val ordered = pipelinedAdmission.orderWithinGroups(eligible)
    val sortedTaskSets =
      ordered.filter(ts => allowedStageIds.contains(ts.stageId)) ++
        ordered.filter(ts => !allowedStageIds.contains(ts.stageId) &&
          pipelinedAdmission.admitted(ts.stageId)) ++
        ordered.filter(ts => !allowedStageIds.contains(ts.stageId) &&
          !pipelinedAdmission.admitted(ts.stageId))
    for (taskSet <- sortedTaskSets) {
      for (currentMaxLocality <- taskSet.myLocalityLevels) {
        var launched = false
        do {
          val (_, minLocality) = resourceOfferSingleTaskSet(
            taskSet, currentMaxLocality, offers, availableCpus,
            availableResources, tasks, soleActivePureProducer = false,
            readerReserveCpus = BigDecimal(0), loanOffer = true)
          launched = minLocality.isDefined
        } while (launched)
      }
    }
    if (tasks.nonEmpty && tasks.exists(_.nonEmpty)) {
      hasLaunchedTask = true
    }
    tasks.map(_.toSeq)
  }

  /**
   * Called by cluster manager to offer resources on workers. We respond by asking our active task
   * sets for tasks in order of priority. We fill each node with tasks in a round-robin manner so
   * that tasks are balanced across the cluster.
   */
  def resourceOffers(
      offers: IndexedSeq[WorkerOffer],
      isAllFreeResources: Boolean = true): Seq[Seq[TaskDescription]] = synchronized {
    // Mark each worker as alive and remember its hostname
    // Also track if new executor is added
    var newExecAvail = false
    for (o <- offers) {
      if (!hostToExecutors.contains(o.host)) {
        hostToExecutors(o.host) = new HashSet[String]()
      }
      if (!executorIdToRunningTaskIds.contains(o.executorId)) {
        hostToExecutors(o.host) += o.executorId
        executorAdded(o.executorId, o.host)
        executorIdToHost(o.executorId) = o.host
        executorIdToRunningTaskIds(o.executorId) = HashSet[Long]()
        newExecAvail = true
      }
      if (executorIdToRunningTaskIds(o.executorId).isEmpty ||
          !executorTotalCpus.contains(o.executorId)) {
        val observed = o.cores + executorRunningCpusLocked(o.executorId)
        if (observed > executorTotalCpus.getOrElse(o.executorId, BigDecimal(0))) {
          executorTotalCpus(o.executorId) = observed
        }
      }
    }
    val hosts = offers.map(_.host).distinct
    for ((host, Some(rack)) <- hosts.zip(getRacksForHosts(hosts))) {
      hostsByRack.getOrElseUpdate(rack, new HashSet[String]()) += host
    }

    // Before making any offers, include any nodes whose expireOnFailure timeout has expired. Do
    // this here to avoid a separate thread and added synchronization overhead, and also because
    // updating the excluded executors and nodes is only relevant when task offers are being made.
    healthTrackerOpt.foreach(_.applyExcludeOnFailureTimeout())

    val filteredOffers = if (healthTrackerOpt.isDefined) {
      offers.filterNot(offer => isExecutorExcludedForApplication(offer.executorId, offer.host))
    } else {
      offers
    }

    val shuffledOffers = shuffleOffers(filteredOffers)
    // Build a list of tasks to assign to each worker.
    // Note the size estimate here might be off with different ResourceProfiles but should be
    // a close estimate. It is only a capacity hint, so cap it: with a tiny fractional
    // spark.task.cpus the exact slot count can be huge and would preallocate a giant buffer.
    val tasks = shuffledOffers.map { o =>
      val sizeHint =
        math.min(ResourceProfile.numTasksBasedOnCores(o.cores, CPUS_PER_TASK), 1024)
      new ArrayBuffer[TaskDescription](sizeHint)
    }
    val availableResources = shuffledOffers.map(_.resources).toArray
    val availableCpus = shuffledOffers.map(o => o.cores).toArray
    val resourceProfileIds = shuffledOffers.map(o => o.resourceProfileId).toArray
    for (i <- shuffledOffers.indices) {
      val execId = shuffledOffers(i).executorId
      if (executorIdToRunningTaskIds.get(execId).forall(_.isEmpty) ||
          !executorTotalCpus.contains(execId)) {
        val observed = availableCpus(i) + executorRunningCpusLocked(execId)
        val prev = executorTotalCpus.getOrElse(execId, BigDecimal(0))
        if (observed > prev) executorTotalCpus(execId) = observed
      }
    }
    pipelinedAdmission.syncPoolAccounting()
    val sortedTaskSets = rootPool.getSortedTaskSetQueue
    val activeExecutorHostsMap = executorIdToRunningTaskIds.keysIterator.filter { executorId =>
      !executorsPendingDecommission.contains(executorId) &&
        !healthTrackerOpt.exists { tracker =>
          tracker.isExecutorExcluded(executorId) ||
            tracker.isNodeExcluded(executorIdToHost(executorId))
        }
    }.map(executorId => executorId -> executorIdToHost(executorId)).toMap
    if (pipelinedAdmission.enabled) {
      val receiveExecutors = SparkEnv.get.streamingShuffleOutputTracker.collect {
        case tracker: org.apache.spark.StreamingShuffleOutputTrackerMaster =>
          tracker.receiveCoordinator.executorIds.toSet
      }.getOrElse(Set.empty[String]) -- executorsPendingDecommission.keySet
      pipelinedAdmission.prepare(sortedTaskSets.toSeq, shuffledOffers, availableCpus,
        receiveExecutors, clock.getTimeMillis())
    }
    val unreservedPlan = buildUnreservedStreamingPlan(
      sortedTaskSets.toSeq, activeExecutorHostsMap.keys)
    val offerPlan = pipelinedScheduling.prepareOffers(
      unreservedPlan.eligibleTaskSets, activeExecutorHostsMap)
    for (taskSet <- sortedTaskSets) {
      logDebug("parentName: %s, name: %s, runningTasks: %s".format(
        taskSet.parent.name, taskSet.name, taskSet.runningTasks))
      if (newExecAvail) {
        taskSet.executorAdded()
      }
    }

    val activeWaitingReaders = offerPlan.taskSets.filter { m =>
      m.isActiveForScheduling && !m.taskSet.pipelinedGroupAdmissionRequired &&
        m.taskSet.pipelinedReaderShuffleIds.exists(pendingResidentOutput)
    }
    val totalClusterCpus = executorTotalCpus.iterator.collect {
      case (execId, cores) if !executorsPendingDecommission.contains(execId) => cores
    }.sum.max(shuffledOffers.map(_.cores).sum)
    val waitingReaderDemand = activeWaitingReaders.map { m =>
      BigDecimal(math.max(0, m.numTasks - m.numCompletedTasks)) * taskCpusForManager(m)
    }.sum
    val multiWaveResident = activeWaitingReaders.nonEmpty &&
      (waitingReaderDemand * 4 > totalClusterCpus * 3 ||
        activeWaitingReaders.exists(_.taskSet.pipelinedReaderShuffleIds.exists(
          residentWaveShuffle)))
    // Collect active producer TaskSetManagers by shuffleId (including fully-running stages
    // omitted from rootPool.getSortedTaskSetQueue once hasPendingTasks is false).
    val producersByShuffle = new HashMap[Int, ArrayBuffer[TaskSetManager]]
    taskSetsByStageIdAndAttempt.valuesIterator.flatMap(_.valuesIterator).foreach { tsm =>
      if (tsm.isActiveForScheduling && tsm.numCompletedTasks < tsm.numTasks &&
          tsm.taskSet.isPipelinedShuffleProducer) {
        tsm.taskSet.shuffleId.foreach { sid =>
          producersByShuffle.getOrElseUpdate(sid, new ArrayBuffer[TaskSetManager]) += tsm
        }
      }
    }
    val intermediateResidentShuffles: Set[Int] = if (multiWaveResident) {
      activeWaitingReaders.iterator
        .filter(_.taskSet.isPipelinedShuffleProducer)
        .flatMap(_.taskSet.shuffleId)
        .filter { sid =>
          pendingResidentOutput(sid) && {
            val prods = producersByShuffle.getOrElse(sid, ArrayBuffer.empty)
            prods.isEmpty || prods.exists { p =>
              (p.numTasks - p.numCompletedTasks - p.runningTasks) > 0 ||
                p.taskSet.pipelinedReaderShuffleIds.exists(pendingResidentOutput)
            }
          }
        }
        .toSet
    } else {
      Set.empty
    }
    val deferredReaderStageIds: Set[Int] = if (intermediateResidentShuffles.isEmpty) {
      Set.empty
    } else {
      activeWaitingReaders.iterator.filter { m =>
        m.taskSet.pipelinedReaderShuffleIds.exists(intermediateResidentShuffles.contains)
      }.map(_.stageId).toSet
    }
    val deferredProducerShuffleIds: Set[Int] = if (deferredReaderStageIds.isEmpty) {
      Set.empty
    } else {
      val liveShuffles = activeWaitingReaders.iterator
        .filterNot(m => deferredReaderStageIds.contains(m.stageId))
        .flatMap(_.taskSet.pipelinedReaderShuffleIds)
        .toSet
      activeWaitingReaders.iterator
        .filter(m => deferredReaderStageIds.contains(m.stageId))
        .flatMap(_.taskSet.pipelinedReaderShuffleIds)
        .filterNot(liveShuffles.contains)
        .toSet
    }
    val pureProducerByShuffleId: Map[Int, TaskSetManager] =
      taskSetsByStageIdAndAttempt.valuesIterator.flatMap(_.valuesIterator).collect {
        case m if m.isActiveForScheduling &&
            !m.taskSet.pipelinedGroupAdmissionRequired &&
            m.taskSet.isPipelinedShuffleProducer &&
            !m.taskSet.isPipelinedShuffleReader &&
            m.taskSet.shuffleId.isDefined =>
          m.taskSet.shuffleId.get -> m
      }.toMap
    def isBuildBlockedProducer(m: TaskSetManager): Boolean =
      !m.taskSet.pipelinedGroupAdmissionRequired &&
        m.taskSet.isPipelinedShuffleProducer &&
        !m.taskSet.isPipelinedShuffleReader &&
        m.taskSet.shuffleId.exists { sid =>
          residentBuildBlockerIds(sid).exists { bId =>
            bId != sid && !deferredProducerShuffleIds.contains(bId) &&
              pendingResidentOutput(bId) && {
                if (totalClusterCpus <= BigDecimal(32)) {
                  true
                } else {
                  pureProducerByShuffleId.get(bId) match {
                    case None => true
                    case Some(bm) => bm.runningTasks + bm.numCompletedTasks == 0
                  }
                }
              }
          }
        }
    val blockerShuffleSet: Set[Int] = offerPlan.taskSets.iterator
      .flatMap(_.taskSet.shuffleId)
      .flatMap(sid => residentBuildBlockerIds(sid).iterator)
      .filter(pendingResidentOutput)
      .toSet
    val producersByShuffleMap: Map[Int, Seq[TaskSetManager]] =
      producersByShuffle.iterator.map { case (k, v) => k -> v.toSeq }.toMap
    // Wave-capable waiting readers whose upstream producers still have unlaunched tasks are
    // ordered behind active producers so producers fill 100% of executor slots first; if the
    // final partial producer wave consumes fewer slots than offered, the reader immediately
    // launches in the same offer pass once `hasUnlaunchedUpstreamProducers` reaches false.
    val waveReadersBehindProducers: Set[Int] = activeWaitingReaders.iterator.filter { r =>
      val waveCapable = multiWaveResident ||
        r.taskSet.pipelinedReaderShuffleIds.exists(residentWaveShuffle)
      val drainPrioritized =
        r.taskSet.pipelinedReaderShuffleIds.exists(residentDrainNeeded) && {
          val prof = sc.resourceProfileManager.resourceProfileFromId(r.taskSet.resourceProfileId)
          val pCpus = ResourceProfile.getTaskCpusOrDefaultForProfile(prof, conf)
          val clusterSlots = if (pCpus > 0) (totalClusterCpus / pCpus).toInt else 0
          clusterSlots >= 8 && r.numTasks <= math.max(8, clusterSlots / 2) &&
            r.runningTasks < math.max(1, math.min(4, clusterSlots / 8))
        }
      waveCapable && hasUnlaunchedUpstreamProducers(r, producersByShuffleMap) && !drainPrioritized
    }.map(_.stageId).toSet
    val hasResidentProducers = offerPlan.taskSets.exists { m =>
      !m.taskSet.pipelinedGroupAdmissionRequired &&
        m.taskSet.shuffleId.exists(pendingResidentOutput)
    }
    val useStreamingOrderTiers = activeWaitingReaders.nonEmpty ||
      blockerShuffleSet.nonEmpty ||
      hasResidentProducers ||
      (schedulingMode == SchedulingMode.FAIR && unreservedPlan.componentByStage.nonEmpty)
    val scheduledTaskSets = if (!useStreamingOrderTiers) {
      offerPlan.taskSets
    } else {
      offerPlan.taskSets.filterNot { m =>
        deferredReaderStageIds.contains(m.stageId) || isBuildBlockedProducer(m)
      }.zipWithIndex.sortBy { case (m, idx) =>
        val orderTier = if (m.taskSet.isPipelinedShuffleReader) {
          if (waveReadersBehindProducers.contains(m.stageId)) 4 else 0
        } else if (m.taskSet.shuffleId.exists(deferredProducerShuffleIds.contains)) {
          6
        } else if (m.taskSet.shuffleId.exists(blockerShuffleSet.contains)) {
          1
        } else if (m.runningTasks == 0 &&
            m.taskSet.shuffleId.exists(pendingResidentOutput)) {
          2
        } else if (!m.taskSet.pipelinedGroupAdmissionRequired &&
            m.taskSet.shuffleId.exists(pendingResidentOutput)) {
          3
        } else {
          5
        }
        (orderTier, idx)
      }.map(_._1)
    }
    val activePureProdCount = scheduledTaskSets.count { m =>
      !m.taskSet.pipelinedGroupAdmissionRequired &&
        m.taskSet.isPipelinedShuffleProducer &&
        !m.taskSet.isPipelinedShuffleReader &&
        m.taskSet.shuffleId.exists(pendingResidentOutput) &&
        m.numTasks - m.numCompletedTasks - m.runningTasks > 0
    }
    val offerStreamingCtx = StreamingOfferContext(
      unreservedPlan = Some(unreservedPlan),
      multiWaveResident = multiWaveResident,
      activePureProdCount = activePureProdCount,
      activeExecutorHosts = activeExecutorHostsMap,
      producersByShuffle = producersByShuffleMap)

    // Take each TaskSet in our scheduling order, and then offer it to each node in increasing order
    // of locality levels so that it gets a chance to launch local tasks on all of them.
    // NOTE: the preferredLocality order: PROCESS_LOCAL, NODE_LOCAL, NO_PREF, RACK_LOCAL, ANY
    for (taskSet <- scheduledTaskSets) {
      // we only need to calculate available slots if using barrier scheduling, otherwise the
      // value is -1
      val numBarrierSlotsAvailable = if (taskSet.isBarrier) {
        val rpId = taskSet.taskSet.resourceProfileId
        val resAmounts = availableResources.map(_.resourceAddressAmount)
        calculateAvailableSlots(this, conf, rpId, resourceProfileIds, availableCpus, resAmounts)
      } else {
        -1
      }
      // Skip the barrier taskSet if the available slots are less than the number of pending tasks.
      if (taskSet.isBarrier && numBarrierSlotsAvailable < taskSet.numTasks) {
        // Skip the launch process.
        // TODO SPARK-24819 If the job requires more slots than available (both busy and free
        // slots), fail the job on submit.
        logInfo(log"Skip current round of resource offers for barrier stage " +
          log"${MDC(LogKeys.STAGE_ID, taskSet.stageId)} because the barrier taskSet requires " +
          log"${MDC(LogKeys.TASK_SET_NAME, taskSet.numTasks)} slots, while the total " +
          log"number of available slots is ${MDC(LogKeys.NUM_SLOTS, numBarrierSlotsAvailable)}.")
      } else {
        var launchedAnyTask = false
        var noDelaySchedulingRejects = true
        var globalMinLocality: Option[TaskLocality] = None
        // Compute this once per task set and offer pass. Ready readers were moved ahead of their
        // producers above, so their freshly-launched runningTasks are already visible here.
        val useSoleProducerWindow = offerPlan.useSoleProducerWindow(taskSet)
        val readerReserve = elasticReaderReserveCpus(taskSet, offerPlan.taskSets)
        for (currentMaxLocality <- taskSet.myLocalityLevels) {
          var launchedTaskAtCurrentMaxLocality = false
          do {
            val (noDelayScheduleReject, minLocality) = resourceOfferSingleTaskSet(
              taskSet, currentMaxLocality, shuffledOffers, availableCpus,
              availableResources, tasks, useSoleProducerWindow, readerReserve,
              loanOffer = false, streamingCtx = offerStreamingCtx)
            launchedTaskAtCurrentMaxLocality = minLocality.isDefined
            launchedAnyTask |= launchedTaskAtCurrentMaxLocality
            noDelaySchedulingRejects &= noDelayScheduleReject
            globalMinLocality = minTaskLocality(globalMinLocality, minLocality)
          } while (launchedTaskAtCurrentMaxLocality)
        }

        if (!legacyLocalityWaitReset) {
          if (noDelaySchedulingRejects) {
            if (launchedAnyTask &&
              (isAllFreeResources || noRejectsSinceLastReset.getOrElse(taskSet.taskSet, true))) {
              taskSet.resetDelayScheduleTimer(globalMinLocality)
              noRejectsSinceLastReset.update(taskSet.taskSet, true)
            }
          } else {
            noRejectsSinceLastReset.update(taskSet.taskSet, false)
          }
        }

        if (!launchedAnyTask) {
          taskSet.getCompletelyExcludedTaskIfAny(hostToExecutors).foreach { taskIndex =>
              // If the taskSet is unschedulable we try to find an existing idle excluded
              // executor and kill the idle executor and kick off an abortTimer which if it doesn't
              // schedule a task within the timeout will abort the taskSet if we were unable to
              // schedule any task from the taskSet.
              // Note 1: We keep track of schedulability on a per taskSet basis rather than on a per
              // task basis.
              // Note 2: The taskSet can still be aborted when there are more than one idle
              // excluded executors and dynamic allocation is on. This can happen when a killed
              // idle executor isn't replaced in time by ExecutorAllocationManager as it relies on
              // pending tasks and doesn't kill executors on idle timeouts, resulting in the abort
              // timer to expire and abort the taskSet.
              //
              // If there are no idle executors and dynamic allocation is enabled, then we would
              // notify ExecutorAllocationManager to allocate more executors to schedule the
              // unschedulable tasks else we will abort immediately.
              executorIdToRunningTaskIds.find(x => !isExecutorBusy(x._1)) match {
                case Some ((executorId, _)) =>
                  if (!unschedulableTaskSetToExpiryTime.contains(taskSet)) {
                    healthTrackerOpt.foreach(blt => blt.killExcludedIdleExecutor(executorId))
                    updateUnschedulableTaskSetTimeoutAndStartAbortTimer(taskSet, taskIndex)
                  }
                case None =>
                  //  Notify ExecutorAllocationManager about the unschedulable task set,
                  // in order to provision more executors to make them schedulable
                  if (Utils.isDynamicAllocationEnabled(conf)) {
                    if (!unschedulableTaskSetToExpiryTime.contains(taskSet)) {
                      logInfo(log"Notifying ExecutorAllocationManager to allocate more executors to" +
                        log" schedule the unschedulable task before aborting" +
                        log" stage ${MDC(LogKeys.STAGE_ID, taskSet.stageId)}.")
                      dagScheduler.unschedulableTaskSetAdded(taskSet.taskSet.stageId,
                        taskSet.taskSet.stageAttemptId)
                      updateUnschedulableTaskSetTimeoutAndStartAbortTimer(taskSet, taskIndex)
                    }
                  } else {
                    // Abort Immediately
                    logInfo(log"Cannot schedule any task because all executors excluded from " +
                      log"failures. No idle executors can be found to kill. Aborting stage " +
                      log"${MDC(LogKeys.STAGE_ID, taskSet.stageId)}.")
                    taskSet.abortSinceCompletelyExcludedOnFailure(taskIndex)
                  }
              }
          }
        } else {
          // We want to defer killing any taskSets as long as we have a non excluded executor
          // which can be used to schedule a task from any active taskSets. This ensures that the
          // job can make progress.
          // Note: It is theoretically possible that a taskSet never gets scheduled on a
          // non-excluded executor and the abort timer doesn't kick in because of a constant
          // submission of new TaskSets. See the PR for more details.
          if (unschedulableTaskSetToExpiryTime.nonEmpty) {
            logInfo(log"Clearing the expiry times for all unschedulable taskSets as a task " +
              log"was recently scheduled.")
            // Notify ExecutorAllocationManager as well as other subscribers that a task now
            // recently becomes schedulable
            dagScheduler.unschedulableTaskSetRemoved(taskSet.taskSet.stageId,
              taskSet.taskSet.stageAttemptId)
            unschedulableTaskSetToExpiryTime.clear()
          }
        }

        if (launchedAnyTask && taskSet.isBarrier) {
          val barrierPendingLaunchTasks = taskSet.barrierPendingLaunchTasks.values.toArray
          // Check whether the barrier tasks are partially launched.
          if (barrierPendingLaunchTasks.length != taskSet.numTasks) {
            if (legacyLocalityWaitReset) {
              // Legacy delay scheduling always reset the timer when there's a task that is able
              // to be scheduled. Thus, whenever there's a timer reset could happen during a single
              // round resourceOffer, tasks that don't get or have the preferred locations would
              // always reject the offered resources. As a result, the barrier taskset can't get
              // launched. And if we retry the resourceOffer, we'd go through the same path again
              // and get into the endless loop in the end.
              val logMsg = log"Fail resource offers for barrier stage " +
                log"${MDC(STAGE_ID, taskSet.stageId)} because only " +
                log"${MDC(NUM_PENDING_LAUNCH_TASKS, barrierPendingLaunchTasks.length)} " +
                log"out of a total number " +
                log"of ${MDC(NUM_TASKS, taskSet.numTasks)} tasks got resource offers. " +
                log"We highly recommend you to use the non-legacy delay scheduling by setting " +
                log"${MDC(CONFIG, LEGACY_LOCALITY_WAIT_RESET.key)} to false " +
                log"to get rid of this error."
              logWarning(logMsg)
              taskSet.abort(logMsg.message)
              throw SparkCoreErrors.sparkError(logMsg.message)
            } else {
              val curTime = clock.getTimeMillis()
              if (curTime - taskSet.lastResourceOfferFailLogTime >
                TaskSetManager.BARRIER_LOGGING_INTERVAL) {
                logInfo(log"Releasing the assigned resource offers since only partial tasks can " +
                  log"be launched. Waiting for later round resource offers.")
                taskSet.lastResourceOfferFailLogTime = curTime
              }
              barrierPendingLaunchTasks.foreach { task =>
                // revert all assigned resources
                availableCpus(task.assignedOfferIndex) =
                  availableCpus(task.assignedOfferIndex) + task.assignedCores
                availableResources(task.assignedOfferIndex).release(
                  task.assignedResources)
                // re-add the task to the schedule pending list
                taskSet.addPendingTask(task.index)
              }
            }
          } else {
            // All tasks are able to launch in this barrier task set. Let's do
            // some preparation work before launching them.
            val launchTime = clock.getTimeMillis()
            val addressesWithDescs = barrierPendingLaunchTasks.map { task =>
              val taskDesc = taskSet.prepareLaunchingTask(
                task.execId,
                task.host,
                task.index,
                task.taskLocality,
                false,
                task.assignedCores,
                task.assignedResources,
                launchTime)
              addRunningTask(taskDesc.taskId, taskDesc.executorId, taskSet)
              tasks(task.assignedOfferIndex) += taskDesc
              shuffledOffers(task.assignedOfferIndex).address.get -> taskDesc
            }

            // materialize the barrier coordinator.
            maybeInitBarrierCoordinator()

            // Update the taskInfos into all the barrier task properties.
            val addressesStr = addressesWithDescs
              // Addresses ordered by partitionId
              .sortBy(_._2.partitionId)
              .map(_._1)
              .mkString(",")
            addressesWithDescs.foreach(_._2.properties.setProperty("addresses", addressesStr))

            logInfo(log"Successfully scheduled all the ${MDC(LogKeys.NUM_TASKS, addressesWithDescs.length)} " +
              log"tasks for barrier stage ${MDC(LogKeys.STAGE_ID, taskSet.stageId)}.")
          }
          taskSet.barrierPendingLaunchTasks.clear()
        }
      }
    }

    // TODO SPARK-24823 Cancel a job that contains barrier stage(s) if the barrier tasks don't get
    // launched within a configured time.
    if (tasks.nonEmpty) {
      hasLaunchedTask = true
    }
    pipelinedAdmission.syncPoolAccounting()
    return tasks.map(_.toSeq)
  }

  private def updateUnschedulableTaskSetTimeoutAndStartAbortTimer(
      taskSet: TaskSetManager,
      taskIndex: Int): Unit = {
    val timeout = conf.get(config.UNSCHEDULABLE_TASKSET_TIMEOUT) * 1000
    unschedulableTaskSetToExpiryTime(taskSet) = clock.getTimeMillis() + timeout
    logInfo(log"Waiting for ${MDC(LogKeys.TIMEOUT, timeout)} ms for completely " +
      log"excluded task to be schedulable again before aborting stage ${MDC(LogKeys.STAGE_ID, taskSet.stageId)}.")
    abortTimer.schedule(
      createUnschedulableTaskSetAbortTimer(taskSet, taskIndex), timeout, TimeUnit.MILLISECONDS)
  }

  private def createUnschedulableTaskSetAbortTimer(
      taskSet: TaskSetManager,
      taskIndex: Int): TimerTask = {
    new TimerTask() {
      override def run(): Unit = TaskSchedulerImpl.this.synchronized {
        if (unschedulableTaskSetToExpiryTime.contains(taskSet) &&
            unschedulableTaskSetToExpiryTime(taskSet) <= clock.getTimeMillis()) {
          logInfo(log"Cannot schedule any task because all executors excluded due to failures. " +
            log"Wait time for scheduling expired. Aborting stage ${MDC(LogKeys.STAGE_ID, taskSet.stageId)}.")
          taskSet.abortSinceCompletelyExcludedOnFailure(taskIndex)
        } else {
          this.cancel()
        }
      }
    }
  }

  /**
   * Shuffle offers around to avoid always placing tasks on the same workers.  Exposed to allow
   * overriding in tests, so it can be deterministic.
   */
  protected def shuffleOffers(offers: IndexedSeq[WorkerOffer]): IndexedSeq[WorkerOffer] = {
    Random.shuffle(offers)
  }

  def statusUpdate(tid: Long, state: TaskState, serializedData: ByteBuffer): Unit = {
    synchronized {
      try {
        Option(taskIdToTaskSetManager.get(tid)) match {
          case Some(taskSet) =>
            assert(state != TaskState.LOST)
            if (TaskState.isFinished(state)) {
              if (taskSet.taskSet.isPipelined &&
                  (state == TaskState.FINISHED || state == TaskState.FAILED)) {
                pipelinedStages.get(taskSet.stageId).foreach { stage =>
                  stage.pendingResults(tid) = taskIdToExecutorId(tid)
                }
              }
              cleanupTaskState(tid)
              taskSet.removeRunningTask(tid)
              if (state == TaskState.FINISHED) {
                taskResultGetter.enqueueSuccessfulTask(taskSet, tid, serializedData)
              } else if (Set(TaskState.FAILED, TaskState.KILLED).contains(state)) {
                taskResultGetter.enqueueFailedTask(taskSet, tid, state, serializedData)
              }
            }
            if (state == TaskState.RUNNING) {
              taskSet.taskInfos(tid).launchSucceeded()
            }
          case None =>
            logError(log"Ignoring update with state ${MDC(LogKeys.TASK_STATE, state)} for " +
              log"TID ${MDC(LogKeys.TASK_ID, tid)} because its task set is gone (this is " +
              log"likely the result of receiving duplicate task finished status updates) or its " +
              log"executor has been marked as failed.")
        }
      } catch {
        case e: Exception => logError("Exception in statusUpdate", e)
      }
    }
  }

  /**
   * Update metrics for in-progress tasks and executor metrics, and let the master know that the
   * BlockManager is still alive. Return true if the driver knows about the given block manager.
   * Otherwise, return false, indicating that the block manager should re-register.
   */
  override def executorHeartbeatReceived(
      execId: String,
      accumUpdates: Array[(Long, Seq[AccumulatorV2[_, _]])],
      blockManagerId: BlockManagerId,
      executorUpdates: mutable.Map[(Int, Int), ExecutorMetrics]): Boolean = {
    // (taskId, stageId, stageAttemptId, accumUpdates)
    val accumUpdatesWithTaskIds: Array[(Long, Int, Int, Seq[AccumulableInfo])] = {
      accumUpdates.flatMap { case (id, updates) =>
        Option(taskIdToTaskSetManager.get(id)).map { taskSetMgr =>
          val (accInfos, taskProcessRate) = getTaskAccumulableInfosAndProcessRate(updates)
          if (efficientTaskCalcualtionEnabled && taskProcessRate > 0.0) {
            taskSetMgr.taskProcessRateCalculator.foreach {
              _.updateRunningTaskProcessRate(id, taskProcessRate)
            }
          }
          (id, taskSetMgr.stageId, taskSetMgr.taskSet.stageAttemptId, accInfos)
        }
      }
    }
    dagScheduler.executorHeartbeatReceived(execId, accumUpdatesWithTaskIds, blockManagerId,
      executorUpdates)
  }

 private def getTaskAccumulableInfosAndProcessRate(
     updates: Seq[AccumulatorV2[_, _]]): (Seq[AccumulableInfo], Double) = {
   var recordsRead = 0L
   var executorRunTime = 0L
   val accInfos = updates.map { acc =>
     if (efficientTaskCalcualtionEnabled && acc.name.isDefined) {
       val name = acc.name.get
       if (name == shuffleRead.RECORDS_READ || name == input.RECORDS_READ) {
         recordsRead += acc.value.asInstanceOf[Long]
       } else if (name == InternalAccumulator.EXECUTOR_RUN_TIME) {
         executorRunTime = acc.value.asInstanceOf[Long]
       }
     }
     acc.toInfoUpdate
   }
   val taskProcessRate = if (efficientTaskCalcualtionEnabled) {
     getTaskProcessRate(recordsRead, executorRunTime)
   } else {
     0.0D
   }
   (accInfos, taskProcessRate)
 }

  private[scheduler] def getTaskProcessRate(
      recordsRead: Long,
      executorRunTime: Long): Double = {
    if (executorRunTime > 0 && recordsRead > 0) {
      recordsRead / (executorRunTime / 1000.0)
    } else {
      0.0D
    }
  }

  def handleTaskGettingResult(taskSetManager: TaskSetManager, tid: Long): Unit = synchronized {
    taskSetManager.handleTaskGettingResult(tid)
  }

  // Do not wait for the result getter on either scheduler thread. Only an indirect result
  // still depends on its executor, and we know that before fetching or decoding its value.
  private[scheduler] def classifyPipelinedResult(
      stageId: Int,
      tid: Long,
      indirect: Boolean): Unit = synchronized {
    pipelinedStages.get(stageId).foreach { stage =>
      stage.pendingResults.remove(tid).foreach { executorId =>
        if (indirect) {
          if (isLostExecutor(executorId)) {
            recordPipelinedStageExecutorLoss(stageId)
          } else {
            stage.fetchingResults(tid) = executorId
          }
        }
        stage.releaseDeferredFailures()
      }
    }
  }

  override private[scheduler] def classifyPipelinedFailure(
      stageIds: scala.collection.Set[Int],
      failure: Option[StageFailed]): PipelinedFailure = synchronized {
    // Decide under one lock: an indirect fetch can finish while another result is still
    // queued. Once we observe a loss, don't recheck it after releasing the lock.
    if (hasLostExecutorWithLiveTask(stageIds)) {
      PipelinedFailure.GroupLost
    } else {
      stageIds.iterator.flatMap(pipelinedStages.get).find(_.hasPendingResultOnLostExecutor) match {
        case Some(stage) =>
          failure.foreach(stage.deferredFailures += _)
          PipelinedFailure.Deferred
        case None =>
          PipelinedFailure.PlainFailure
      }
    }
  }

  private def finishResultFetch(taskSet: TaskSet, tid: Long): Unit = {
    if (taskSet.isPipelined) {
      pipelinedStages.get(taskSet.stageId).foreach(_.fetchingResults -= tid)
    }
  }

  def handleSuccessfulTask(
      taskSetManager: TaskSetManager,
      tid: Long,
      taskResult: DirectTaskResult[_]): Unit = synchronized {
    finishResultFetch(taskSetManager.taskSet, tid)
    taskSetManager.handleSuccessfulTask(tid, taskResult)
  }

  def handleFailedTask(
      taskSetManager: TaskSetManager,
      tid: Long,
      taskState: TaskState,
      reason: TaskFailedReason): Unit = synchronized {
    finishResultFetch(taskSetManager.taskSet, tid)
    taskSetManager.handleFailedTask(tid, taskState, reason)
    // Let the manager record executor shutdown, even on a zombie, before replaying a peer failure.
    if (taskState == TaskState.FAILED && taskSetManager.taskSet.isPipelined) {
      pipelinedStages.get(taskSetManager.stageId).foreach { stage =>
        stage.pendingResults -= tid
        stage.releaseDeferredFailures()
      }
    }
    if (!taskSetManager.isZombie && !taskSetManager.someAttemptSucceeded(tid)) {
      // Need to revive offers again now that the task set manager state has been updated to
      // reflect failed tasks that need to be re-run.
      backend.reviveOffers()
    }
  }

  /**
   * Marks the task has completed in the active TaskSetManager for the given stage.
   *
   * After stage failure and retry, there may be multiple TaskSetManagers for the stage.
   * If an earlier zombie attempt of a stage completes a task, we can ask the later active attempt
   * to skip submitting and running the task for the same partition, to save resource. That also
   * means that a task completion from an earlier zombie attempt can lead to the entire stage
   * getting marked as successful.
   */
  private[scheduler] def handlePartitionCompleted(stageId: Int, partitionId: Int) = synchronized {
    taskSetsByStageIdAndAttempt.get(stageId).foreach(_.values.filter(!_.isZombie).foreach { tsm =>
      tsm.markPartitionCompleted(partitionId)
    })
  }

  def error(message: String): Unit = {
    synchronized {
      if (taskSetsByStageIdAndAttempt.nonEmpty) {
        // Have each task set throw a SparkException with the error
        for {
          attempts <- taskSetsByStageIdAndAttempt.values
          manager <- attempts.values
        } {
          try {
            manager.abort(message)
          } catch {
            case e: Exception => logError("Exception in error callback", e)
          }
        }
      } else {
        // No task sets are active but we still got an error. Just exit since this
        // must mean the error is during registration.
        // It might be good to do something smarter here in the future.
        throw SparkCoreErrors.clusterSchedulerError(message)
      }
    }
  }

  override def stop(exitCode: Int = 0): Unit = {
    synchronized {
      pipelinedAdmission.close()
      pipelinedScheduling.close()
    }
    Utils.tryLogNonFatalError {
      speculationScheduler.shutdown()
    }
    if (backend != null) {
      Utils.tryLogNonFatalError {
        backend.stop(exitCode)
      }
    }
    if (taskResultGetter != null) {
      Utils.tryLogNonFatalError {
        taskResultGetter.stop()
      }
    }
    if (barrierCoordinator != null) {
      Utils.tryLogNonFatalError {
        barrierCoordinator.stop()
      }
    }
    ThreadUtils.shutdown(starvationTimer)
    // Discard pending abort tasks, delayed by `UNSCHEDULABLE_TASKSET_TIMEOUT`, without waiting.
    abortTimer.shutdownNow()
  }

  override def defaultParallelism(): Int = backend.defaultParallelism()

  // Check for speculatable tasks in all our active jobs.
  def checkSpeculatableTasks(): Unit = {
    var shouldRevive = false
    synchronized {
      shouldRevive = rootPool.checkSpeculatableTasks(MIN_TIME_TO_SPECULATION)
    }
    if (shouldRevive) {
      backend.reviveOffers()
    }
  }

  override def executorDecommission(
      executorId: String, decommissionInfo: ExecutorDecommissionInfo): Unit = {
    synchronized {
      // Don't bother noting decommissioning for executors that we don't know about
      if (executorIdToHost.contains(executorId)) {
        pipelinedAdmission.removeExecutor(executorId)
        executorsPendingDecommission(executorId) =
          ExecutorDecommissionState(clock.getTimeMillis(), decommissionInfo.workerHost)
      }
      // This reaches TaskSetManager.recomputeLocality(), and TaskSetManagers are not thread
      // safe, so it must be called while holding the lock, like rootPool.executorLost() is.
      rootPool.executorDecommission(executorId)
    }
    // Call backend.reviveOffers() without holding the lock on this to prevent deadlock
    backend.reviveOffers()
  }

  override def getExecutorDecommissionState(executorId: String)
    : Option[ExecutorDecommissionState] = synchronized {
    executorsPendingDecommission.get(executorId).orElse(
      Option(executorsRemovedByDecom.getIfPresent(executorId)))
  }

  override def executorLost(executorId: String, reason: ExecutorLossReason): Unit = {
    var failedExecutor: Option[String] = None

    synchronized {
      executorTotalCpus.remove(executorId)
      pipelinedAdmission.removeExecutor(executorId)
      pipelinedScheduling.removeExecutor(executorId)
      if (executorIdToRunningTaskIds.contains(executorId)) {
        val host = executorIdToHost(executorId)
        logExecutorLoss(executorId, host, reason)
        removeExecutor(executorId, reason)
        failedExecutor = Some(executorId)
      } else {
        executorIdToHost.get(executorId) match {
          case Some(host) =>
            // If the host mapping still exists, it means we don't know the loss reason for the
            // executor. So call removeExecutor() to update tasks running on that executor when
            // the real loss reason is finally known.
            logExecutorLoss(executorId, host, reason)
            removeExecutor(executorId, reason)

          case None =>
            // We may get multiple executorLost() calls with different loss reasons. For example,
            // one may be triggered by a dropped connection from the worker while another may be a
            // report of executor termination. We produce log messages for both so we
            // eventually report the termination reason.
            logError(log"Lost an executor ${MDC(LogKeys.EXECUTOR_ID, executorId)} " +
              log"(already removed): ${MDC(LogKeys.REASON, reason)}")
        }
      }
    }
    // Call dagScheduler.executorLost without holding the lock on this to prevent deadlock
    if (failedExecutor.isDefined) {
      dagScheduler.executorLost(failedExecutor.get, reason)
      backend.reviveOffers()
    }
  }

  override def workerRemoved(workerId: String, host: String, message: String): Unit = {
    logInfo(log"Handle removed worker ${MDC(LogKeys.WORKER_ID, workerId)}: " +
      log"${MDC(LogKeys.MESSAGE, message)}")
    dagScheduler.workerRemoved(workerId, host, message)
  }

  private def logExecutorLoss(
      executorId: String,
      host: String,
      reason: ExecutorLossReason): Unit = reason match {
    case LossReasonPending =>
      logDebug(s"Executor $executorId on $host lost, but reason not yet known.")
    case ExecutorKilled =>
      logInfo(log"Executor ${MDC(LogKeys.EXECUTOR_ID, executorId)} on " +
        log"${MDC(LogKeys.HOST_PORT, host)} killed by driver.")
    case _: ExecutorDecommission =>
      logInfo(log"Executor ${MDC(LogKeys.EXECUTOR_ID, executorId)} on " +
        log"${MDC(LogKeys.HOST_PORT, host)} is decommissioned" +
        log"${MDC(DURATION, getDecommissionDuration(executorId))}.")
    case _ =>
      logError(log"Lost executor ${MDC(LogKeys.EXECUTOR_ID, executorId)} on " +
        log"${MDC(LogKeys.HOST, host)}: ${MDC(LogKeys.REASON, reason)}")
  }

  // return decommission duration in string or "" if decommission startTime not exists
  private def getDecommissionDuration(executorId: String): String = {
    executorsPendingDecommission.get(executorId)
      .map(s => s" after ${Utils.msDurationToString(clock.getTimeMillis() - s.startTime)}")
      .getOrElse("")
  }

  /**
   * Cleans up the TaskScheduler's state for tracking the given task.
   */
  private def cleanupTaskState(tid: Long): Unit = {
    taskIdToTaskSetManager.remove(tid)
    taskIdToExecutorId.remove(tid).foreach { executorId =>
      executorIdToRunningTaskIds.get(executorId).foreach { _.remove(tid) }
    }
  }

  /**
   * Remove an executor from all our data structures and mark it as lost. If the executor's loss
   * reason is not yet known, do not yet remove its association with its host nor update the status
   * of any running tasks, since the loss reason defines whether we'll fail those tasks.
   */
  private def removeExecutor(executorId: String, reason: ExecutorLossReason): Unit = {
    executorTotalCpus -= executorId
    // The tasks on the lost executor may not send any more status updates (because the executor
    // has been lost), so they should be cleaned up here.
    executorIdToRunningTaskIds.remove(executorId).foreach { taskIds =>
      logDebug("Cleaning up TaskScheduler state for tasks " +
        s"${taskIds.mkString("[", ",", "]")} on failed executor $executorId")
      // FINISHED already removed these attempts from taskIds. Record the loss before a peer's
      // TaskSetFailed reaches DAGScheduler, but let the getter finish: the fetch may succeed.
      pipelinedStages.foreach { case (stageId, stage) =>
        if (stage.fetchingResults.valuesIterator.contains(executorId)) {
          recordPipelinedStageExecutorLoss(stageId)
        }
      }
      taskIds.foreach { tid =>
        val tsm = taskIdToTaskSetManager.get(tid)
        if (tsm.taskSet.isPipelined) {
          // Preserve the loss for a queued peer failure even if the set is already a zombie.
          // With a final reason, rootPool.executorLost will fail the task and abort a live set.
          recordPipelinedStageExecutorLoss(tsm.taskSet.stageId)
          if (reason == LossReasonPending && !tsm.isZombie) {
            tsm.abortOnPipelinedExecutorLoss(
              s"Lost executor $executorId running ${tsm.taskName(tid)}")
          }
        }
      }
      taskIds.foreach(cleanupTaskState)
    }

    val host = executorIdToHost(executorId)
    val execs = hostToExecutors.getOrElse(host, new HashSet)
    execs -= executorId
    if (execs.isEmpty) {
      hostToExecutors -= host
      for (rack <- getRackForHost(host); hosts <- hostsByRack.get(rack)) {
        hosts -= host
        if (hosts.isEmpty) {
          hostsByRack -= rack
        }
      }
    }

    executorsPendingDecommission.remove(executorId)
      .foreach(executorsRemovedByDecom.put(executorId, _))

    if (reason != LossReasonPending) {
      executorIdToHost -= executorId
      rootPool.executorLost(executorId, host, reason)
    }
    healthTrackerOpt.foreach(_.handleRemovedExecutor(executorId))
  }

  def executorAdded(execId: String, host: String): Unit = {
    dagScheduler.executorAdded(execId, host)
  }

  def getExecutorsAliveOnHost(host: String): Option[Set[String]] = synchronized {
    hostToExecutors.get(host).map(_.filterNot(isExecutorDecommissioned)).map(_.toSet)
  }

  def hasExecutorsAliveOnHost(host: String): Boolean = synchronized {
    hostToExecutors.get(host)
      .exists(executors => executors.exists(e => !isExecutorDecommissioned(e)))
  }

  def hasHostAliveOnRack(rack: String): Boolean = synchronized {
    hostsByRack.get(rack)
      .exists(hosts => hosts.exists(h => !isHostDecommissioned(h)))
  }

  def isExecutorAlive(execId: String): Boolean = synchronized {
    executorIdToRunningTaskIds.contains(execId) && !isExecutorDecommissioned(execId)
  }

  private[scheduler] def recordPipelinedStageExecutorLoss(stageId: Int): Unit = synchronized {
    pipelinedStages.get(stageId).foreach(_.executorLost = true)
  }

  private[scheduler] def clearPipelinedStageExecutorLoss(stageId: Int): Unit = synchronized {
    // Another job sharing the failed stage's RDD may still need this replay after our stage ends.
    pipelinedStages.remove(stageId).foreach(_.postDeferredFailures())
  }

  // The backend can mark an executor inactive before it disconnects and we remove its tasks.
  private def isLostExecutor(execId: String): Boolean = {
    !SparkContext.isDriver(execId) &&
      (!isExecutorAlive(execId) || (backend match {
        case client: ExecutorAllocationClient => !client.isExecutorActive(execId)
        case _ => false
      }))
  }

  /**
   * Whether a running task or an indirect result fetch in `stageIds` depends on an inactive
   * non-driver executor (or a pipelined stage in `stageIds` already recorded an executor loss).
   * Ignore executors whose tasks already finished before the loss so an unrelated subsequent
   * task failure is not misattributed to executor loss.
   */
  private[scheduler] def hasLostExecutorWithLiveTask(
      stageIds: scala.collection.Set[Int]): Boolean = synchronized {
    stageIds.exists { stageId =>
      pipelinedStages.get(stageId).exists { stage =>
        stage.executorLost || stage.fetchingResults.valuesIterator.exists(isLostExecutor)
      } || taskSetsByStageIdAndAttempt.get(stageId).exists(_.values.exists { tsm =>
        tsm.runningTasksSet.iterator.flatMap(taskIdToExecutorId.get).exists(isLostExecutor)
      })
    }
  }

  def isExecutorBusy(execId: String): Boolean = synchronized {
    executorIdToRunningTaskIds.get(execId).exists(_.nonEmpty)
  }

  // exposed for test
  protected final def isExecutorDecommissioned(execId: String): Boolean =
    getExecutorDecommissionState(execId).isDefined

  // exposed for test
  protected final def isHostDecommissioned(host: String): Boolean = {
    hostToExecutors.get(host).exists { executors =>
      executors.exists(e => getExecutorDecommissionState(e).exists(_.workerHost.isDefined))
    }
  }

  /**
   * Get a snapshot of the currently excluded nodes for the entire application. This is
   * thread-safe -- it can be called without a lock on the TaskScheduler.
   */
  def excludedNodes(): Set[String] = {
    healthTrackerOpt.map(_.excludedNodeList()).getOrElse(Set.empty)
  }

  /**
   * Get the rack for one host.
   *
   * Note that [[getRacksForHosts]] should be preferred when possible as that can be much
   * more efficient.
   */
  def getRackForHost(host: String): Option[String] = {
    getRacksForHosts(Seq(host)).head
  }

  /**
   * Get racks for multiple hosts.
   *
   * The returned Sequence will be the same length as the hosts argument and can be zipped
   * together with the hosts argument.
   */
  def getRacksForHosts(hosts: Seq[String]): Seq[Option[String]] = {
    hosts.map(_ => defaultRackValue)
  }

  private def waitBackendReady(): Unit = {
    if (backend.isReady()) {
      return
    }
    while (!backend.isReady()) {
      // Might take a while for backend to be ready if it is waiting on resources.
      if (sc.stopped.get) {
        // For example: the master removes the application for some reason
        throw new IllegalStateException("Spark context stopped while waiting for backend")
      }
      synchronized {
        this.wait(100)
      }
    }
  }

  override def applicationId(): String = backend.applicationId()

  override def applicationAttemptId(): Option[String] = backend.applicationAttemptId()

  // exposed for testing
  private[scheduler] def taskSetManagerForAttempt(
      stageId: Int,
      stageAttemptId: Int): Option[TaskSetManager] = synchronized {
    for {
      attempts <- taskSetsByStageIdAndAttempt.get(stageId)
      manager <- attempts.get(stageAttemptId)
    } yield {
      manager
    }
  }
}


private[spark] object TaskSchedulerImpl {

  val SCHEDULER_MODE_PROPERTY = SCHEDULER_MODE.key

  /**
   * Calculate the max available task slots given the `availableCpus` and `availableResources`
   * from a collection of ResourceProfiles. And only those ResourceProfiles who can be assigned
   * tasks with the `rpId` can be used to calculate the task slots.
   *
   * @param scheduler the TaskSchedulerImpl instance
   * @param conf SparkConf used to calculate the limiting resource and get the cpu amount per task
   * @param rpId the ResourceProfile id for the task set. Only those ResourceProfiles who can be
   *             assigned with the tasks can be used to calculate the task slots.
   * @param availableRPIds an Array of ids of the available ResourceProfiles from the executors.
   * @param availableCpus an Array of the amount of available cpus from the executors.
   * @param availableResources an Array of the resources map from the executors. In the resource
   *                           map, it maps from the resource name to its amount.
   * @return the number of max task slots
   */
  def calculateAvailableSlots(
      scheduler: TaskSchedulerImpl,
      conf: SparkConf,
      rpId: Int,
      availableRPIds: Array[Int],
      availableCpus: Array[BigDecimal],
      availableResources: Array[Map[String, Int]]): Int = {
    val resourceProfile = scheduler.sc.resourceProfileManager.resourceProfileFromId(rpId)
    val coresKnown = resourceProfile.isCoresLimitKnown
    val (limitingResource, limitedByCpu) = {
      val limiting = resourceProfile.limitingResource(conf)
      // if limiting resource is empty then we have no other resources, so it has to be CPU
      if (limiting == ResourceProfile.CPUS || limiting.isEmpty) {
        (ResourceProfile.CPUS, true)
      } else {
        (limiting, false)
      }
    }
    val cpusPerTask = ResourceProfile.getTaskCpusOrDefaultForProfile(resourceProfile, conf)
    val taskLimit = resourceProfile.taskResources.get(limitingResource).map(_.amount).get

    val totalSlots = availableCpus.zip(availableResources).zip(availableRPIds)
      .filter { case (_, id) => scheduler.sc.resourceProfileManager.canBeScheduled(rpId, id) }
      .map { case ((cpu, resources), _) =>
        val numTasksPerExecCores = ResourceProfile.numTasksBasedOnCores(cpu, cpusPerTask)
        if (limitedByCpu) {
          numTasksPerExecCores
        } else {
          val availAddrs = resources.getOrElse(limitingResource, 0)
          val resourceLimit = if (taskLimit >= 1.0) {
            availAddrs / taskLimit.ceil.toInt
          } else {
            availAddrs * Math.floor(1.0 / taskLimit).toInt
          }
          // when executor cores config isn't set, we can't calculate the real limiting resource
          // and number of tasks per executor ahead of time, so calculate it now based on what
          // is available.
          if (!coresKnown && numTasksPerExecCores <= resourceLimit) {
            numTasksPerExecCores
          } else {
            resourceLimit
          }
        }
      }.foldLeft(0L)(_ + _)
    // The per-executor slot counts are individually clamped to the Int range, but with a tiny
    // fractional task cpus amount their sum can still overflow Int; saturate instead of
    // wrapping so this never returns a negative slot count.
    totalSlots.min(Int.MaxValue).max(0L).toInt
  }

  /**
   * Used to balance containers across hosts.
   *
   * Accepts a map of hosts to resource offers for that host, and returns a prioritized list of
   * resource offers representing the order in which the offers should be used. The resource
   * offers are ordered such that we'll allocate one container on each host before allocating a
   * second container on any host, and so on, in order to reduce the damage if a host fails.
   *
   * For example, given {@literal <h1, [o1, o2, o3]>}, {@literal <h2, [o4]>} and
   * {@literal <h3, [o5, o6]>}, returns {@literal [o1, o5, o4, o2, o6, o3]}.
   */
  def prioritizeContainers[K, T] (map: HashMap[K, ArrayBuffer[T]]): List[T] = {
    val _keyList = new ArrayBuffer[K](map.size)
    _keyList ++= map.keys

    // order keyList based on population of value in map
    val keyList = _keyList.sortWith(
      (left, right) => map(left).size > map(right).size
    )

    val retval = new ArrayBuffer[T](keyList.size * 2)
    var index = 0
    var found = true

    while (found) {
      found = false
      for (key <- keyList) {
        val containerList: ArrayBuffer[T] = map.getOrElse(key, null)
        assert(containerList != null)
        // Get the index'th entry for this host - if present
        if (index < containerList.size) {
          retval += containerList.apply(index)
          found = true
        }
      }
      index += 1
    }

    retval.toList
  }

  private def maybeCreateHealthTracker(
      sc: SparkContext,
      backend: SchedulerBackend): Option[HealthTracker] = {
    if (HealthTracker.isExcludeOnFailureEnabled(sc.conf)) {
      val executorAllocClient: Option[ExecutorAllocationClient] = backend match {
        case b: ExecutorAllocationClient => Some(b)
        case _ => None
      }
      Some(new HealthTracker(sc, executorAllocClient))
    } else {
      None
    }
  }

}
