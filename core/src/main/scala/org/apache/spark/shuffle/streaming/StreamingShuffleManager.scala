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

package org.apache.spark.shuffle.streaming

import scala.jdk.CollectionConverters._

import org.apache.spark.{ShuffleDependency, SparkContext, SparkEnv, SparkException,
  SparkRuntimeException, StreamingShuffleOutputTrackerWorker, TaskContext}
import org.apache.spark.internal.Logging
import org.apache.spark.internal.config.{EXECUTOR_CORES, EXECUTOR_ID,
  STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED,
  STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY, STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED,
  STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED,
  STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS}
import org.apache.spark.network.TransportContext
import org.apache.spark.network.client.{TransportClientBootstrap, TransportClientFactory}
import org.apache.spark.network.crypto.AuthClientBootstrap
import org.apache.spark.network.netty.SparkTransportConf
import org.apache.spark.network.server.{NoOpRpcHandler, OneForOneStreamManager, StreamManager}
import org.apache.spark.network.shuffle.streaming.{DataMessage, StreamingShuffleMessage, StreamingShuffleMessageType, TerminationControlMessage}
import org.apache.spark.rpc.RpcEndpointRef
import org.apache.spark.shuffle._
import org.apache.spark.util.Utils

class StreamingShuffleHandle[K, V, C](shuffleId: Int, dependency: ShuffleDependency[K, V, C])
  extends BaseShuffleHandle[K, V, C](shuffleId, dependency)

object StreamingShuffleManager extends Logging {
  // Exposed for testing
  private[spark] val QUERY_ID_PROPERTY_KEY = "sql.streaming.queryId"
  // Since above is not applicable for batch query, we use below id to track error for batch
  // query with streaming shuffle
  private val QUERY_EXECUTION_ID_PROPERTY_KEY = "spark.sql.execution.id"

  def getQueryId(context: TaskContext): String = {
    Option(context.getLocalProperty(QUERY_ID_PROPERTY_KEY))
      .orElse(Option(context.getLocalProperty(QUERY_EXECUTION_ID_PROPERTY_KEY)))
      .getOrElse(throw SparkException.internalError(
        "Streaming shuffle requires the query id or SQL execution id local property to be set"))
  }

  /* Called from the reader side to get the writerId associated with a message */
  def getWriterId(message: StreamingShuffleMessage): Int = {
    message.messageType() match {
      case StreamingShuffleMessageType.DATA_MESSAGE_UNSAFE_ROW =>
        message.asInstanceOf[DataMessage].shuffleWriterId
      case StreamingShuffleMessageType.TERMINATION_CONTROL_MESSAGE =>
        message.asInstanceOf[TerminationControlMessage].shuffleWriterId
      case _ =>
        // Should not reach here
        throw streamingShuffleUnexpectedMessageType(message.messageType());
    }
  }

  def streamingShuffleIncorrectSequenceNumber(
      messageType: StreamingShuffleMessageType,
      writerId: Int,
      readerId: Int,
      expSeqNum: Long,
      actSeqNum: Long): RuntimeException = {
    new SparkRuntimeException(
      errorClass = "STREAMING_SHUFFLE_INCORRECT_SEQUENCE_NUMBER",
      messageParameters = Map(
        "messageType" -> messageType.toString,
        "writerId" -> writerId.toString,
        "readerId" -> readerId.toString,
        "expSeqNum" -> expSeqNum.toString,
        "actSeqNum" -> actSeqNum.toString))
  }

  def streamingShuffleUnexpectedMessageType(
      messageType: StreamingShuffleMessageType): RuntimeException = {
    new SparkRuntimeException(
      errorClass = "STREAMING_SHUFFLE_UNEXPECTED_MESSAGE_TYPE",
      messageParameters = Map("messageType" -> messageType.toString))
  }

  def streamingShuffleWriterConnectionTimeout(
      shuffleId: Int,
      writerId: Int,
      readerId: Int,
      timeoutMs: Long): RuntimeException = {
    new SparkRuntimeException(
      errorClass = "STREAMING_SHUFFLE_WRITER_CONNECTION_TIMEOUT",
      messageParameters = Map(
        "shuffleId" -> shuffleId.toString,
        "writerId" -> writerId.toString,
        "readerId" -> readerId.toString,
        "timeoutMs" -> timeoutMs.toString))
  }
}

private[spark] class StreamingShuffleManager
  extends PipelinedShuffleManager
  with Logging {

  private def preparedReceiveServiceConfigured: Boolean = {
    val conf = SparkEnv.get.conf
    conf.get(STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED) &&
      conf.get(STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY) > 0L &&
      conf.get(STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED) &&
      conf.get(STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED)
  }

  override def requiresWholeGroupSlotAdmission: Boolean = {
    // A spilled receive queue still holds credit until a compute task consumes it. Synchronous
    // writers therefore need slots for the whole group; preparation alone cannot free their
    // slots when they fill the receive windows and wait for terminal acknowledgements.
    !preparedReceiveServiceConfigured ||
      SparkEnv.get.conf.get(STREAMING_SHUFFLE_WRITER_WAIT_FOR_TERMINATION_ACKS)
  }

  override def supportsUnmaterializedRegularBoundary: Boolean = {
    !requiresWholeGroupSlotAdmission
  }

  override def supportsSequentialReplay: Boolean = true

  override def supportsFanOut: Boolean = true

  logInfo(log"Using StreamingShuffleManager")

  @volatile private var readerClientContext: TransportContext = _
  @volatile private var readerClientFactory: TransportClientFactory = _
  @volatile private var sharedExecutorClient: StreamingShuffleExecutorClient = _
  @volatile private var sharedWriterServer: StreamingShuffleExecutorServer = _
  @volatile private var receiveService: StreamingShuffleReceiveService = _
  @volatile private var receiveServiceEndpoint: RpcEndpointRef = _
  @volatile private var stopped = false

  private def checkNotStopped(): Unit = {
    if (stopped) throw new IllegalStateException("Streaming shuffle manager is stopped")
  }

  private def getReceiveService: StreamingShuffleReceiveService = {
    checkNotStopped()
    var service = receiveService
    if (service == null) synchronized {
      checkNotStopped()
      service = receiveService
      if (service == null) {
        service = new StreamingShuffleReceiveService(
          SparkEnv.get.conf,
          () => Some(getSharedExecutorClient),
          id => SparkEnv.get.streamingShuffleOutputTracker.get
            .markInboxDrainReady(SparkEnv.get.executorId, id))
        receiveService = service
      }
    }
    service
  }

  private[spark] def initializeReceiveServiceEndpoint(): Unit = synchronized {
    checkNotStopped()
    val env = SparkEnv.get
    if (env.conf.get(STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED)) {
      require(preparedReceiveServiceConfigured,
        s"${STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED.key} requires a positive " +
          s"${STREAMING_SHUFFLE_READER_QUEUE_MAX_MEMORY.key}, " +
          s"${STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED.key}=true, and " +
          s"${STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED.key}=true")
    }
    if (preparedReceiveServiceConfigured && env.executorId != SparkContext.DRIVER_IDENTIFIER &&
        receiveServiceEndpoint == null) {
      receiveServiceEndpoint = env.rpcEnv.setupEndpoint(
        StreamingShuffleReceiveService.ENDPOINT_NAME,
        new StreamingShuffleReceiveServiceEndpoint(env.rpcEnv, getReceiveService))
      val registered = env.streamingShuffleOutputTracker.get.registerReceiveEndpoint(
        env.executorId, receiveServiceEndpoint)
      require(registered, s"Could not register receive endpoint for executor ${env.executorId}")
    }
  }

  private def getSharedWriterServer: StreamingShuffleExecutorServer = {
    checkNotStopped()
    var server = sharedWriterServer
    if (server == null) synchronized {
      checkNotStopped()
      server = sharedWriterServer
      if (server == null) {
        server = new StreamingShuffleExecutorServer()
        sharedWriterServer = server
      }
    }
    server
  }

  /**
   * A single client factory is shared by all streaming-shuffle readers in this executor. Each
   * reader still creates an unmanaged connection with its own task-scoped RPC handler, but those
   * connections share the factory's Netty event loop and allocator instead of creating one event
   * loop per reader-writer pair.
   */
  private def getReaderClientFactory: TransportClientFactory = {
    checkNotStopped()
    var factory = readerClientFactory
    if (factory == null) synchronized {
      checkNotStopped()
      factory = readerClientFactory
      if (factory == null) {
        val conf = SparkEnv.get.conf
        val securityManager = SparkEnv.get.securityManager
        val role = conf.get(EXECUTOR_ID).map { id =>
          if (SparkContext.isDriver(id)) "driver" else "executor"
        }
        val clientConf = SparkTransportConf.fromSparkConf(
          conf,
          "streaming-shuffle-reader-shared",
          math.max(1, conf.get(EXECUTOR_CORES)),
          role,
          Some(securityManager.getRpcSSLOptions()))
        val streamManager = new OneForOneStreamManager()
        val handler = new NoOpRpcHandler() {
          override def getStreamManager: StreamManager = streamManager
        }
        // Readers close their unmanaged connections explicitly. A quiet producer or consumer
        // can still be computing, so the transport must not close a live stream on idleness.
        val clientContext = new TransportContext(clientConf, handler, false, true)
        val clientBootstraps: Seq[TransportClientBootstrap] =
          if (securityManager.isAuthenticationEnabled()) {
            Seq(new AuthClientBootstrap(clientConf, securityManager.getSaslUser(), securityManager))
          } else {
            Nil
          }
        factory = clientContext.createClientFactory(clientBootstraps.asJava)
        readerClientContext = clientContext
        readerClientFactory = factory
      }
    }
    factory
  }

  private def getSharedExecutorClient: StreamingShuffleExecutorClient = {
    checkNotStopped()
    var client = sharedExecutorClient
    if (client == null) synchronized {
      checkNotStopped()
      client = sharedExecutorClient
      if (client == null) {
        client = new StreamingShuffleExecutorClient()
        sharedExecutorClient = client
      }
    }
    client
  }

  override def registerShuffle[K, V, C](
      shuffleId: Int,
      dependency: ShuffleDependency[K, V, C]): ShuffleHandle = {
    new StreamingShuffleHandle(shuffleId, dependency)
  }

  override def getWriter[K, V](
      handle: ShuffleHandle,
      mapId: Long,
      context: TaskContext,
      metrics: ShuffleWriteMetricsReporter): ShuffleWriter[K, V] = {
    checkNotStopped()
    val streamingShuffleHandle = handle.asInstanceOf[StreamingShuffleHandle[K, V, _]]
    val sharedServer = if (SparkEnv.get.conf.get(STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED)) {
      Some(getSharedWriterServer)
    } else {
      None
    }
    new StreamingShuffleWriter[K, V](
      streamingShuffleHandle,
      mapId,
      context,
      sharedExecutorServer = sharedServer)
  }

  /**
   * For the streaming shuffle, startMapIndex and endMapIndex are not relevant because a reader
   * reads from all writers, and the range of reduce partitions must be exactly one partition,
   * startPartition. That partition can differ from the reduce task's partition.
   */
  override def getReader[K, C](
      handle: ShuffleHandle,
      startMapIndex: Int,
      endMapIndex: Int,
      startPartition: Int,
      endPartition: Int,
      context: TaskContext,
      metrics: ShuffleReadMetricsReporter): ShuffleReader[K, C] = {
    checkNotStopped()
    if (endPartition != startPartition + 1) {
      throw SparkException.internalError(
        s"Streaming shuffle ${handle.shuffleId} must be read one reduce partition at a time, " +
          s"but got reduce partitions [$startPartition, $endPartition)")
    }
    val streamingShuffleHandle = handle.asInstanceOf[StreamingShuffleHandle[K, _, C]]
    val conf = SparkEnv.get.conf
    val useSharedConnections = conf.get(STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED)
    require(!useSharedConnections || conf.get(STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED),
      s"${STREAMING_SHUFFLE_SHARED_CONNECTIONS_ENABLED.key} requires " +
        s"${STREAMING_SHUFFLE_SHARED_WRITER_SERVER_ENABLED.key}")
    val receiveInbox = if (conf.get(STREAMING_SHUFFLE_EXECUTOR_RECEIVE_SERVICE_ENABLED)) {
      Some(getReceiveService.acquire(streamingShuffleHandle.shuffleId, context))
    } else {
      None
    }
    if (useSharedConnections) {
      new StreamingShuffleReader[K, C](
        streamingShuffleHandle,
        context,
        reducePartitionId = startPartition,
        sharedExecutorClient = Some(getSharedExecutorClient),
        receiveInbox = receiveInbox,
        readMetrics = Option(metrics))
    } else {
      new StreamingShuffleReader[K, C](
        streamingShuffleHandle,
        context,
        reducePartitionId = startPartition,
        sharedClientFactory = Some(getReaderClientFactory),
        receiveInbox = receiveInbox,
        readMetrics = Option(metrics))
    }
  }

  override def unregisterShuffle(shuffleId: Int): Boolean = {
    Option(SparkEnv.get).flatMap(_.streamingShuffleOutputTracker).foreach {
      case worker: StreamingShuffleOutputTrackerWorker => worker.unregisterShuffle(shuffleId)
      case _ =>
    }
    Option(receiveService).foreach(_.unregisterShuffle(shuffleId))
    Option(sharedExecutorClient).foreach(_.unregisterShuffle(shuffleId))
    true
  }

  override def stop(): Unit = {
    val (endpoint, factory, context, service, client, server) = synchronized {
      if (stopped) return
      stopped = true
      val resources = (receiveServiceEndpoint, readerClientFactory, readerClientContext,
        receiveService, sharedExecutorClient, sharedWriterServer)
      receiveServiceEndpoint = null
      readerClientFactory = null
      readerClientContext = null
      receiveService = null
      sharedExecutorClient = null
      sharedWriterServer = null
      resources
    }
    // A prepare call holds the service monitor while obtaining the shared client. Never wait
    // for that monitor with the manager lock held. Fencing initialization above also prevents
    // a late prepare from recreating resources after this snapshot has been detached.
    Option(endpoint).foreach { ref =>
      Utils.tryLogNonFatalError { SparkEnv.get.rpcEnv.stop(ref) }
    }
    Option(factory).foreach { resource => Utils.tryLogNonFatalError { resource.close() } }
    Option(context).foreach { resource => Utils.tryLogNonFatalError { resource.close() } }
    // Prepared receive sessions can still own route registrations and client-creation work.
    // Stop them before closing the executor-scoped client they unregister from.
    Option(service).foreach { resource => Utils.tryLogNonFatalError { resource.close() } }
    Option(client).foreach { resource => Utils.tryLogNonFatalError { resource.close() } }
    Option(server).foreach { resource => Utils.tryLogNonFatalError { resource.close() } }
  }
}
