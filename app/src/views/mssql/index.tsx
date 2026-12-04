import type { ReactNode } from "react";
import { CDC_HISTORY_SOURCES, CHANGE_FEED_HISTORY_SOURCES, ChangeCaptureHistory, changeCaptureHistoryState } from "./ChangeCaptureHistory";
import { CompletedSpills } from "./CompletedSpills";
import { DatabaseProperties } from "./DatabaseProperties";
import { FullTextPopulations } from "./FullTextPopulations";
import { HyperscaleLogComponents } from "./HyperscaleLogComponents";
import { IndexConfigurations } from "./IndexConfigurations";
import { IndexedViews } from "./IndexedViews";
import { ManagedInstanceResources } from "./ManagedInstanceResources";
import { MemoryClerks } from "./MemoryClerks";
import { NativeReference, NativeValue } from "../../components/NativeObservationFields";
import { ObservationExplanationIssue, ObservationSourceIssue, observationReadIssue } from "../../components/ObservationList";
import { PageServerReads, pageServerReadIssue } from "./PageServerReads";
import { PageWaitTargets } from "./PageWaitTargets";
import { PoolSettings } from "./PoolSettings";
import { QueryWaitFragments } from "./QueryWaitFragments";
import { RuntimeFragments } from "./RuntimeFragments";
import { StorageEvidence } from "./StorageEvidence";
import { SuspectPageHistory } from "./SuspectPageHistory";
import { TableMemory } from "./TableMemory";
import { TaskSpace } from "./TaskSpace";
import { TempdbMetadataMemory } from "./TempdbMetadataMemory";
import type { EngineFact } from "../../gen/EngineFact";
import type { IndexStat } from "../../gen/IndexStat";
import type { JobEntry } from "../../gen/JobEntry";
import type { JobExecutionTime } from "../../gen/JobExecutionTime";
import type { MssqlAgentJobsSnapshot } from "../../gen/MssqlAgentJobsSnapshot";
import type { MssqlExtendedEventObservation } from "../../gen/MssqlExtendedEventObservation";
import type { MssqlExtendedEventsSnapshot } from "../../gen/MssqlExtendedEventsSnapshot";
import type { NativeActivityIdentity } from "../../gen/NativeActivityIdentity";
import type { ObservationBody } from "../../gen/ObservationBody";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { SourceOutcome } from "../../gen/SourceOutcome";
import type { SourceState } from "../../gen/SourceState";
import type { TableStat } from "../../gen/TableStat";
import { contextPreview } from "../../lib/context-preview";
import { digits } from "../../lib/format";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import type { JobsViewEvidence, NativeEngineViews, NativeFailureViewEvidence } from "../engine-registry";
import { FullText } from "./FullText";
import { CachedGrantStatement } from "./CachedGrantStatement";
import { CdcEnrollment } from "./CdcEnrollment";
import { ColumnstoreConfiguration } from "./ColumnstoreConfiguration";
import { CompilerAdmission } from "./CompilerAdmission";
import { configuredLogRateHealth } from "./ConfiguredLogRates";
import { FindingEvidence } from "./FindingEvidence";
import {
  agentJobs,
  cachedRuntime,
  changeCapture,
  cleanupReads,
  compilerAdmission as compilerAdmissionRead,
  databasePropertiesRead as databasePropertiesReadOf,
  extendedEvents,
  hyperscaleLogComponents as hyperscaleLogComponentsRead,
  managedInstanceResources as managedInstanceResourcesReadOf,
  memoryFailures as memoryFailuresRead,
  numaNodes as numaNodesRead,
  pageWaits as pageWaitsRead,
  poolSettings as poolSettingsReadOf,
  processCpuOriginals,
  queryCompilation,
  storageRead as storageReadOf,
  suspectPages as suspectPagesRead,
  taskSpace as taskSpaceRead,
  tempdbMetadataMemory as tempdbMetadataReadOf,
} from "./facts";
import { IndexConfiguration } from "./IndexConfiguration";
import { instanceHealth } from "./InstanceHealth";
import { InstanceResources } from "./InstanceResources";
import { QueryCompilation } from "./QueryCompilation";
import { MemoryFailureSourceIssue, RetainedMemoryFailures, memoryFailureReadIssue } from "./RetainedMemoryFailures";
import { StorageConfiguration } from "./StorageConfiguration";
import { TableSignalFacts } from "./TableSignalFacts";
import { TemporalConfiguration } from "./TemporalConfiguration";

export const AGENT_JOB_SOURCES = [
  SOURCE_IDS.MSSQL_AGENT_JOBS,
  SOURCE_IDS.MSSQL_AGENT_STEPS,
  SOURCE_IDS.MSSQL_AGENT_HISTORY,
  SOURCE_IDS.MSSQL_AGENT_CONTEXT,
] as const;

function agentJobsView(data: { snapshot: MssqlAgentJobsSnapshot; read_complete: boolean }): JobsViewEvidence {
  return {
    context: data.snapshot.context,
    read_complete: data.read_complete,
    sources: data.snapshot.sources,
    observations: data.snapshot.observations,
    fact: { engine: "mssql", fact: { kind: "agent-jobs", data } },
  };
}

function extendedEventsView(data: MssqlExtendedEventsSnapshot): NativeFailureViewEvidence {
  return {
    source: data.source,
    observed_from: data.observed_from,
    observed_until: data.observed_until,
    resource: data.resource,
    fact: { engine: "mssql", fact: { kind: "extended-events", data } },
  };
}

function mssqlHealthState(report: Report) {
  const sources = report.snapshot.sources ?? [];
  const memoryFailures = memoryFailuresRead(report.snapshot);
  const memoryReport = report.memory_failures;
  const memoryIssue = memoryFailureReadIssue(memoryFailures?.source, sources, report.snapshot.scan_request?.collect_memory_failures === true);
  const pageWaits = pageWaitsRead(report.snapshot);
  const pageReport = report.page_waits;
  const pageIssue = observationReadIssue(pageWaits?.source ?? SOURCE_IDS.PAGE_WAIT_TARGETS, sources, report.snapshot.scan_request?.collect_page_wait_targets === true);
  const tasks = taskSpaceRead(report.snapshot);
  const taskReport = report.task_space;
  const taskIssue = observationReadIssue(tasks?.source ?? SOURCE_IDS.TASK_SPACE, sources, report.snapshot.scan_request?.collect_task_space === true);
  const compilerAdmission = compilerAdmissionRead(report.snapshot);
  const compilerAdmissionReport = report.compiler_admission;
  const compilerAdmissionIssue = observationReadIssue(compilerAdmission?.source ?? SOURCE_IDS.COMPILATION_GATEWAYS, sources);
  const storage = report.storage;
  const storageRead = storageReadOf(report.snapshot);
  const storageIssue = observationReadIssue(SOURCE_IDS.FILE_CAPACITY, sources, Boolean(storageRead));
  const databaseProperties = report.database_properties;
  const databasePropertiesRead = databasePropertiesReadOf(report.snapshot);
  const databasePropertiesRecorded = sources.some((source) => source.source === SOURCE_IDS.DATABASE_PROPERTIES);
  const databasePropertiesIssue = observationReadIssue(SOURCE_IDS.DATABASE_PROPERTIES, sources, Boolean(databasePropertiesRead || databasePropertiesRecorded));
  const runtimeFragments = report.runtime_fragments;
  const queryWaitFragments = report.query_wait_fragments;
  const compilation = queryCompilation(report.snapshot);
  const compilationReport = report.query_compilation;
  const compilationIssue = observationReadIssue(compilation?.source ?? SOURCE_IDS.QUERY_COMPILATION, sources);
  const completedSpillRead = cachedRuntime(report.snapshot);
  const completedSpillReport = report.completed_spills;
  const completedSpillIssue = observationReadIssue(SOURCE_IDS.STATEMENT_RUNTIME_CACHE, sources);
  const completedSpillUnexplained = Boolean((completedSpillRead || completedSpillReport) && !(completedSpillRead && completedSpillReport));
  const hyperscaleLogComponents = report.hyperscale_log_components;
  const hyperscaleLogRead = hyperscaleLogComponentsRead(report.snapshot);
  const hyperscaleLogRecorded = sources.some((s) => s.source === SOURCE_IDS.HYPERSCALE_LOG_COMPONENTS);
  const hyperscaleLogIssue = observationReadIssue(SOURCE_IDS.HYPERSCALE_LOG_COMPONENTS, sources, hyperscaleLogRecorded);
  const suspectPages = report.suspect_pages;
  const suspectRecorded = Boolean(suspectPagesRead(report.snapshot)) || sources.some((s) => s.source === SOURCE_IDS.SUSPECT_PAGES);
  const suspectIssue = observationReadIssue(SOURCE_IDS.SUSPECT_PAGES, sources, suspectRecorded);
  const numaNodes = report.numa_nodes ?? [];
  const numaRecorded = numaNodesRead(report.snapshot).length > 0 || sources.some((s) => s.source === SOURCE_IDS.MSSQL_CPU_NODES || s.source === SOURCE_IDS.MSSQL_MEMORY_NODES);
  const poolSettings = report.pool_settings;
  const poolSettingsRead = poolSettingsReadOf(report.snapshot);
  const capture = changeCapture(report.snapshot);
  const cdcHistory = changeCaptureHistoryState(report.change_capture?.cdc, capture.cdc.length, CDC_HISTORY_SOURCES, sources);
  const changeFeedHistory = changeCaptureHistoryState(report.change_capture?.change_feed, capture.change_feed.length, CHANGE_FEED_HISTORY_SOURCES, sources);
  const indexConfiguration = report.index_configuration ?? [];
  const indexedViews = report.indexed_views ?? [];
  const tableMemory = report.table_memory ?? [];
  const managedInstanceResources = report.managed_instance_resources;
  const managedInstanceResourcesRead = managedInstanceResourcesReadOf(report.snapshot);
  const fullTextPopulations = report.full_text_populations ?? [];
  const tempdbMetadataMemory = report.tempdb_metadata_memory;
  const tempdbMetadataRead = tempdbMetadataReadOf(report.snapshot);
  const tempdbMetadataRecorded = Boolean(tempdbMetadataRead) || sources.some((s) => s.source === SOURCE_IDS.TEMPDB_METADATA_MEMORY);
  const tempdbMetadataIssue = observationReadIssue(SOURCE_IDS.TEMPDB_METADATA_MEMORY, sources, tempdbMetadataRecorded);
  const memoryClerks = report.memory_clerks;
  const memoryClerkRecorded = sources.some((s) => s.source === SOURCE_IDS.MEMORY_CLERKS);
  const memoryClerkIssue = observationReadIssue(SOURCE_IDS.MEMORY_CLERKS, sources, memoryClerkRecorded);
  const pageServerReads = report.page_server_reads;
  const pageServerCarrier = report.snapshot.workload?.queries.some((query) => query.plans?.some((plan) => Boolean(plan.page_server_reads))) ?? false;
  const pageServerIssue = pageServerReadIssue(sources);
  return {
    memoryFailures, memoryReport, memoryIssue,
    pageWaits, pageReport, pageIssue,
    tasks, taskReport, taskIssue,
    compilerAdmission, compilerAdmissionReport, compilerAdmissionIssue,
    storage, storageRead, storageIssue,
    databaseProperties, databasePropertiesRead, databasePropertiesRecorded, databasePropertiesIssue,
    runtimeFragments, queryWaitFragments,
    compilation, compilationReport, compilationIssue,
    completedSpillRead, completedSpillReport, completedSpillIssue, completedSpillUnexplained,
    hyperscaleLogComponents, hyperscaleLogRead, hyperscaleLogRecorded, hyperscaleLogIssue,
    suspectPages, suspectRecorded, suspectIssue,
    numaNodes, numaRecorded,
    poolSettings, poolSettingsRead,
    cdcHistory, changeFeedHistory,
    indexConfiguration, indexedViews, tableMemory,
    managedInstanceResources, managedInstanceResourcesRead,
    fullTextPopulations,
    tempdbMetadataMemory, tempdbMetadataRead, tempdbMetadataRecorded, tempdbMetadataIssue,
    memoryClerks, memoryClerkRecorded, memoryClerkIssue,
    pageServerReads, pageServerCarrier, pageServerIssue,
  };
}

function MssqlHealthPanels({ report }: { report: Report }) {
  const s = mssqlHealthState(report);
  return <>
    {s.memoryFailures && s.memoryReport && <RetainedMemoryFailures key={`retained-memory-failures:${s.memoryFailures.observed_until}`} evidence={s.memoryFailures} report={s.memoryReport} />}
    {!(s.memoryFailures && s.memoryReport) && s.memoryIssue && <MemoryFailureSourceIssue source={s.memoryIssue} />}
    {s.pageWaits && s.pageReport && <PageWaitTargets key={`page-wait-targets:${s.pageWaits.observed_until}`} evidence={s.pageWaits} report={s.pageReport} />}
    {!(s.pageWaits && s.pageReport) && s.pageIssue && <ObservationSourceIssue source={s.pageIssue} title={t("view.page_waits.title")} />}
    {s.tasks && s.taskReport && <TaskSpace key={`task-space:${s.tasks.observed_until}`} evidence={s.tasks} report={s.taskReport} />}
    {!(s.tasks && s.taskReport) && s.taskIssue && <ObservationSourceIssue source={s.taskIssue} title={t("view.task_space.title")} />}
    {s.compilerAdmission && s.compilerAdmissionReport && <CompilerAdmission key={`compiler-admission:${report.snapshot.id}`} evidence={s.compilerAdmission} report={s.compilerAdmissionReport} />}
    {!(s.compilerAdmission && s.compilerAdmissionReport) && s.compilerAdmissionIssue && <ObservationSourceIssue source={s.compilerAdmissionIssue} title={t("view.compiler_admission.title")} />}
    {s.storage && <StorageEvidence key={`storage-evidence:${report.snapshot.id}`} report={s.storage} />}
    {!s.storage && s.storageIssue && <ObservationSourceIssue source={s.storageIssue} title={t("view.storage.title")} />}
    {!s.storage && s.storageRead && !s.storageIssue && <ObservationExplanationIssue title={t("view.storage.title")} reason={t("view.storage.invalid")} />}
    {s.databaseProperties && <DatabaseProperties key={`database-properties:${report.snapshot.id}`} report={s.databaseProperties} />}
    {!s.databaseProperties && s.databasePropertiesIssue && <ObservationSourceIssue source={s.databasePropertiesIssue} title={t("view.database_properties.title")} />}
    {!s.databaseProperties && (s.databasePropertiesRead || s.databasePropertiesRecorded) && !s.databasePropertiesIssue && <ObservationExplanationIssue title={t("view.database_properties.title")} reason={t("view.database_properties.invalid")} />}
    {s.runtimeFragments && <RuntimeFragments report={s.runtimeFragments} />}
    {s.queryWaitFragments && <QueryWaitFragments report={s.queryWaitFragments} />}
    {s.compilation && s.compilationReport && <QueryCompilation key={`query-compilation:${s.compilation.observed_until}`} evidence={s.compilation} report={s.compilationReport} />}
    {!(s.compilation && s.compilationReport) && s.compilationIssue && <ObservationSourceIssue source={s.compilationIssue} title={t("view.compilation.title")} />}
    {s.completedSpillRead && s.completedSpillReport && <CompletedSpills key={`completed-spills:${report.snapshot.id}`} report={s.completedSpillReport} />}
    {!(s.completedSpillRead && s.completedSpillReport) && s.completedSpillIssue && <ObservationSourceIssue source={s.completedSpillIssue} title={t("view.completed_spills.title")} />}
    {s.completedSpillUnexplained && !s.completedSpillIssue && <ObservationExplanationIssue title={t("view.completed_spills.title")} reason={t("view.completed_spills.invalid")} />}
    {s.hyperscaleLogComponents && <HyperscaleLogComponents key={`hyperscale-log-components:${report.snapshot.id}`} report={s.hyperscaleLogComponents} />}
    {!s.hyperscaleLogComponents && s.hyperscaleLogIssue && <ObservationSourceIssue source={s.hyperscaleLogIssue} title={t("view.hyperscale_log_components.title")} />}
    {!s.hyperscaleLogComponents && (s.hyperscaleLogRead || s.hyperscaleLogRecorded) && !s.hyperscaleLogIssue && <ObservationExplanationIssue title={t("view.hyperscale_log_components.title")} reason={t("view.hyperscale_log_components.invalid")} />}
    {s.suspectPages && <SuspectPageHistory key={`suspect-page-history:${report.snapshot.id}`} report={s.suspectPages} />}
    {!s.suspectPages && s.suspectIssue && <ObservationSourceIssue source={s.suspectIssue} title={t("view.suspect_pages.title")} />}
    {!s.suspectPages && s.suspectRecorded && !s.suspectIssue && <ObservationExplanationIssue title={t("view.suspect_pages.title")} reason={t("view.suspect_pages.invalid")} />}
    {s.numaNodes.map((nodes, index) => <InstanceResources key={`numa-nodes:${report.snapshot.id}:${index}`} report={nodes} />)}
    {s.numaNodes.length === 0 && s.numaRecorded && <ObservationExplanationIssue title={t("view.numa_nodes.title")} reason={t("view.numa_nodes.invalid")} />}
    {s.poolSettings && <PoolSettings key={`pool-settings:${report.snapshot.id}`} report={s.poolSettings} />}
    {!s.poolSettings && s.poolSettingsRead && <ObservationExplanationIssue title={t("view.pool_settings.title")} reason={t("view.pool_settings.invalid")} />}
    <ChangeCaptureHistory title={t("view.change_capture.history.cdc")} reports={s.cdcHistory.reports} unexplained={s.cdcHistory.unexplained} />
    <ChangeCaptureHistory title={t("view.change_capture.history.change_feed")} reports={s.changeFeedHistory.reports} unexplained={s.changeFeedHistory.unexplained} />
    <IndexConfigurations key={`index-configurations:${report.snapshot.id}`} reports={s.indexConfiguration} />
    <IndexedViews key={`indexed-views:${report.snapshot.id}`} reports={s.indexedViews} />
    {s.tableMemory.length > 0 && <TableMemory key={`table-memory:${report.snapshot.id}`} reports={s.tableMemory} />}
    {s.managedInstanceResources && <ManagedInstanceResources key={`managed-instance-resources:${s.managedInstanceResourcesRead?.kind === "captured" ? s.managedInstanceResourcesRead.read.origin.capture.manifest_sha256 : report.snapshot.id}`} report={s.managedInstanceResources} />}
    {s.managedInstanceResourcesRead && !s.managedInstanceResources && <ObservationExplanationIssue title={t("view.mi_resources.title")} reason={t("view.mi_resources.invalid")} />}
    {s.fullTextPopulations.length > 0 && <FullTextPopulations key={`full-text-populations:${report.snapshot.id}`} reports={s.fullTextPopulations} />}
    {s.tempdbMetadataMemory && <TempdbMetadataMemory key={`tempdb-metadata-memory:${report.snapshot.id}`} report={s.tempdbMetadataMemory} />}
    {!s.tempdbMetadataMemory && s.tempdbMetadataIssue && <ObservationSourceIssue source={s.tempdbMetadataIssue} title={t("view.tempdb_metadata_memory.title")} />}
    {!s.tempdbMetadataMemory && s.tempdbMetadataRecorded && !s.tempdbMetadataIssue && <ObservationExplanationIssue title={t("view.tempdb_metadata_memory.title")} reason={t("view.tempdb_metadata_memory.invalid")} />}
    {s.memoryClerks && <MemoryClerks key={`memory-clerks:${report.snapshot.id}`} report={s.memoryClerks} />}
    {!s.memoryClerks && s.memoryClerkIssue && <ObservationSourceIssue source={s.memoryClerkIssue} title={t("collected.memory_clerks.title")} />}
    {!s.memoryClerks && s.memoryClerkRecorded && !s.memoryClerkIssue && <ObservationExplanationIssue title={t("collected.memory_clerks.title")} reason={t("collected.memory_clerks.invalid")} />}
    {s.pageServerReads && <PageServerReads key={`page-server-reads:${report.snapshot.id}`} report={s.pageServerReads} />}
    {!s.pageServerReads && s.pageServerIssue && <ObservationSourceIssue source={s.pageServerIssue} title={t("view.page_server_reads.title")} />}
    {!s.pageServerReads && !s.pageServerIssue && s.pageServerCarrier && <ObservationExplanationIssue title={t("view.page_server_reads.title")} reason={t("view.page_server_reads.invalid")} />}
  </>;
}

function MssqlSchemaTableHeaderPanels({ report, table, sourceState }: { report: Report; table: TableStat; sourceState: SourceState | null }) {
  const { snapshot } = report;
  const fullText = report.table_full_text;
  const fullTextEntries = fullText?.entries.filter((entry) => entry.schema === table.schema && entry.table === table.name) ?? [];
  const fullTextEntry = fullTextEntries.length === 1 ? fullTextEntries[0] : null;
  return <>
    <StorageConfiguration key={JSON.stringify(["storage", snapshot.id, table.schema, table.name, table.mssql?.storage_configuration ?? null])} engine={snapshot.server.engine} table={table} sourceState={sourceState} />
    <TemporalConfiguration key={JSON.stringify(["temporal", snapshot.id, table.schema, table.name, table.mssql?.temporal_configuration ?? null])} engine={snapshot.server.engine} table={table} sourceState={sourceState} report={report.table_temporal} />
    <CdcEnrollment key={JSON.stringify(["cdc", snapshot.id, table.schema, table.name, table.mssql?.tracked_by_cdc ?? null])} engine={snapshot.server.engine} table={table} sourceState={sourceState} />
    <IndexConfiguration report={report} table={table} />
    {fullText && fullTextEntry && <FullText key={JSON.stringify(["full-text", snapshot.id, table.schema, table.name, table.mssql?.full_text ?? null])} report={fullText} entry={fullTextEntry} />}
  </>;
}

function MssqlSchemaIndexRows({ report, index, sourceState }: { report: Report; index: IndexStat; sourceState: SourceState | null }) {
  return <>
    <ColumnstoreConfiguration engine={report.snapshot.server.engine} index={index} sourceState={sourceState} />
    <IndexConfiguration report={report} index={index} />
  </>;
}

function TransactionContext({ session, transaction }: { session: NativeActivityIdentity | null; transaction: NativeActivityIdentity | null }) {
  const ref = (identity: NativeActivityIdentity | null): ReactNode =>
    identity && <NativeReference identity={{ id: identity.id, qualifiers: { generation: identity.generation } }} />;
  return <dl>
    <NativeValue label={t("ui.cleanup.native_session")} value={ref(session)} />
    <NativeValue label={t("ui.cleanup.native_transaction")} value={ref(transaction)} />
  </dl>;
}

function MssqlMetadata({ row }: { row: MssqlExtendedEventObservation }) {
  const text = (value: string | null) => value === null ? t("ui.common.unknown") : contextPreview(value).text;
  return <>
    <dl>
      <div><dt>{t("ui.native_failures.database_context")}</dt><dd>{text(row.database ?? row.database_id)}</dd></div>
      <div><dt>{t("ui.native_failures.session_id")}</dt><dd>{text(row.session_id)}</dd></div>
      <div><dt>{t("native_events.field.request")}</dt><dd>{text(row.request_id)}</dd></div>
      <div><dt>{t("native_events.field.application")}</dt><dd>{text(row.client?.application ?? null)}</dd></div>
      <div><dt>{t("native_events.field.user")}</dt><dd>{text(row.client?.user ?? null)}</dd></div>
      <div><dt>{t("native_events.field.host")}</dt><dd>{text(row.client?.host ?? null)}</dd></div>
      {row.kind.event === "error-reported" && <><div><dt>{t("ui.native_failures.error_code")}</dt><dd>{digits(String(row.kind.number))}</dd></div><div><dt>{t("ui.native_failures.severity")}</dt><dd>{digits(String(row.kind.severity))}</dd></div></>}
    </dl>
    <p className="muted">{t("native_events.context")}</p>
    {row.statement.state === "available" && <details><summary>{t("native_events.statement")}</summary><pre className="mono" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxHeight: "18rem", overflow: "auto" }}>{row.statement.text}</pre></details>}
  </>;
}

export const mssqlViews: NativeEngineViews = {
  defaultSchema: "dbo",
  workloadReadNote: (capability) => {
    if (capability === "query-store") return t("ui.workload_unlock.reads_only.query_store");
    if (capability === "plan-cache") return t("ui.workload_unlock.reads_only.plan_cache");
    return undefined;
  },
  matchesPlanPaste: (text) => text.includes("ShowPlanXML"),
  configuredLogRateHealth,
  instanceHealth,
  StatementGrantPanel: CachedGrantStatement,
  FindingEvidence,
  SchemaTableFacts: TableSignalFacts,
  hasInstanceResourceOriginals: (snapshot: Snapshot) => processCpuOriginals(snapshot).length > 0,
  hasHealthEvidence: (report: Report) => {
    const s = mssqlHealthState(report);
    return [
      s.memoryFailures && s.memoryReport,
      s.pageWaits && s.pageReport,
      s.tasks && s.taskReport,
      s.compilerAdmission && s.compilerAdmissionReport,
      s.storage, s.storageRead,
      s.databaseProperties, s.databasePropertiesRead, s.databasePropertiesRecorded,
      s.runtimeFragments, s.queryWaitFragments,
      s.numaNodes.length > 0, s.numaRecorded, s.cdcHistory.present, s.changeFeedHistory.present,
      s.compilation && s.compilationReport, s.completedSpillRead, s.completedSpillReport,
      s.indexConfiguration.length > 0, s.indexedViews.length > 0, s.tableMemory.length > 0, s.fullTextPopulations.length > 0,
      s.suspectPages, s.suspectRecorded, s.managedInstanceResources, s.managedInstanceResourcesRead,
      s.poolSettings, s.poolSettingsRead, s.memoryClerks, s.memoryClerkRecorded,
      s.tempdbMetadataMemory, s.tempdbMetadataRead, s.tempdbMetadataRecorded,
      s.hyperscaleLogComponents, s.hyperscaleLogRead, s.hyperscaleLogRecorded,
      s.pageServerReads, s.pageServerCarrier,
    ].some(Boolean);
  },
  hasHealthReadIssue: (report: Report) => {
    const s = mssqlHealthState(report);
    return [
      s.memoryIssue, s.pageIssue, s.taskIssue, s.compilerAdmissionIssue,
      s.storageIssue, s.databasePropertiesIssue,
      s.cdcHistory.issue, s.changeFeedHistory.issue, s.compilationIssue, s.completedSpillIssue,
      s.suspectIssue, s.memoryClerkIssue, s.tempdbMetadataIssue, s.hyperscaleLogIssue, s.pageServerIssue,
    ].some(Boolean);
  },
  HealthPanels: MssqlHealthPanels,
  SchemaTableHeaderPanels: MssqlSchemaTableHeaderPanels,
  SchemaIndexRows: MssqlSchemaIndexRows,
  extractCleanupReads: cleanupReads,
  matchCleanupFact: (body?: ObservationBody) => {
    if (body?.kind !== "engine" || body.data.engine !== "mssql") return null;
    const fact = body.data.fact;
    if (fact.kind === "mssql-persistent-version-store") {
      return { detail: <dl><NativeValue label={t("ui.cleanup.native_columns")} value={<code>{fact.data.available_columns.join(", ")}</code>} /></dl> };
    }
    if (fact.kind === "mssql-cleanup-horizon") {
      return {
        detail: <>
          {fact.data.oldest_confirmed && <TransactionContext session={fact.data.oldest_confirmed.session} transaction={fact.data.oldest_confirmed.transaction} />}
          {fact.data.oldest_unattributed_versioning && <TransactionContext session={fact.data.oldest_unattributed_versioning.session} transaction={fact.data.oldest_unattributed_versioning.transaction} />}
        </>,
      };
    }
    return null;
  },
  jobSources: AGENT_JOB_SOURCES,
  extractJobs: (snapshot) => {
    const data = agentJobs(snapshot);
    return data ? agentJobsView(data) : null;
  },
  fromJobsFact: (fact: EngineFact) =>
    fact.engine === "mssql" && fact.fact.kind === "agent-jobs" ? agentJobsView(fact.fact.data) : null,
  resolveJobsHeader: (evidence: JobsViewEvidence | null, sources: SourceOutcome[]) => {
    if (
      (evidence?.fact.engine === "mssql" && evidence.fact.fact.kind === "agent-jobs")
      || (!evidence && sources.some((o) => AGENT_JOB_SOURCES.some((s) => s === o.source)))
    ) {
      return { source: AGENT_JOB_SOURCES[0], scope: t("view.mssql_agent_jobs.ui.scope"), title: t("view.mssql_agent_jobs.title") };
    }
    return null;
  },
  matchJobEntry: (entry: JobEntry, body: ObservationBody) => {
    if (body.kind !== "engine" || body.data.engine !== "mssql") return false;
    const fact = body.data.fact;
    const shapeMatches = (entry.kind === "state" && (fact.kind === "mssql-agent-job" || fact.kind === "mssql-agent-step"))
      || (entry.kind === "retained-run" && fact.kind === "mssql-agent-history" && fact.data.step_id === "0")
      || (entry.kind === "retained-step" && fact.kind === "mssql-agent-history" && fact.data.step_id !== "0")
      || (entry.kind === "agent-context" && fact.kind === "mssql-agent-context");
    if (!shapeMatches) return false;
    return "job_id" in fact.data ? fact.data.job_id === entry.job_id : entry.job_id === null;
  },
  renderJobExecutionTime: (time: JobExecutionTime) => {
    if (time.kind === "mssql-agent-active") {
      return <>
        {time.observed_from && <NativeValue label={t("ui.jobs.execution.observed_from")} value={time.observed_from} />}
        {time.observed_until && <NativeValue label={t("ui.jobs.execution.observed_until")} value={time.observed_until} />}
        <NativeValue label={t("view.mssql_agent_jobs.field.observed_at")} value={time.observed_at} />
        <NativeValue label={t("view.mssql_agent_jobs.field.started")} value={time.started_without_offset} />
        {time.last_executed_step_id && <NativeValue label={t("view.mssql_agent_jobs.field.last_step")} value={time.last_executed_step_id} />}
        {time.last_executed_step_without_offset && <NativeValue label={t("view.mssql_agent_jobs.field.last_step_time")} value={time.last_executed_step_without_offset} />}
      </>;
    }
    if (time.kind === "mssql-local") {
      return <>
        <NativeValue label={t("view.mssql_agent_jobs.field.run_date")} value={time.run_date} />
        <NativeValue label={t("view.mssql_agent_jobs.field.run_time")} value={time.run_time} />
        <NativeValue label={t("view.mssql_agent_jobs.field.duration")} value={time.run_duration} />
        <NativeValue label={t("ui.jobs.execution.local_role")} value={t("ui.jobs.execution.local_time_role", { role: time.history_written_time ? "written" : "start" })} />
      </>;
    }
    return null;
  },
  extractNativeFailures: (snapshot) => {
    const data = extendedEvents(snapshot);
    return data ? extendedEventsView(data) : null;
  },
  fromNativeFailureFact: (fact: EngineFact) =>
    fact.engine === "mssql" && fact.fact.kind === "extended-events" ? extendedEventsView(fact.fact.data) : null,
  matchNativeFailureRow: (fact: EngineFact, position: number) => {
    if (fact.engine !== "mssql" || fact.fact.kind !== "extended-events") return null;
    const row = fact.fact.data.observations.find((item) => item.position === position);
    if (!row) return null;
    return {
      eventTime: <p className="muted">{row.timestamp_utc ? t("ui.native_failures.event_time") : t("ui.native_failures.local_event_time")} <code>{contextPreview(row.timestamp_utc ?? row.timestamp ?? t("ui.common.unknown")).text}</code></p>,
      metadata: <MssqlMetadata row={row} />,
    };
  },
};
