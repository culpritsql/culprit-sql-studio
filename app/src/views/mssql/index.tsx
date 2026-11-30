import type { ReactNode } from "react";
import { CDC_HISTORY_SOURCES, CHANGE_FEED_HISTORY_SOURCES, ChangeCaptureHistory, changeCaptureHistoryState } from "../../components/ChangeCaptureHistory";
import { CompletedSpills } from "../../components/CompletedSpills";
import { FullTextPopulations } from "../../components/FullTextPopulations";
import { HyperscaleLogComponents } from "../../components/HyperscaleLogComponents";
import { IndexConfigurations } from "../../components/IndexConfigurations";
import { IndexedViews } from "../../components/IndexedViews";
import { InstanceResources } from "../../components/InstanceResources";
import { ManagedInstanceResources } from "../../components/ManagedInstanceResources";
import { MemoryClerks } from "../../components/MemoryClerks";
import { NativeReference, NativeValue } from "../../components/NativeObservationFields";
import { ObservationExplanationIssue, ObservationSourceIssue, observationReadIssue } from "../../components/ObservationList";
import { PageServerReads, pageServerReadIssue } from "../../components/PageServerReads";
import { PoolSettings } from "../../components/PoolSettings";
import { SuspectPageHistory } from "../../components/SuspectPageHistory";
import { TableMemory } from "../../components/TableMemory";
import { TempdbMetadataMemory } from "../../components/TempdbMetadataMemory";
import type { IndexStat } from "../../gen/IndexStat";
import type { JobEntry } from "../../gen/JobEntry";
import type { JobExecutionTime } from "../../gen/JobExecutionTime";
import type { JobsSnapshot } from "../../gen/JobsSnapshot";
import type { NativeActivityIdentity } from "../../gen/NativeActivityIdentity";
import type { OperationalFact } from "../../gen/OperationalFact";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { SourceOutcome } from "../../gen/SourceOutcome";
import type { SourceState } from "../../gen/SourceState";
import type { TableStat } from "../../gen/TableStat";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import { FullText } from "../schema-table/FullText";
import type { NativeEngineViews } from "../engine-registry";
import { CdcEnrollment } from "./CdcEnrollment";
import { ColumnstoreConfiguration } from "./ColumnstoreConfiguration";
import {
  cachedRuntime,
  changeCapture,
  hyperscaleLogComponents as hyperscaleLogComponentsRead,
  managedInstanceResources as managedInstanceResourcesReadOf,
  numaNodes as numaNodesRead,
  poolSettings as poolSettingsReadOf,
  processCpuOriginals,
  queryCompilation,
  suspectPages as suspectPagesRead,
  tempdbMetadataMemory as tempdbMetadataReadOf,
} from "./facts";
import { IndexConfiguration } from "./IndexConfiguration";
import { QueryCompilation } from "./QueryCompilation";
import { StorageConfiguration } from "./StorageConfiguration";
import { TemporalConfiguration } from "./TemporalConfiguration";

export const AGENT_JOB_SOURCES = [
  SOURCE_IDS.MSSQL_AGENT_JOBS,
  SOURCE_IDS.MSSQL_AGENT_STEPS,
  SOURCE_IDS.MSSQL_AGENT_HISTORY,
  SOURCE_IDS.MSSQL_AGENT_CONTEXT,
] as const;

function mssqlHealthState(report: Report) {
  const sources = report.snapshot.sources ?? [];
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

export const mssqlViews: NativeEngineViews = {
  hasInstanceResourceOriginals: (snapshot: Snapshot) => processCpuOriginals(snapshot).length > 0,
  hasHealthEvidence: (report: Report) => {
    const s = mssqlHealthState(report);
    return [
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
      s.cdcHistory.issue, s.changeFeedHistory.issue, s.compilationIssue, s.completedSpillIssue,
      s.suspectIssue, s.memoryClerkIssue, s.tempdbMetadataIssue, s.hyperscaleLogIssue, s.pageServerIssue,
    ].some(Boolean);
  },
  HealthPanels: MssqlHealthPanels,
  SchemaTableHeaderPanels: MssqlSchemaTableHeaderPanels,
  SchemaIndexRows: MssqlSchemaIndexRows,
  matchCleanupFact: (fact?: OperationalFact) => {
    if (fact?.kind === "mssql-persistent-version-store") {
      return { detail: <dl><NativeValue label={t("ui.cleanup.native_columns")} value={<code>{fact.data.available_columns.join(", ")}</code>} /></dl> };
    }
    if (fact?.kind === "mssql-cleanup-horizon") {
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
  resolveJobsHeader: (evidence: JobsSnapshot | null, sources: SourceOutcome[]) => {
    if (evidence?.kind === "mssql-agent" || (!evidence && sources.some((o) => AGENT_JOB_SOURCES.some((s) => s === o.source)))) {
      return { source: AGENT_JOB_SOURCES[0], scope: t("view.mssql_agent_jobs.ui.scope"), title: t("view.mssql_agent_jobs.title") };
    }
    return null;
  },
  matchJobEntry: (entry: JobEntry, fact: OperationalFact) => {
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
};
