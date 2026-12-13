import { sectionBody } from "../../lib/report-sections";
import type { ReactNode } from "react";
import { CDC_HISTORY_SOURCES, CHANGE_FEED_HISTORY_SOURCES, changeCaptureHistoryState } from "./ChangeCaptureHistory";
import { NativeReference, NativeValue } from "../../components/NativeObservationFields";
import { observationReadIssue } from "../../components/ObservationList";
import { pageServerReadIssue } from "./PageServerReads";
import type { NativeActivityIdentity } from "../../gen/NativeActivityIdentity";
import type { ObservationBody } from "../../gen/ObservationBody";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import { configuredLogRateHealth } from "./ConfiguredLogRates";
import {
  cachedRuntime,
  changeCapture,
  cleanupReads,
  compilerAdmission as compilerAdmissionRead,
  databasePropertiesRead as databasePropertiesReadOf,
  hyperscaleLogComponents as hyperscaleLogComponentsRead,
  managedInstanceResources as managedInstanceResourcesReadOf,
  memoryFailures as memoryFailuresRead,
  numaNodes as numaNodesRead,
  pageWaits as pageWaitsRead,
  poolSettings as poolSettingsReadOf,
  processCpuOriginals,
  queryCompilation,
  storageRead as storageReadOf,
  taskSpace as taskSpaceRead,
  tempdbMetadataMemory as tempdbMetadataReadOf,
} from "./facts";
import { instanceHealth } from "./InstanceHealth";
import { memoryFailureReadIssue } from "./RetainedMemoryFailures";
import type { HealthReader } from "../health-evidence";

export function mssqlHealthState(report: Report) {
  const sources = report.snapshot.sources ?? [];
  const memoryFailures = memoryFailuresRead(report.snapshot);
  const memoryReport = sectionBody(report, "native", "memory_failures");
  const memoryIssue = memoryFailureReadIssue(memoryFailures?.source, sources, report.snapshot.scan_request?.collect_memory_failures === true);
  const pageWaits = pageWaitsRead(report.snapshot);
  const pageReport = sectionBody(report, "native", "page_waits");
  const pageIssue = observationReadIssue(pageWaits?.source ?? SOURCE_IDS.PAGE_WAIT_TARGETS, sources, report.snapshot.scan_request?.collect_page_wait_targets === true);
  const tasks = taskSpaceRead(report.snapshot);
  const taskReport = sectionBody(report, "native", "task_space");
  const taskIssue = observationReadIssue(tasks?.source ?? SOURCE_IDS.TASK_SPACE, sources, report.snapshot.scan_request?.collect_task_space === true);
  const compilerAdmission = compilerAdmissionRead(report.snapshot);
  const compilerAdmissionReport = sectionBody(report, "native", "compiler_admission");
  const compilerAdmissionIssue = observationReadIssue(compilerAdmission?.source ?? SOURCE_IDS.COMPILATION_GATEWAYS, sources);
  const storage = sectionBody(report, "native", "storage");
  const storageRead = storageReadOf(report.snapshot);
  const storageIssue = observationReadIssue(SOURCE_IDS.FILE_CAPACITY, sources, Boolean(storageRead));
  const databaseProperties = sectionBody(report, "native", "database_properties");
  const databasePropertiesRead = databasePropertiesReadOf(report.snapshot);
  const databasePropertiesRecorded = sources.some((source) => source.source === SOURCE_IDS.DATABASE_PROPERTIES);
  const databasePropertiesIssue = observationReadIssue(SOURCE_IDS.DATABASE_PROPERTIES, sources, Boolean(databasePropertiesRead || databasePropertiesRecorded));
  const compilation = queryCompilation(report.snapshot);
  const compilationReport = sectionBody(report, "native", "query_compilation");
  const compilationIssue = observationReadIssue(compilation?.source ?? SOURCE_IDS.QUERY_COMPILATION, sources);
  const completedSpillRead = cachedRuntime(report.snapshot);
  const completedSpillReport = sectionBody(report, "native", "completed_spills");
  const completedSpillIssue = observationReadIssue(SOURCE_IDS.STATEMENT_RUNTIME_CACHE, sources);
  const completedSpillUnexplained = Boolean((completedSpillRead || completedSpillReport) && !(completedSpillRead && completedSpillReport));
  const hyperscaleLogComponents = sectionBody(report, "native", "hyperscale_log_components");
  const hyperscaleLogRead = hyperscaleLogComponentsRead(report.snapshot);
  const hyperscaleLogRecorded = sources.some((s) => s.source === SOURCE_IDS.HYPERSCALE_LOG_COMPONENTS);
  const hyperscaleLogIssue = observationReadIssue(SOURCE_IDS.HYPERSCALE_LOG_COMPONENTS, sources, hyperscaleLogRecorded);
  const numaNodes = sectionBody(report, "native", "numa_nodes") ?? [];
  const numaRecorded = numaNodesRead(report.snapshot).length > 0 || sources.some((s) => s.source === SOURCE_IDS.MSSQL_CPU_NODES || s.source === SOURCE_IDS.MSSQL_MEMORY_NODES);
  const poolSettings = sectionBody(report, "native", "pool_settings");
  const poolSettingsRead = poolSettingsReadOf(report.snapshot);
  const capture = changeCapture(report.snapshot);
  const cdcHistory = changeCaptureHistoryState(sectionBody(report, "native", "cdc"), capture.cdc.length, CDC_HISTORY_SOURCES, sources);
  const changeFeedHistory = changeCaptureHistoryState(sectionBody(report, "native", "change_feed"), capture.change_feed.length, CHANGE_FEED_HISTORY_SOURCES, sources);
  const indexConfiguration = sectionBody(report, "native", "index_configuration") ?? [];
  const indexedViews = sectionBody(report, "native", "indexed_views") ?? [];
  const tableMemory = sectionBody(report, "native", "table_memory") ?? [];
  const managedInstanceResources = sectionBody(report, "native", "managed_instance_resources");
  const managedInstanceResourcesRead = managedInstanceResourcesReadOf(report.snapshot);
  const fullTextPopulations = sectionBody(report, "native", "full_text_populations") ?? [];
  const tempdbMetadataMemory = sectionBody(report, "native", "tempdb_metadata_memory");
  const tempdbMetadataRead = tempdbMetadataReadOf(report.snapshot);
  const tempdbMetadataRecorded = Boolean(tempdbMetadataRead) || sources.some((s) => s.source === SOURCE_IDS.TEMPDB_METADATA_MEMORY);
  const tempdbMetadataIssue = observationReadIssue(SOURCE_IDS.TEMPDB_METADATA_MEMORY, sources, tempdbMetadataRecorded);
  const memoryClerks = sectionBody(report, "native", "memory_clerks");
  const memoryClerkRecorded = sources.some((s) => s.source === SOURCE_IDS.MEMORY_CLERKS);
  const memoryClerkIssue = observationReadIssue(SOURCE_IDS.MEMORY_CLERKS, sources, memoryClerkRecorded);
  const pageServerReads = sectionBody(report, "native", "page_server_reads");
  const pageServerCarrier = report.snapshot.workload?.queries.some((query) => query.plans?.some((plan) => Boolean(plan.page_server_reads))) ?? false;
  const pageServerIssue = pageServerReadIssue(sources);
  return {
    memoryFailures, memoryReport, memoryIssue,
    pageWaits, pageReport, pageIssue,
    tasks, taskReport, taskIssue,
    compilerAdmission, compilerAdmissionReport, compilerAdmissionIssue,
    storage, storageRead, storageIssue,
    databaseProperties, databasePropertiesRead, databasePropertiesRecorded, databasePropertiesIssue,
    compilation, compilationReport, compilationIssue,
    completedSpillRead, completedSpillReport, completedSpillIssue, completedSpillUnexplained,
    hyperscaleLogComponents, hyperscaleLogRead, hyperscaleLogRecorded, hyperscaleLogIssue,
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

function TransactionContext({ session, transaction }: { session: NativeActivityIdentity | null; transaction: NativeActivityIdentity | null }) {
  const ref = (identity: NativeActivityIdentity | null): ReactNode =>
    identity && <NativeReference identity={{ id: identity.id, qualifiers: { generation: identity.generation } }} />;
  return <dl>
    <NativeValue label={t("ui.cleanup.native_session")} value={ref(session)} />
    <NativeValue label={t("ui.cleanup.native_transaction")} value={ref(transaction)} />
  </dl>;
}

export const health = Object.freeze<HealthReader>({
  configuredLogRateHealth,
  instanceHealth,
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
      s.numaNodes.length > 0, s.numaRecorded, s.cdcHistory.present, s.changeFeedHistory.present,
      s.compilation && s.compilationReport, s.completedSpillRead, s.completedSpillReport,
      s.indexConfiguration.length > 0, s.indexedViews.length > 0, s.tableMemory.length > 0, s.fullTextPopulations.length > 0,
      s.managedInstanceResources, s.managedInstanceResourcesRead,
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
      s.memoryClerkIssue, s.tempdbMetadataIssue, s.hyperscaleLogIssue, s.pageServerIssue,
    ].some(Boolean);
  },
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
});
