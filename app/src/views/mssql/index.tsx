import { sectionBody } from "../../lib/report-sections";
import { ChangeCaptureHistory } from "./ChangeCaptureHistory";
import { CompletedSpills } from "./CompletedSpills";
import { DatabaseProperties } from "./DatabaseProperties";
import { FullTextPopulations } from "./FullTextPopulations";
import { HyperscaleLogComponents } from "./HyperscaleLogComponents";
import { IndexConfigurations } from "./IndexConfigurations";
import { IndexedViews } from "./IndexedViews";
import { ManagedInstanceResources } from "./ManagedInstanceResources";
import { MemoryClerks } from "./MemoryClerks";
import { ObservationExplanationIssue, ObservationSourceIssue } from "../../components/ObservationList";
import { PageServerReads } from "./PageServerReads";
import { PageWaitTargets } from "./PageWaitTargets";
import { PoolSettings } from "./PoolSettings";
import { StorageEvidence } from "./StorageEvidence";
import { TableMemory } from "./TableMemory";
import { TaskSpace } from "./TaskSpace";
import { TempdbMetadataMemory } from "./TempdbMetadataMemory";
import type { IndexStat } from "../../gen/IndexStat";
import type { Report } from "../../gen/Report";
import type { SourceState } from "../../gen/SourceState";
import type { TableStat } from "../../gen/TableStat";
import { t } from "../../lib/i18n";
import type { EnginePanels } from "../engine-panels";
import { FullText } from "./FullText";
import { CachedGrantStatement } from "./CachedGrantStatement";
import { CdcEnrollment } from "./CdcEnrollment";
import { ColumnstoreConfiguration } from "./ColumnstoreConfiguration";
import { CompilerAdmission } from "./CompilerAdmission";
import { FindingEvidence } from "./FindingEvidence";
import { IndexConfiguration } from "./IndexConfiguration";
import { InstanceResources } from "./InstanceResources";
import { QueryCompilation } from "./QueryCompilation";
import { MemoryFailureSourceIssue, RetainedMemoryFailures } from "./RetainedMemoryFailures";
import { StorageConfiguration } from "./StorageConfiguration";
import { TableSignalFacts } from "./TableSignalFacts";
import { TemporalConfiguration } from "./TemporalConfiguration";
import { mssqlHealthState } from "./health";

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
    {s.compilation && s.compilationReport && <QueryCompilation key={`query-compilation:${s.compilation.observed_until}`} evidence={s.compilation} report={s.compilationReport} />}
    {!(s.compilation && s.compilationReport) && s.compilationIssue && <ObservationSourceIssue source={s.compilationIssue} title={t("view.compilation.title")} />}
    {s.completedSpillRead && s.completedSpillReport && <CompletedSpills key={`completed-spills:${report.snapshot.id}`} report={s.completedSpillReport} />}
    {!(s.completedSpillRead && s.completedSpillReport) && s.completedSpillIssue && <ObservationSourceIssue source={s.completedSpillIssue} title={t("view.completed_spills.title")} />}
    {s.completedSpillUnexplained && !s.completedSpillIssue && <ObservationExplanationIssue title={t("view.completed_spills.title")} reason={t("view.completed_spills.invalid")} />}
    {s.hyperscaleLogComponents && <HyperscaleLogComponents key={`hyperscale-log-components:${report.snapshot.id}`} report={s.hyperscaleLogComponents} />}
    {!s.hyperscaleLogComponents && s.hyperscaleLogIssue && <ObservationSourceIssue source={s.hyperscaleLogIssue} title={t("view.hyperscale_log_components.title")} />}
    {!s.hyperscaleLogComponents && (s.hyperscaleLogRead || s.hyperscaleLogRecorded) && !s.hyperscaleLogIssue && <ObservationExplanationIssue title={t("view.hyperscale_log_components.title")} reason={t("view.hyperscale_log_components.invalid")} />}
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
  const fullText = sectionBody(report, "native", "table_full_text");
  const fullTextEntries = fullText?.entries.filter((entry) => entry.schema === table.schema && entry.table === table.name) ?? [];
  const fullTextEntry = fullTextEntries.length === 1 ? fullTextEntries[0] : null;
  return <>
    <StorageConfiguration key={JSON.stringify(["storage", snapshot.id, table.schema, table.name, table.mssql?.storage_configuration ?? null])} engine={snapshot.server.engine} table={table} sourceState={sourceState} />
    <TemporalConfiguration key={JSON.stringify(["temporal", snapshot.id, table.schema, table.name, table.mssql?.temporal_configuration ?? null])} engine={snapshot.server.engine} table={table} sourceState={sourceState} report={sectionBody(report, "native", "table_temporal")} />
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

export const panels = Object.freeze<EnginePanels>({
  StatementGrantPanel: CachedGrantStatement,
  FindingEvidence,
  SchemaTableFacts: TableSignalFacts,
  HealthPanels: MssqlHealthPanels,
  SchemaTableHeaderPanels: MssqlSchemaTableHeaderPanels,
  SchemaIndexRows: MssqlSchemaIndexRows,
});
