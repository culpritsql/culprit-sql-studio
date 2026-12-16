import { EvidenceOrIssue } from "../../components/EvidenceOrIssue";
import { GroupPanels, type HealthLayout, type HealthPanelsProps } from "../../components/health-groups";
import { t } from "../../lib/i18n";
import { ChangeCaptureHistory } from "./ChangeCaptureHistory";
import { CompilerAdmission } from "./CompilerAdmission";
import { CompletedSpills } from "./CompletedSpills";
import { DatabaseProperties } from "./DatabaseProperties";
import { FullTextPopulations } from "./FullTextPopulations";
import { mssqlHealthState } from "./health";
import { HyperscaleLogComponents } from "./HyperscaleLogComponents";
import { IndexConfigurations } from "./IndexConfigurations";
import { IndexedViews } from "./IndexedViews";
import { InstanceResources } from "./InstanceResources";
import { ManagedInstanceResources } from "./ManagedInstanceResources";
import { MemoryClerks } from "./MemoryClerks";
import { PageServerReads } from "./PageServerReads";
import { PageWaitTargets } from "./PageWaitTargets";
import { PoolSettings } from "./PoolSettings";
import { QueryCompilation } from "./QueryCompilation";
import { RetainedMemoryFailures } from "./RetainedMemoryFailures";
import { StorageEvidence } from "./StorageEvidence";
import { TableMemory } from "./TableMemory";
import { TaskSpace } from "./TaskSpace";
import { TempdbMetadataMemory } from "./TempdbMetadataMemory";

type Row = { health: ReturnType<typeof mssqlHealthState>; snapshot: string };

// ── CPU and memory ──

function MemoryFailuresRow({ health: s }: Row) {
  return <EvidenceOrIssue title={t("view.memory_failures.title")} issue={s.memoryIssue}
    evidence={s.memoryFailures && s.memoryReport && <RetainedMemoryFailures key={`retained-memory-failures:${s.memoryFailures.observed_until}`} evidence={s.memoryFailures} report={s.memoryReport} />} />;
}

function MemoryClerksRow({ health: s, snapshot }: Row) {
  return <EvidenceOrIssue title={t("collected.memory_clerks.title")} issue={s.memoryClerkIssue}
    evidence={s.memoryClerks && <MemoryClerks key={`memory-clerks:${snapshot}`} report={s.memoryClerks} />}
    unexplained={s.memoryClerkRecorded ? t("collected.memory_clerks.invalid") : null} />;
}

function TableMemoryRow({ health: s, snapshot }: Row) {
  return s.tableMemory.length > 0 && <TableMemory key={`table-memory:${snapshot}`} reports={s.tableMemory} />;
}

function TempdbMetadataRow({ health: s, snapshot }: Row) {
  return <EvidenceOrIssue title={t("view.tempdb_metadata_memory.title")} issue={s.tempdbMetadataIssue}
    evidence={s.tempdbMetadataMemory && <TempdbMetadataMemory key={`tempdb-metadata-memory:${snapshot}`} report={s.tempdbMetadataMemory} />}
    unexplained={s.tempdbMetadataRecorded ? t("view.tempdb_metadata_memory.invalid") : null} />;
}

function NumaNodesRow({ health: s, snapshot }: Row) {
  return <EvidenceOrIssue title={t("view.numa_nodes.title")}
    evidence={s.numaNodes.length > 0 && s.numaNodes.map((nodes, index) => <InstanceResources key={`numa-nodes:${snapshot}:${index}`} report={nodes} />)}
    unexplained={s.numaRecorded ? t("view.numa_nodes.invalid") : null} />;
}

function PoolSettingsRow({ health: s, snapshot }: Row) {
  return <EvidenceOrIssue title={t("view.pool_settings.title")}
    evidence={s.poolSettings && <PoolSettings key={`pool-settings:${snapshot}`} report={s.poolSettings} />}
    unexplained={s.poolSettingsRead ? t("view.pool_settings.invalid") : null} />;
}

function ManagedInstanceRow({ health: s, snapshot }: Row) {
  const read = s.managedInstanceResourcesRead;
  const key = read?.kind === "captured" ? read.read.origin.capture.manifest_sha256 : snapshot;
  return <EvidenceOrIssue title={t("view.mi_resources.title")}
    evidence={s.managedInstanceResources && <ManagedInstanceResources key={`managed-instance-resources:${key}`} report={s.managedInstanceResources} />}
    unexplained={read ? t("view.mi_resources.invalid") : null} />;
}

// ── Queries and waits ──

function PageWaitsRow({ health: s }: Row) {
  return <EvidenceOrIssue title={t("view.page_waits.title")} issue={s.pageIssue}
    evidence={s.pageWaits && s.pageReport && <PageWaitTargets key={`page-wait-targets:${s.pageWaits.observed_until}`} evidence={s.pageWaits} report={s.pageReport} />} />;
}

function CompilationRow({ health: s }: Row) {
  return <EvidenceOrIssue title={t("view.compilation.title")} issue={s.compilationIssue}
    evidence={s.compilation && s.compilationReport && <QueryCompilation key={`query-compilation:${s.compilation.observed_until}`} evidence={s.compilation} report={s.compilationReport} />} />;
}

function CompilerAdmissionRow({ health: s, snapshot }: Row) {
  return <EvidenceOrIssue title={t("view.compiler_admission.title")} issue={s.compilerAdmissionIssue}
    evidence={s.compilerAdmission && s.compilerAdmissionReport && <CompilerAdmission key={`compiler-admission:${snapshot}`} evidence={s.compilerAdmission} report={s.compilerAdmissionReport} />} />;
}

function CompletedSpillsRow({ health: s, snapshot }: Row) {
  return <EvidenceOrIssue title={t("view.completed_spills.title")} issue={s.completedSpillIssue}
    evidence={s.completedSpillRead && s.completedSpillReport && <CompletedSpills key={`completed-spills:${snapshot}`} report={s.completedSpillReport} />}
    unexplained={s.completedSpillUnexplained ? t("view.completed_spills.invalid") : null} />;
}

// ── Storage and space ──

function StorageRow({ health: s, snapshot }: Row) {
  return <EvidenceOrIssue title={t("view.storage.title")} issue={s.storageIssue}
    evidence={s.storage && <StorageEvidence key={`storage-evidence:${snapshot}`} report={s.storage} />}
    unexplained={s.storageRead ? t("view.storage.invalid") : null} />;
}

function TaskSpaceRow({ health: s }: Row) {
  return <EvidenceOrIssue title={t("view.task_space.title")} issue={s.taskIssue}
    evidence={s.tasks && s.taskReport && <TaskSpace key={`task-space:${s.tasks.observed_until}`} evidence={s.tasks} report={s.taskReport} />} />;
}

function HyperscaleLogRow({ health: s, snapshot }: Row) {
  return <EvidenceOrIssue title={t("view.hyperscale_log_components.title")} issue={s.hyperscaleLogIssue}
    evidence={s.hyperscaleLogComponents && <HyperscaleLogComponents key={`hyperscale-log-components:${snapshot}`} report={s.hyperscaleLogComponents} />}
    unexplained={s.hyperscaleLogRead || s.hyperscaleLogRecorded ? t("view.hyperscale_log_components.invalid") : null} />;
}

function PageServerReadsRow({ health: s, snapshot }: Row) {
  return <EvidenceOrIssue title={t("view.page_server_reads.title")} issue={s.pageServerIssue}
    evidence={s.pageServerReads && <PageServerReads key={`page-server-reads:${snapshot}`} report={s.pageServerReads} />}
    unexplained={s.pageServerCarrier ? t("view.page_server_reads.invalid") : null} />;
}

// ── Replication and change capture ──

function CdcRow({ health: s }: Row) {
  return <ChangeCaptureHistory title={t("view.change_capture.history.cdc")} reports={s.cdcHistory.reports} unexplained={s.cdcHistory.unexplained} />;
}

function ChangeFeedRow({ health: s }: Row) {
  return <ChangeCaptureHistory title={t("view.change_capture.history.change_feed")} reports={s.changeFeedHistory.reports} unexplained={s.changeFeedHistory.unexplained} />;
}

// ── Configuration and cleanup ──

function DatabasePropertiesRow({ health: s, snapshot }: Row) {
  return <EvidenceOrIssue title={t("view.database_properties.title")} issue={s.databasePropertiesIssue}
    evidence={s.databaseProperties && <DatabaseProperties key={`database-properties:${snapshot}`} report={s.databaseProperties} />}
    unexplained={s.databasePropertiesRead || s.databasePropertiesRecorded ? t("view.database_properties.invalid") : null} />;
}

function IndexConfigurationsRow({ health: s, snapshot }: Row) {
  return <IndexConfigurations key={`index-configurations:${snapshot}`} reports={s.indexConfiguration} />;
}

function IndexedViewsRow({ health: s, snapshot }: Row) {
  return <IndexedViews key={`indexed-views:${snapshot}`} reports={s.indexedViews} />;
}

function FullTextPopulationsRow({ health: s, snapshot }: Row) {
  return s.fullTextPopulations.length > 0 && <FullTextPopulations key={`full-text-populations:${snapshot}`} reports={s.fullTextPopulations} />;
}

/** Where each SQL Server source sits in Health: one row per source, under the question it answers. */
const MSSQL_HEALTH: HealthLayout<Row> = {
  "cpu-memory": {
    "allocation-failures": MemoryFailuresRow,
    "memory-clerks": MemoryClerksRow,
    "table-memory": TableMemoryRow,
    "tempdb-metadata": TempdbMetadataRow,
    "numa-nodes": NumaNodesRow,
    "pool-settings": PoolSettingsRow,
    "managed-instance": ManagedInstanceRow,
  },
  queries: {
    "page-waits": PageWaitsRow,
    compilation: CompilationRow,
    "compiler-admission": CompilerAdmissionRow,
    "completed-spills": CompletedSpillsRow,
  },
  storage: {
    storage: StorageRow,
    "task-space": TaskSpaceRow,
    "hyperscale-log": HyperscaleLogRow,
    "page-server-reads": PageServerReadsRow,
  },
  replication: { cdc: CdcRow, "change-feed": ChangeFeedRow },
  maintenance: {
    properties: DatabasePropertiesRow,
    "index-configurations": IndexConfigurationsRow,
    "indexed-views": IndexedViewsRow,
    "full-text-populations": FullTextPopulationsRow,
  },
};

export function MssqlHealthPanels({ report, group }: HealthPanelsProps) {
  return <GroupPanels layout={MSSQL_HEALTH} group={group} props={{ health: mssqlHealthState(report), snapshot: report.snapshot.id }} />;
}
