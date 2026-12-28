import type { MssqlReport } from "../../gen/MssqlReport";
import type { PageWaitObservation } from "./facts";

// The admitted sections bind each portable record to its capture, context and evidence types.
type OwnBody<K extends MssqlReport["kind"]> = Extract<MssqlReport, { kind: K }>["body"];

export type CdcReport = OwnBody<"cdc">[number];
export type ChangeFeedReport = OwnBody<"change_feed">[number];
export type DatabasePropertiesReport = OwnBody<"database_properties">;
export type FullTextPopulationReport = OwnBody<"full_text_populations">[number];
export type IndexConfigurationReport = OwnBody<"index_configuration">[number];
export type IndexedViewsReport = OwnBody<"indexed_views">[number];
export type PageServerReadReport = OwnBody<"page_server_reads">;
export type PageServerReadEntry = PageServerReadReport["entries"][number];
export type StorageReport = OwnBody<"storage">;
export type TableMemoryReport = OwnBody<"table_memory">[number];

export type InstanceResourceReport = OwnBody<"instance_resources">;
export type NumaNodeReport = NonNullable<InstanceResourceReport["numa_nodes"]>;
export type PerformanceCounterReport = OwnBody<"performance_counters">[number];

export type CompilationReport = OwnBody<"query_compilation">;
export type QueryStoreStatementExplanation = NonNullable<CompilationReport["entries"][number]["statement"]>;
export type CompletedSpillReport = OwnBody<"completed_spills">;
export type CompletedSpillEntry = CompletedSpillReport["entries"][number];
export type CompletedSpillReference = CompletedSpillEntry["observation"];

export type MappedPageTarget = NonNullable<PageWaitObservation["target"]>;
export type PageWaitReport = OwnBody<"page_waits">;
export type PageWaitExplanation = PageWaitReport["entries"][number];
export type PageWaitRecordedRequest = NonNullable<PageWaitExplanation["recorded_request"]>;
