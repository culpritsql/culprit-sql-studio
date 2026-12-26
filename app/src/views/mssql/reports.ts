import type { MssqlReport } from "../../gen/MssqlReport";
import type { NativeDetail } from "../../gen/NativeDetail";
import type { PageWaitObservation } from "./facts";

// The admitted sections bind each portable record to its capture, context and evidence types.
type NativeBody<K extends NativeDetail["kind"]> = Extract<NativeDetail, { kind: K }>["body"];
type OwnBody<K extends MssqlReport["kind"]> = Extract<MssqlReport, { kind: K }>["body"];

export type CdcReport = OwnBody<"cdc">[number];
export type ChangeFeedReport = OwnBody<"change_feed">[number];
export type DatabasePropertiesReport = NativeBody<"database_properties">;
export type FullTextPopulationReport = OwnBody<"full_text_populations">[number];
export type IndexConfigurationReport = NativeBody<"index_configuration">[number];
export type IndexedViewsReport = NativeBody<"indexed_views">[number];
export type PageServerReadReport = NativeBody<"page_server_reads">;
export type PageServerReadEntry = PageServerReadReport["entries"][number];
export type StorageReport = NativeBody<"storage">;
export type TableMemoryReport = OwnBody<"table_memory">[number];

export type InstanceResourceReport = NativeBody<"instance_resources">;
export type NumaNodeReport = NonNullable<InstanceResourceReport["numa_nodes"]>;
export type PerformanceCounterReport = NativeBody<"performance_counters">[number];

export type CompilationReport = NativeBody<"query_compilation">;
export type QueryStoreStatementExplanation = NonNullable<CompilationReport["entries"][number]["statement"]>;
export type CompletedSpillReport = NativeBody<"completed_spills">;
export type CompletedSpillEntry = CompletedSpillReport["entries"][number];
export type CompletedSpillReference = CompletedSpillEntry["observation"];

export type MappedPageTarget = NonNullable<PageWaitObservation["target"]>;
export type PageWaitReport = NativeBody<"page_waits">;
export type PageWaitExplanation = PageWaitReport["entries"][number];
export type PageWaitRecordedRequest = NonNullable<PageWaitExplanation["recorded_request"]>;
