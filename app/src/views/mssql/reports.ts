import type { NativeDetail } from "../../gen/NativeDetail";
import type { SharedDetail } from "../../gen/SharedDetail";
import type { PageWaitObservation } from "./facts";

// The admitted sections bind each portable record to its capture, context and evidence types.
type NativeBody<K extends NativeDetail["kind"]> = Extract<NativeDetail, { kind: K }>["body"];

export type CdcReport = NativeBody<"cdc">[number];
export type ChangeFeedReport = NativeBody<"change_feed">[number];
export type DatabasePropertiesReport = NativeBody<"database_properties">;
export type FullTextPopulationReport = NativeBody<"full_text_populations">[number];
export type IndexConfigurationReport = NativeBody<"index_configuration">[number];
export type IndexedViewsReport = NativeBody<"indexed_views">[number];
export type PageServerReadReport = NativeBody<"page_server_reads">;
export type PageServerReadEntry = PageServerReadReport["entries"][number];
export type QueryRuntimeFragmentReport = NativeBody<"runtime_fragments">;
export type QueryWaitFragmentReport = NativeBody<"query_wait_fragments">;
export type StorageReport = NativeBody<"storage">;
export type TableMemoryReport = NativeBody<"table_memory">[number];

export type ConfiguredLogRateReport = Extract<SharedDetail, { kind: "configured_log_rates" }>["body"];
export type HyperscaleLogComponentReport = NativeBody<"hyperscale_log_components">;
export type InstanceResourceReport = NativeBody<"instance_resources">;
export type MemoryClerkReport = NativeBody<"memory_clerks">;
export type NumaNodeReport = NonNullable<InstanceResourceReport["numa_nodes"]>;
export type PerformanceCounterReport = NativeBody<"performance_counters">[number];
export type PoolSettingsReport = NativeBody<"pool_settings">;
export type TempdbMetadataMemoryReport = NativeBody<"tempdb_metadata_memory">;

export type CompilationReport = NativeBody<"query_compilation">;
export type QueryStoreStatementExplanation = NonNullable<CompilationReport["entries"][number]["statement"]>;
export type CompletedSpillReport = NativeBody<"completed_spills">;
export type CompletedSpillEntry = CompletedSpillReport["entries"][number];
export type CompletedSpillReference = CompletedSpillEntry["observation"];

export type MappedPageTarget = NonNullable<PageWaitObservation["target"]>;
export type PageWaitReport = NativeBody<"page_waits">;
export type PageWaitExplanation = PageWaitReport["entries"][number];
export type PageWaitRecordedIncident = NonNullable<PageWaitReport["recorded_incident"]>;
export type PageWaitRecordedRequest = NonNullable<PageWaitExplanation["recorded_request"]>;
