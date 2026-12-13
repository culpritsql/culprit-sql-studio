import type { Report } from "../gen/Report";

/** Desktop reports retain the native observations selected by the snapshot owner. */
export type Workload = NonNullable<Report["snapshot"]["workload"]>;
export type QueryStat = Workload["queries"][number];
export type PlanVariant = QueryStat["plans"][number];
