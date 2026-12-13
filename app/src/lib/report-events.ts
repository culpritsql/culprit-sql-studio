import type { Changes as WorkloadChanges } from "../gen/Changes";
import type { EventLog } from "../gen/EventLog";
import type { JobsReport } from "../gen/JobsReport";

/** Use the timeline and scheduler contracts selected by the desktop roster. */
export type ChangeEvent = EventLog["events"][number];
export type JobExecutionProjection = JobsReport["executions"];
export type JobExecution = JobExecutionProjection["entries"][number];
export type Changes = WorkloadChanges<JobExecution["reference"]["native"]>;
