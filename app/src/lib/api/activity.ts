import type { Deadlock } from "../../gen/Deadlock";
import type { Dashboard } from "../../gen/Dashboard";
import type { DashboardLive } from "../../gen/DashboardLive";
import type { DeadlockReport } from "../../gen/DeadlockReport";
import type { LiveState } from "../../gen/LiveState";
import type { WaitSample as Sample } from "../../gen/WaitSample";
import type { WaitStat } from "../../gen/WaitStat";
import type { WaitsReport } from "../../gen/WaitsReport";
import type { SessionActionRequest } from "../../gen/SessionActionRequest";
import type { SessionActionOutcome } from "../../gen/SessionActionOutcome";
import type { Invoke } from "../owned-requests";

export type WaitSample = Sample<WaitStat<string>>;

export interface ActivityApi {
  /** Refresh sessions and their assessment while retaining this report's selected window. */
  dashboardLive(name: string, dashboard: Dashboard, binding: string): Promise<DashboardLive>;
  live(name: string, askedFor?: boolean): Promise<LiveState>;
  /** Where the latest scan's database time went, by wait category with the queries behind each. */
  waits(name: string, windowMinutes: number | null, reportId?: string): Promise<WaitsReport | null>;
  /** What the server waits on right now, sampled for `seconds`. */
  waitSample(name: string, seconds: number, askedFor?: boolean): Promise<WaitSample>;
  interruptSession(request: SessionActionRequest, askedFor?: boolean): Promise<SessionActionOutcome>;
  /** Recent deadlocks on a connection, explained. */
  deadlocks(name: string, sinceHours: number, askedFor?: boolean): Promise<DeadlockReport>;
  /** Deadlocks in pasted text: SQL Server .xdl XML, InnoDB status, PostgreSQL log lines. */
  parseDeadlock(text: string): Promise<Deadlock[]>;
}

const DEADLOCKS_COMMAND = "deadlocks" satisfies keyof ActivityApi;

export function desktopActivity(invoke: Invoke): ActivityApi {
  return {
    dashboardLive: (name, dashboard, binding) => invoke("dashboard_live", { name, reportId: dashboard.report_id, binding }),
    live: (name, askedFor) => invoke("live", { name, askedFor }),
    waits: (name, windowMinutes, reportId) => invoke("waits", { name, windowMinutes, reportId }),
    waitSample: (name, seconds, askedFor) => invoke("wait_sample", { name, seconds, askedFor }),
    interruptSession: (request, askedFor) => invoke("interrupt_session", { request, askedFor }),
    deadlocks: (name, sinceHours, askedFor) => invoke(DEADLOCKS_COMMAND, { name, sinceHours, askedFor }),
    parseDeadlock: (text) => invoke("parse_deadlock", { text }),
  };
}
