import type { Deadlock } from "../../gen/Deadlock";
import type { Dashboard } from "../../gen/Dashboard";
import type { DashboardLive } from "../../gen/DashboardLive";
import type { DeadlockReport } from "../../gen/DeadlockReport";
import type { LiveState } from "../../gen/LiveState";
import type { WaitSample as Sample } from "../../gen/WaitSample";
import type { WaitSampleCategory } from "../../gen/WaitSampleCategory";
import type { WaitsReport } from "../../gen/WaitsReport";
import type { SessionActionRequest } from "../../gen/SessionActionRequest";
import type { SessionActionOutcome } from "../../gen/SessionActionOutcome";
import type { Invoke } from "../owned-requests";
import { savedConnectionTarget, type SavedConnectionTarget } from "../saved-target";

export type WaitSample = Sample<WaitSampleCategory>;

export interface ActivityApi {
  /** Refresh sessions and their assessment while retaining this report's selected window. */
  dashboardLive(connection: SavedConnectionTarget, dashboard: Dashboard, binding: string): Promise<DashboardLive>;
  live(connection: SavedConnectionTarget, askedFor?: boolean): Promise<LiveState>;
  /** Where the displayed scan's database time went, by wait category with the queries behind each. */
  waits(connection: SavedConnectionTarget, reportId: string): Promise<WaitsReport | null>;
  /** What the server waits on right now, sampled for `seconds`. */
  waitSample(connection: SavedConnectionTarget, seconds: number, askedFor?: boolean): Promise<WaitSample>;
  interruptSession(request: SessionActionRequest, askedFor?: boolean): Promise<SessionActionOutcome>;
  /** Recent deadlocks on a connection, explained. */
  deadlocks(connection: SavedConnectionTarget, sinceHours: number, askedFor?: boolean): Promise<DeadlockReport>;
  /** Deadlocks in pasted text: SQL Server .xdl XML, InnoDB status, PostgreSQL log lines. */
  parseDeadlock(text: string): Promise<Deadlock[]>;
}

const DEADLOCKS_COMMAND = "deadlocks" satisfies keyof ActivityApi;

export function desktopActivity(invoke: Invoke): ActivityApi {
  return {
    dashboardLive: (connection, dashboard, binding) =>
      invoke("dashboard_live", { target: savedConnectionTarget(connection), reportId: dashboard.report_id, binding }),
    live: (connection, askedFor) => invoke("live", { target: savedConnectionTarget(connection), askedFor }),
    waits: (connection, reportId) => invoke("waits", { target: savedConnectionTarget(connection), reportId }),
    waitSample: (connection, seconds, askedFor) => invoke("wait_sample", { target: savedConnectionTarget(connection), seconds, askedFor }),
    interruptSession: (request, askedFor) => invoke("interrupt_session", { request, askedFor }),
    deadlocks: (connection, sinceHours, askedFor) => invoke(DEADLOCKS_COMMAND, { target: savedConnectionTarget(connection), sinceHours, askedFor }),
    parseDeadlock: (text) => invoke("parse_deadlock", { text }),
  };
}
