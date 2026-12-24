import type { ChangeRequest } from "../../gen/ChangeRequest";
import type { Changes } from "../report-events";
import type { CloudSignals } from "../../gen/CloudSignals";
import type { EventLog } from "../../gen/EventLog";
import type { EventsRequest } from "../../gen/EventsRequest";
import type { Mark } from "../../gen/Mark";
import type { Invoke } from "../owned-requests";
import { savedConnectionTarget, type SavedConnectionTarget } from "../saved-target";

export interface TimelineApi {
  /** What changed between two periods: Query Store intervals, or Culprit's own scans. */
  changes(connection: SavedConnectionTarget, request: ChangeRequest): Promise<Changes>;
  /** What changed around a connection: marks, schema, settings, restarts and cloud throttling. */
  events(connection: SavedConnectionTarget, request: EventsRequest): Promise<EventLog>;
  /** What the cloud measured for the server (CloudWatch, Azure Monitor); `unsupported` for other hosts. */
  cloud(connection: SavedConnectionTarget, request: EventsRequest): Promise<CloudSignals>;
  /** Put a moment (a deploy, a migration) on the connection's timeline. */
  mark(connection: SavedConnectionTarget, text: string, at: string | null): Promise<Mark>;
  unmark(connection: SavedConnectionTarget, id: string): Promise<Mark>;
}

export function desktopTimeline(invoke: Invoke): TimelineApi {
  return {
    changes: (connection, request) => invoke("changes", { target: savedConnectionTarget(connection), request }),
    events: (connection, request) => invoke("events", { target: savedConnectionTarget(connection), request }),
    cloud: (connection, request) => invoke("cloud", { target: savedConnectionTarget(connection), request }),
    mark: (connection, text, at) => invoke("mark", { target: savedConnectionTarget(connection), text, at }),
    unmark: (connection, id) => invoke("unmark", { target: savedConnectionTarget(connection), id }),
  };
}
