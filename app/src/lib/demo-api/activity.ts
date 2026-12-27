import type { Ability } from "../../gen/Ability";
import type { Engine } from "../../gen/Engine";
import type { ActivityApi } from "../api/activity";
import type { DashboardLive } from "../../gen/DashboardLive";
import { sessionActionIsCurrent } from "../session-actions";
import { t } from "../i18n";
import { sessionActions } from "../engines";
import { delay, unsupported } from "./availability";
import { dashboardLiveSample, deadlockSample, liveSample, waitsSample } from "./fixtures";
import type { DemoWorkspace } from "./workspace";

const DEADLOCKS = "deadlocks" satisfies Ability;

export function demoActivity(
  { knownConnection, savedConnection, reportName, displayedReport }: Pick<DemoWorkspace, "knownConnection" | "savedConnection" | "reportName" | "displayedReport">,
  fallbackEngine: Engine,
): ActivityApi {
  const endedSessions = new Map<string, Set<string>>();
  async function liveView(name: string): Promise<DashboardLive> {
    const connection = knownConnection(name, "sessions");
    const samples = await liveSample();
    const captured = samples?.[reportName(name)] ?? samples?.[connection?.engine ?? fallbackEngine];
    const ended = endedSessions.get(name) ?? new Set<string>();
    const key = JSON.stringify((captured?.sessions ?? []).filter((s) => !ended.has(s.id)).map((s) => s.id).sort());
    const view = (await dashboardLiveSample())[reportName(name)]?.[key];
    if (!view?.live) return unsupported();
    const production = connection?.environment === "production";
    return {
      ...view,
      live: {
        ...view.live,
        taken_at: new Date().toISOString(),
        session_actions: production || !connection ? [] : view.live.session_actions.filter((action) => sessionActions(connection.engine).includes(action)),
        session_actions_note: production ? t("ui.demo_api.production_sessions") : view.live.session_actions_note ?? (!view.live.session_actions.length ? t("model.session_action.unavailable") : null),
      },
    };
  }
  return {
    waits: async (target, reportId) => {
      const { name } = savedConnection(target);
      if (!displayedReport(name, reportId)) return unsupported();
      return (await waitsSample())?.reports[reportName(name)] ?? null;
    },
    // The demo replays a sample captured from the demo database, at a tenth of the real time.
    waitSample: async ({ name }, seconds) => {
      knownConnection(name, "wait_sample");
      const sample = (await waitsSample())?.samples[reportName(name)];
      await delay(seconds * 100);
      return sample ? { ...sample, taken_at: new Date().toISOString() } : unsupported();
    },
    dashboardLive: async (target, dashboard) => {
      const { name } = savedConnection(target);
      const view = await liveView(name);
      const now = view.dashboard.tiles.find((t) => t.key === "now")!;
      return {
        ...view,
        dashboard: { ...dashboard, headline: view.dashboard.headline, attention: view.dashboard.attention, tiles: dashboard.tiles.map((t) => t.key === "now" ? now : t) },
      };
    },
    live: async ({ name }) => (await liveView(name)).live!,
    interruptSession: async (request) => {
      await delay(300);
      const name = request.route.connection;
      const live = (await liveView(name)).live;
      if (!live) return unsupported();
      const eligible = live.sessions.filter((session) => sessionActionIsCurrent(request, name, live.session_action_route ?? null, session, live.session_actions));
      if (eligible.length !== 1) throw { code: "invalid_input", message: t("model.session_action.changed"), hint: t("model.session_action.changed_hint") };
      if (request.action === "terminate") endedSessions.set(name, new Set([...(endedSessions.get(name) ?? []), eligible[0]!.id]));
      return "signal-sent";
    },
    deadlocks: async ({ name }, sinceHours) => {
      const engine = knownConnection(name, DEADLOCKS)?.engine ?? fallbackEngine;
      const samples = await deadlockSample();
      const sample = samples?.[reportName(name)] ?? samples?.[engine];
      return sample ? { ...sample, since_hours: sinceHours } : { scope: null, deadlocks: [], source: "demo", since_hours: sinceHours, counted: null, counted_since: null, note: null };
    },
    parseDeadlock: () =>
      Promise.reject({
        code: "unsupported",
        message: t("ui.demo_api.pasted_deadlock"),
        hint: null,
      }),
  };
}
