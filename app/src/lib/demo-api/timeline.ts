import type { CloudSignals } from "../../gen/CloudSignals";
import type { EventsRequest } from "../../gen/EventsRequest";
import type { Mark } from "../../gen/Mark";
import { demoCloud } from "../demo-cloud";
import { t } from "../i18n";
import type { TimelineApi } from "../api/timeline";
import type { ChangeEvent } from "../report-events";
import { delay, unsupported } from "./availability";
import { changesSample, eventsSample } from "./fixtures";
import type { DemoWorkspace } from "./workspace";

function timeRange(request: EventsRequest, defaultHours: number) {
  const end = request.end ? Date.parse(request.end) : Date.now();
  const start = request.start ? Date.parse(request.start) : end - (request.hours ?? defaultHours) * 3_600_000;
  return { start, end };
}

function markEvent(mark: Mark): ChangeEvent {
  return {
    id: `mark:${mark.id}:${mark.at}`,
    kind: "mark",
    source: "mark",
    action: null,
    at: mark.at,
    after: null,
    until: null,
    title: { text: mark.text },
    detail: null,
    table: null,
    object: null,
    minor: false,
    by: mark.by,
    mark_id: mark.id,
    job_execution: null,
  };
}

function throttleEvents(cloud: CloudSignals | null): ChangeEvent[] {
  if (!cloud) return [];
  return cloud.episodes.map((episode) => ({
    id: `throttle:${episode.kind}:${episode.start}`,
    kind: "throttle",
    source: "cloud",
    action: null,
    at: episode.start,
    after: null,
    until: episode.end,
    title: { text: episode.title },
    detail: { text: episode.detail },
    table: null,
    object: cloud.resource,
    minor: false,
    by: null,
    job_execution: null,
  }));
}

export function demoTimeline({ reportName, savedConnection }: Pick<DemoWorkspace, "reportName" | "savedConnection">): TimelineApi {
  const demoMarks = new Map<string, Mark[]>();
  return {
    changes: async ({ name }) => {
      await delay(350);
      const sample = (await changesSample())?.[reportName(name)];
      return sample ?? unsupported();
    },
    events: async ({ name }, request) => {
      const { start, end } = timeRange(request, 168);
      if (request.cloud) await delay(700);
      const fixture = (await eventsSample())?.[reportName(name)] ?? [];
      const marks = (demoMarks.get(name) ?? []).map(markEvent);
      const cloud = request.cloud ? demoCloud(reportName(name), start, end) : null;
      const events = [...fixture, ...marks, ...throttleEvents(cloud)]
        .filter((e) => Date.parse(e.until ?? e.at) >= start && Date.parse(e.after ?? e.at) <= end)
        .sort((a, b) => Date.parse(a.after ?? a.at) - Date.parse(b.after ?? b.at));
      return { connection: name, start: new Date(start).toISOString(), end: new Date(end).toISOString(), events, notes: [] };
    },
    cloud: async ({ name }, request) => {
      await delay(500);
      const { start, end } = timeRange(request, 24);
      return demoCloud(reportName(name), start, end) ?? Promise.reject({ code: "unsupported", message: t("ui.demo_api.not_cloud"), hint: null });
    },
    mark: async (target, text, at) => {
      const { name } = savedConnection(target);
      const mark: Mark = { id: `m${Date.now()}`, at: at ?? new Date().toISOString().replace(/\.\d+Z$/, "Z"), text: text.trim(), by: "app", created_at: new Date().toISOString() };
      demoMarks.set(name, [...(demoMarks.get(name) ?? []), mark]);
      return mark;
    },
    unmark: async (target, id) => {
      const { name } = savedConnection(target);
      const list = demoMarks.get(name) ?? [];
      const mark = list.find((m) => m.id === id);
      if (!mark) return Promise.reject({ code: "not_found", message: t("ui.demo_api.no_mark", { id }), hint: null });
      demoMarks.set(name, list.filter((m) => m.id !== id));
      return mark;
    },
  };
}
