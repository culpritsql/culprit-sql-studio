import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { ChangeEvent } from "../gen/ChangeEvent";
import type { Changes } from "../gen/Changes";
import { AroundThen, PeriodStrip, chartEvents } from "../components/ChangeTimeline";
import { partial } from "../test/fixtures";
import { t } from "./i18n";
import { eventRange, eventResults } from "./events";
import { ResourceFailure } from "../components/ResourceFailure";

function recorded(): ChangeEvent {
  return {
    id: "mark:native-event:2026-11-21T10:00:00Z", kind: "mark", source: "mark", action: null,
    at: "2026-11-21T10:00:00Z", after: null, until: null,
    title: { text: "raw <script>event-canary()</script>" }, detail: { text: "native <detail>" },
    table: null, object: null, minor: false, by: "native-owner", job_execution: null,
  };
}
function changes(events: ChangeEvent[]): Changes {
  return partial<Changes>({
    connection: "controlled", events, queries: [],
    baseline: { start: "2026-11-21T09:00:00Z", end: "2026-11-21T10:00:00Z" },
    recent: { start: "2026-11-21T10:00:00Z", end: "2026-11-21T11:00:00Z" },
  });
}

test("only an original mark with a store identifier offers removal", () => {
  const button = t("ui.change_timeline.remove_mark_named", { mark: "Release" });
  const html = (event: ChangeEvent) => renderToStaticMarkup(
    <AroundThen changes={changes([event])} onFocusQuery={() => {}} />,
  );
  const legacy = { ...recorded(), title: { text: "Release" } };
  const editable = { ...legacy, id: "opaque", mark_id: "Deploy:Blue" };
  expect(html(editable)).toContain(button);
  expect(html(legacy)).not.toContain(button);
  expect(html({ ...editable, source: "database" })).not.toContain(button);
  expect(html({ ...editable, kind: "restart" })).not.toContain(button);
});

test("saved event text renders as plain text and never guesses raw catalog keys or renders the source object", () => {
  const raw = recorded();
  const catalog = { ...recorded(), id: "restart:native:2026-11-21T10:00:00Z", kind: "restart" as const,
    source: "database" as const, title: { text: "Titre enregistré", source: { kind: "catalog" as const,
      key: "engine.history.restarted", arguments: {} } }, detail: { text: "" } };
  const html = renderToStaticMarkup(<AroundThen changes={changes([raw, catalog])} onFocusQuery={() => {}} />);
  expect(html).toContain("raw &lt;script&gt;event-canary()&lt;/script&gt;");
  expect(html).toContain("native &lt;detail&gt;");
  expect(html).toContain("Titre enregistré");
  expect(html).not.toContain("<script>");
  expect(html).not.toContain("[object Object]");
  expect(html).not.toContain("engine.history.restarted");
  const key = { ...raw, title: { text: "engine.history.restarted" } };
  expect(chartEvents([key])[0]!.title).toBe("engine.history.restarted");
});

test("chart and period labels preserve saved event keys and native bounds independently of display text", () => {
  const raw = recorded();
  const marker = chartEvents([raw])[0]!;
  expect(marker.id).toBe(raw.id);
  expect(marker.title).toBe(raw.title.text);
  expect(marker.from).toBe(Date.parse(raw.at));
  expect(marker.to).toBe(Date.parse(raw.at));
  expect(marker.exact).toBe(true);
  const html = renderToStaticMarkup(<PeriodStrip changes={changes([raw])} />);
  expect(html).toContain("raw &lt;script&gt;event-canary()&lt;/script&gt;");
  expect(html).not.toContain("[object Object]");
});


test("imported native XML events retain explicit artifact provenance and plain text without cloud or database authority", () => {
  const event: ChangeEvent = { ...recorded(), id: "native-event:artifact:0:2026-11-21T10:00:00Z", kind: "native-event", source: "imported-artifact", by: null };
  const html = renderToStaticMarkup(<AroundThen changes={changes([event])} onFocusQuery={() => {}} />);
  expect(html).toContain(t("ui.change_timeline.imported_artifact"));
  expect(html).not.toContain(t("ui.change_timeline.from_cloud"));
  expect(html).not.toContain(t("ui.change_timeline.dated_by_database"));
  expect(html).toContain("raw &lt;script&gt;event-canary()&lt;/script&gt;");
  expect(chartEvents([event])[0]!.kind).toBe("native-event");
});

test("an event scope requires a connection and a valid range before rounding to minutes", () => {
  expect(eventRange(null, 10, 20)).toBeNull();
  expect(eventRange("orders", Number.NaN, 30_000)).toBeNull();
  expect(eventRange("orders", 60_001, 60_000)).toBeNull();
  expect(eventRange("orders", 60_001, 60_001)).toBeNull();
  expect(eventRange("orders", 60_001, 120_001)).toEqual({
    connection: "orders", start: "1970-01-01T00:01:00.000Z", end: "1970-01-01T00:03:00.000Z",
  });
});

test("local events survive a failed cloud read alongside its public error, and clear on replacement", () => {
  const local = { connection: "orders", start: "first", end: "last", events: [recorded()], notes: [] };
  const full = { ...local, events: [recorded(), recorded()] };
  const ready = { status: "ready" as const, value: local };
  const loading = { status: "loading" as const };
  const error = { code: "internal" as const, message: "Cloud history <unavailable>", hint: null };
  const failure = { status: "error" as const, error };
  expect(eventResults(ready, loading)).toEqual({ log: local, error: null });
  expect(eventResults(ready, failure)).toEqual({ log: local, error });
  expect(eventResults(failure, { status: "ready", value: full })).toEqual({ log: full, error: null });
  expect(eventResults(loading, { status: "idle" })).toEqual({ log: null, error: null });
  expect(eventResults(failure, loading)).toEqual({ log: null, error });
  const html = renderToStaticMarkup(<ResourceFailure error={error} retry={() => {}} />);
  expect(html).toContain("Cloud history &lt;unavailable&gt;");
  expect(html).toContain(t("ui.common.try_again"));
});
