import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { HealthTab } from "../views/ReportHealth";
import { SignalTile } from "../components/SignalTile";
import type { Pressure } from "../gen/Pressure";
import type { Signal } from "../gen/Signal";
import { partial } from "../test/fixtures";
import { duration } from "./format";
import { t } from "./i18n";
import { healthReportFixture } from "../test/health-report";

const TAKEN_AT = "2026-10-11T12:00:00Z";

type Start = NonNullable<Signal["counted_from"]>;

function signal(scope: Signal["scope"], counted_from?: Start): Signal {
  return partial<Signal>({ key: `${scope}-${counted_from?.proof}`, label: `native-${scope}`, value: 123, unit: "count", scope, healthy: null, status: "info", counted_from });
}

function health(signals: Signal[]): string {
  const pressure = partial<Pressure>({ signals, files: [], replicas: [], oldest_transaction: null });
  const report = healthReportFixture({ findings: [], snapshot: {
    taken_at: TAKEN_AT, server: { engine: "mssql" }, sources: [], scan_request: null,
  } });
  return renderToStaticMarkup(<HealthTab report={report} pressure={pressure} resources={[]} engineLabel="SQL Server" />);
}

function since(proof: Start["proof"], hours: number): Start {
  return { proof, at: new Date(Date.parse(TAKEN_AT) - hours * 3_600_000).toISOString() };
}

test("a total without a known start is a recorded counter, whatever its scope", () => {
  for (const scope of ["cumulative", "since-startup"] as const) {
    const html = renderToStaticMarkup(<SignalTile signal={signal(scope)} takenAt={TAKEN_AT} />);
    expect(html).toContain(t("common.signal_scope.cumulative"));
    expect(html).not.toContain(t("ui.waits.scope.now"));
  }
  const later = renderToStaticMarkup(<SignalTile signal={signal("cumulative", since("statistics-reset", -1))} takenAt={TAKEN_AT} />);
  expect(later).toContain(t("common.signal_scope.cumulative"));
});

test("each total names what it began with and how long ago that was", () => {
  const html = health([
    signal("since-startup", since("server-start", 48)),
    signal("since-startup", since("statistics-reset", 7)),
    signal("cumulative", since("server-set-up", 960)),
    signal("now"),
  ]);
  const historical = html.indexOf('<details class="historical-signals">');
  expect(html.indexOf("native-now")).toBeLessThan(historical);
  for (const [scope, says, hours] of [
    ["since-startup", "support.since.restart", 48],
    ["since-startup", "support.since.reset", 7],
    ["cumulative", "support.since.set_up", 960],
  ] as const) {
    expect(html.indexOf(`native-${scope}`)).toBeGreaterThan(historical);
    expect(html).toContain(t("support.since.span", { since: t(says), span: duration(hours * 3_600_000) }).replace("'", "&#x27;"));
  }
  expect(html).not.toContain(t("common.signal_scope.cumulative"));
});
