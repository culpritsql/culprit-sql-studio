import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { ScanFailure } from "../components/ScanFailure";
import type { ObservedScanAttempt } from "./acquisition";
import type { Error as WireError } from "../gen/Error";
import { OutputPane } from "../views/editor/OutputPane";
import { desktopRejection, type DesktopError, type DesktopWireError, errorMessage, operationError } from "./api";
import { EditorExecution, type Output } from "./editor-execution";
import type { BatchOutcome } from "./run-batch";
import { decodeDesktopAttempt, type DesktopAttempt, requireProbe, requireScan } from "./provider-acquisition";
import { ReportRequests, type ReportState, type ScanErrorDisplay } from "./report-requests";
import { getState, notifyError, setState, toast } from "./store";

const marker = "desktop_sample_orders";
const message = "Database operation failed: Object missing (code 42P01)";
const text = `Native database detail: relation "${marker}" does not exist`;
const error: WireError = { code: "query_failed", message, hint: null };
const acquisition = { kind: "unavailable", reason: "fixture" } as const;
const escapedText = text.replaceAll('"', "&quot;");

function renderOutput(output: Output, nativeDetail?: string): string {
  return renderToStaticMarkup(<OutputPane output={output} nativeDetail={nativeDetail} empty={null} look="diagram" onLook={() => {}} />);
}

test("an editor failure displays the native sentence once and retains a plain tab error", async () => {
  const failure = desktopRejection({ ...error, native_detail: text }, text);
  const kept: Record<string, Output> = {};
  let visible: string | undefined;
  const editor = new EditorExecution(async () => ({
    prepareEditorSql: async (_engine, sql) => ({ statements: [sql], can_open: true }),
    checkStatement: async () => { throw new Error("local read does not need confirmation"); },
    lintSql: async () => [],
    prepareRunApproval: async () => null,
    run: async () => { throw failure; },
    runApproved: async () => { throw failure; },
    explain: async () => { throw failure; },
  }), (tab, output, detail) => { kept[tab] = output; visible = detail; }, () => {});
  const sql = "SELECT 1";
  const shop = { name: "shop", preference_scope: "shown" };
  expect(await editor.run("query", {
    connection: shop, engine: "postgres", sql, limit: 10, production: false,
  })).toBe("error");
  const output = kept.query!;
  const html = renderOutput(output, visible);
  expect(html).toContain(`<b>${message}</b>`);
  expect(html).toContain(`class="native-error-detail selectable" dir="auto">${escapedText}</span>`);
  expect(html.indexOf(message)).toBeLessThan(html.indexOf(marker));
  expect(JSON.stringify(kept)).not.toContain(marker);
  expect(renderOutput(output)).not.toContain(marker);
  expect(JSON.stringify(failure)).not.toContain(marker);
  expect(await editor.explain("query", shop, "postgres", sql, "estimated")).toBe("error");
  expect(renderOutput(kept.query!, visible)).toContain(marker);
  expect(JSON.stringify(kept)).not.toContain(marker);
});

test("scan replies show native text only for the current foreground request", async () => {
  let retained: ReportState = { status: "none" };
  const shown: (ScanErrorDisplay | null)[] = [];
  const requests = new ReportRequests({
    client: async () => ({
      latestReport: async () => null,
      reportAt: async () => { throw new Error("unexpected retained report read"); },
      scan: async (_name, _minutes, _population, observe, askedFor) => requireScan(decodeDesktopAttempt<ObservedScanAttempt>({
        kind: "failed", error, acquisition, ...(askedFor ? { native_detail: text } : {}),
      }), observe),
    }),
    read: () => ({ connections: [{ name: "shop", preference_scope: "original" }], active: "shop", windowMinutes: 60, workloadPopulation: null, report: retained, finding: null }),
    publish: ({ report }) => { retained = report; },
    presentFailure: (failure) => shown.push(failure),
    collected: async () => {},
  });
  const selection = { name: "shop", windowMinutes: 60, population: null };
  await requests.scan(selection, true);
  const display = shown.at(-1)!;
  if (display.report.status !== "error") throw new Error("expected failed report");
  const publicError = display.report.error;
  let html = renderToStaticMarkup(<ScanFailure name="shop" error={publicError} nativeDetail={display.nativeDetail} layout="page" />);
  expect(html).toContain("Couldn&#x27;t scan shop");
  expect(html).toContain(message);
  expect(html).toContain(escapedText);
  expect(html.indexOf(message)).toBeLessThan(html.indexOf(marker));
  expect(JSON.stringify(retained)).toContain(message);
  expect(JSON.stringify(retained)).not.toContain(marker);

  await requests.open(selection, "refresh");
  expect(shown.at(-1)).toBeNull();
  await requests.scan(selection, true);
  expect(shown.at(-1)?.nativeDetail).toBe(text);
  requests.invalidate();
  expect(shown.at(-1)).toBeNull();
  html = renderToStaticMarkup(<ScanFailure name="shop" error={publicError} layout="page" />);
  expect(html).not.toContain(marker);
});

test("a connection probe releases its sentence as text and both in-app toast entry points use only the public message", () => {
  const serverText = `Native database detail: <img alt="${marker}">\n  padded line`;
  let received: unknown;
  try {
    requireProbe({ attempt: { outcome: { kind: "failed", error }, acquisition }, nativeDetail: serverText });
  } catch (failure) {
    received = failure;
  }
  const { error: publicError, nativeDetail } = operationError(received);
  expect(nativeDetail).toBe(serverText);
  const html = renderOutput({ kind: "error", error: publicError }, nativeDetail);
  expect(html).toContain(`&lt;img alt=&quot;${marker}&quot;&gt;\n  padded line`);
  expect(html).not.toContain("<img");
  expect(errorMessage({ ...error, native_detail: serverText })).toEqual(error);
  try {
    toast(errorMessage(received).message);
    expect(getState().toast).toBe(message);
    notifyError(errorMessage(received));
    expect(getState().toast).toBe(message);
    expect(JSON.stringify(getState())).not.toContain(marker);
  } finally {
    setState({ toast: null });
  }
});

// A variable with extra fields must be rejected, just like an object literal.
function retentionBoundaries(desktop: DesktopError, wire: DesktopWireError, attempt: DesktopAttempt<ObservedScanAttempt>, batch: Extract<BatchOutcome, { kind: "error" }>) {
  // @ts-expect-error The desktop wrapper is not the public error.
  notifyError(desktop);
  // @ts-expect-error A flat desktop IPC rejection still carries its release field.
  notifyError(wire);
  // @ts-expect-error The flat IPC rejection is also rejected by report state.
  setState({ report: { status: "error", error: wire, acquisition } });
  const { error: publicError, nativeDetail } = operationError(desktop);
  const scanDisplay = { status: "error" as const, error: publicError, nativeDetail, acquisition };
  // @ts-expect-error A scan presentation object is not retained report state.
  setState({ report: scanDisplay });
  // @ts-expect-error A batch failure with presentation data must be projected for the tab.
  const retainedEditor: Output = batch;
  // @ts-expect-error The desktop attempt must be unpacked to obtain a plain attempt.
  const retainedAttempt: ObservedScanAttempt = attempt;
  return { retainedEditor, retainedAttempt };
}
void retentionBoundaries;
