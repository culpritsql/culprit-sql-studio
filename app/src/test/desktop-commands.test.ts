import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { disagreements, promisedResults, registeredCommands, sentCommands } from "./desktop-commands";
import { root, sourcePaths } from "./ui-sources";

const read = (file: string) => readFileSync(join(root, file), "utf8");
/** What runs in the app. `owned-requests.ts` passes on the names its callers give it. */
const sources = sourcePaths().filter((file) => file.startsWith("app/src/") && !/\/(?:gen|test)\/|\.test\.tsx?$|\/owned-requests\.ts$/.test(file));
const isApi = (file: string) => file.startsWith("app/src/lib/api/");

const contracts = [...sources.filter(isApi), "packages/culprit-archive-client/src/index.ts"];
const promised = new Map(contracts.flatMap((file) => [...promisedResults(read(file))]));
const sent = sources.map(read).filter((source) => source.includes("invoke")).flatMap((source) => sentCommands(source, promised));

test("every desktop command agrees with the call that sends it", () => {
  const registered = registeredCommands(read("app/src-tauri/src/lib.rs"), (module) => read(`app/src-tauri/src/${module}.rs`));
  expect(registered.length).toBeGreaterThan(80);
  expect(disagreements(registered, sent)).toEqual([]);
});

test("the app uses every method that sends a command", () => {
  const app = sources.filter((file) => !isApi(file) && !file.startsWith("app/src/lib/demo-api")).map(read).join("\n");
  const methods = [...new Set(sent.flatMap(({ method }) => method ?? []))];
  expect(methods.length).toBeGreaterThan(80);
  expect(methods.filter((method) => !new RegExp(`\\.${method}\\(|"${method}"`).test(app))).toEqual([]);
});

test("only the desktop API talks to Tauri's commands", () => {
  expect(sources.filter((file) => read(file).includes("@tauri-apps/api/core"))).toEqual(["app/src/lib/api/desktop.ts"]);
});

const app = "generate_handler![\n  reports::latest,\n  reports::begin_read,\n  reports::read_all,\n]";
const reports = `
#[tauri::command]
pub(crate) async fn latest(ws: Ws<'_>, lang: AppLang<'_>, name: String, report_id: Option<String>) -> Result<Option<crate::Report>> {}
#[tauri::command]
pub(crate) fn begin_read(window: tauri::WebviewWindow, requests: State<'_, Requests>, request_id: String) {}
#[tauri::command(async)]
fn read_all(ws: Ws<'_>, terms: Vec<String>, request_id: String) -> DesktopResult<(Vec<Finding>, PresentedJson, bool)> {}
`;
const api = `
import type { Report as Saved } from "../gen/Report";
interface ReportsApi {
  latest(name: string): Promise<Saved | null>;
  readAll(terms: string[]): Promise<[Finding[], Plan, boolean]>;
}
const LATEST = "latest" satisfies keyof ReportsApi;
export function desktopReports(invoke: Invoke): ReportsApi {
  const read = ownedRequests(invoke, "begin_read", "begin_read");
  return {
    latest: (name) => invoke(LATEST, { name, reportId: null }),
    readAll: (terms) => read("read_all", { terms }),
  };
}`;
const compare = (rust: string, typescript: string, list = app) =>
  disagreements(registeredCommands(list, () => rust), sentCommands(typescript, promisedResults(typescript)));

test("each kind of disagreement is reported", () => {
  expect(compare(reports, api)).toEqual([]);
  expect(compare(reports, api.replace("invoke(LATEST, { name, reportId: null })", "cached(name)"))).toEqual(["latest is registered, and nothing calls it"]);
  expect(compare(reports, api, app.replace("  reports::latest,\n", ""))).toEqual(["latest is called, and no such command is registered"]);
  expect(compare(reports, api.replace("{ name, reportId: null }", "{ name, report: null }"))).toEqual([
    "latest takes reportId, and the call leaves it out",
    "latest is sent report, which it doesn't take",
  ]);
  expect(compare(reports.replaceAll("request_id", "id"), api)).toContain("read_all is sent requestId, which it doesn't take");
  expect(compare(reports, api.replace("Promise<Saved | null>", "Promise<Finding | null>"))).toEqual([
    "latest returns nullable<Report>, and the call reads nullable<Finding>",
  ]);
  expect(compare(reports, api.replace("Promise<Saved | null>", "Promise<Saved>"))).toEqual(["latest returns nullable<Report>, and the call reads Report"]);
  expect(compare(reports, api.replace("Finding[]", "Finding"))).toEqual([
    "read_all returns tuple<list<Finding>, any, boolean>, and the call reads tuple<Finding, Plan, boolean>",
  ]);
});

test("a command the check can't read is a failure", () => {
  expect(() => compare(reports.replace("fn latest", "fn newest"), api)).toThrow("latest is registered, and its declaration wasn't found");
  expect(() => compare(reports, api.replace("invoke(LATEST", "invoke(name"))).toThrow("sent by a name that can be read here");
  expect(() => compare(reports, api.replace("{ name, reportId: null }", "{ ...name }"))).toThrow("latest has to name its arguments");
});
