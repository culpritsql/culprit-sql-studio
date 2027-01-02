import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { BlockingChains } from "../components/BlockingChains";
import type { LiveState } from "../gen/LiveState";
import { blockingEvidence } from "../test/blocking";
import { t } from "./i18n";

function markup(live: LiveState, onRefresh: (() => void) | null = null): string {
  return renderToStaticMarkup(<BlockingChains
    blocking={live.blocking!}
    connection="pg-demo"
    route={live.session_action_route ?? null}
    actions={live.session_actions}
    actionsNote={live.session_actions_note}
    onInterrupt={async () => "signal-sent"}
    onLocate={() => {}}
    onRefresh={onRefresh}
  />).replaceAll("&#x27;", "'");
}

test("qualified blocker details and actions come from the projected context rather than an independent same-ID row", () => {
  const live = blockingEvidence();
  live.sessions[0]!.sql = "DELETE FROM replacement_request";
  live.sessions[0]!.application = "replacement-program";
  const html = markup(live);
  expect(html).toContain("original_request_30");
  expect(html).toContain("native-login-30@native-host-30");
  expect(html).toContain("native-program-30");
  expect(html).not.toContain("replacement_request");
  expect(html).not.toContain("replacement-program");
  expect(html).toContain(t("ui.blocking_chains.cancel.button"));
  expect(html).toContain(t("ui.blocking_chains.terminate.button"));
});

test("locks from an earlier list say so above the chains, with a way to ask at once unless the view is paused", () => {
  const live = blockingEvidence();
  expect(markup(live, () => {})).not.toContain("block-note");
  live.blocking!.note = "Culprit reads the next one in 12 s.";
  const html = markup(live, () => {});
  expect(html.indexOf("Culprit reads the next one in 12 s.")).toBeLessThan(html.indexOf("original_request_30"));
  expect(html).toContain(`>${t("ui.common.refresh")}</button>`);
  expect(markup(live)).toContain("Culprit reads the next one in 12 s.");
  expect(markup(live)).not.toContain(`>${t("ui.common.refresh")}</button>`);
});

test("an unqualified head retains native topology without SQL, client details, inferred state or actions", () => {
  const live = blockingEvidence();
  const chain = live.blocking!.chains[0]!;
  chain.head_kind = "unknown";
  chain.head_ms = null;
  chain.transaction_ms = null;
  chain.tree.context = null;
  const html = markup(live);
  expect(html).toContain("block-session\">30");
  expect(html).toContain("original_request_20");
  expect(html).toContain("original_request_10");
  expect(html).toContain(t("ui.blocking_chains.not_visible"));
  for (const original of ["original_request_30", "native-login-30", "native-host-30", "native-program-30"]) {
    expect(html).not.toContain(original);
  }
  expect(html).not.toContain(t("ui.blocking_chains.cancel.button"));
  expect(html).not.toContain(t("ui.blocking_chains.terminate.button"));
  expect(live.sessions[0]!.sql).toBe("SELECT original_request_30");
});

test("a head whose state the server hides is named, and the card says that nobody knows what it does", () => {
  const live = blockingEvidence();
  const chain = live.blocking!.chains[0]!;
  chain.head_kind = "unknown";
  const html = markup(live);
  expect(html).toContain("native-login-30@native-host-30");
  expect(html).toContain("native-program-30");
  expect(html).toContain(`<span class="fact">${t("ui.blocking_chains.head.hidden")}</span>`);
  expect(html).not.toContain(t("ui.blocking_chains.not_visible"));
});

test("a blocker without a current statement shows its batch or procedure, and never as its statement", () => {
  const live = blockingEvidence();
  const head = live.blocking!.chains[0]!.tree.context!;
  head.sql = null;
  const identity = { id: "HANDLE", qualifiers: { database_id: "7" } };
  head.code = { identity, phase: "compiling", content: { kind: "batch", text: { state: "available", text: "SELECT whole_batch", sha256: "d".repeat(64), redaction_version: 1 } } };
  let html = markup(live);
  expect(html).toContain(`${t("view.request_code.compiling")} ${t("view.request_code.batch")}`);
  expect(html).toContain("SELECT whole_batch");

  const object = { id: "10000", qualifiers: { database_id: "7" } };
  head.code = { identity, phase: "ended", content: { kind: "module", object, name: "app.close_day" } };
  expect(markup(live)).toContain(`${t("view.request_code.ended")} ${t("view.request_code.module", { module: "app.close_day" })}`);
  const lookup = { command: "NAME OF 10000", permission: "SEE NAMES" };
  head.code = { identity, phase: "ended", content: { kind: "module", object, lookup } };
  html = markup(live);
  expect(html).toContain(t("view.request_code.unnamed_module", { object: "10000" }));
  expect(html).toContain("NAME OF 10000 shows it to a login with the right SEE NAMES.");
  head.code = { identity, phase: "compiling", content: { kind: "batch", text: { state: "unavailable", reason: "oversized" } } };
  head.sql_unavailable = "oversized";
  html = markup(live);
  expect(html).toContain(t("view.request_code.compiling"));
  expect(html).not.toContain(t("view.request_code.batch"));
  expect(html).toContain(t("evidence.cli.page_holders.sql_oversized"));
  head.code = { identity, phase: "unknown", content: { kind: "unknown" } };
  html = markup(live);
  expect(html).toContain(t("view.request_code.unknown"));
  expect(html).not.toContain("whole_batch");
});

test("a session without any SQL says why", () => {
  const live = blockingEvidence();
  const head = live.blocking!.chains[0]!.tree.context!;
  const why = t("evidence.cli.page_holders.sql_restricted");
  expect(markup(live)).not.toContain(why);
  head.sql = null;
  head.sql_unavailable = "restricted";
  expect(markup(live)).toContain(why);
});

test("a transaction that blocks without a session is named, and its marker is not shown as a session", () => {
  const live = blockingEvidence();
  const chain = live.blocking!.chains[0]!;
  const { tree } = chain;
  chain.head_kind = "unknown";
  tree.context = null;
  tree.session = "0";
  tree.transaction = "Prepared transaction";
  const html = markup(live);
  expect(html).toContain('<span class="block-session"></span>');
  expect(html).not.toContain(t("ui.blocking_chains.not_visible"));
  expect(html).toContain('<span class="fact">Prepared transaction</span>');
  expect(html).toContain('title="Prepared transaction">Prepared transaction<');
});

test("the card of a transaction says which lock the others want, because its headline doesn't", () => {
  const live = blockingEvidence();
  const chain = live.blocking!.chains[0]!;
  const waiter = chain.tree.children[0]!;
  waiter.lock = { session: "20", mode: "RowExclusiveLock", resource: "relation", object: "shop.orders", index: null, native: null };
  waiter.waits_for = "a RowExclusiveLock on shop.orders";
  chain.lock = waiter.lock;
  const lock = `${t("ui.blocking_chains.lock")}</span> a RowExclusiveLock on shop.orders`;
  expect(markup(live)).not.toContain(lock);
  chain.head_kind = "unknown";
  chain.tree.context = null;
  chain.tree.transaction = "Prepared transaction";
  expect(markup(live)).toContain(lock);
});

test("a qualified head cannot authorize the context of an unqualified intermediate owner", () => {
  const live = blockingEvidence();
  live.blocking!.chains[0]!.tree.children[0]!.context = null;
  const html = markup(live);
  expect(html).toContain("original_request_30");
  expect(html).toContain("original_request_10");
  expect(html).toContain("block-session\">20");
  for (const original of ["original_request_20", "native-login-20", "native-host-20", "native-program-20"]) {
    expect(html).not.toContain(original);
  }
  expect(html).toContain(t("ui.blocking_chains.cancel.button"));
  expect(html).toContain(t("ui.blocking_chains.terminate.button"));
});

test("a qualified sleeping owner without transaction evidence retains its native state", () => {
  const live = blockingEvidence();
  const chain = live.blocking!.chains[0]!;
  chain.head_kind = "idle";
  chain.transaction_ms = null;
  chain.tree.context!.state = "sleeping";
  chain.tree.context!.transaction_ms = null;
  chain.tree.context!.action_target!.activity.request = null;
  chain.tree.context!.action_target!.statement = null;
  const html = markup(live);
  expect(html).toContain('<span class="pill head">sleeping</span>');
  expect(html).not.toContain(t("ui.blocking_chains.head.idle_in_transaction"));
  expect(html).not.toContain(t("ui.blocking_chains.cancel.button"));
  expect(html).toContain(t("ui.blocking_chains.terminate.button"));
});

test("a head that waits itself isn't shown as holding locks", () => {
  const live = blockingEvidence();
  live.blocking!.chains[0]!.head_kind = "waiting";
  const html = markup(live);
  expect(html).toContain(t("ui.blocking_chains.head.waiting"));
  expect(html).not.toContain(t("ui.blocking_chains.head.running"));
});

test("qualified SQL and client metadata remain text", () => {
  const live = blockingEvidence();
  const context = live.blocking!.chains[0]!.tree.context!;
  context.sql = "SELECT '<script id=blocking-sql-canary>'";
  context.application = "<img id=blocking-client-canary>";
  const html = markup(live);
  expect(html).toContain("&lt;script id=blocking-sql-canary&gt;");
  expect(html).toContain("&lt;img id=blocking-client-canary&gt;");
  expect(html).not.toContain("<script id=blocking-sql-canary>");
  expect(html).not.toContain("<img id=blocking-client-canary>");
});

test("a blocker whose maintenance SQL is redacted still displays its typed maintenance kind", () => {
  const live = blockingEvidence();
  const context = live.blocking!.chains[0]!.tree.context!;
  context.sql = "…";
  context.maintenance = "vacuum";
  const html = markup(live);
  expect(html).toContain(t("view.maintenance.kind.vacuum"));
  expect(html).toContain('<span class="block-sql mono">…</span>');
});

test("the last SQL of an idle blocker isn't shown as what it runs", () => {
  const live = blockingEvidence();
  const context = live.blocking!.chains[0]!.tree.context!;
  context.sql = "UPDATE orders SET total = 0";
  const label = t("view.session_census.sql.previous_statement");
  context.sql_context = "previous-statement";
  expect(markup(live)).toContain(label);
  context.sql_context = "prior-session-batch";
  expect(markup(live)).toContain(t("view.session_census.sql.previous"));
  context.sql_context = "current-request";
  expect(markup(live)).not.toContain(label);
});

test("a chain is marked with the status it carries, whatever its numbers say", () => {
  const live = blockingEvidence();
  const chain = live.blocking!.chains[0]!;
  Object.assign(chain, { status: "info", waiters: 50, longest_wait_ms: 3_600_000 });
  expect(markup(live)).toContain('class="sev low"');
  Object.assign(chain, { status: "bad", waiters: 1, longest_wait_ms: 1 });
  expect(markup(live)).toContain('class="sev high"');
});
