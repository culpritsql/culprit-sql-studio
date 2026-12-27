import { expect, test } from "bun:test";
import type { DerivedParticipant } from "../gen/DerivedParticipant";
import type { DerivedSharedWait } from "../gen/DerivedSharedWait";
import type { DerivedSighting } from "../gen/DerivedSighting";
import type { DerivedStatement } from "../gen/DerivedStatement";
import type { PreparedTransaction } from "../gen/PreparedTransaction";
import type { RecordedShare } from "../gen/RecordedShare";
import type { SwitchOn } from "../gen/SwitchOn";
import { warehouseIncidentCase } from "../test/warehouse-incidents";
import { gapWords, impactWords, partInCase, sharedWaitWords, sightingWords, statementWords, waitWords } from "./case-words";
import { bytes } from "./format";

const participant = (): DerivedParticipant => structuredClone(warehouseIncidentCase().report.incidents[0]!.case.participants.entries[0]!);

test("a refused read names every right that would have helped", () => {
  const session = participant();
  const gap = { reason: { kind: "refused" as const, refusal: { kind: "missing-right" as const, rights: ["VIEW FIRST", "VIEW SECOND"] } }, when: [] };
  const words = gapWords(gap, session);
  expect(words).toContain("VIEW FIRST"); expect(words).toContain("VIEW SECOND");
});

test("a read that needs a setting says what stays unknown and how to switch it on", () => {
  const session = participant();
  const words = (switch_on: SwitchOn | null) =>
    gapWords({ reason: { kind: "refused", refusal: { kind: "switched-off", setting: "lock_list", switch_on } }, when: [] }, session);
  const now = words({ words: "provider.mysql.switched_off.table_locks", at_once: "SET lock_list = 1;", configuration: "lock_list=ON" });
  expect(now).toContain("Culprit can't see here who has a lock on a whole table");
  expect(now).toContain("An administrator can switch it on now: SET lock_list = 1; A lock that somebody took before that stays invisible");
  expect(now).toContain("put lock_list=ON into the server's configuration");
  const start = words({ words: "provider.mysql.switched_off.performance_schema", at_once: null, configuration: "lock_list=ON" });
  expect(start).toContain("Put these into the server's configuration, each on a line of its own: lock_list=ON. They take effect at the next start.");
  expect(words(null)).toContain("This read needs lock_list to be switched on");
});

test("a dispute names both statements and calls neither of them responsible", () => {
  const session = participant();
  const when = { kind: "look" as const, at: "2026-11-22T10:00:00Z" };
  const ran = (id: string): DerivedStatement => {
    const known = session.statements[0]!;
    if (known.kind !== "suffered") throw new Error("Expected the statement that waited");
    return { ...known.statement, identity: { kind: "native", data: { id, qualifiers: {} } } };
  };
  const proven = (id: string) => ({ statement: ran(id), relations: [{ when, request: null, transaction: null, held: null }], proof: { kind: "running-task" as const }, evidence: session.evidence });
  session.statements = [
    { kind: "disputed", statement: proven("0xa1"), against: [{ kind: "native", data: { id: "0xb2", qualifiers: {} } }] },
    { kind: "disputed", statement: proven("0xb2"), against: [{ kind: "native", data: { id: "0xa1", qualifiers: {} } }] },
  ];
  const words = statementWords(session.statements[0]!, session);
  expect(words).toContain("0xa1"); expect(words).toContain("0xb2");
  expect(words).toContain("At most one of them can be right."); expect(words).not.toContain("is responsible");
});

test("a statement whose own work was measured is responsible for this work and not for more", () => {
  const session = participant();
  const known = session.statements[0]!;
  if (known.kind !== "suffered") throw new Error("Expected the statement that waited");
  const proven = (kind: "measured-work" | "running-task") => statementWords({
    kind: "responsible", statement: { statement: known.statement, relations: [], proof: { kind }, evidence: session.evidence },
  }, session);
  expect(proven("measured-work")).toStartWith("This statement is responsible for this work, which the server measured.");
  expect(proven("measured-work")).not.toContain("This statement is responsible. ");
  expect(proven("running-task")).toStartWith("This statement is responsible. ");
});

test("a statement that stood in line made the others wait and isn't responsible", () => {
  const session = participant();
  const known = session.statements[0]!;
  if (known.kind !== "suffered") throw new Error("Expected the statement that waited");
  const relations = [{ when: { kind: "look" as const, at: "2026-11-22T10:00:00Z" }, request: null, transaction: null, held: null }];
  const words = statementWords({ kind: "in-line", statement: known.statement, relations }, session);
  expect(words).toStartWith("This statement waited itself, and the others stood in line behind it. That doesn't make it responsible.");
});

test("a share of all rows with a usable number says how many have none", () => {
  const known: RecordedShare = {
    measure: { kind: "elapsed" }, own: 600, own_extent: "exact", of: "recorded-statements", whole: 800, whole_extent: "exact",
    from: "2030-05-06T04:00:00Z", until: "2030-05-06T05:00:00Z", periods: 1, expected_periods: 1, calls: null, also_in_callers: false, earlier: null,
  };
  const words = (share: RecordedShare) => impactWords({ score: 1, waiting: null, shares: [], over_day: [share] }).join(" ");
  expect(words({ ...known, whole_unread: 3 })).toContain("3 rows have no usable number for this.");
  expect(words({ ...known, whole_unread: 1 })).toContain("One row has no usable number for this.");
  expect(words(known)).not.toContain("usable number");
});

test("a session on another node is named with its node", () => {
  const session = { ...participant(), roles: [] };
  expect(partInCase({ ...session, unseen: { "on-node": { node: "node-2" } } })).toContain("a session on node node-2");
  expect(partInCase({ ...session, unseen: "no-session-shows-it" })).toContain("No session of this node shows this transaction");
  expect(partInCase({ ...session, unseen: "session-not-known" })).toContain("knows the transaction, but not the session");
});

test("a session that the server withholds is told with whose it is", () => {
  const session = { ...participant(), roles: [] };
  const told = (user: string | null, application: string | null) => partInCase({ ...session, unseen: { withheld: { user, application } } });
  expect(told("payroll", "nightly")).toContain("came from application nightly and login payroll, but the collector's login");
  expect(told("payroll", null)).toContain("came from an unknown application and login payroll");
});

test("a prepared transaction is told with the name that ends it, if the server says it", () => {
  const session = { ...participant(), roles: [] };
  const told = (prepared: PreparedTransaction) => partInCase({ ...session, unseen: { prepared } });
  expect(told("not-asked")).toContain("It was prepared for a two-phase commit, so no session works in it.");
  expect(told("one-of-several")).toContain("nothing says which of them has the lock");
  expect(told({ named: { name: "'order-7'", commit: "END WELL 'order-7'", roll_back: "END BADLY 'order-7'" } }))
    .toContain("Then run END WELL 'order-7' or END BADLY 'order-7'.");
});

test("a count of everybody who waited says that not all of them are named", () => {
  const seen: DerivedSighting = {
    observed_at: "2026-11-22T10:00:00Z", waited: false, state: "idle-in-transaction", native_state: null, command: null, database: "shop",
    elapsed_ms: null, last_request_started_ms: null, last_request_ended_ms: null, logged_in_ms: null, reserved_memory_bytes: null, held: null, wait: null, waiters: null,
    transaction: null, evidence: participant().evidence[0]!,
  };
  const nothing = sightingWords(seen);
  expect(sightingWords({ ...seen, waiters: { at_least: 0, longest_ms: null } })).toBe(nothing);
  const timed = sightingWords({ ...seen, waiters: { at_least: 14, longest_ms: "40000" } });
  expect(timed).toContain("At least 14 requests in the whole cluster waited for it. The longest had waited 40");
  expect(sightingWords({ ...seen, waiters: { at_least: 1, longest_ms: null } })).not.toContain("longest");
});

test("a moment says how much of what ran short the session held", () => {
  const seen = (held: DerivedSighting["held"], reserved: string | null = null): DerivedSighting => ({
    observed_at: "2026-11-22T10:00:00Z", waited: false, state: "running", native_state: null, command: null, database: null,
    elapsed_ms: null, last_request_started_ms: null, last_request_ended_ms: null, logged_in_ms: null, reserved_memory_bytes: reserved, held,
    wait: null, waiters: null, transaction: null, evidence: participant().evidence[0]!,
  });
  const part = (total: string | null): DerivedSighting["held"] => ({ kind: "measured", data: { amount: "2097152", total, unit: "bytes" } });
  expect(sightingWords(seen(part("8388608")))).toContain(`It held ${bytes(2_097_152)} of ${bytes(8_388_608)}.`);
  expect(sightingWords(seen(part(null)))).toContain("of what ran short");
  expect(sightingWords(seen({ kind: "not-measured" }))).toBe(sightingWords(seen(null)));
  const likely = sightingWords(seen({ kind: "concluded", data: { amount: "2097152", total: null, unit: "bytes" } }));
  expect(likely).toContain(`It held ${bytes(2_097_152)}`);
  expect(likely).toContain("is likely, not certain.");
  expect(sightingWords(seen(part("8388608")))).not.toContain("likely");
  expect(sightingWords(seen(part("8388608"), "2097152"))).not.toContain("reserved");
  expect(sightingWords(seen(part("8388608"), "1048576"))).toContain("reserved");
  const workers = sightingWords(seen({ kind: "measured", data: { amount: "300", total: "512", unit: "workers" } }, "300"));
  expect(workers).toContain("It held 300 workers of the 512 that were checked.");
  expect(workers).toContain("reserved");
});

test("a blocker that follows from the others is told as such", () => {
  const { participants } = warehouseIncidentCase().report.incidents[0]!.case;
  const edge = participants.edges.find((edge) => edge.blocker.kind === "participant")!;
  const sentence = "everybody there whose blocker it named waited for";
  expect(waitWords({ ...edge, basis: "concluded" }, participants)).toContain(sentence);
  expect(waitWords({ ...edge, basis: "engine-reported" }, participants)).not.toContain(sentence);
  const likely = "so this is likely and not certain";
  expect(waitWords({ ...edge, basis: "only-candidate" }, participants)).toContain(likely);
  expect(waitWords({ ...edge, basis: "concluded" }, participants)).not.toContain(likely);
});

test("a wait that many share says what it is for: a resource, a shortage, a client or a lock that the server only counted", () => {
  const wait = (waited_for: DerivedSharedWait["waited_for"]): DerivedSharedWait => ({
    observed_at: "2026-11-22T10:00:00Z", waited_for, object: null, object_seen_at: null, object_kind: null, being_changed: null,
    by_type: [{ wait_type: "SENDS_ROWS", waiters: 480 }], longest_ms: null, evidence: participant().evidence.slice(0, 1),
  });
  const page = { kind: "memory-page" as const, native: { id: "7:1:99", qualifiers: {} } };
  expect(sharedWaitWords(wait({ kind: "resource", data: page }))).toBe("At 2026-11-22T10:00:00Z, 480 requests waited for the same resource: 7:1:99.");
  expect(sharedWaitWords(wait({ kind: "shortage", data: "execution-grant" }))).toContain("the same resource: SENDS_ROWS");
  expect(sharedWaitWords(wait({ kind: "unnamed", data: "long-queue" }))).toBe("At 2026-11-22T10:00:00Z, 480 sessions waited for a lock. The server only counted them, so this reading has no names.");
  const client = (client: Extract<DerivedSharedWait["waited_for"], { kind: "client" }>["data"]["client"]) => sharedWaitWords(wait({ kind: "client", data: { wait_type: "SENDS_ROWS", client } }));
  expect(client({ kind: "program", login: "shop", application: "shop-api" })).toBe("At 2026-11-22T10:00:00Z, 480 requests with the application name shop-api and the login shop waited for the client to take the rows.");
  expect(client({ kind: "statement", id: { id: "0xa1", qualifiers: {} } })).toContain("480 requests with the same statement waited for the client to take the rows.");
});
