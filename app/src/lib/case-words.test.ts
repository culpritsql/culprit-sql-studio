import { expect, test } from "bun:test";
import type { AnsweredStatementKind } from "../gen/AnsweredStatementKind";
import type { CollectionStop } from "../gen/CollectionStop";
import type { Confidence } from "../gen/Confidence";
import type { DerivedClaimKind } from "../gen/DerivedClaimKind";
import type { DerivedHistoryMatch } from "../gen/DerivedHistoryMatch";
import type { DerivedInnerLock } from "../gen/DerivedInnerLock";
import type { DerivedLockBasis } from "../gen/DerivedLockBasis";
import type { DerivedObjectKind } from "../gen/DerivedObjectKind";
import type { DerivedPartKind } from "../gen/DerivedPartKind";
import type { DerivedPartProof } from "../gen/DerivedPartProof";
import type { DerivedParticipant } from "../gen/DerivedParticipant";
import type { DerivedParticipantRole } from "../gen/DerivedParticipantRole";
import type { DerivedParticipantStatement } from "../gen/DerivedParticipantStatement";
import type { DerivedSessionState } from "../gen/DerivedSessionState";
import type { DerivedSharedWait } from "../gen/DerivedSharedWait";
import type { DerivedSighting } from "../gen/DerivedSighting";
import type { DerivedStatement } from "../gen/DerivedStatement";
import type { DerivedStatementIdentity } from "../gen/DerivedStatementIdentity";
import type { DerivedStatementProof } from "../gen/DerivedStatementProof";
import type { DerivedStatementSupport } from "../gen/DerivedStatementSupport";
import type { DerivedUnproven } from "../gen/DerivedUnproven";
import type { DerivedWaitBasis } from "../gen/DerivedWaitBasis";
import type { DerivedWhen } from "../gen/DerivedWhen";
import type { FamilyMember } from "../gen/FamilyMember";
import type { PreparedTransaction } from "../gen/PreparedTransaction";
import type { RecordedShare } from "../gen/RecordedShare";
import type { SourceRefusal } from "../gen/SourceRefusal";
import type { SwitchOn } from "../gen/SwitchOn";
import type { TransactionWaitOwner } from "../gen/TransactionWaitOwner";
import type { WaitClass } from "../gen/WaitClass";
import type { StorageWork } from "../gen/StorageWork";
import type { WorkMeasure } from "../gen/WorkMeasure";
import { warehouseIncidentCase } from "../test/warehouse-incidents";
import {
  answeredStatement,
  caseInShort,
  claimWords,
  confidenceWords,
  gapWords,
  historyWords,
  impactWords,
  memberOfRing,
  moreInRing,
  narrowedWords,
  partInCase,
  participantName,
  partWords,
  sharedWaitWords,
  sightingWords,
  statementOf,
  statementWords,
  waitWords,
} from "./case-words";
import { bytes } from "./format";
import { t } from "./i18n";

const participant = (): DerivedParticipant => structuredClone(warehouseIncidentCase().report.incidents[0]!.case.participants.entries[0]!);

test("a refused read names every right that would have helped", () => {
  const session = participant();
  const gap = { reason: { kind: "refused" as const, refusal: { kind: "missing-right" as const, rights: ["VIEW FIRST", "VIEW SECOND"] } }, when: [] };
  const words = gapWords(gap, session);
  expect(words).toContain("VIEW FIRST"); expect(words).toContain("VIEW SECOND");
  const every = { ...gap, reason: { ...gap.reason, refusal: { ...gap.reason.refusal, every_read_asks: "sys.first_view" } } };
  const nothing = gapWords(every, session);
  for (const said of ["sys.first_view", "VIEW FIRST", "VIEW SECOND"]) expect(nothing).toContain(said);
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

test("a read that isn't for this kind of server says where the answer is", () => {
  const session = participant();
  const words = (elsewhere: string | null) =>
    gapWords({ reason: { kind: "refused", refusal: { kind: "not-offered", elsewhere } }, when: [] }, session);
  expect(words("provider.mssql.not_offered.waits")).toContain("Add the whole server as a target of the collector");
  expect(words(null)).toContain("This kind of server doesn't have what the read asks for");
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

test("a statement that needed much of the storage says how much and stays a candidate", () => {
  const session = participant();
  const known = session.statements[0]!;
  if (known.kind !== "suffered") throw new Error("Expected the statement that waited");
  const used = (work: StorageWork) => statementWords({
    kind: "supported", statement: known.statement,
    support: [{ why: { kind: "used-storage", used: { work, own: 2_048, listed: 4_096 } }, relations: [] }],
  }, session);
  expect(used("pages-read")).toStartWith("This statement may be responsible. It read 2.0K pages from storage in this time. All listed statements together read 4.1K.");
  expect(used("log-bytes")).toStartWith("This statement may be responsible. It wrote 2.0 KB to the log in this time. All listed statements together wrote 4.0 KB.");
});

test("a statement that changed the most rows says how many of all it changed and stays a candidate", () => {
  const session = participant();
  const known = session.statements[0]!;
  if (known.kind !== "suffered") throw new Error("Expected the statement that waited");
  const words = statementWords({
    kind: "supported", statement: known.statement,
    support: [{ why: { kind: "changed-most-rows", rows: "9000", of_all: "12000" }, relations: [] }],
  }, session);
  expect(words).toStartWith("This statement may be responsible. It changed 9.0K of the 12K rows that the statements of this database changed in this time.");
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

test("whoever was only at work on the same object is never said to have caused it", () => {
  const session = participant();
  const one = (held: DerivedSighting["held"]): DerivedParticipant => ({
    ...session, unseen: null, roles: [{ when: session.roles[0]!.when, roles: ["contributor"] }],
    sightings: [{ ...session.sightings[0]!, held }],
  });
  expect(partInCase(one({ kind: "on-affected-object" }))).toBe("It was at work on the same object at that time. Nothing proves that the trouble there came from it.");
  expect(partInCase(one({ kind: "not-measured" }))).toBe("The load or the problem came at least partly from it.");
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

function expectResolvedWords(text: string, label: string): void {
  expect(text.trim().length, label).toBeGreaterThan(0);
  expect(text, label).not.toMatch(/^(?:view\.case|collection|core|check|model)\.[a-z0-9_.]+$/);
}

test("a server that lists queries and no sessions has its queries named", () => {
  const entry = structuredClone(warehouseIncidentCase().report.incidents[0]!.case.participants.entries[0]!);
  const identity = { id: "3f1d2a7e", generation: "75000000" };
  const named = (request: typeof identity | null) => participantName({ ...entry, actor: { kind: "activity", data: { session: identity, request, transaction: null } } });
  expect(named(identity)).toBe("Query 3f1d2a7e");
  expect(named({ id: "1", generation: "75000000" })).toBe("Session 3f1d2a7e");
  expect(named(null)).toBe("Session 3f1d2a7e");
});

test("caseInShort, claimWords and confidenceWords cover every claim kind, confidence level and part combination", () => {
  const incidentCase = structuredClone(warehouseIncidentCase().report.incidents[0]!.case);
  const localized = (text: string) => ({ text, source: { kind: "text" as const, text } });

  const claimsByKind = {
    observed: { kind: "observed", text: localized("Session 61 held an exclusive lock.") },
    supports: { kind: "supports", text: localized("The last batch modified dbo.orders.") },
    hypothesis: { kind: "hypothesis", text: localized("An uncommitted retry may be holding the row.") },
  } satisfies Record<DerivedClaimKind, { kind: DerivedClaimKind; text: ReturnType<typeof localized> }>;

  for (const [kind, claim] of Object.entries(claimsByKind)) {
    const rendered = claimWords(claim);
    expectResolvedWords(rendered, `claim:${kind}`);
    expect(rendered).toContain(claim.text.text);
  }

  const confidenceLevels = {
    high: "high",
    medium: "medium",
    low: "low",
  } satisfies Record<Confidence, Confidence>;

  for (const level of Object.values(confidenceLevels)) {
    const rendered = confidenceWords({ level, reasons: [localized("Server lock list matched the transaction.")] });
    expect(rendered).toHaveLength(2);
    expectResolvedWords(rendered[0]!, `confidence:${level}`);
    expect(rendered[1]).toBe("Server lock list matched the transaction.");
  }

  expect(
    caseInShort({
      ...incidentCase,
      headline: localized("Should be omitted when nobody took part"),
      participants: { ...incidentCase.participants, entries: [], parts: [] },
    }),
  ).toEqual([]);

  const partKinds = {
    job: { kind: "job", proof: { kind: "engine-reported" } },
    setting: { kind: "setting", proof: { kind: "found-by-check" } },
    "schema-change": { kind: "schema-change", proof: { kind: "ran-as-participant", participant: incidentCase.participants.entries[0]!.id, when: [] } },
    maintenance: { kind: "maintenance", proof: { kind: "ran-as-participant", participant: "unlisted-actor", when: [] } },
    "service-limit": { kind: "service-limit", proof: { kind: "reached-limit" } },
    application: { kind: "application", proof: { kind: "listed", at: "2030-05-06T07:08:09Z" } },
    login: { kind: "login", proof: { kind: "listed", at: "2030-05-06T07:08:09Z" } },
    member: { kind: "member", proof: { kind: "engine-reported" } },
  } satisfies Record<DerivedPartKind, { kind: DerivedPartKind; proof: DerivedPartProof }>;

  const proofCoverage = {
    "engine-reported": partKinds.job.proof,
    "reached-limit": partKinds["service-limit"].proof,
    "found-by-check": partKinds.setting.proof,
    listed: partKinds.application.proof,
    likely: { kind: "likely" },
    "ran-as-participant": partKinds["schema-change"].proof,
  } satisfies Record<DerivedPartProof["kind"], DerivedPartProof>;
  expect(Object.keys(proofCoverage)).toHaveLength(6);

  const parts = Object.values(partKinds).map(({ kind, proof }, index) => ({
    kind,
    name: `part-${kind}`,
    identity: null,
    object: index % 2 === 0 ? "dbo.orders" : null,
    value: index % 2 === 1 ? "4096" : null,
    reached: kind === "service-limit" ? "4097" : null,
    proof,
    evidence: [],
  }));
  for (const part of parts) {
    const rendered = partWords(part, incidentCase.participants);
    expectResolvedWords(rendered, `part:${part.kind}`);
    expect(rendered).toContain(`part-${part.kind}`);
    if (part.reached) expect(rendered).toContain(part.reached);
  }

  const summary = caseInShort({
    ...incidentCase,
    headline: localized("Job part-job blocked orders."),
    confidence: { level: "medium", reasons: [localized("Only the latest sample captured the holder.")] },
    claims: Object.values(claimsByKind),
    participants: { ...incidentCase.participants, entries: [], parts },
  });
  expect(summary[0]).toBe("Job part-job blocked orders.");
  expect(summary.length).toBe(1 + parts.length + 1 + Object.keys(claimsByKind).length);

  const withoutHeadline = caseInShort({
    ...incidentCase,
    headline: null,
    participants: { ...incidentCase.participants, parts: [parts[0]!] },
  });
  expect(withoutHeadline[0]).toContain("part-job");
});

test("impactWords covers every WorkMeasure kind, WaitClass, waiting bound and share qualifier", () => {
  const baseShare: RecordedShare = {
    measure: { kind: "elapsed" },
    own: 300,
    own_extent: "exact",
    of: "recorded-statements",
    whole: 1200,
    whole_extent: "exact",
    from: "2026-11-22T09:00:00Z",
    until: "2026-11-22T10:00:00Z",
    periods: 4,
    expected_periods: 4,
    calls: null,
    also_in_callers: false,
    earlier: null,
  };

  const waitClasses = {
    lock: "lock",
    latch: "latch",
    storage: "storage",
    io: "io",
    log: "log",
    "log-governance": "log-governance",
    network: "network",
    memory: "memory",
    parallelism: "parallelism",
    compilation: "compilation",
    workers: "workers",
    cpu: "cpu",
    rpc: "rpc",
    rows: "rows",
    other: "other",
  } satisfies Record<WaitClass, WaitClass>;

  const measures = {
    elapsed: { kind: "elapsed" },
    cpu: { kind: "cpu" },
    "logical-reads": { kind: "logical-reads" },
    "physical-reads": { kind: "physical-reads" },
    calls: { kind: "calls" },
    rows: { kind: "rows" },
    "log-bytes": { kind: "log-bytes" },
    "temporary-bytes": { kind: "temporary-bytes" },
    planning: { kind: "planning" },
    io: { kind: "io" },
    wait: { kind: "wait", class: "lock" },
  } satisfies Record<WorkMeasure["kind"], WorkMeasure>;

  for (const [kind, measure] of Object.entries(measures)) {
    const lines = impactWords({
      score: 1,
      waiting: null,
      shares: [{ ...baseShare, measure }],
      over_day: [],
    });
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) expectResolvedWords(line, `measure:${kind}`);
  }

  for (const waitClass of Object.values(waitClasses)) {
    const lines = impactWords({
      score: 1,
      waiting: null,
      shares: [],
      over_day: [{ ...baseShare, measure: { kind: "wait", class: waitClass } }],
    });
    expectResolvedWords(lines[0]!, `waitClass:${waitClass}`);
  }

  const rich = impactWords({
    score: 1,
    waiting: { observed_at: "2026-11-22T10:00:00Z", requests: 5, at_least: true, longest_ms: "15000" },
    shares: [{ ...baseShare, own_extent: "at-least", calls: 3, periods: 2, expected_periods: 4, also_in_callers: true }],
    over_day: [{ ...baseShare, whole: 0, whole_extent: "at-least" }],
  }).join(" ");
  expectResolvedWords(rich, "impact:rich");
  expect(rich).toContain("0%");

  const exactWaitNoLongest = impactWords({
    score: 1,
    waiting: { observed_at: "2026-11-22T10:00:00Z", requests: 1, at_least: false, longest_ms: null },
    shares: [],
    over_day: [],
  });
  expect(exactWaitNoLongest).toHaveLength(1);
  expectResolvedWords(exactWaitNoLongest[0]!, "impact:exactWait");
});

test("participantName, partInCase and sightingWords cover every actor, role, time, unseen reason and session state", () => {
  const base = participant();
  if (base.actor?.kind !== "activity") throw new Error("Expected activity actor in fixture");
  const activityKey = base.actor.data;

  const txOwners = {
    active: "active",
    prepared: "prepared",
    orphaned: "orphaned",
    recovery: "recovery",
  } satisfies Record<TransactionWaitOwner, TransactionWaitOwner>;

  expect(participantName({ ...base, actor: null, client: null })).toBe(t("view.case.who.measured"));
  const client = { application: "checkout", user: "shop", host: "10.0.0.7" };
  expect(participantName({ ...base, actor: null, client })).toBe(t("view.case.who.recorded_run"));
  expect(participantName({ ...base, actor: { kind: "activity", data: activityKey } })).toContain(activityKey.session.id);
  expect(
    participantName({
      ...base,
      actor: { kind: "shared", data: { member_id: "m1", member_kind: "node", key: activityKey } },
    }),
  ).toContain(activityKey.session.id);
  expect(
    participantName({
      ...base,
      actor: { kind: "wait-owner", data: { kind: "session", id: "sess-99", generation: null } },
    }),
  ).toContain("sess-99");
  expect(
    participantName({
      ...base,
      actor: { kind: "wait-owner", data: { kind: "unknown", native_id: "unk-77", reason: "not-listed" } },
    }),
  ).toContain("unk-77");
  for (const owner of Object.values(txOwners)) {
    const rendered = participantName({
      ...base,
      actor: { kind: "wait-owner", data: { kind: "transaction", native_id: `tx-${owner}`, owner } },
    });
    expectResolvedWords(rendered, `txOwner:${owner}`);
    if (owner === "active") expect(rendered).toContain("tx-active");
  }

  const allRoles = {
    affected: "affected",
    ended: "ended",
    "intermediate-blocker": "intermediate-blocker",
    "head-blocker": "head-blocker",
    "last-known-blocker": "last-known-blocker",
    holder: "holder",
    retainer: "retainer",
    contributor: "contributor",
    context: "context",
  } satisfies Record<DerivedParticipantRole, DerivedParticipantRole>;

  const times = {
    look: { kind: "look", at: "2026-11-22T10:01:00Z" },
    measured: { kind: "measured", from: "2026-11-22T09:50:00Z", until: "2026-11-22T10:00:00Z" },
    unknown: { kind: "unknown" },
  } satisfies Record<DerivedWhen["kind"], DerivedWhen>;

  for (const role of Object.values(allRoles)) {
    const single = partInCase({ ...base, unseen: null, roles: [{ when: times.look, roles: [role] }] });
    expectResolvedWords(single, `role:${role}`);
  }
  const multiLookRoles = partInCase({
    ...base,
    unseen: null,
    roles: [
      { when: times.look, roles: ["head-blocker"] },
      { when: times.measured, roles: ["affected"] },
      { when: times.unknown, roles: ["affected", "ended"] },
    ],
  });
  expectResolvedWords(multiLookRoles, "role:multiLook");
  expect(multiLookRoles).toContain("2026-11-22T10:01:00Z");

  type StringUnseen = Extract<NonNullable<DerivedParticipant["unseen"]>, string>;
  const stringUnseens = {
    "not-visible": "not-visible",
    "not-listed": "not-listed",
    "no-session-shows-it": "no-session-shows-it",
    "session-not-known": "session-not-known",
  } satisfies Record<StringUnseen, StringUnseen>;
  for (const unseen of Object.values(stringUnseens)) {
    expectResolvedWords(partInCase({ ...base, roles: [], unseen }), `unseen:${unseen}`);
  }
  expectResolvedWords(partInCase({ ...base, roles: [], unseen: { withheld: { user: null, application: "worker" } } }), "unseen:withheld:appOnly");
  expectResolvedWords(partInCase({ ...base, roles: [], unseen: { withheld: { user: null, application: null } } }), "unseen:withheld:neither");

  const preparedVariants = {
    "not-asked": "not-asked",
    "not-told": "not-told",
    "one-of-several": "one-of-several",
    ended: "ended",
  } satisfies Record<Extract<PreparedTransaction, string>, PreparedTransaction>;
  for (const prepared of Object.values(preparedVariants)) {
    expectResolvedWords(partInCase({ ...base, roles: [], unseen: { prepared } }), `prepared:${prepared}`);
  }

  const sessionStates = {
    running: "running",
    waiting: "waiting",
    committing: "committing",
    "transaction-request": "transaction-request",
    idle: "idle",
    "idle-in-transaction": "idle-in-transaction",
  } satisfies Record<DerivedSessionState, DerivedSessionState>;

  const baseSighting: DerivedSighting = {
    observed_at: "2026-11-22T10:00:00Z",
    waited: true,
    state: null,
    native_state: null,
    command: null,
    database: "orders_db",
    elapsed_ms: null,
    last_request_started_ms: null,
    last_request_ended_ms: null,
    logged_in_ms: null,
    reserved_memory_bytes: null,
    held: null,
    wait: {
      wait_type: "LCK_M_X",
      elapsed_ms: "2500",
      resources: [{ kind: "memory-page", native: { id: "6:1:128", qualifiers: {} } }],
    },
    waiters: null,
    transaction: { id: "tx-1", began: null, open_count: 1, age_ms: null, log_bytes: "4096" },
    evidence: base.evidence[0]!,
  };
  expectResolvedWords(sightingWords(baseSighting), "sighting:nullState");
  expect(sightingWords(baseSighting)).toContain("LCK_M_X");
  expect(sightingWords(baseSighting)).toContain("6:1:128");
  expect(sightingWords({ ...baseSighting, wait: { wait_type: "PAGEIOLATCH_SH", elapsed_ms: null, resources: [] } })).toContain("PAGEIOLATCH_SH");

  for (const state of Object.values(sessionStates)) {
    expectResolvedWords(sightingWords({ ...baseSighting, state }), `sighting:${state}`);
  }
});

test("statementWords, answeredStatement, memberOfRing and historyWords cover every statement, support, proof and history variant", () => {
  const session = participant();
  const baseKnown = session.statements[0]!;
  if (baseKnown.kind !== "suffered") throw new Error("Expected suffered statement in fixture");
  const baseStmt = baseKnown.statement;
  const rel = [{ when: { kind: "look" as const, at: "2026-11-22T10:00:00Z" }, request: null, transaction: null, held: null }];

  const answeredKinds = {
    responsible: "responsible",
    supported: "supported",
    "supported-batch": "supported-batch",
    possible: "possible",
    "in-ring": "in-ring",
    "in-ring-batch": "in-ring-batch",
    "in-line": "in-line",
    suffered: "suffered",
    current: "current",
    previous: "previous",
  } satisfies Record<AnsweredStatementKind, AnsweredStatementKind>;
  for (const kind of Object.values(answeredKinds)) {
    expectResolvedWords(answeredStatement(kind), `answered:${kind}`);
  }

  expectResolvedWords(memberOfRing({ actor: session.actor, sql: null, is_only_a_batch: false, was_ended: false }), "ring:unread");
  expectResolvedWords(memberOfRing({ actor: session.actor, sql: "BEGIN TRAN", is_only_a_batch: true, was_ended: true }), "ring:batchEnded");
  expectResolvedWords(memberOfRing({ actor: null, sql: "UPDATE t SET x = 1", is_only_a_batch: false, was_ended: false }), "ring:statement");
  expectResolvedWords(moreInRing(3), "ring:more");

  const lockBases = {
    "server-listed": "server-listed",
    "concluded-from-transaction": "concluded-from-transaction",
  } satisfies Record<DerivedLockBasis, DerivedLockBasis>;

  const supports = {
    "writes-blocked-object": { kind: "writes-blocked-object" },
    "own-transaction": { kind: "own-transaction" },
    "in-request": { kind: "in-request" },
    "in-last-request": { kind: "in-last-request", basis: lockBases["server-listed"] },
    "last-request-changes-object": { kind: "last-request-changes-object" },
    "seen-on-object": { kind: "seen-on-object", observed_at: "2026-11-22T09:59:00Z", evidence: [] },
    "held-scarce-resource": { kind: "held-scarce-resource" },
    "writes-log": { kind: "writes-log" },
    "writes-log-alone": { kind: "writes-log-alone" },
    "own-plan": { kind: "own-plan" },
    "measured-work": { kind: "measured-work" },
    "found-by-check": { kind: "found-by-check" },
    "used-storage": { kind: "used-storage", used: { work: "pages-read", own: 2_048, listed: 4_096 } },
    "changed-most-rows": { kind: "changed-most-rows", rows: "9000", of_all: "12000" },
  } satisfies Record<DerivedStatementSupport["kind"], DerivedStatementSupport>;

  const supportList = [
    ...Object.values(supports),
    { kind: "in-last-request" as const, basis: lockBases["concluded-from-transaction"] },
    { kind: "used-storage" as const, used: { work: "log-bytes" as const, own: 2_048, listed: 4_096 } },
  ].map((why) => ({ why, relations: rel, evidence: [] }));

  const proofs = {
    "measured-work": { kind: "measured-work" },
    "running-task": { kind: "running-task" },
    "statement-reservation": { kind: "statement-reservation" },
    "statement-transaction": { kind: "statement-transaction", basis: lockBases["server-listed"] },
    "whole-transaction": { kind: "whole-transaction" },
    "asked-for-it": { kind: "asked-for-it" },
  } satisfies Record<DerivedStatementProof["kind"], DerivedStatementProof>;

  const innerLocks = {
    call: { kind: "call" },
    unnamed: { kind: "unnamed", object: "dbo.order_audit" },
  } satisfies Record<DerivedInnerLock["kind"], DerivedInnerLock>;

  const batchOnlyStmt: DerivedStatement = {
    ...baseStmt,
    sql: { state: "unavailable", reason: "several-statements" },
    code: {
      identity: { id: "batch-1", qualifiers: {} },
      content: {
        kind: "batch",
        text: { state: "available", text: "EXEC dbo.ship_order", sha256: "0".repeat(64), redaction_version: 1 },
      },
      phase: "running",
    },
    inner_lock: innerLocks.call,
    text_from: {
      read_at: "2026-11-22T09:45:00Z",
      capture: { capture: session.evidence[0]!.capture, manifest_sha256: "0".repeat(64), source_scope_id: "scope-1" },
    },
  };

  const stmtId = { kind: "hash-only" as const, hash: "stmt-hash-1", schema: "dbo" };

  const statementVariants = {
    suffered: { kind: "suffered", statement: { ...baseStmt, inner_lock: innerLocks.unnamed } },
    current: { kind: "current", statement: baseStmt },
    previous: { kind: "previous", statement: baseStmt },
    "in-ring": { kind: "in-ring", statement: batchOnlyStmt, relations: rel },
    "in-line": { kind: "in-line", statement: baseStmt, relations: rel },
    supported: { kind: "supported", statement: baseStmt, support: supportList },
    disputed: {
      kind: "disputed",
      statement: {
        statement: { ...baseStmt, identity: { kind: "query-history", data: { query_id: "q-42", qualifiers: {} } } },
        relations: rel,
        proof: { kind: "statement-transaction", basis: lockBases["concluded-from-transaction"] },
        evidence: [],
      },
      against: [
        { kind: "statement-counters", data: { query_id: "q-99", qualifiers: {} } },
        { kind: "recorded", data: stmtId },
      ],
    },
    responsible: {
      kind: "responsible",
      statement: { statement: baseStmt, relations: rel, proof: proofs["statement-reservation"], evidence: [] },
    },
  } satisfies Record<DerivedParticipantStatement["kind"], DerivedParticipantStatement>;

  const identityVariants: Record<DerivedStatementIdentity["kind"], DerivedStatementIdentity> = {
    native: { kind: "native", data: { id: "0xdead", original: "masked", qualifiers: {} } },
    "query-history": { kind: "query-history", data: { query_id: "q-42", qualifiers: {} } },
    "statement-counters": { kind: "statement-counters", data: { query_id: "q-99", qualifiers: {} } },
    recorded: { kind: "recorded", data: stmtId },
  };

  const participantWithIdentities: DerivedParticipant = {
    ...session,
    statements: [
      ...Object.values(statementVariants),
      { kind: "current", statement: { ...baseStmt, identity: identityVariants.recorded, query_hash: "0xfeed" } },
      { kind: "previous", statement: { ...baseStmt, identity: identityVariants.native, query_hash: null } },
    ],
  };

  for (const [kind, item] of Object.entries(statementVariants)) {
    expect(statementOf(item)).toBeDefined();
    const rendered = statementWords(item, participantWithIdentities);
    expectResolvedWords(rendered, `statement:${kind}`);
  }
  for (const proof of Object.values(proofs)) {
    const rendered = statementWords(
      { kind: "responsible", statement: { statement: baseStmt, relations: rel, proof, evidence: [] } },
      participantWithIdentities,
    );
    expectResolvedWords(rendered, `proof:${proof.kind}`);
  }

  const disputedHash = statementWords(
    {
      kind: "disputed",
      statement: {
        statement: { ...baseStmt, identity: identityVariants.recorded, query_hash: "0xfeed" },
        relations: rel,
        proof: proofs["running-task"],
        evidence: [],
      },
      against: [identityVariants.native],
    },
    participantWithIdentities,
  );
  expect(disputedHash).toContain("0xfeed");

  const qId = (query_id: string) => ({ query_id, qualifiers: {} });
  const pId = (plan_id: string, query_id = "q-1") => ({ plan_id, query: qId(query_id), qualifiers: {} });
  const histories = {
    "no-match": { kind: "no-match", captures: [] },
    ambiguous: { kind: "ambiguous", queries: [qId("q-1"), qId("q-2")], omitted_queries: 4, evidence: [] },
    family: { kind: "family", queries: [qId("q-3")], omitted_queries: 0, evidence: [] },
    exact: {
      kind: "exact",
      query: qId("q-exact"),
      plans: [
        { identity: pId("p-run", "q-exact"), plan_hash: null, link: "running" },
        { identity: pId("p-hist", "q-exact"), plan_hash: "0xabc", link: "historical" },
      ],
      evidence: [],
    },
    recorded: {
      kind: "recorded",
      family: {
        id: stmtId,
        basis: "query-hash-only",
        text_digest: null,
        differs_in: [],
        also_in_callers: false,
        members: [{ query: qId("q-rec"), object: null, object_lookup: null, plans: [pId("p-rec", "q-rec")], periods: [] }],
        omitted: { members: 2, periods: [] },
      },
      evidence: [],
    },
  } satisfies Record<DerivedHistoryMatch["kind"], DerivedHistoryMatch>;

  for (const [kind, match] of Object.entries(histories)) {
    const rendered = historyWords(match);
    expectResolvedWords(rendered, `history:${kind}`);
  }
  const recordedNoPlans = historyWords({
    ...histories.recorded,
    family: {
      ...histories.recorded.family,
      members: [{ query: qId("q-noplan"), object: null, object_lookup: null, plans: [], periods: [] }],
      omitted: null,
    },
  });
  expectResolvedWords(recordedNoPlans, "history:recordedNoPlans");
  expect(recordedNoPlans).toContain("q-noplan");

  const inProcedures = (...members: Pick<FamilyMember, "object" | "object_lookup">[]) => {
    const listed = members.map((member, index) => ({ query: qId(`q-${index + 1}`), plans: [], periods: [], ...member }));
    const words = historyWords({ ...histories.recorded, family: { ...histories.recorded.family, members: listed, omitted: null } });
    expectResolvedWords(words, "history:procedures");
    return words;
  };
  const lookup = (id: number) => ({ command: `SELECT OBJECT_NAME(${id})`, permission: "VIEW DEFINITION" });
  const named = inProcedures({ object: "dbo.b", object_lookup: null }, { object: "dbo.a", object_lookup: null }, { object: "dbo.b", object_lookup: null });
  expect(named).toEndWith("It is in dbo.a, dbo.b.");
  const hidden = inProcedures({ object: null, object_lookup: null }, { object: null, object_lookup: lookup(7) }, { object: null, object_lookup: lookup(8) });
  expect(hidden).toEndWith(
    "Query q-2 is in a procedure or another module whose name wasn't read. SELECT OBJECT_NAME(7) shows it to a login with the right VIEW DEFINITION.",
  );
  expect(inProcedures({ object: null, object_lookup: null })).not.toMatch(/It is in|wasn't read/);

  const narrowed = narrowedWords({ object: "dbo.orders", checked: 3, shown_by: null, statements: [], relations: rel, evidence: [] });
  expectResolvedWords(narrowed, "narrowed");
  expect(narrowed).toContain("dbo.orders");
});

test("gapWords and waitWords cover every DerivedUnproven, SourceRefusal, CollectionStop, DerivedWaitBasis and DerivedObjectKind", () => {
  const singleRole = { ...participant(), roles: [participant().roles[0]!] };
  const multiRole = {
    ...singleRole,
    roles: [
      singleRole.roles[0]!,
      { when: { kind: "look" as const, at: "2026-11-22T10:05:00Z" }, roles: ["ended" as const] },
    ],
  };

  const refusals = {
    "unapproved-release": { kind: "unapproved-release", found: "PostgreSQL 11.2", approved: ["PostgreSQL 13+"] },
    "missing-right": { kind: "missing-right", rights: ["pg_read_all_stats"] },
    "switched-off": { kind: "switched-off", setting: "track_activities", switch_on: null },
    "not-offered": { kind: "not-offered", elsewhere: null },
    "hidden-server": { kind: "hidden-server", answer: { missing: "ReplicaID", product: "Hyperscale" } },
    "unproven-run": {
      kind: "unproven-run",
      right: "##MS_ServerStateReader##",
      seen_at: "2026-01-05T10:00:00Z",
      answers: 1,
      asks_again: true,
    },
    "only-on-primary": { kind: "only-on-primary", words: "view.hyperscale_log_components.primary_only" },
  } satisfies Record<SourceRefusal["kind"], SourceRefusal>;

  for (const [kind, refusal] of Object.entries(refusals)) {
    const rendered = gapWords({ reason: { kind: "refused", refusal }, when: [{ kind: "unknown" }] }, multiRole);
    expectResolvedWords(rendered, `refusal:${kind}`);
  }
  const unproven = refusals["unproven-run"];
  const ended: SourceRefusal = { ...unproven, answers: 3, asks_again: false };
  const said = (refusal: SourceRefusal) => gapWords({ reason: { kind: "refused", refusal }, when: [] }, singleRole);
  expect(said(unproven)).toContain("Culprit asks again when it sees the trouble again.");
  expect(said(ended)).toContain("The server answered 3 times");
  expect(said(ended)).toContain("Culprit doesn't ask this question again in this incident.");
  expect(said({ ...unproven, right: null })).toContain("it doesn't say when it was started");
  expect(said({ ...ended, right: null })).toContain("it doesn't say when it was started");
  const elsewhere: SourceRefusal = { kind: "not-offered", elsewhere: "provider.mssql.not_offered.waits" };
  expect(gapWords({ reason: { kind: "refused", refusal: elsewhere }, when: [] }, singleRole)).toContain(
    "Add the whole server as a target of the collector",
  );

  const stops = {
    pending: "pending",
    cancelled: "cancelled",
    "cancellation-unconfirmed": "cancellation-unconfirmed",
    "timed-out": "timed-out",
    "after-slow-part": "after-slow-part",
    "admission-expired": "admission-expired",
    "page-limit": "page-limit",
    "query-limit": "query-limit",
    "byte-limit": "byte-limit",
    "row-limit": "row-limit",
    pressure: "pressure",
    "pressure-unavailable": "pressure-unavailable",
    "source-changed": "source-changed",
    "source-unavailable": "source-unavailable",
    "database-unavailable": "database-unavailable",
    "no-connection": "no-connection",
    "source-not-ready": "source-not-ready",
    "clock-moved-back": "clock-moved-back",
    "storage-failed": "storage-failed",
    "invalid-page": "invalid-page",
    "missing-definitions": "missing-definitions",
    "retention-gap": "retention-gap",
  } satisfies Record<CollectionStop, CollectionStop>;

  for (const stop of Object.values(stops)) {
    const rendered = gapWords({ reason: { kind: "read-stopped", stop }, when: [] }, singleRole);
    expectResolvedWords(rendered, `stop:${stop}`);
  }

  const unprovenVariants = {
    "statement-changed": { kind: "statement-changed" },
    ended: { kind: "ended" },
    "wait-ended": { kind: "wait-ended" },
    "earlier-statements": { kind: "earlier-statements" },
    "not-of-the-statement": { kind: "not-of-the-statement" },
    "another-holder-possible": { kind: "another-holder-possible" },
    "no-current-statement": { kind: "no-current-statement" },
    indistinguishable: { kind: "indistinguishable" },
    refused: { kind: "refused", refusal: refusals["not-offered"] },
    "queued-behind-another": { kind: "queued-behind-another" },
    "start-not-shown": { kind: "start-not-shown" },
    "inside-another-statement": { kind: "inside-another-statement" },
    "answer-incomplete": { kind: "answer-incomplete" },
    "not-asked": { kind: "not-asked" },
    "untested-lock": { kind: "untested-lock", native_kind: "ADVISORY" },
    "untested-situation": { kind: "untested-situation", native_kind: "PARALLEL_WORKER" },
    "read-stopped": { kind: "read-stopped", stop: "timed-out" },
  } satisfies Record<DerivedUnproven["kind"], DerivedUnproven>;

  for (const [kind, reason] of Object.entries(unprovenVariants)) {
    const rendered = gapWords({ reason, when: [] }, singleRole);
    expectResolvedWords(rendered, `unproven:${kind}`);
  }

  const { participants } = warehouseIncidentCase().report.incidents[0]!.case;
  const baseEdge = participants.edges[0]!;

  const bases = {
    "engine-reported": "engine-reported",
    "lock-pair": "lock-pair",
    "deadlock-report": "deadlock-report",
    concluded: "concluded",
    "only-candidate": "only-candidate",
  } satisfies Record<DerivedWaitBasis, DerivedWaitBasis>;

  const objectKinds = {
    table: "table",
    view: "view",
    procedure: "procedure",
    function: "function",
    trigger: "trigger",
    other: "other",
  } satisfies Record<DerivedObjectKind, DerivedObjectKind>;

  for (const basis of Object.values(bases)) {
    const rendered = waitWords(
      {
        ...baseEdge,
        blocker: { kind: "participant", id: participants.entries[0]!.id },
        basis,
        elapsed_ms: "4200",
        wait_type: "LCK_M_S",
        object: "dbo.orders",
        object_kind: "table",
        index: "ix_orders_customer",
        mode: "S",
        held_mode: "X",
        being_changed: true,
      },
      participants,
    );
    expectResolvedWords(rendered, `waitBasis:${basis}`);
    expect(rendered).toContain("ix_orders_customer");
  }

  for (const objectKind of Object.values(objectKinds)) {
    const rendered = waitWords(
      {
        ...baseEdge,
        blocker: { kind: "unknown", native_id: "unk-blocker", reason: "not-listed" },
        elapsed_ms: null,
        object: `dbo.obj_${objectKind}`,
        object_kind: objectKind,
        index: null,
        mode: "Sch-S",
        held_mode: null,
        being_changed: false,
      },
      participants,
    );
    expectResolvedWords(rendered, `objectKind:${objectKind}`);
    expect(rendered).toContain(`dbo.obj_${objectKind}`);
  }

  const heldOnlyUnknownElapsed = waitWords(
    {
      ...baseEdge,
      waiter: "unlisted-waiter",
      blocker: { kind: "unknown", native_id: "unk-blocker", reason: "not-listed" },
      elapsed_ms: "1200",
      wait_type: null,
      object: "dbo.misc",
      object_kind: null,
      index: null,
      mode: null,
      held_mode: "Sch-M",
      being_changed: null,
    },
    participants,
  );
  expectResolvedWords(heldOnlyUnknownElapsed, "waitEdge:heldOnly");
  expect(heldOnlyUnknownElapsed).toContain("Sch-M");

  const sharedWithObject = sharedWaitWords({
    observed_at: "2026-11-22T10:00:00Z",
    waited_for: { kind: "resource", data: { kind: "memory-page", native: { id: "7:1:99", qualifiers: {} } } },
    object: "dbo.orders",
    object_seen_at: "2026-11-22T10:00:00Z",
    object_kind: "table",
    being_changed: true,
    by_type: [
      { wait_type: "PAGELATCH_EX", waiters: 12 },
      { wait_type: "PAGELATCH_SH", waiters: 8 },
    ],
    longest_ms: "900",
    evidence: [],
  });
  expectResolvedWords(sharedWithObject, "sharedWait:objectChanged");
  expect(sharedWithObject).toContain("dbo.orders");
  expect(sharedWithObject).toContain("20");
});
