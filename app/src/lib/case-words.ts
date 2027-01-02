import type { ActivityKey } from "../gen/ActivityKey";
import type { AnsweredStatementKind } from "../gen/AnsweredStatementKind";
import type { DerivedCase } from "../gen/DerivedCase";
import type { DerivedClaim } from "../gen/DerivedClaim";
import type { DerivedClaimKind } from "../gen/DerivedClaimKind";
import type { DerivedConfidence } from "../gen/DerivedConfidence";
import type { DerivedHistoryMatch } from "../gen/DerivedHistoryMatch";
import type { DerivedImpact } from "../gen/DerivedImpact";
import type { DerivedInnerLock } from "../gen/DerivedInnerLock";
import type { DerivedLockBasis } from "../gen/DerivedLockBasis";
import type { DerivedNarrowing } from "../gen/DerivedNarrowing";
import type { DerivedObjectKind } from "../gen/DerivedObjectKind";
import type { DerivedPartKind } from "../gen/DerivedPartKind";
import type { DerivedParticipant } from "../gen/DerivedParticipant";
import type { DerivedParticipantRole } from "../gen/DerivedParticipantRole";
import type { DerivedParticipantStatement } from "../gen/DerivedParticipantStatement";
import type { DerivedParticipants } from "../gen/DerivedParticipants";
import type { DerivedRelation } from "../gen/DerivedRelation";
import type { DerivedSessionState } from "../gen/DerivedSessionState";
import type { DerivedSharedWait } from "../gen/DerivedSharedWait";
import type { DerivedSighting } from "../gen/DerivedSighting";
import type { DerivedStatement } from "../gen/DerivedStatement";
import type { DerivedStatementIdentity } from "../gen/DerivedStatementIdentity";
import type { DerivedStatementProof } from "../gen/DerivedStatementProof";
import type { DerivedStatementSupport } from "../gen/DerivedStatementSupport";
import type { DerivedUnproven } from "../gen/DerivedUnproven";
import type { DerivedUnprovenAt } from "../gen/DerivedUnprovenAt";
import type { DerivedWaitBasis } from "../gen/DerivedWaitBasis";
import type { DerivedWaitEdge } from "../gen/DerivedWaitEdge";
import type { DerivedWaiting } from "../gen/DerivedWaiting";
import type { DerivedWhen } from "../gen/DerivedWhen";
import type { HeldAmount } from "../gen/HeldAmount";
import type { HeldUnit } from "../gen/HeldUnit";
import type { KnownClient } from "../gen/KnownClient";
import type { ListedMember } from "../gen/ListedMember";
import type { PreparedTransaction } from "../gen/PreparedTransaction";
import type { RecordedShare } from "../gen/RecordedShare";
import type { ResponsiblePart } from "../gen/ResponsiblePart";
import type { TransactionWaitOwner } from "../gen/TransactionWaitOwner";
import type { WaitClass } from "../gen/WaitClass";
import type { StorageWork } from "../gen/StorageWork";
import type { WorkMeasure } from "../gen/WorkMeasure";
import type { UnplacedAnswer } from "../gen/UnplacedAnswer";
import { nativeTextPreview } from "../components/NativeObservationFields";
import { bytes, count, duration, percent } from "./format";
import { key, t } from "./i18n";
import { howToFindTheName } from "./request-code";

// The same messages as in the command line and the tools (`culprit_checks::case::words`). Nothing is decided here: every
// kind of the saved case has its sentence, and a new kind doesn't compile without one.

const name = (value: string) => nativeTextPreview(value, 500);
const waited = (ms: string) => duration(Number(ms));

const ROLE: Record<DerivedParticipantRole, string> = {
  affected: key("view.case.role.affected"),
  ended: key("view.case.role.ended"),
  "intermediate-blocker": key("view.case.role.intermediate_blocker"),
  "head-blocker": key("view.case.role.head_blocker"),
  "last-known-blocker": key("view.case.role.last_known_blocker"),
  holder: key("view.case.role.holder"),
  retainer: key("view.case.role.retainer"),
  contributor: key("view.case.role.contributor"),
  context: key("view.case.role.context"),
};
const UNSEEN: Record<Extract<DerivedParticipant["unseen"], string>, string> = {
  "not-visible": key("view.case.unseen.not_visible"),
  "not-listed": key("view.case.unseen.not_listed"),
  "no-session-shows-it": key("view.case.unseen.no_session_shows_it"),
  "session-not-known": key("view.case.unseen.session_not_known"),
};
const PREPARED: Record<Extract<PreparedTransaction, string>, string> = {
  "not-asked": key("view.case.unseen.prepared"),
  "not-told": key("view.case.unseen.prepared_not_told"),
  "one-of-several": key("view.case.unseen.prepared_one_of_several"),
  ended: key("view.case.unseen.prepared_ended"),
};
const STATE: Record<DerivedSessionState, string> = {
  running: key("view.case.seen.running"),
  waiting: key("view.case.seen.waiting"),
  committing: key("view.case.seen.committing"),
  "transaction-request": key("view.case.seen.transaction_request"),
  idle: key("view.case.seen.idle"),
  "idle-in-transaction": key("view.case.seen.idle_in_transaction"),
};
const TRANSACTION: Record<TransactionWaitOwner, string> = {
  active: key("core.blocking.transaction.active"),
  prepared: key("core.blocking.transaction.prepared"),
  orphaned: key("core.blocking.transaction.orphaned"),
  recovery: key("core.blocking.transaction.recovery"),
};
/** Why it is said that somebody waited for the blocker, if the server didn't say so itself. */
const CONCLUDED: Record<DerivedWaitBasis, string | null> = {
  "engine-reported": null,
  "lock-pair": null,
  "deadlock-report": null,
  concluded: key("view.case.wait.concluded"),
  "only-candidate": key("view.case.wait.only_candidate"),
};
const IN_RING_BATCH = key("view.case.statement.in_ring_batch");
const STATEMENT: Record<DerivedParticipantStatement["kind"], string> = {
  suffered: key("view.case.statement.suffered"),
  current: key("view.case.statement.current"),
  previous: key("view.case.statement.previous"),
  "in-ring": key("view.case.statement.in_ring"),
  "in-line": key("view.case.statement.in_line"),
  supported: key("view.case.statement.supported"),
  disputed: key("view.case.statement.disputed"),
  responsible: key("view.case.statement.responsible"),
};
const ANSWERED: Record<AnsweredStatementKind, string> = {
  responsible: STATEMENT.responsible,
  supported: STATEMENT.supported,
  "supported-batch": key("view.case.statement.supported_batch"),
  possible: key("view.case.statement.possible"),
  "in-ring": STATEMENT["in-ring"],
  "in-ring-batch": IN_RING_BATCH,
  "in-line": STATEMENT["in-line"],
  suffered: STATEMENT.suffered,
  current: STATEMENT.current,
  previous: STATEMENT.previous,
};
const SUPPORT: Record<Exclude<DerivedStatementSupport["kind"], "in-last-request" | "used-storage" | "changed-most-rows">, string> = {
  "writes-blocked-object": key("view.case.support.writes_blocked_object"),
  "own-transaction": key("view.case.support.own_transaction"),
  "in-request": key("view.case.support.in_request"),
  "last-request-changes-object": key("view.case.support.last_request_changes_object"),
  "seen-on-object": key("view.case.support.seen_on_object"),
  "held-scarce-resource": key("view.case.support.held_scarce_resource"),
  "writes-log": key("view.case.support.writes_log"),
  "writes-log-alone": key("view.case.support.writes_log_alone"),
  "own-plan": key("view.case.support.own_plan"),
  "measured-work": key("view.case.support.measured_work"),
  "found-by-check": key("view.case.support.found_by_check"),
};
const USED_STORAGE: Record<StorageWork, { words: string; amount: (value: number) => string }> = {
  "pages-read": { words: key("view.case.support.read_from_storage"), amount: count },
  "log-bytes": { words: key("view.case.support.wrote_to_log"), amount: bytes },
};
const PROOF: Record<Exclude<DerivedStatementProof["kind"], "statement-transaction">, string> = {
  "measured-work": key("view.case.proof.measured_work"),
  "running-task": key("view.case.proof.running_task"),
  "statement-reservation": key("view.case.proof.statement_reservation"),
  "whole-transaction": key("view.case.proof.whole_transaction"),
  "asked-for-it": key("view.case.proof.asked_for_it"),
};
const LOCK: Record<DerivedLockBasis, string> = {
  "server-listed": key("view.case.proof.listed_lock"),
  "concluded-from-transaction": key("view.case.proof.concluded_lock"),
};
const LAST_REQUEST: Record<DerivedLockBasis, string> = {
  "server-listed": key("view.case.support.last_request_listed"),
  "concluded-from-transaction": key("view.case.support.last_request_concluded"),
};
const UNPROVEN: Record<Exclude<DerivedUnproven["kind"], "refused" | "read-stopped">, string> = {
  "statement-changed": key("view.case.unproven.statement_changed"),
  ended: key("view.case.unproven.ended"),
  "wait-ended": key("view.case.unproven.wait_ended"),
  "earlier-statements": key("view.case.unproven.earlier_statements"),
  "not-of-the-statement": key("view.case.unproven.not_of_the_statement"),
  "another-holder-possible": key("view.case.unproven.another_holder_possible"),
  "no-current-statement": key("view.case.unproven.no_current_statement"),
  indistinguishable: key("view.case.unproven.indistinguishable"),
  "queued-behind-another": key("view.case.unproven.queued_behind_another"),
  "start-not-shown": key("view.case.unproven.start_not_shown"),
  "inside-another-statement": key("view.case.unproven.inside_another_statement"),
  "answer-incomplete": key("view.case.unproven.answer_incomplete"),
  "not-asked": key("view.case.unproven.not_asked"),
  "untested-lock": key("view.case.unproven.untested_lock"),
  "untested-situation": key("view.case.unproven.untested_situation"),
};
const PART: Record<DerivedPartKind, string> = {
  job: key("view.case.part.job"),
  setting: key("view.case.part.setting"),
  "schema-change": key("view.case.part.schema_change"),
  maintenance: key("view.case.part.maintenance"),
  "service-limit": key("view.case.part.service_limit"),
  application: key("view.case.part.application"),
  login: key("view.case.part.login"),
  member: key("view.case.part.member"),
};

// The branches of the message for the whole, as `culprit_checks::work_share` chooses them.
const WORK: Record<Exclude<WorkMeasure["kind"], "wait">, string> = {
  elapsed: "elapsed",
  cpu: "cpu",
  "logical-reads": "logical_reads",
  "physical-reads": "physical_reads",
  calls: "other",
  rows: "other",
  "log-bytes": "other",
  "temporary-bytes": "other",
  planning: "other",
  io: "other",
};
// How an amount of it is written.
const AMOUNT: Record<WorkMeasure["kind"], (value: number) => string> = {
  elapsed: duration,
  cpu: duration,
  planning: duration,
  io: duration,
  wait: duration,
  "log-bytes": bytes,
  "temporary-bytes": bytes,
  calls: count,
  rows: count,
  "logical-reads": count,
  "physical-reads": count,
};
const WAITED_FOR: Record<WaitClass, string> = {
  lock: "lock",
  latch: "latch",
  storage: "storage",
  io: "io",
  log: "log",
  "log-governance": "log",
  network: "network",
  memory: "memory",
  parallelism: "parallelism",
  compilation: "compilation",
  workers: "workers",
  cpu: "other",
  rpc: "other",
  rows: "other",
  other: "other",
};

const CLAIM: Record<DerivedClaimKind, string> = {
  observed: key("view.case.claim.observed"),
  supports: key("view.case.claim.supports"),
  hypothesis: key("view.case.claim.hypothesis"),
};

/** What a sentence may be used for always stands beside it. */
export function claimWords({ kind, text }: DerivedClaim): string {
  return t("view.case.said", { kind: t(CLAIM[kind]), text: nativeTextPreview(text.text, 2000) });
}

const said = ({ text }: { text: string }) => nativeTextPreview(text, 2000);

/** How sure the answer is, and why. */
export function confidenceWords({ level, reasons }: DerivedConfidence): string[] {
  return [t("view.case.confidence", { level }), ...reasons.map(said)];
}

/** For a view that shows the sessions or the statement itself: who is responsible, why nobody can say more, and what may
 * explain it. Nothing if the case names nobody. */
export function caseInShort({ headline, participants, confidence, claims }: DerivedCase): string[] {
  if (participants.entries.length === 0 && participants.parts.length === 0) return [];
  return [
    ...(headline ? [said(headline)] : []),
    ...participants.parts.map((part) => partWords(part, participants)),
    ...confidence.reasons.map(said),
    ...claims.map(claimWords),
  ];
}

/** How many waited at once and for how long, and of which recorded work it did most. */
export function impactWords({ waiting, shares: hour, over_day }: DerivedImpact): string[] {
  const shares = [...hour, ...over_day];
  const lost = shares.some((share) => share.own_extent === "at-least" || share.whole_extent === "at-least");
  return [
    ...(waiting ? waitingWords(waiting) : []), ...shares.flatMap(shareWords),
    ...(lost ? [t("view.case.impact.lost")] : []),
    ...(shares.some((share) => share.also_in_callers) ? [t("view.case.impact.in_callers")] : []),
  ];
}

function waitingWords({ observed_at: at, requests, at_least, longest_ms }: DerivedWaiting): string[] {
  const told = t("view.case.impact.waited", { at, least: at_least ? "yes" : "no", n: requests, count: count(requests) });
  return longest_ms == null ? [told] : [told, t("view.case.impact.longest", { longest: waited(longest_ms) })];
}

/** A share always stands with both amounts, because a large part of very little is little. */
function shareWords({
  measure, own, whole, whole_unread: unread, from, until, calls, periods, expected_periods,
}: RecordedShare): string[] {
  const amount = AMOUNT[measure.kind];
  const of = t("check.work_share.of", { of: measure.kind === "wait" ? WAITED_FOR[measure.class] : WORK[measure.kind] });
  const had = t("view.case.impact.share", { from, until, share: percent(whole > 0 ? own / whole : 0), of, own: amount(own), whole: amount(whole) });
  return [
    had,
    ...(calls != null && calls > 0 ? [t("view.case.impact.calls", { calls: count(calls), each: amount(own / calls) })] : []),
    ...(periods < expected_periods ? [t("view.case.impact.periods", { read: count(periods), all: count(expected_periods) })] : []),
    ...(unread ? [t("view.case.impact.unread", { n: unread, count: count(unread) })] : []),
  ];
}

/** The server's log can have one run with who asked for it, and still no session. */
export const participantName = ({ actor, client }: DerivedParticipant): string =>
  actor == null && client != null ? t("view.case.who.recorded_run") : actorName(actor);

/** A server that lists queries and no sessions: the query stands for its session too. */
const isAQuery = ({ session, request }: ActivityKey): boolean =>
  request != null && request.id === session.id && request.generation === session.generation;

function actorName(actor: DerivedParticipant["actor"]): string {
  switch (actor?.kind) {
    case undefined:
      return t("view.case.who.measured");
    case "activity":
      return t(isAQuery(actor.data) ? "view.case.who.query" : "view.case.who.session", { id: name(actor.data.session.id) });
    case "shared":
      return t("view.case.who.shared", { id: name(actor.data.key.session.id) });
    case "wait-owner":
      return actor.data.kind === "transaction" ? t(TRANSACTION[actor.data.owner], { id: name(actor.data.native_id) })
        : t("view.case.who.session", { id: name(actor.data.kind === "session" ? actor.data.id : actor.data.native_id) });
  }
}

function whenWords(when: DerivedWhen): string {
  switch (when.kind) {
    case "look":
      return t("view.case.when.look", { at: when.at });
    case "measured":
      return t("view.case.when.measured", { from: when.from, until: when.until });
    case "unknown":
      return t("view.case.when.unknown");
  }
}

/** For which times the sentence before it is known. */
function seenAt(times: DerivedWhen[]): string {
  const until = (when: DerivedWhen) => (when.kind === "look" ? when.at : when.kind === "measured" ? when.until : "");
  const inOrder = [...times].sort((one, other) => (until(one) < until(other) ? -1 : until(one) > until(other) ? 1 : 0));
  return t("view.case.when.seen", { when: [...new Set(inOrder.map(whenWords))].join(", ") });
}

const timesOf = (relations: DerivedRelation[]) => relations.map((relation) => relation.when);

function unseenWords(why: NonNullable<DerivedParticipant["unseen"]>): string {
  if (typeof why === "string") return t(UNSEEN[why]);
  if ("on-node" in why) return t("view.case.unseen.on_node", { node: name(why["on-node"].node) });
  if ("withheld" in why) {
    const { user, application } = why.withheld;
    return t("view.case.unseen.withheld", {
      has_login: user == null ? "no" : "yes", login: name(user ?? ""),
      has_application: application == null ? "no" : "yes", application: name(application ?? ""),
    });
  }
  if (typeof why.prepared === "string") return t(PREPARED[why.prepared]);
  const { name: as, commit, roll_back } = why.prepared.named;
  return t("view.case.unseen.prepared_as", { name: name(as), commit: name(commit), roll_back: name(roll_back) });
}

/** If it did something else at another time, each part has its time. */
export function partInCase({ roles, sightings, unseen }: DerivedParticipant): string {
  const held = sightings.flatMap((seen) => seen.held ?? []);
  const isOnlyNear = held.length > 0 && held.every((part) => part.kind === "on-affected-object");
  const parts = (Object.keys(ROLE) as DerivedParticipantRole[]).flatMap((role) => {
    const times = roles.filter((at) => at.roles.includes(role)).map((at) => at.when);
    if (times.length === 0) return [];
    const said = t(role === "contributor" && isOnlyNear ? "view.case.role.at_affected_object" : ROLE[role]);
    return times.length < roles.length ? [said, seenAt(times)] : [said];
  });
  return [...parts, ...(unseen ? [unseenWords(unseen)] : [])].join(" ");
}

const workers = (amount: number) => t("view.case.held.workers", { n: amount, count: count(amount) });
const workersChecked = (total: number) => t("view.case.held.workers_checked", { n: total, count: count(total) });
/** What one had, and what all had together. The second follows an amount that already names the unit. */
const HELD: Record<HeldUnit, { one: (amount: number) => string; all: (total: number) => string }> = {
  bytes: { one: bytes, all: bytes },
  workers: { one: workers, all: workersChecked },
};

function partHeld({ amount, total, unit }: HeldAmount): string {
  const said = HELD[unit];
  return total == null ? t("view.case.held.part", { n: 1, amount: said.one(Number(amount)) })
    : t("view.case.held.part_of", { n: 1, amount: said.one(Number(amount)), total: said.all(Number(total)) });
}

export function sightingWords(seen: DerivedSighting): string {
  const words = [t(seen.state ? STATE[seen.state] : "view.case.seen.unknown", { at: seen.observed_at })];
  if (seen.database != null) words.push(t("view.case.seen.database", { database: name(seen.database) }));
  if (seen.wait?.wait_type != null) {
    const wait_type = name(seen.wait.wait_type);
    words.push(seen.wait.elapsed_ms == null ? t("view.case.seen.wait", { wait_type })
      : t("view.case.seen.wait_for", { wait_type, elapsed: waited(seen.wait.elapsed_ms) }));
  }
  for (const resource of seen.wait?.resources ?? []) {
    words.push(t("view.case.seen.resource", { resource: name(resource.native.id) }));
  }
  const held = seen.held && "data" in seen.held ? seen.held.data : null;
  if (held) words.push(partHeld(held));
  if (seen.held?.kind === "concluded") words.push(t("view.case.held.likely"));
  const reserved = Number(seen.reserved_memory_bytes ?? 0);
  // The same amount needn't be said twice.
  const isSaid = held?.unit === "bytes" && Number(held.amount) === reserved;
  if (reserved > 0 && !isSaid) words.push(t("view.case.seen.reserved_memory", { size: bytes(reserved) }));
  const log = Number(seen.transaction?.log_bytes ?? 0);
  if (log > 0) words.push(t("view.case.seen.transaction_log", { size: bytes(log) }));
  if (seen.waiters && seen.waiters.at_least > 0) {
    const { at_least: n, longest_ms: longest } = seen.waiters;
    words.push(longest == null ? t("view.case.seen.waited_for", { n, count: count(n) })
      : t("view.case.seen.waited_for_longest", { n, count: count(n), longest: waited(longest) }));
  }
  return words.join(" ");
}

function supportWords(reason: DerivedStatementSupport): string {
  if (reason.kind === "in-last-request") return t(LAST_REQUEST[reason.basis]);
  if (reason.kind === "used-storage") {
    const { work, own, listed } = reason.used;
    const { words, amount } = USED_STORAGE[work];
    return t(words, { own: amount(own), listed: amount(listed) });
  }
  if (reason.kind === "changed-most-rows") {
    return t("view.case.support.changed_most_rows", { rows: count(Number(reason.rows)), all: count(Number(reason.of_all)) });
  }
  return t(SUPPORT[reason.kind], reason.kind === "seen-on-object" ? { at: reason.observed_at } : {});
}

/** What a sentence calls one of its statements, if it has to tell it from another one. */
function statementName({ statements }: DerivedParticipant, identity: DerivedStatementIdentity | null): string {
  const found = statements.map(statementOf).find((statement) => JSON.stringify(statement.identity) === JSON.stringify(identity));
  const query = found?.history?.kind === "exact" ? found.history.query
    : identity?.kind === "query-history" || identity?.kind === "statement-counters" ? identity.data : undefined;
  if (query) return t("view.case.statement.name.query", { id: name(query.query_id) });
  if (found?.query_hash != null) return t("view.case.statement.name.hash", { hash: name(found.query_hash) });
  // A name that covers the values of the SQL means nothing to a reader.
  const isShown = found && identity?.kind === "native" && identity.data.original === undefined;
  return isShown ? t("view.case.statement.name.native", { id: name(identity.data.id) }) : t("view.case.statement.name.unknown");
}

export const statementOf = (known: DerivedParticipantStatement): DerivedStatement =>
  known.kind === "responsible" || known.kind === "disputed" ? known.statement.statement : known.statement;

/** The same in a list, which shows one statement of each case. */
export const answeredStatement = (kind: AnsweredStatementKind): string => t(ANSWERED[kind]);

/** What a list says of one of those who waited for each other, before the SQL if there is any. */
export function memberOfRing({ actor, sql, is_only_a_batch, was_ended }: ListedMember): string {
  const waited = sql == null ? key("view.case.ring.unread") : is_only_a_batch ? key("view.case.ring.batch") : key("view.case.ring.statement");
  return [t(waited, { who: actorName(actor) }), ...(was_ended ? [t(ROLE.ended)] : [])].join(" ");
}

export const moreInRing = (more: number): string => t("view.case.ring.more", { n: more, count: count(more) });

const isOnlyABatch = ({ sql, code }: DerivedStatement): boolean =>
  sql.state !== "available" && code?.content.kind === "batch" && code.content.text.state === "available";

/** How the statement could take a lock that its text doesn't show. */
const innerLockWords = (inner: DerivedInnerLock): string =>
  inner.kind === "call"
    ? t("view.case.statement.inner_call")
    : t("view.case.statement.unnamed_object", { object: name(inner.object) });

export function statementWords(known: DerivedParticipantStatement, participant: DerivedParticipant): string {
  const isBatchInRing = known.kind === "in-ring" && isOnlyABatch(known.statement);
  const words = [t(isBatchInRing ? IN_RING_BATCH : STATEMENT[known.kind], known.kind === "disputed" ? {
    this: statementName(participant, known.statement.statement.identity),
    others: known.against.map((other) => statementName(participant, other)).join(", "),
  } : {})];
  if (known.kind === "supported") {
    words.push(...known.support.map(({ why }) => supportWords(why)));
    words.push(seenAt(known.support.flatMap((reason) => timesOf(reason.relations))));
  } else if (known.kind === "in-ring" || known.kind === "in-line") {
    words.push(seenAt(timesOf(known.relations)));
  } else if (known.kind === "responsible" || known.kind === "disputed") {
    const { proof, relations } = known.statement;
    if (known.kind === "responsible" && proof.kind === "measured-work") {
      // It's responsible for this work, and not for what others had to wait for.
      words[0] = t("view.case.statement.did_the_work");
    } else {
      words.push(t(proof.kind === "statement-transaction" ? LOCK[proof.basis] : PROOF[proof.kind]));
    }
    words.push(seenAt(timesOf(relations)));
  }
  const { inner_lock, text_from } = statementOf(known);
  if (inner_lock != null) words.push(innerLockWords(inner_lock));
  if (text_from != null) words.push(t("view.case.statement.text_from", { at: text_from.read_at }));
  return words.join(" ");
}

export function historyWords(found: DerivedHistoryMatch): string {
  const listed = (queries: { query_id: string }[]) => queries.map((query) => name(query.query_id)).join(", ");
  const more = (n: number) => (n > 0 ? ` ${t("view.case.history.more", { n, count: count(n) })}` : "");
  switch (found.kind) {
    case "no-match":
      return t("view.case.history.none");
    case "ambiguous":
      return t("view.case.history.ambiguous", { queries: listed(found.queries) }) + more(found.omitted_queries);
    case "family":
      return t("view.case.history.family", { queries: listed(found.queries) }) + more(found.omitted_queries);
    case "exact":
      return [
        t("view.case.history.query", { query: name(found.query.query_id) }),
        ...found.plans.map(({ identity, link }) => t(link === "running" ? "view.case.history.plan_running" : "view.case.history.plan_historical", { plan: name(identity.plan_id) })),
      ].join(" ");
    case "recorded": {
      const { members, omitted } = found.family;
      const n = members.length + (omitted?.members ?? 0), plans = members.flatMap((member) => member.plans);
      const words = [t("view.case.history.recorded", { n, count: count(n), queries: listed(members.map((member) => member.query)) })];
      const objects = [...new Set(members.flatMap(({ object }) => object ?? []))].sort();
      if (objects.length > 0) words.push(t("view.case.history.objects", { objects: objects.map(name).join(", ") }));
      // It names one of them, because the same right shows the others.
      const hidden = members.find((member) => member.object_lookup !== null);
      if (hidden?.object_lookup) {
        words.push(t("check.work_share.caveat.unnamed_object", { id: name(hidden.query.query_id) }), howToFindTheName(hidden.object_lookup));
      }
      if (plans.length > 0) words.push(t("view.case.history.plans", { plans: plans.map((plan) => name(plan.plan_id)).join(", ") }));
      return words.join(" ");
    }
  }
}

export function narrowedWords({ object, checked, relations }: DerivedNarrowing): string {
  return `${t("view.case.narrowed", { object: name(object), n: checked, count: count(checked) })} ${seenAt(timesOf(relations))}`;
}

/** With several looks at the participant, also for which of them nothing could be proven. */
export function gapWords({ reason, when }: DerivedUnprovenAt, { roles }: DerivedParticipant): string {
  return roles.length > 1 ? `${unprovenWords(reason)} ${seenAt(when)}` : unprovenWords(reason);
}

function unprovenWords(reason: DerivedUnproven): string {
  switch (reason.kind) {
    case "refused":
      return t("view.case.unproven.refused", { reason: refusalWords(reason.refusal) });
    case "read-stopped":
      return t("view.case.unproven.read_stopped", { reason: stopWords(reason.stop) });
    default:
      return t(UNPROVEN[reason.kind], "native_kind" in reason ? { kind: name(reason.native_kind) } : {});
  }
}

function refusalWords(refusal: Extract<DerivedUnproven, { kind: "refused" }>["refusal"]): string {
  switch (refusal.kind) {
    case "unapproved-release":
      return t("collection.read_refused.release", { found: name(refusal.found), approved: refusal.approved.map(name).join(", ") });
    case "missing-right": {
      const right = refusal.rights.map(name).join(", ");
      if (refusal.every_read_asks === undefined) return t("collection.read_refused.right", { right });
      return t("collection.read_refused.every_read", { view: name(refusal.every_read_asks), right });
    }
    case "switched-off": {
      const setting = name(refusal.setting);
      if (refusal.switch_on === null) return t("collection.read_refused.switched_off", { setting });
      // The engine that has the setting says what stays unknown and how to switch it on.
      const { words, at_once, configuration } = refusal.switch_on;
      return t(words, { setting, configuration: name(configuration), ...(at_once === null ? {} : { at_once: name(at_once) }) });
    }
    case "not-offered":
      // The engine that has the read knows where the answer is on such a server.
      return t(refusal.elsewhere ?? "collection.read_refused.not_offered");
    case "hidden-server":
      return hiddenServerWords(refusal.answer);
    case "unproven-run": {
      const { answers, asks_again } = refusal;
      const right = refusal.right === null ? null : name(refusal.right);
      if (asks_again) {
        return right === null
          ? t("collection.read_refused.unproven_run")
          : t("collection.read_refused.unproven_run_right", { right });
      }
      return right === null
        ? t("collection.read_refused.never_proven_run", { answers })
        : t("collection.read_refused.never_proven_run_right", { answers, right });
    }
    case "only-on-primary":
      return t(refusal.words);
  }
}

function hiddenServerWords(answer: UnplacedAnswer): string {
  const missing = name(answer.missing);
  if (answer.product === undefined) return t("collection.unplaced.value", { missing });
  return t("collection.unplaced.product", { product: name(answer.product), missing });
}

function stopWords(stop: Extract<DerivedUnproven, { kind: "read-stopped" }>["stop"]): string {
  switch (stop) {
    case "timed-out":
      return t("model.limits.timeout");
    case "cancellation-unconfirmed":
      return t("collection.cancellation_unconfirmed");
    case "source-not-ready":
      return t("collection.source_not_ready");
    case "clock-moved-back":
      return t("collection.clock_moved_back");
    case "database-unavailable":
      return t("collection.database_unavailable");
    case "admission-expired":
      return t("collection.admission_expired");
    case "no-connection":
      return t("collection.no_connection");
    case "after-slow-part":
      return t("collection.after_slow_part");
    default:
      return t("collection.source_stopped");
  }
}

function nameOf(id: string, { entries }: DerivedParticipants): string {
  const participant = entries.find((entry) => entry.id === id);
  return participant ? participantName(participant) : name(id);
}

export function waitWords(edge: DerivedWaitEdge, participants: DerivedParticipants): string {
  const waiter = nameOf(edge.waiter, participants);
  const elapsed = edge.elapsed_ms == null ? null : waited(edge.elapsed_ms);
  const words = [];
  if (edge.blocker.kind === "participant") {
    const blocker = nameOf(edge.blocker.id, participants);
    words.push(elapsed == null ? t("view.case.wait.named", { waiter, blocker }) : t("view.case.wait.named_for", { waiter, blocker, elapsed }));
    const reason = CONCLUDED[edge.basis];
    if (reason != null) words.push(t(reason, { blocker }));
  } else {
    words.push(elapsed == null ? t("view.case.wait.unknown", { waiter }) : t("view.case.wait.unknown_for", { waiter, elapsed }));
  }
  if (edge.wait_type != null) words.push(t("view.case.wait.type", { wait_type: name(edge.wait_type) }));
  if (edge.object != null) {
    const object = objectOf(edge.object_kind, edge.object);
    words.push(edge.index == null ? t("view.case.wait.object", { object }) : t("view.case.wait.index", { object, index: name(edge.index) }));
  }
  const mode = edge.mode == null ? null : name(edge.mode);
  const held = edge.held_mode == null ? null : name(edge.held_mode);
  if (mode != null) words.push(held == null ? t("view.case.wait.mode", { mode }) : t("view.case.wait.modes", { mode, held }));
  else if (held != null) words.push(t("view.case.wait.held", { held }));
  if (edge.being_changed) words.push(t("view.case.wait.being_changed"));
  return words.join(" ");
}

/** Its name, and what it is if the server said so. */
const objectOf = (kind: DerivedObjectKind | null, object: string) => t("view.case.wait.object_of", { kind: kind ?? "other", name: name(object) });

export function sharedWaitWords(wait: DerivedSharedWait): string {
  const { waited_for, by_type } = wait;
  const n = by_type.reduce((sum, type) => sum + type.waiters, 0);
  const args = { n, count: count(n), at: wait.observed_at };
  switch (waited_for.kind) {
    case "client": return clientWords(waited_for.data.client, args);
    case "resource": return resourceWords(wait, { ...args, resource: name(waited_for.data.native.id) });
    case "unnamed": return t("view.case.shared_wait.unnamed", args);
    // The server names only the kind of wait.
    case "shortage": return resourceWords(wait, { ...args, resource: name(by_type.map((type) => type.wait_type).join(", ")) });
  }
}

function clientWords(client: KnownClient, args: { n: number; count: string; at: string }): string {
  switch (client.kind) {
    case "program": return t("view.case.shared_wait.client", { ...args, application: name(client.application), login: name(client.login) });
    case "statement": return t("view.case.shared_wait.unnamed_client", args);
  }
}

function resourceWords(wait: DerivedSharedWait, args: { n: number; count: string; at: string; resource: string }): string {
  const told = wait.object == null ? t("view.case.shared_wait.resource", args)
    : t("view.case.shared_wait.object", { ...args, object: objectOf(wait.object_kind, wait.object) });
  return wait.being_changed ? `${told} ${t("view.case.wait.being_changed")}` : told;
}

export function partWords(part: ResponsiblePart, participants: DerivedParticipants): string {
  const isLikely = part.proof.kind === "likely";
  const words = [t(isLikely ? "view.case.part.likely" : PART[part.kind], { kind: part.kind, name: name(part.name) })];
  if (part.value != null) words.push(t("view.case.part.value", { value: name(part.value) }));
  if (part.reached != null) words.push(t("view.case.part.used", { used: name(part.reached) }));
  if (part.object != null) words.push(t("view.case.part.object", { object: name(part.object) }));
  switch (part.proof.kind) {
    case "engine-reported":
      words.push(t("view.case.part.engine_reported"));
      break;
    case "reached-limit":
      words.push(t("view.case.part.reached_limit"));
      break;
    case "found-by-check":
      words.push(t("view.case.part.found_by_check"));
      break;
    case "listed":
      words.push(t("view.case.part.listed", { at: part.proof.at }));
      break;
    case "ran-as-participant":
      words.push(t("view.case.part.ran_as", { who: nameOf(part.proof.participant, participants) }));
  }
  return words.join(" ");
}
