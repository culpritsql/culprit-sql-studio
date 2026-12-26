import { expect, test } from "bun:test";
import type { DerivedParticipant } from "../gen/DerivedParticipant";
import type { DerivedStatement } from "../gen/DerivedStatement";
import type { RecordedShare } from "../gen/RecordedShare";
import { warehouseIncidentCase } from "../test/warehouse-incidents";
import { gapWords, impactWords, statementWords } from "./case-words";

const participant = (): DerivedParticipant => structuredClone(warehouseIncidentCase().report.incidents[0]!.case.participants.entries[0]!);

test("a refused read names every right that would have helped", () => {
  const session = participant();
  const gap = { reason: { kind: "refused" as const, refusal: { kind: "missing-right" as const, rights: ["VIEW FIRST", "VIEW SECOND"] } }, when: [] };
  const words = gapWords(gap, session);
  expect(words).toContain("VIEW FIRST"); expect(words).toContain("VIEW SECOND");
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
