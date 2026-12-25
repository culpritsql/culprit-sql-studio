import { expect, test } from "bun:test";
import type { DerivedParticipant } from "../gen/DerivedParticipant";
import type { DerivedStatement } from "../gen/DerivedStatement";
import { warehouseIncidentCase } from "../test/warehouse-incidents";
import { gapWords, statementWords } from "./case-words";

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
