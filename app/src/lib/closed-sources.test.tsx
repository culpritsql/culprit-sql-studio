import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { ClosedSources } from "../gen/ClosedSources";
import type { MissingRight } from "../gen/MissingRight";
import { Closed } from "../views/Overview";

function shown(right: MissingRight, ...reads: string[]): string {
  const closed: ClosedSources = { right, sources: reads.map((text) => ({ source: text, reads: { text } })) };
  return renderToStaticMarkup(<Closed closed={closed} />);
}

test("one missing right is said once with everything that it keeps from the scan", () => {
  const waits = shown({ kind: "named", rights: ["VIEW SERVER PERFORMANCE STATE"] }, "wait statistics", "file latency", "logins");
  expect(waits).toContain("This login lacks VIEW SERVER PERFORMANCE STATE.");
  expect(waits).toContain("can&#x27;t be read in full: wait statistics, file latency, and logins.");
  expect(shown({ kind: "named", rights: ["A", "B"] }, "logins")).toContain("This login lacks A or B.");
  expect(shown({ kind: "not-known" }, "logins")).toContain("The server refused this login a part of the scan.");
});
