import { expect, test } from "bun:test";
import { queryLookup } from "./report-workload";

test("only one exact nonblank query id can supply a link, regardless of plan presence or row order", () => {
  const planned = { id: "q", plan: { root: {} } };
  const unplanned = { id: "q", plan: null };
  const compact = { id: "Q", plan: null };
  const padded = { id: " q ", plan: null };
  const blank = { id: " \t", plan: null };
  for (const peers of [[planned, unplanned], [unplanned, planned], [planned, unplanned, planned]]) {
    const lookup = queryLookup([...peers, compact, padded, blank]);
    expect(lookup("q")).toBeUndefined();
    expect(lookup(blank.id)).toBeUndefined();
    expect(lookup("missing")).toBeUndefined();
    expect(lookup("Q")).toBe(compact);
    expect(lookup(" q ")).toBe(padded);
  }
  expect(queryLookup(undefined)("q")).toBeUndefined();
  expect(queryLookup([planned])("q")).toBe(planned);
});
