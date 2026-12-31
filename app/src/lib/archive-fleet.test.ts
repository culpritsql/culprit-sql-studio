import { describe, expect, test } from "bun:test";
import type { Plan } from "../gen/Plan";
import type { WarehouseArtifactReport } from "../gen/WarehouseArtifactReport";
import type { WarehouseWindowReport } from "../gen/WarehouseWindowReport";
import { FLEET_REQUEST, fleetPage, sampleRow } from "../test/archive-fleet";
import { filterFleetRows, groupFleetRows, matchesFleetRequest } from "./archive-fleet";
import { extractComparablePlans } from "./archive-plan-compare";
import { compareArchivedFindings } from "./archive-window-compare";

const HEX64 = "a".repeat(64);

describe("archive fleet triage", () => {
  test("ordinary changes stay visible without becoming regressions or attention items", () => {
    const ordinary = sampleRow({ recent_changes: 1 });
    const worse = sampleRow({ database_name: "billing", recent_changes: 2, recent_regressions: 1, needs_attention: true });
    const rows = [ordinary, worse, sampleRow({ database_name: "stable" })];
    expect(filterFleetRows(rows, "changes", "")).toEqual([ordinary, worse]);
    expect(filterFleetRows(rows, "regressions", "")).toEqual([worse]);
    expect(filterFleetRows(rows, "attention", "")).toEqual([worse]);
  });

  test("the attention chip follows the report decision independently of the visible counters", () => {
    const flagged = sampleRow({ needs_attention: true });
    const rows = [sampleRow(), flagged];
    expect(filterFleetRows(rows, "attention", "")).toEqual([flagged]);
  });

  test("validates request/report consistency fence", () => {
    const request = FLEET_REQUEST;
    const report = fleetPage(request, [sampleRow()]);
    expect(matchesFleetRequest(report, request)).toBe(true);
    expect(matchesFleetRequest(report, { ...request, as_of: "2026-04-01T12:01:00Z" })).toBe(false);
  });

  test("filters by chips and search and groups by shared pool/instance", () => {
    const rows = [
      sampleRow({ resource_id: "1".repeat(64), database_name: "orders", active_incidents: 2, needs_attention: true }),
      sampleRow({
        resource_id: "2".repeat(64),
        database_name: "billing",
        connection_alias: "billing-prod",
        high_findings: 3,
        needs_attention: true,
        shared_group: { member_id: "pool-1", member_kind: "pool", label: "Elastic Pool · commerce-pool" },
      }),
      sampleRow({
        resource_id: "3".repeat(64),
        database_name: "catalog",
        connection_alias: "catalog-prod",
        freshness: "stale",
        needs_attention: true,
        shared_group: { member_id: "pool-1", member_kind: "pool", label: "Elastic Pool · commerce-pool" },
      }),
      sampleRow({ resource_id: "4".repeat(64), database_name: "healthy", connection_alias: "healthy-prod" }),
      sampleRow({ resource_id: "5".repeat(64), database_name: "waiting", at_the_server: "Open on its server", needs_attention: true }),
    ];

    expect(filterFleetRows(rows, "attention", "").map((r) => r.database_name)).toEqual(["orders", "billing", "catalog", "waiting"]);
    expect(filterFleetRows(rows, "incidents", "").map((r) => r.database_name)).toEqual(["orders", "waiting"]);
    expect(filterFleetRows(rows, "high-findings", "").map((r) => r.database_name)).toEqual(["billing"]);
    expect(filterFleetRows(rows, "collector-health", "").map((r) => r.database_name)).toEqual(["catalog"]);
    expect(filterFleetRows(rows, "all", "commerce-pool").map((r) => r.database_name)).toEqual(["billing", "catalog"]);

    const grouped = groupFleetRows(rows, true, "Standalone databases");
    expect(grouped.length).toBe(2);
    expect(grouped.find((g) => g.key === "shared:pool-1")?.rows.length).toBe(2);
    expect(grouped.find((g) => g.key === "standalone")?.rows.length).toBe(3);
  });
});

/** One page of a window's published analyses. The last page has no cursor. */
/** `conclusive`: the checks that had what they need in this window. */
function windowPage(findings: Array<{ id: string; check?: string; inactive?: boolean; cause?: string }>, next: WarehouseWindowReport["next"] = null, unlisted: string[] = [], conclusive = ["fixture", ...unlisted], omitted = 0) {
  return {
    published: [{
      context: { description: { finding_evaluations: { checks: unlisted.map((check) => ({ check, unlisted: 3 })), omitted_assessments: omitted } } },
      conclusive_checks: conclusive,
      findings: findings.map(({ id, check = "fixture", inactive = false, cause = id }) => ({ finding: { finding: { id, check, inactive }, identity: { id: cause } } })),
    }],
    next, gaps: next ? [{ kind: "more-published-analyses" }] : [],
  } as unknown as WarehouseWindowReport;
}

describe("archived plan & window compare", () => {
  test("extractComparablePlans admits complete plans and refuses chunk/metadata slices", () => {
    const fakePlan = { plan_version: 1, engine: "mssql", kind: "estimated" } as unknown as Plan;
    const report = {
      query: {} as WarehouseArtifactReport["query"],
      records: [
        {
          reference: {
            capture: { observation_id: "obs-1", revision: null },
            manifest_sha256: HEX64,
            source_scope_id: HEX64,
            stream: "plan-definitions",
            batch_id: "b1",
            row_ordinal: 1,
            record_id: "rec-1",
            representation_version: 3,
            native_key: {} as WarehouseArtifactReport["records"][number]["reference"]["native_key"],
            payload_sha256: HEX64,
          },
          engine: "mssql",
          scope: { kind: "database", database: "db-1" as never, label: "orders" },
          source: "query-store",
          native_clock: { kind: "unknown" },
          collected_from: "2026-04-01T11:00:00Z",
          collected_until: "2026-04-01T11:05:00Z",
          linked_from: [],
          artifacts: [
            {
              location: "/record/plan/1",
              kind: "plan",
              label: "Plan 68",
              payload: { kind: "complete", payload: { state: "available", text: "<ShowPlanXML/>", sha256: HEX64, redaction_version: 1 } },
              matches_requested_sql: true,
              plan: fakePlan,
              limitations: [],
            },
            {
              location: "/record/plan/2",
              kind: "plan",
              label: "Plan 69 slice",
              payload: {
                kind: "chunk",
                sha256: HEX64,
                redaction_version: 1,
                from_character: 0,
                until_character: 512,
                total_characters: 4096,
                text: "<ShowPlan",
                next: null,
              },
              matches_requested_sql: true,
              plan: null,
              limitations: [],
            },
          ],
        },
      ],
      gaps: [],
      qualifications: [],
      archive_work: {} as WarehouseArtifactReport["archive_work"],
    } satisfies WarehouseArtifactReport;

    const result = extractComparablePlans(report);
    expect(result.complete.length).toBe(1);
    expect(result.complete[0]?.label).toBe("Plan 68");
    expect(result.refusedSlices).toBe(1);
  });

  test("two windows of a database differ by the active findings only one of them shows", () => {
    const { newFindings, resolvedFindings } = compareArchivedFindings(
      [windowPage([{ id: "kept" }, { id: "old" }, { id: "back", inactive: true }])],
      [windowPage([{ id: "kept" }, { id: "new" }, { id: "back" }, { id: "quiet", inactive: true }])],
    );
    expect(newFindings?.map(({ finding }) => finding.id)).toEqual(["new", "back"]);
    expect(resolvedFindings?.map(({ finding }) => finding.id)).toEqual(["old"]);
  });

  test("a finding stays the same when another check speaks for it in the other window", () => {
    const share = { id: "work-share:8", check: "work-share", cause: "statement" }, heavy = { id: "heavy-query:9", check: "heavy-query", cause: "statement" };
    const read = (finding: { id: string }) => [windowPage([finding], null, [], ["work-share", "heavy-query"])];
    for (const [before, after] of [[share, heavy], [heavy, share]] as const) {
      expect(compareArchivedFindings(read(before), read(after))).toEqual({ newFindings: [], resolvedFindings: [], uncompared: 0 });
    }
  });

  test("a finding that a full list may have dropped is neither new nor gone", () => {
    const stale = { id: "stale-statistics:orders", check: "stale-statistics" }, other = { id: "other" };
    const listed = [windowPage([stale, other])], full = [windowPage([], null, ["stale-statistics"])];
    const resolved = compareArchivedFindings(listed, full).resolvedFindings;
    expect(resolved?.map(({ finding }) => finding.id)).toEqual(["other"]);
    expect(compareArchivedFindings(full, listed).newFindings?.map(({ finding }) => finding.id)).toEqual(["other"]);
  });

  test("a finding that an analysis had no room for is neither new nor gone", () => {
    const large = { id: "missing-index:orders", check: "missing-index" }, other = { id: "other" };
    const saved = [windowPage([large, other])], without = windowPage([], null, [], ["fixture", "missing-index"]);
    // Another analysis of the same window found nothing with this check, and that doesn't settle it.
    const description = without.published[0]!.context.description;
    without.published.push({ ...without.published[0]!, context: { ...without.published[0]!.context,
      description: { ...description, left_out: { incidents: 0, changes: 0, findings: { "missing-index": 1 } } } } });
    const { resolvedFindings, uncompared } = compareArchivedFindings(saved, [without]);
    expect(resolvedFindings?.map(({ finding }) => finding.id)).toEqual(["other"]);
    expect(uncompared).toBe(1);
  });

  test("a finding is neither gone nor new when its check couldn't look in the other window", () => {
    const seen = [windowPage([{ id: "locks", check: "blocking" }, { id: "other" }], null, [], ["blocking", "fixture"])];
    const compared = (pages: WarehouseWindowReport[]) => {
      const gone = compareArchivedFindings(seen, pages), back = compareArchivedFindings(pages, seen);
      expect(back.newFindings).toEqual(gone.resolvedFindings);
      expect(back.uncompared).toBe(gone.uncompared);
      return [gone.resolvedFindings?.map(({ finding }) => finding.id), gone.uncompared];
    };
    expect(compared([windowPage([], null, [], ["blocking", "fixture"])])).toEqual([["locks", "other"], 0]);
    expect(compared([windowPage([])])).toEqual([["other"], 1]);
    expect(compared([windowPage([]), windowPage([], null, [], ["blocking"])])).toEqual([["locks", "other"], 0]);
    expect(compared([windowPage([], null, [], ["blocking", "fixture"], 1)])).toEqual([[], 2]);
  });

  test("a finding on a page nobody read is neither new nor gone", () => {
    const cursor = { selection_key: HEX64, position: { resource_id: HEX64, source_id: HEX64, range_id: HEX64 } };
    const whole = [windowPage([{ id: "old" }], cursor), windowPage([{ id: "later" }])];
    const ids = (findings: ReturnType<typeof compareArchivedFindings>["newFindings"]) => findings?.map(({ finding }) => finding.id) ?? null;
    const compared = (a: WarehouseWindowReport[], b: WarehouseWindowReport[]) => {
      const { newFindings, resolvedFindings } = compareArchivedFindings(a, b);
      return [ids(newFindings), ids(resolvedFindings)];
    };
    expect(compared(whole, [windowPage([{ id: "later" }])])).toEqual([[], ["old"]]);
    expect(compared(whole.slice(0, 1), [windowPage([{ id: "later" }])])).toEqual([null, ["old"]]);
    expect(compared([windowPage([{ id: "later" }])], whole.slice(0, 1))).toEqual([["old"], null]);
    const withGap = (kind: WarehouseWindowReport["gaps"][number]["kind"]) => ({ ...windowPage([]), gaps: [{ kind }] }) as unknown as WarehouseWindowReport;
    for (const kind of ["no-published-analyses", "data-without-analysis", "data-ends-earlier", "history-not-arrived", "unanalyzed-intervals"] as const) expect(compared([withGap(kind)], whole)).toEqual([null, []]);
    expect(compared([withGap("unplaced-native-clock")], whole)).toEqual([["old", "later"], []]);
    expect(compared([withGap("analysis-of-several-times")], whole)).toEqual([["old", "later"], []]);
  });
});
