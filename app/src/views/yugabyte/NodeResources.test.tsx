import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { NodeResource } from "../../gen/NodeResource";
import type { NodeResources } from "../../gen/NodeResources";
import type { WarehouseWindowQuery } from "../../gen/WarehouseWindowQuery";
import type { WindowRecordedCapture } from "../../gen/WindowRecordedCapture";
import type { WindowTelemetry } from "../../gen/WindowTelemetry";
import { partial } from "../../test/fixtures";
import { warehouseWindowCase } from "../../test/warehouse-windows";
import { ArchiveWindow } from "../archives/ArchiveWindow";
import { NodeReading, RecordedNodes } from "./NodeResources";

const node = partial<NodeResource>({ node: "n1", available: true, cpu_user_fraction: 0.5, cpu_system_fraction: 0.25,
  host_memory_total_bytes: 16 * 2 ** 30, host_memory_available_bytes: 2 ** 30, process_memory: null });
const reading = (at: string, nodes: NodeResource[], note: string): NodeResources => ({ observed_from: at, observed_until: at,
  nodes, nodes_expected: null, notes: [{ text: note }], partial: nodes.length === 0, source: { text: "yb_servers_metrics" } });
const recorded = (id: string, resources: NodeResources) => partial<WindowRecordedCapture>({ engine: "yugabyte",
  original: { capture: { observation_id: id } }, facts: [{ engine: "yugabyte", fact: { kind: "node-resources", data: resources } }] });

const before = reading("2026-12-15T10:00:00Z", [node], "Other programs use the node too.");
const refused = reading("2026-12-15T10:05:00Z", [], "This login may not read it.");
const telemetry = partial<WindowTelemetry>({ recorded: [recorded("a", before), recorded("b", refused)] });

test("a window lists each reading of the nodes with its time, the last one first", () => {
  const html = renderToStaticMarkup(<RecordedNodes telemetry={telemetry} />);
  expect(html.indexOf(refused.observed_until)).toBeGreaterThan(-1);
  expect(html.indexOf(refused.observed_until)).toBeLessThan(html.indexOf(before.observed_until));
  expect(renderToStaticMarkup(<RecordedNodes telemetry={partial<WindowTelemetry>({})} />)).toBe("");
});

test("a reading without a node says why right away, and one with nodes shows what they had left", () => {
  const why = renderToStaticMarkup(<NodeReading resources={refused} />);
  expect(why.split("<details")[0]).toContain("This login may not read it.");
  const measured = renderToStaticMarkup(<NodeReading resources={before} />);
  expect(measured).toContain("1.0 GB / 16.0 GB");
  expect(measured).toContain("50% / 25%");
});

test("a window says when each machine had the least left, in the words of its engine", () => {
  const request: WarehouseWindowQuery = { resource: { namespace_id: "a".repeat(64), database: "b".repeat(64) },
    window: { from: "2026-12-15T09:00:00Z", until: "2026-12-15T11:00:00Z" }, as_of: "2026-12-15T12:00:00Z",
    view: "published-answers", page_rows: 1, after: null };
  const value = warehouseWindowCase(request);
  value.telemetry = { ...telemetry, machines: [{ text: "Node n1 had the least memory <b>left</b>." }] };
  const html = renderToStaticMarkup(<ArchiveWindow value={value} />);
  expect(html).toContain("What the machines had left");
  expect(html).toContain("Node n1 had the least memory &lt;b&gt;left&lt;/b&gt;.");
});
