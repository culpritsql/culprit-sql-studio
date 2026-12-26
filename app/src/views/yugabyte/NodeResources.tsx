import { useState } from "react";
import { AboutData } from "../../components/AboutData";
import { EvidencePanel } from "../../components/EvidencePanel";
import { Id } from "../../components/ui/Id";
import { Pager, usePage } from "../../components/ui/Pager";
import type { MemoryLimit } from "../../gen/MemoryLimit";
import type { NodeResources } from "../../gen/NodeResources";
import type { WindowTelemetry } from "../../gen/WindowTelemetry";
import { bytes, percent } from "../../lib/format";
import { key, t } from "../../lib/i18n";
import { TimedText } from "../../components/ui/When";

const memory = (n: number | null) => n === null ? t("ui.node_resources.not_provided") : bytes(n);
const cpu = (n: number | null) => n === null ? t("ui.node_resources.not_provided") : percent(n);
const limit = (n: MemoryLimit | null) => n === null ? t("ui.node_resources.not_provided") : n.kind === "unlimited" ? t("ui.node_resources.unlimited") : bytes(n.bytes);

/** Unmeasured nodes first. */
function shownNodes(r: NodeResources) {
  return [...r.nodes.filter((node) => !node.available), ...r.nodes.filter((node) => node.available)].slice(0, 1000);
}

/** One reading of the nodes: the table, then its source and caveats under About. Without a node it says why at once. */
export function NodeReading({ resources: r }: { resources: NodeResources }) {
  const nodes = shownNodes(r);
  const { shown: visible, pager } = usePage(nodes);
  return <>
    {!nodes.length ? <p className="evidence-summary">{[t("ui.node_resources.none"), ...r.notes.map((note) => note.text)].join(" ")}</p> : <div className="table-wrap"><table className="grid"><thead><tr>
      <th>{t("ui.common.node")}</th><th>{t("ui.node_resources.host_cpu")}</th><th>{t("ui.node_resources.host_memory")}</th><th>{t("ui.node_resources.process_memory")}</th><th>{t("ui.node_resources.soft_limit")}</th><th>{t("ui.node_resources.hard_limit")}</th>
    </tr></thead><tbody>{visible.map((n) => <tr key={n.node}>
      <td><Id value={n.node} /></td>
      {!n.available ? <td colSpan={5}>{t("ui.node_resources.unavailable")}</td> : <>
        <td>{cpu(n.cpu_user_fraction)} / {cpu(n.cpu_system_fraction)}</td>
        <td>{memory(n.host_memory_available_bytes)} / {memory(n.host_memory_total_bytes)}</td>
        <td title={n.process_memory?.name.text}>{memory(n.process_memory?.tracked_bytes ?? null)}</td>
        <td>{limit(n.process_memory?.soft_limit ?? null)}</td><td>{limit(n.process_memory?.hard_limit ?? null)}</td>
      </>}
    </tr>)}</tbody></table></div>}
    <Pager {...pager} />
    <AboutData limitations={[
      ...(nodes.length ? r.notes.map((note) => note.text) : []),
      ...(r.nodes.length > nodes.length ? [t("ui.node_resources.truncated", { shown: String(nodes.length), total: String(r.nodes.length) })] : []),
    ]}>
      <p>{r.nodes_expected === null ? t("ui.node_resources.inventory_unknown", { source: r.source.text }) : t("ui.node_resources.expected", { source: r.source.text, n: r.nodes_expected })}</p>
      <p><TimedText message={key("ui.node_resources.read_period")} times={{ from: r.observed_from, to: r.observed_until }} /></p>
    </AboutData>
  </>;
}

const partialRead = (r: NodeResources) => r.partial ? <span className="tag medium">{t("ui.replication.partial_read")}</span> : undefined;

/** Shared host and TServer measurements per node: one folded row, the table inside. */
export function NodeResourcesView({ resources: r }: { resources: NodeResources }) {
  const nodes = shownNodes(r);
  const measured = nodes.filter((node) => node.available).length;
  return <EvidencePanel layout="folded" title={t("ui.node_resources.heading")} count={nodes.length} tag={partialRead(r)}
    lede={r.nodes_expected === null ? t("ui.node_resources.lede_unknown", { n: measured }) : t("ui.node_resources.lede", { n: r.nodes_expected, measured: String(measured) })}>
    <NodeReading resources={r} />
  </EvidencePanel>;
}

/** Every reading that a window of the archive has, the last one first. A reading is laid out once somebody opens it. */
export function RecordedNodes({ telemetry }: { telemetry: WindowTelemetry }) {
  const readings = (telemetry.recorded ?? []).flatMap(({ facts, original }) => facts.flatMap(({ engine, fact }) =>
    engine === "yugabyte" && fact.kind === "node-resources" ? [{ id: original.capture.observation_id, resources: fact.data }] : [])).reverse();
  const { shown, pager } = usePage(readings);
  if (!readings.length) return null;
  return <EvidencePanel layout="folded" title={t("ui.node_resources.heading")} count={readings.length}>
    {shown.map(({ id, resources }) => <RecordedReading key={id} resources={resources} />)}
    <Pager {...pager} />
  </EvidencePanel>;
}

function RecordedReading({ resources: r }: { resources: NodeResources }) {
  const [open, setOpen] = useState(false);
  return <details className="operational-card" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary><TimedText message={key("ui.node_resources.read_period")} times={{ from: r.observed_from, to: r.observed_until }} /> {partialRead(r)}</summary>
    {open && <NodeReading resources={r} />}
  </details>;
}
