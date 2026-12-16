import { AboutData } from "../../components/AboutData";
import { EvidencePanel } from "../../components/EvidencePanel";
import { Id } from "../../components/ui/Id";
import { Pager, usePage } from "../../components/ui/Pager";
import type { MemoryLimit } from "../../gen/MemoryLimit";
import type { NodeResources } from "../../gen/NodeResources";
import { bytes, percent } from "../../lib/format";
import { key, t } from "../../lib/i18n";
import { TimedText } from "../../components/ui/When";

const memory = (n: number | null) => n === null ? t("ui.node_resources.not_provided") : bytes(n);
const cpu = (n: number | null) => n === null ? t("ui.node_resources.not_provided") : percent(n);
const limit = (n: MemoryLimit | null) => n === null ? t("ui.node_resources.not_provided") : n.kind === "unlimited" ? t("ui.node_resources.unlimited") : bytes(n.bytes);

/** Shared host and TServer measurements per node: one folded row, the table inside, the source and caveats under About. */
export function NodeResourcesView({ resources: r }: { resources: NodeResources }) {
  const nodes = [...r.nodes.filter((node) => !node.available), ...r.nodes.filter((node) => node.available)].slice(0, 1000);
  const { shown: visible, pager } = usePage(nodes);
  const measured = nodes.filter((node) => node.available).length;
  return <EvidencePanel layout="folded" title={t("ui.node_resources.heading")} count={nodes.length}
    tag={r.partial ? <span className="tag medium">{t("ui.replication.partial_read")}</span> : undefined}
    lede={r.nodes_expected === null ? t("ui.node_resources.lede_unknown", { n: measured }) : t("ui.node_resources.lede", { n: r.nodes_expected, measured: String(measured) })}>
    {!nodes.length ? <p className="evidence-summary">{t("ui.node_resources.none")}</p> : <div className="table-wrap"><table className="grid"><thead><tr>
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
      ...r.notes.map((note) => note.text),
      ...(r.nodes.length > nodes.length ? [t("ui.node_resources.truncated", { shown: String(nodes.length), total: String(r.nodes.length) })] : []),
    ]}>
      <p>{r.nodes_expected === null ? t("ui.node_resources.inventory_unknown", { source: r.source.text }) : t("ui.node_resources.expected", { source: r.source.text, n: r.nodes_expected })}</p>
      <p><TimedText message={key("ui.node_resources.read_period")} times={{ from: r.observed_from, to: r.observed_until }} /></p>
    </AboutData>
  </EvidencePanel>;
}
