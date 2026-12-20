import { ChevronRight, Search } from "lucide-react";
import { useMemo, useState } from "react";
import * as projectedFields from "./engines/properties.js";
import { useViewer } from "./host.js";
import type { ViewerNode } from "./viewer-plan.js";

const PROJECTED_FIELDS = new Set<string>(Object.values(projectedFields).flat());
const TOOLTIP_THRESHOLD = 80;

function matchingProperties(properties: ViewerNode["props"], filter: string) {
  const query = filter.trim().toLowerCase();
  return Object.entries(properties)
    .filter(([name, value]) => value != null && value !== "" && !PROJECTED_FIELDS.has(name))
    .filter(([name, value]) => !query || name.toLowerCase().includes(query) || value.toLowerCase().includes(query))
    .sort(([a], [b]) => a.localeCompare(b));
}

/** The search follows the selection even through an operator with no raw properties. */
export function NodeProperties({ node }: { node: Pick<ViewerNode, "props"> }) {
  const { propValue, t } = useViewer();
  const [filter, setFilter] = useState("");
  const properties = useMemo(() => matchingProperties(node.props, filter), [node, filter]);
  if (Object.keys(node.props).length === 0) return null;

  return (
    <details className="nd-all">
      <summary>
        <ChevronRight size={13} className="chev" /> {t("ui.node_details.all_properties")} <span className="muted">{properties.length}</span>
      </summary>
      <label className="search nd-search">
        <Search size={12} />
        <input value={filter} placeholder={t("ui.node_details.find_property")} onChange={(e) => setFilter(e.target.value)} />
      </label>
      <dl className="nd-props">
        {properties.map(([name, value]) => (
          <div key={name} className="nd-prop">
            <dt>{name}</dt>
            <dd title={value.length > TOOLTIP_THRESHOLD ? value : undefined}>{propValue(value)}</dd>
          </div>
        ))}
      </dl>
    </details>
  );
}
