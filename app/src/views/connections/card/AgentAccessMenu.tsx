import { Bot, ChevronDown } from "lucide-react";
import { useState } from "react";
import { Menu, MenuItem } from "../../../components/ui/Menu";
import type { AgentAccess } from "../../../gen/AgentAccess";
import type { ConnectionInfo } from "../../../gen/ConnectionInfo";
import { api, errorMessage } from "../../../lib/api";
import { t } from "../../../lib/i18n";
import { loadConnections } from "../../../lib/store";

function agentAccessOptions(): { value: AgentAccess; label: string; title: string }[] {
  return [
    { value: "off", label: t("ui.connection_card.agents.off"), title: t("ui.connection_card.agents.off_title") },
    { value: "stats", label: t("ui.connection_card.agents.stats"), title: t("ui.connection_card.agents.stats_title") },
    { value: "query", label: t("ui.connection_card.agents.query"), title: t("ui.connection_card.agents.query_title") },
  ];
}

/** What coding agents may do with this connection through `culprit mcp`: a compact chip that opens a small menu. */
export function AgentAccessMenu({ connection: c }: { connection: ConnectionInfo }) {
  const [error, setError] = useState<string | null>(null);
  const options = agentAccessOptions();
  const current = options.find((option) => option.value === c.agent_access) ?? options[0]!;
  const choose = async (value: AgentAccess) => {
    if (value === c.agent_access) return;
    try {
      await (await api()).setAgentAccess(c.name, value);
      await loadConnections();
      setError(null);
    } catch (err) {
      setError(errorMessage(err).message);
    }
  };
  return (
    <>
      <Menu label={t("ui.connection_card.agents.heading")} nameFromContent align="end" triggerClassName={`agent-chip access-${c.agent_access}`} title={current.title}
        trigger={<><Bot size={12} aria-hidden /> {t("ui.connection_card.agents.chip", { access: current.label })}<ChevronDown size={11} aria-hidden /></>}>
        {options.map((option) => (
          <MenuItem key={option.value} checked={option.value === c.agent_access} hint={option.title} onSelect={() => void choose(option.value)}>{option.label}</MenuItem>
        ))}
      </Menu>
      {error && <span className="conn-card-error" role="alert">{error}</span>}
    </>
  );
}
