import { useEffect, useRef, useState } from "react";
import type { WarehouseFleetRow } from "../../gen/WarehouseFleetRow";
import type { PublishedDatabaseResource } from "../../gen/PublishedDatabaseResource";
import type { ClickHouseRequestIdentity } from "../../gen/ClickHouseRequestIdentity";
import type { ClickHouseWorkerExecution } from "../../gen/ClickHouseWorkerExecution";
import type { PublishedResourceSelector } from "../../gen/PublishedResourceSelector";
import type { ArchiveLookupProps } from "../../components/ProviderEvidencePanels";
import { coordinatorExecutions, workerEvidence, workerKey } from "./clickhouseWorkers";
import { errorMessage } from "../../lib/api";
import { engineFacts } from "../../lib/engines";
import { bytes, count, duration } from "../../lib/format";
import { t } from "../../lib/i18n";
import { Id } from "../../components/ui/Id";
import { queryRef } from "./query-ref";
import { clickHouseCaptures } from "./recorded-captures";

type ArchiveMember = { id: string; label: string; selector: PublishedResourceSelector };
type MemberResult = {
  label: string;
  workers: ClickHouseWorkerExecution[];
  coverage: "observed" | "partial" | "unavailable";
  error?: string;
};

function coverageSummary(result: MemberResult) {
  const args = { count: count(result.workers.length) };
  switch (result.coverage) {
    case "observed": return t("ui.clickhouse.workers.observed", args);
    case "partial": return t("ui.clickhouse.workers.partial", args);
    case "unavailable": return t("ui.clickhouse.workers.unavailable");
  }
}

function memberChoices(fleet: WarehouseFleetRow[], publications: PublishedDatabaseResource[], database: string) {
  const byId = new Map<string, ArchiveMember>();
  for (const row of [...fleet, ...publications]) {
    if (!engineFacts(row.engine).distributed_query_workers || row.database_name !== database) continue;
    const id = "resource_id" in row ? row.resource_id : row.position.resource_id;
    byId.set(id, { id, label: row.connection_alias || id, selector: row.selector });
  }
  return Array.from(byId.values());
}

export function ArchiveQueryWorkers({
  report,
  fleet,
  publications,
  read,
}: ArchiveLookupProps) {
  const requests = coordinatorExecutions(clickHouseCaptures(report.telemetry));
  const [index, setIndex] = useState(0);
  const [selected, setSelected] = useState<string[]>([]);
  const [results, setResults] = useState<MemberResult[]>([]);
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);
  const request = requests[index];
  const members = memberChoices(fleet, publications, request?.database ?? "");
  if (!request || !members.length) return null;

  async function inspect(original: ClickHouseRequestIdentity) {
    pending.current?.abort();
    const owner = new AbortController();
    pending.current = owner;
    setResults([]);
    setBusy(true);
    for (const member of members.filter(member => selected.includes(member.id))) {
      try {
        const visited = await read(member.selector, owner.signal);
        if (owner.signal.aborted) return;
        const evidence = workerEvidence(
          clickHouseCaptures(visited.telemetry),
          original,
          visited.discovery_complete && visited.gaps.length === 0,
        );
        setResults(previous => [...previous, { label: member.label, ...evidence }]);
      } catch (error) {
        if (owner.signal.aborted) return;
        setResults(previous => [
          ...previous,
          { label: member.label, coverage: "unavailable", workers: [], error: errorMessage(error).message },
        ]);
      }
    }
    if (!owner.signal.aborted) setBusy(false);
  }

  return (
    <details className="operational-card">
      <summary>{t("ui.clickhouse.distributed")}</summary>
      <label>
        {t("ui.clickhouse.coordinator")}{" "}
        <select
          disabled={busy}
          value={index}
          onChange={event => {
            setIndex(Number(event.target.value));
            setResults([]);
          }}
        >
          {requests.map((item, i) => (
            <option key={i} value={i}>
              {item.node} · {queryRef(item.query_id)}
            </option>
          ))}
        </select>
      </label>
      <fieldset disabled={busy}>
        <legend>{t("ui.clickhouse.members")}</legend>
        {members.map(member => (
          <label key={member.id}>
            <input
              type="checkbox"
              checked={selected.includes(member.id)}
              onChange={event => {
                const checked = event.target.checked;
                setSelected(previous =>
                  checked ? [...previous, member.id] : previous.filter(id => id !== member.id),
                );
                setResults([]);
              }}
            />{" "}
            {member.label}
          </label>
        ))}
      </fieldset>
      <button
        type="button"
        className="btn"
        disabled={busy || !selected.length}
        onClick={() => void inspect(request)}
      >
        {t("ui.clickhouse.find_workers")}
      </button>
      <div aria-live="polite">
        {results.map((result, i) => (
          <section key={i}>
            <h5>{result.label}</h5>
            <p>{coverageSummary(result)}</p>
            {result.error && <p>{result.error}</p>}
            {result.workers.map(worker => (
              <p key={workerKey(worker)}>
                <Id value={worker.query_id} label={queryRef(worker.query_id)} /> · {worker.node} · {duration(Number(worker.query_duration_ms))} ·{" "}
                {t("ui.queries.measure.bytes_read")} {bytes(Number(worker.read_bytes))}
              </p>
            ))}
          </section>
        ))}
      </div>
    </details>
  );
}
