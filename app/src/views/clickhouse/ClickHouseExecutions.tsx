import { useState } from "react";
import type { ClickHouseExecution } from "../../gen/ClickHouseExecution";
import type { ClickHouseQueryResources } from "../../gen/ClickHouseQueryResources";
import type { ClickHouseRequestIdentity } from "../../gen/ClickHouseRequestIdentity";
import type { DatabaseIdentity } from "../../gen/DatabaseIdentity";
import { copyAndTell } from "../../lib/clipboard";
import { bytes, count, duration, when } from "../../lib/format";
import { t } from "../../lib/i18n";
import { Id } from "../../components/ui/Id";

export function CollectorSelection({
  request,
  target,
  tables = [],
}: {
  request: ClickHouseRequestIdentity;
  target?: DatabaseIdentity | null;
  tables?: string[];
}) {
  const [table, setTable] = useState("");
  if (
    !target?.incarnation ||
    target.location.kind !== "server" ||
    target.location.instance !== request.node ||
    target.database !== request.database ||
    !Number.isSafeInteger(Number(request.started_us)) ||
    !Number.isSafeInteger(Number(request.ended_us))
  )
    return null;
  const prefix = target.database + ".";
  const localTables = tables.filter((name) => name.startsWith(prefix)).map((name) => name.slice(prefix.length));
  const selection = {
    kind: "click-house-investigation",
    focus: {
      target,
      table: table || null,
      request: {
        node: request.node,
        database: request.database,
        query_id: request.query_id,
        started_us: Number(request.started_us),
        ended_us: Number(request.ended_us),
      },
    },
  };
  return (
    <div className="actions">
      {localTables.length > 0 && (
        <label>
          {t("provider.clickhouse.part_context")}{" "}
          <select value={table} onChange={(event) => setTable(event.target.value)}>
            <option value="">{t("provider.clickhouse.execution_only")}</option>
            {localTables.map((name) => (
              <option key={name} value={name}>
                {name}
              </option>
            ))}
          </select>
        </label>
      )}
      <button
        type="button"
        className="btn ghost"
        onClick={() => void copyAndTell(JSON.stringify(selection, null, 2), t("provider.clickhouse.copied"))}
      >
        {t("provider.clickhouse.copy_selection")}
      </button>
    </div>
  );
}

export function ExecutionDetails({
  execution,
  target,
}: {
  execution: ClickHouseExecution;
  target?: DatabaseIdentity | null;
}) {
  const profile = Object.entries(execution.profile);
  return (
    <details>
      <summary>
        {t("ui.clickhouse.inspect", {
          time: duration(Number(execution.query_duration_ms)),
          memory: bytes(Number(execution.memory_usage)),
        })}
      </summary>
      <p>
        {execution.endpoint && <>{execution.endpoint} · </>}
        {execution.focus.node} · {when(new Date(Number(execution.focus.started_us) / 1000).toISOString()).full} ·{" "}
        <Id value={execution.focus.query_id} />
      </p>
      <p>
        {t("ui.clickhouse.io", {
          read: bytes(Number(execution.read_bytes)),
          written: bytes(Number(execution.written_bytes)),
          rows: count(Number(execution.read_rows)),
        })}
      </p>
      {profile.length > 0 && (
        <dl className="obs-fields">
          {profile.map(([key, value]) => (
            <div key={key}>
              <dt>
                <code>{key}</code>
              </dt>
              <dd>{count(Number(value))}</dd>
            </div>
          ))}
        </dl>
      )}
      <CollectorSelection request={execution.focus} tables={execution.tables} target={target} />
    </details>
  );
}

export function ClickHouseQueryWork({
  resources,
  executions,
  target,
}: {
  resources: ClickHouseQueryResources;
  executions: number;
  target?: DatabaseIdentity | null;
}) {
  return (
    <section className="operational-card">
      <h3>{t("ui.clickhouse.resource_use")}</h3>
      <dl className="obs-fields">
        <div>
          <dt>{t("ui.queries.measure.cpu")}</dt>
          <dd>
            {duration(Number(resources.cpu_samples) === executions ? Number(resources.total_cpu_us) / 1000 : null)}
          </dd>
        </div>
        <div>
          <dt>{t("ui.queries.measure.bytes_read")}</dt>
          <dd>{bytes(Number(resources.bytes_read))}</dd>
        </div>
        <div>
          <dt>{t("ui.queries.measure.memory")}</dt>
          <dd>{bytes(Number(resources.max_memory_bytes))}</dd>
        </div>
        <div>
          <dt>{t("ui.queries.measure.p95")}</dt>
          <dd>
            {t("ui.clickhouse.tail", {
              time: duration(resources.p95_ms),
              runs: count(Number(resources.latency_samples)),
            })}
          </dd>
        </div>
      </dl>
      {resources.examples.length > 0 && <h4>{t("ui.clickhouse.examples")}</h4>}
      {resources.examples.map((execution) => (
        <ExecutionDetails
          key={JSON.stringify([
            execution.focus.query_id,
            String(execution.focus.started_us),
            String(execution.focus.ended_us),
          ])}
          execution={execution}
          target={target}
        />
      ))}
    </section>
  );
}
