import type { ClickHousePartRetention } from "../../gen/ClickHousePartRetention";
import { bytes, dateFormat } from "../../lib/format";
import { t } from "../../lib/i18n";

export function PartRetentionTable({ parts }: { parts: ClickHousePartRetention[] }) {
  const first = parts[0];
  if (!first) return null;
  const clock = dateFormat({ dateStyle: "medium", timeStyle: "medium" });
  const at = clock.format(Number(first.observed_us) / 1000);
  return (
    <section>
      <h4>{t("ui.clickhouse.retained_parts")}</h4>
      <p>{t("ui.clickhouse.retention_scope", { table: `${first.database}.${first.table}`, at })}</p>
      <div className="table-wrap">
        <table className="grid">
          <thead>
            <tr>
              <th>{t("ui.clickhouse.retention_part")}</th>
              <th>{t("ui.clickhouse.retention_size")}</th>
              <th>{t("ui.clickhouse.retention_checked")}</th>
              <th>{t("ui.clickhouse.retention_state")}</th>
            </tr>
          </thead>
          <tbody>
            {parts.map(part => (
              <tr key={part.part_name}>
                <td><code>{part.part_name}</code></td>
                <td>{bytes(Number(part.bytes_on_disk))}</td>
                <td>{clock.format(part.attempted_s * 1000)}</td>
                <td>{part.removal_state}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
