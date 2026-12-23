import { useState } from "react";
import { TableFact } from "../../components/EvidenceLayout";
import type { HypertableStorage } from "../../gen/HypertableStorage";
import type { TableStat } from "../../gen/TableStat";
import { bytes, count } from "../../lib/format";
import { t } from "../../lib/i18n";

const CHUNKS_PER_PAGE = 20;

const hypertableFacts = (table: TableStat) => table.native?.engine === "postgres" ? table.native.facts : undefined;

export function schemaTableHeading(table: TableStat) {
  const storage = hypertableFacts(table);
  return {
    badge: table.kind === "hypertable" ? t("ui.table_header.hypertable") : null,
    counts: storage && <TableFact
      label={t("ui.table_header.chunks")}
      value={count(storage.chunks)}
      detail={storage.compressed_chunks == null ? undefined : t("ui.table_header.in_columnstore", { count: count(storage.compressed_chunks) })}
    />,
  };
}

export function HypertableChunks({ table }: { table: TableStat }) {
  const storage = hypertableFacts(table);
  return storage ? <ChunkList key={JSON.stringify([table.schema, table.name])} hypertable={storage} /> : null;
}

function ChunkList({ hypertable }: { hypertable: HypertableStorage }) {
  const [shown, setShown] = useState(CHUNKS_PER_PAGE);
  const chunks = hypertable.chunk_details;
  return (
    <details className="td-chunks">
      <summary>{hypertable.dimensions.length > 0 ? t("ui.table_header.chunks_by", { dimensions: hypertable.dimensions.join(", ") }) : t("ui.table_header.managed_chunks")}</summary>
      {chunks == null ? <p className="muted">{t("ui.table_header.chunks_unread")}</p> : (
        <>
          <div className="td-chunk-list">
            <table>
              <thead><tr><th>{t("ui.table_header.chunk")}</th><th>{t("common.metric.rows")}</th><th>{t("common.metric.size")}</th><th>{t("ui.table_header.storage")}</th></tr></thead>
              <tbody>{chunks.slice(0, shown).map((chunk) => <tr key={JSON.stringify([chunk.schema, chunk.name])}>
                <td title={`${chunk.schema}.${chunk.name}`}>{chunk.name}</td>
                <td>{count(chunk.rows)}</td><td>{bytes(chunk.total_bytes)}</td>
                <td>{chunk.compressed ? t("ui.table_header.columnstore") : t("ui.table_header.rowstore")}</td>
              </tr>)}</tbody>
            </table>
          </div>
          {shown < chunks.length && <button type="button" className="btn small" onClick={() => setShown((n) => n + CHUNKS_PER_PAGE)}>{t("ui.table_header.show_more", { more: CHUNKS_PER_PAGE, remaining: chunks.length - shown })}</button>}
          <p className="muted">{t("ui.table_header.chunks_note")}</p>
        </>
      )}
    </details>
  );
}
