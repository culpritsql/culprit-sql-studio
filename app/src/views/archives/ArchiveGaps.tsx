import { TimedText } from "../../components/ui/When";
import type { DamagedRows } from "../../gen/DamagedRows";
import type { EvidenceGap } from "../../gen/EvidenceGap";
import type { IncidentReadGap } from "../../gen/IncidentReadGap";
import type { PublishedResourceGap } from "../../gen/PublishedResourceGap";
import type { WarehouseArtifactGap } from "../../gen/WarehouseArtifactGap";
import type { WarehouseFleetGap } from "../../gen/WarehouseFleetGap";
import { count, digits } from "../../lib/format";
import { key, t } from "../../lib/i18n";

type Gap = EvidenceGap | IncidentReadGap | PublishedResourceGap | WarehouseArtifactGap | WarehouseFleetGap;

function reasons(gaps: readonly Gap[]): string[] {
  return gaps.flatMap((gap) => {
    if ("reason" in gap) return [gap.reason];
    return "gaps" in gap && gap.gaps.length > 0 ? reasons(gap.gaps) : [gap.kind];
  });
}

/** How many rows of the archive are damaged, and from when they are as far as it still tells. */
function Damaged({ rows, from, until }: DamagedRows) {
  const when = from === null ? "unknown" : until !== null && until !== from ? "between" : "at";
  return (
    <p role="status">
      <TimedText message={key("window.reader.damaged_rows")} times={{ from, until }} args={{ n: rows, count: count(rows), when }} />
    </p>
  );
}

/**
 * What an archive read left out. Data waiting for its publication only needs time, so it isn't called missing.
 * Damaged rows have a sentence of their own, with their number. So has a private original that contradicts its public copy.
 */
export function ArchiveGaps({ gaps, partial }: { gaps: readonly Gap[]; partial: string | null }) {
  const found = reasons(gaps);
  const damaged = gaps.flatMap((gap) => ("kind" in gap && gap.kind === "damaged-rows" ? [gap.damaged] : []));
  const differing = gaps.flatMap((gap) => ("kind" in gap && gap.kind === "original-differs" ? [gap] : []));
  const told = ["not-published", "original-differs", ...(damaged.length > 0 ? ["damaged", "damaged-rows"] : [])];
  const missing = found.length === 0 || found.some((reason) => !told.includes(reason));
  return (
    <>
      {found.includes("not-published") && <p role="status">{t("ui.archives.not_visible_yet")}</p>}
      {damaged.map((rows, index) => <Damaged key={index} {...rows} />)}
      {differing.map(({ episode_id: id, revision }) => (
        <p role="status" key={`${id}:${revision}`}>{t("window.reader.original_differs", { id, revision: digits(revision) })}</p>
      ))}
      {partial !== null && missing && <p role="status">{partial}</p>}
    </>
  );
}
