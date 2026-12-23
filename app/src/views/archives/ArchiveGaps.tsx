import type { EvidenceGap } from "../../gen/EvidenceGap";
import type { IncidentReadGap } from "../../gen/IncidentReadGap";
import type { PublishedResourceGap } from "../../gen/PublishedResourceGap";
import type { WarehouseArtifactGap } from "../../gen/WarehouseArtifactGap";
import type { WarehouseFleetGap } from "../../gen/WarehouseFleetGap";
import { t } from "../../lib/i18n";

type Gap = EvidenceGap | IncidentReadGap | PublishedResourceGap | WarehouseArtifactGap | WarehouseFleetGap;

function reasons(gaps: readonly Gap[]): string[] {
  return gaps.flatMap((gap) => {
    if ("reason" in gap) return [gap.reason];
    return "gaps" in gap && gap.gaps.length > 0 ? reasons(gap.gaps) : [gap.kind];
  });
}

/** What an archive read left out. Data waiting for its publication only needs time, so it isn't called missing. */
export function ArchiveGaps({ gaps, partial }: { gaps: readonly Gap[]; partial: string | null }) {
  const found = reasons(gaps);
  const missing = found.length === 0 || found.some((reason) => reason !== "not-published");
  return (
    <>
      {found.includes("not-published") && <p role="status">{t("ui.archives.not_visible_yet")}</p>}
      {partial !== null && missing && <p role="status">{partial}</p>}
    </>
  );
}
