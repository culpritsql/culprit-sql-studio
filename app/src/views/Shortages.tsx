import { WhoIsResponsible } from "../components/WhoIsResponsible";
import type { LiveShortage } from "../gen/LiveShortage";
import { severityOf } from "../lib/dashboard";
import { t } from "../lib/i18n";
import { Participant } from "./archives/ArchiveCase";

/** What sessions wait for because there isn't enough of it for all of them, with the answer that an incident gives. The
 * server names nobody whom they wait for, so there is no chain to show. */
export function Shortages({ shortages }: { shortages: LiveShortage[] }) {
  return (
    <div className="block-chains shortages" role="group" aria-label={t("ui.live.shortages")}>
      {shortages.map((shortage) => (
        <section className="block-card" key={shortage.waited_for} aria-label={shortage.headline}>
          <header className="block-head">
            <span className={`sev ${severityOf(shortage.status)}`} aria-hidden />
            <h3>{shortage.headline}</h3>
          </header>
          <WhoIsResponsible answer={shortage.case} />
          {shortage.notes?.map((note) => <p className="block-advice open" key={note}>{note}</p>)}
          {shortage.advice && <p className="block-advice open">{shortage.advice}</p>}
          {shortage.case.participants.entries.length > 0 && <details>
            <summary>{t("ui.archives.participants")}</summary>
            {shortage.case.participants.entries.map((participant) => <Participant key={participant.id} participant={participant} />)}
          </details>}
        </section>
      ))}
    </div>
  );
}
