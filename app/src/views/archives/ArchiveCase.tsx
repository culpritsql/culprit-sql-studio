import { NativeValue, nativeTextPreview } from "../../components/NativeObservationFields";
import { ObservationList } from "../../components/ObservationList";
import { RequestCodeDetails } from "../../components/RequestCodeDetails";
import type { DerivedCase } from "../../gen/DerivedCase";
import type { DerivedParticipant } from "../../gen/DerivedParticipant";
import type { DerivedStatement } from "../../gen/DerivedStatement";
import { type InspectArtifacts, participantOriginals } from "../../lib/archive-artifacts";
import { claimWords, confidenceWords, gapWords, historyWords, impactWords, narrowedWords, participantName, partInCase, partWords, sharedWaitWords, sightingWords, statementOf, statementWords, waitWords } from "../../lib/case-words";
import { t } from "../../lib/i18n";
import { surroundsStatement } from "../../lib/request-code";
import { ArchiveSql } from "./ArchiveSql";
import { MachinesLeft } from "./MachinesLeft";

const text = (value: string) => nativeTextPreview(value, 2000);

/** Who and what took part, with which SQL, and who waited for whom, in an incident and in a finding alike. The sentences say
 * what each of them may be used for. */
export function ArchiveCase({ answer, onArtifacts }: { answer: DerivedCase; onArtifacts?: InspectArtifacts }) {
  const { participants, confidence, impact, claims, machines } = answer;
  const cost = impactWords(impact);
  const waits = [
    ...participants.edges.map((edge) => waitWords(edge, participants)),
    ...participants.shared_waits.map(sharedWaitWords),
  ];
  return <>
    <p>{confidenceWords(confidence).join(" ")}</p>
    {cost.length > 0 && <p>{cost.join(" ")}</p>}
    {participants.parts.map((part, index) => <p key={index}>{partWords(part, participants)}</p>)}
    {participants.entries.length > 0 && <details>
      <summary>{t("ui.archives.participants")}</summary>
      <ObservationList source={t("ui.archives.published")} scope={t("ui.archives.original_scope")}
        report={{ title: t("ui.archives.participants"), summary: "", limitations: [], sources: [], entries: participants.entries }}
        renderEntry={(participant) => <Participant key={participant.id} participant={participant} onArtifacts={onArtifacts} />} />
    </details>}
    {waits.length > 0 && <details>
      <summary>{t("ui.archives.waits")}</summary>
      <ul>{waits.map((words, index) => <li key={index}>{words}</li>)}</ul>
    </details>}
    <MachinesLeft title={t("ui.archives.machines")} said={machines?.said} />
    {claims.length > 0 && <>
      <h4>{t("ui.archives.mechanism")}</h4>
      <ul>{claims.map((claim, index) => <li key={index}>{claimWords(claim)}</li>)}</ul>
    </>}
  </>;
}

/** Who it is, what part it had, and what it ran. */
export function Participant({ participant, onArtifacts }: { participant: DerivedParticipant; onArtifacts?: InspectArtifacts }) {
  const references = participantOriginals(participant);
  const inspect = (sql: DerivedStatement["sql"] | null) => onArtifacts && references.length > 0
    && <button type="button" className="btn" onClick={() => onArtifacts({ references, sql })}>{t("artifact.ui.open")}</button>;
  return <article className="operational-card">
    <h4>{participantName(participant)}</h4>
    <p>{partInCase(participant)}</p>
    {(participant.actor ?? participant.client) && <Client participant={participant} />}
    {participant.sightings.map((seen, index) => <p className="muted" key={index}>{sightingWords(seen)}</p>)}
    {participant.statements.map((known, index) => {
      const statement = statementOf(known);
      return <div key={index}><p>{statementWords(known, participant)}</p><Statement statement={statement} />{inspect(statement.sql)}</div>;
    })}
    {participant.narrowed.map((few, index) => <div key={index}>
      <p>{narrowedWords(few)}</p>
      {few.statements.map((statement, position) => <Statement key={position} statement={statement} />)}
    </div>)}
    {participant.unproven.map((gap, index) => <p key={index}>{gapWords(gap, participant)}</p>)}
    {participant.statements.length === 0 && inspect(null)}
  </article>;
}

/** Without a statement of its own it shows the batch or module, and says that the statement in it isn't known. Else it names
 the procedure around the statement. */
function Statement({ statement }: { statement: DerivedStatement }) {
  const { code } = statement;
  const around = code != null && surroundsStatement(code);
  const instead = code != null && !around && statement.sql.state !== "available";
  return <>
    {statement.history && <p className="muted">{historyWords(statement.history)}</p>}
    {code && (around || instead) && <RequestCodeDetails code={code} />}
    {!instead && <ArchiveSql sql={statement.sql} />}
  </>;
}

function Client({ participant: { client, client_library, client_process_id } }: { participant: DerivedParticipant }) {
  if (client == null && client_library == null && client_process_id == null) return <p className="muted">{t("ui.archives.client_unknown")}</p>;
  const shown = (value: string | null | undefined) => value == null ? null : text(value);
  return <dl>
    <NativeValue label={t("view.session_census.field.application")} value={shown(client?.application)} />
    <NativeValue label={t("view.session_census.field.login")} value={shown(client?.user)} />
    <NativeValue label={t("view.session_census.field.host")} value={shown(client?.host)} />
    <NativeValue label={t("view.session_census.field.library")} value={shown(client_library)} />
    <NativeValue label={t("view.session_census.field.client_process")} value={shown(client_process_id)} />
  </dl>;
}
