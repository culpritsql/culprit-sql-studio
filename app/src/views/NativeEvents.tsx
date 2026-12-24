import { useRef, useState } from "react";
import { Dialog } from "../components/ui/Dialog";
import type { NativeLogAnalysis } from "../gen/NativeLogAnalysis";
import { api, isArchiveWeb } from "../lib/api";
import { contextPreview } from "../lib/context-preview";
import { admitEngine, unsupportedEngineMessage } from "../lib/engines";
import { t, useLanguage } from "../lib/i18n";
import { useArtifact } from "../lib/use-artifact";
import { RetainedNativeFailures } from "./report-evidence";

type OpenArtifact = (signal: AbortSignal) => Promise<NativeLogAnalysis | null>;
const openArtifact: OpenArtifact = async (signal) => (await api(signal)).openNativeEvents(signal);

/** Offline source-free entry: a selected file is never attached to the current database or its health. */
export function NativeEventsImport({ open = openArtifact }: { open?: OpenArtifact }) {
  const language = useLanguage();
  if (isArchiveWeb()) return null;
  return <EventSelection key={language} open={open} />;
}

function EventSelection({ open }: { open: OpenArtifact }) {
  const choose = useRef<HTMLButtonElement>(null);
  const [visible, setVisible] = useState(false);
  const { artifact: analysis, busy, error, select, cancel } = useArtifact(open);
  function close() {
    cancel();
    setVisible(false);
  }
  return <>
    <button type="button" className="btn ghost" onClick={() => setVisible(true)}>{t("native_events.import.open")}</button>
    {visible && (
      <Dialog size="xl" title={t("native_events.import.title")} subtitle={t("native_events.import.intro")} onClose={close}
        initialFocus={choose}
        footer={<button ref={choose} type="button" className="btn primary" onClick={() => void select()} aria-busy={busy}>{busy ? t("view.incident_history.import.replace") : t("native_events.import.choose")}</button>}>
        {error && <p role="alert">{contextPreview(error).text}</p>}
        {analysis && <NativeEventsRead analysis={analysis} />}
      </Dialog>
    )}
  </>;
}

export function NativeEventsRead({ analysis }: { analysis: NativeLogAnalysis }) {
  const engine = analysis.evidence.engine;
  if (!admitEngine(engine)) return <p role="alert">{unsupportedEngineMessage(engine)}</p>;
  return <>
    {(!analysis.input.complete || analysis.stopped !== null || analysis.issues.length > 0) && <p role="status">{t("native_logs.cli.incomplete")}</p>}
    <RetainedNativeFailures evidence={analysis.evidence} report={analysis.report} importedDeadlocks={analysis.native_events?.deadlocks} />
  </>;
}
