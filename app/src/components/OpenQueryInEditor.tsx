import { SquarePen, TriangleAlert } from "lucide-react";
import { useMemo } from "react";
import type { QueryStat } from "../lib/report-workload";
import type { Engine } from "../gen/Engine";
import { api, isArchiveWeb } from "../lib/api";
import { capturedEditorInput, editorDraft } from "../lib/editor-sql";
import { t } from "../lib/i18n";
import { openEditor } from "../lib/navigation";
import { useResource } from "../lib/use-resource";

interface Props {
  engine: Engine;
  query: QueryStat | string;
  small?: boolean;
}

/** The action belongs only to the currently visible query and its approved draft. */
export function OpenQueryInEditor({ engine, query, small }: Props) {
  const input = useMemo(() => isArchiveWeb() ? null : capturedEditorInput(engine, query), [engine, query]);
  const draft = useResource(input, async ({ engine, text, parameters, compiled }, signal) => {
    const client = await api();
    signal.throwIfAborted();
    return client.prepareCapturedQuery(engine, text, parameters, compiled);
  });
  const className = small ? "btn small" : "btn";
  if (draft.status === "error") {
    // The failure is named on the button itself; its message is the tooltip, and pressing it tries again.
    return <button type="button" className={`${className} ghost`} title={t("ui.common.open_in_editor_failed_title", { message: draft.error.message })} onClick={draft.reload}>
      <TriangleAlert size={small ? 12 : 13} /> {t("ui.common.open_in_editor_failed")}
    </button>;
  }
  if (!input || draft.status !== "ready" || !draft.value.can_open) return null;
  const open = () => openEditor({ kind: "draft", sql: editorDraft(draft.value, input.compiled) });
  return (
    <button type="button" className={className} onClick={open}>
      <SquarePen size={small ? 12 : 13} /> {t("ui.common.open_in_editor")}
    </button>
  );
}
