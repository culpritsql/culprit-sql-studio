import { useLayoutEffect, useState } from "react";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { ExplainMode } from "../../gen/ExplainMode";
import { api, errorMessage } from "../../lib/api";
import { type Acted, EditorExecution, type Output } from "../../lib/editor-execution";
import type { EditorTabs } from "../../lib/editor-tabs";
import { measuresRuns } from "../../lib/engines";
import { t } from "../../lib/i18n";
import type { PendingRun } from "../../lib/run-batch";
import { savedConnectionTarget } from "../../lib/saved-target";
import { loadSaved, toast } from "../../lib/store";
import { placeholder } from "./hooks";

const ROW_LIMIT = 1000;

type Question = { tab: string; pending: PendingRun };

/** A tab owns its result and pending confirmation. Native error detail lives only in the visible view. */
export function useEditorRuns(connection: ConnectionInfo, active: string, readTabs: () => EditorTabs, target: () => string) {
  const [outputs, setOutputs] = useState<Map<string, Output>>(() => new Map());
  const [questions, setQuestions] = useState<Question[]>([]);
  const [nativeDetail, setNativeDetail] = useState<string>();
  const [execution] = useState(() => new EditorExecution(
    api,
    (tab, output, detail) => {
      const retained: Output = output.kind === "error" ? { kind: "error", error: errorMessage(output.error) } : output;
      setOutputs((previous) => new Map(previous).set(tab, retained));
      if (readTabs().active === tab) setNativeDetail(detail);
    },
    (tab, pending) => setQuestions((previous) => {
      const others = previous.filter((item) => item.tab !== tab);
      return pending ? [...others, { tab, pending }] : others;
    }),
    (tab) => { if (readTabs().active === tab) setNativeDetail(undefined); },
  ));

  useLayoutEffect(() => () => {
    if (execution.retireAll() > 0) toast(t("ui.editor.still_running"));
  }, [execution]);

  const retire = (tab: string) => {
    if (execution.retire(tab)) toast(t("ui.editor.still_running"));
    setOutputs((previous) => {
      const next = new Map(previous);
      next.delete(tab);
      return next;
    });
  };

  const settle = (tab: string, acted: Acted) => {
    if (acted === "busy") return toast(t("ui.editor.busy"));
    if (acted === "empty") return toast(t("ui.editor.nothing_to_run"));
    if (acted !== "rows") return;
    const name = readTabs().tabs.find((item) => item.id === tab)?.saved;
    // Recording usage is best-effort. Its failure cannot replace the query's result.
    if (name) void api().then((client) => client.savedQueryRan(name)).then(() => loadSaved(), () => {});
  };

  const { engine, environment } = connection;
  const shown = savedConnectionTarget(connection);
  const run = async (sql = target()) => {
    if (!sql || sql === placeholder().trim()) return;
    const tab = readTabs().active;
    const batch = { connection: shown, engine, sql, limit: ROW_LIMIT, production: environment === "production" };
    settle(tab, await execution.run(tab, batch));
  };

  const explain = async (mode: ExplainMode) => {
    const sql = target();
    if (!sql || sql === placeholder().trim() || (mode === "analyze" && !measuresRuns(engine))) return;
    const tab = readTabs().active;
    settle(tab, await execution.explain(tab, shown, engine, sql, mode));
  };

  const confirm = async (tab: string) => settle(tab, await execution.confirm(tab));
  const asking = questions.find((item) => item.tab === active) ?? questions[0];
  const output: Output = outputs.get(active) ?? { kind: "none" };

  return {
    output, nativeDetail, asking, run, explain, confirm, retire,
    cancel: (tab: string) => execution.cancel(tab),
    leaveTab: () => setNativeDetail(undefined),
  };
}
