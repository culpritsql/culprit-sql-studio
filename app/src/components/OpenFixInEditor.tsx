import { SquarePen } from "lucide-react";
import { useMemo } from "react";
import type { Engine } from "../gen/Engine";
import { api } from "../lib/api";
import { admitEngine } from "../lib/engines";
import { t } from "../lib/i18n";
import { openEditor } from "../lib/navigation";
import { useResource } from "../lib/use-resource";

export function useCanOpenFixInEditor(sql: string | null | undefined, engine: Engine): boolean {
  const draft = useMemo(() => sql && admitEngine(engine) ? { sql, engine } : null, [sql, engine]);
  const prepared = useResource(draft, async ({ sql, engine }, signal) => (await api(signal)).prepareEditorSql(engine, sql));
  return prepared.status === "ready" && prepared.value.can_open;
}

export function OpenFixInEditor({ sql, engine, className, title }: {
  sql: string;
  engine: Engine;
  className: string;
  title?: string;
}) {
  if (!useCanOpenFixInEditor(sql, engine)) return null;
  return <button type="button" className={className} title={title} onClick={() => openEditor({ kind: "draft", sql })}>
    <SquarePen size={12} /> {t("ui.common.open_in_editor")}
  </button>;
}
