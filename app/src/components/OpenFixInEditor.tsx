import { SquarePen } from "lucide-react";
import { useEffect, useState } from "react";
import type { Engine } from "../gen/Engine";
import { api } from "../lib/api";
import { admitEngine } from "../lib/engines";
import { t } from "../lib/i18n";
import { setState } from "../lib/store";

export function useCanOpenFixInEditor(sql: string | null | undefined, engine: Engine): boolean {
  const [checked, setChecked] = useState<{ sql: string; engine: Engine; canOpen: boolean }>();
  useEffect(() => {
    if (!sql || !admitEngine(engine)) return;
    let live = true;
    void api().then(async (client) => {
      if (!live) return;
      const result = await client.prepareEditorSql(engine, sql);
      if (live) setChecked({ sql, engine, canOpen: result.can_open });
    }).catch(() => { if (live) setChecked(undefined); });
    return () => { live = false; };
  }, [sql, engine]);
  return checked?.sql === sql && checked?.engine === engine && checked.canOpen;
}

export function OpenFixInEditor({ sql, engine, className, title }: {
  sql: string;
  engine: Engine;
  className: string;
  title?: string;
}) {
  if (!useCanOpenFixInEditor(sql, engine)) return null;
  return <button type="button" className={className} title={title} onClick={() => setState({ view: "editor", editorSql: sql })}>
    <SquarePen size={12} /> {t("ui.common.open_in_editor")}
  </button>;
}
