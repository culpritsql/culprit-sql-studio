import { useCallback, useEffect, useMemo, useState } from "react";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import { api } from "../../lib/api";
import { catalogFromReport } from "../../lib/completion";
import { EditorCatalog } from "../../lib/editor-catalog";
import { useLanguage } from "../../lib/i18n";
import { LatestRequest } from "../../lib/requests";
import { currentReport, getState, useStore } from "../../lib/store";
import { sqlLanguage } from "./codemirror";

// Only the latest target's catalog survives a visit to a different view.
const catalogs = new EditorCatalog();

export function useEditorCatalog(connection: ConnectionInfo) {
  const { name, engine, preference_scope: scope } = connection;
  const product = connection.last_report?.product;
  const [requests] = useState(() => new LatestRequest());
  const [catalog, setCatalog] = useState(() => catalogs.forTarget(scope));
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    const owns = requests.start();
    const current = () => owns() && getState().connections.some((row) => row.name === name && row.preference_scope === scope);
    setBusy(true);
    try {
      const fresh = await catalogs.refresh({ name, preference_scope: scope }, api(), current);
      if (fresh && current()) setCatalog(fresh);
    } catch {
      // Keep completing from the last successful read or the open report.
    } finally {
      if (owns()) setBusy(false);
    }
  }, [requests, name, scope]);

  useEffect(() => {
    const cached = catalogs.forTarget(scope);
    setCatalog(cached);
    if (!cached) void refresh();
    return () => requests.invalidate();
  }, [requests, scope, refresh]);

  const open = useStore(currentReport);
  const report = open?.snapshot.connection === name ? open : null;
  const effective = useMemo(() => catalog ?? (report && catalogFromReport(report)), [catalog, report]);
  // Localized completion details are part of the CodeMirror language extension.
  const locale = useLanguage();
  const language = useCallback(() => {
    void locale;
    return sqlLanguage(engine, product, effective, report);
  }, [engine, product, effective, report, locale]);

  return { language, tables: effective?.tables.length ?? null, busy, refresh };
}
