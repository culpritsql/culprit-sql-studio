import { useLayoutEffect, useRef, useState } from "react";
import { api, operationError, type ApiError } from "../../lib/api";
import { engineFacts } from "../../lib/engines";
import { openConnection, showCommittedSave } from "../../lib/store";
import { rememberEngine, type ResolvedConnection } from "./use-connection-draft";

type Operation = "test" | "save";
export type TestState =
  | { status: "idle" }
  | { status: "busy"; operation: Operation }
  | { status: "ok"; label: string }
  | { status: "error"; error: ApiError; nativeDetail?: string; rawInputRefused?: boolean };

/** A draft owns its probe. A save already sent to the host must settle even if the form closes. */
export function useConnectionSubmission(connection: ResolvedConnection, onDone: () => void) {
  const active = useRef<AbortController | null>(null);
  const [test, setTest] = useState<TestState>({ status: "idle" });
  const [saving, setSaving] = useState(false);

  useLayoutEffect(() => {
    setTest({ status: "idle" });
    return () => {
      active.current?.abort();
      active.current = null;
    };
  }, [connection]);

  const submit = async (operation: Operation) => {
    const { engine, defaultsCurrent, securityChanged } = connection;
    if (!engine || !defaultsCurrent || active.current || saving) return;
    const controller = new AbortController();
    const { signal } = controller;
    active.current = controller;
    setTest({ status: "busy", operation });
    try {
      const candidate = connection.request();
      const client = await api(signal);
      if (signal.aborted) return;
      const server = await client.testConnection(candidate, signal, undefined, true);
      if (signal.aborted) return;
      engineFacts(server.engine);
      if (operation === "test") {
        setTest({ status: "ok", label: `${server.product} · ${server.database}` });
        return;
      }
      setSaving(true);
      try {
        const saved = await client.addConnection(candidate);
        rememberEngine(engine);
        showCommittedSave([saved], signal.aborted ? undefined : () => {
          onDone();
          void openConnection(saved.name);
        });
      } finally {
        setSaving(false);
      }
    } catch (reason) {
      if (!signal.aborted) {
        const { error, nativeDetail } = operationError(reason);
        setTest({ status: "error", error, nativeDetail, rawInputRefused: !securityChanged && error.code === "invalid_input" });
      }
    } finally {
      if (active.current === controller) active.current = null;
    }
  };

  const showError = (error: ApiError) => setTest({ status: "error", error });
  return { test, saving, submit, showError };
}
