import { afterEach, beforeEach, expect, test } from "bun:test";
import { EditorState } from "@codemirror/state";
import { type EditorView, keymap } from "@codemirror/view";
import { renderToStaticMarkup } from "react-dom/server";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { EditorTab, EditorTabs } from "../../lib/editor-tabs";
import { openEditor } from "../../lib/navigation";
import { getState, setState } from "../../lib/store";
import { partial } from "../../test/fixtures";
import Editor from "../Editor";
import { editorKeyboard } from "./tab-views";
import { namingFor, scheduleEditorRequest } from "./use-editor-library";
import { ownsEditor, withoutTab } from "./use-editor-session";

const connection = partial<ConnectionInfo>({ name: "orders", engine: "postgres", environment: "production", preference_scope: "orders-a" });
const before = getState();
beforeEach(() => {
  setState({ active: connection.name, connections: [connection], view: "editor", archive: null, saved: [], report: { status: "none" } });
});
afterEach(() => setState(before));

const tab = (id: string): EditorTab => ({ id, sql: `SELECT '${id}'`, title: id, saved: null });

test("a kept CodeMirror document dispatches shortcuts only to the currently attached editor", () => {
  const keyboard = editorKeyboard();
  const state = EditorState.create({ extensions: [keyboard.keys] });
  const bindings = state.facet(keymap).flat();
  const press = (key: string) => bindings.find((binding) => binding.key === key)?.run?.(partial<EditorView>({}));
  const calls: string[] = [];
  const attach = (name: string) => keyboard.connect({
    run: () => calls.push(name),
    explain: (mode) => calls.push(mode),
    save: () => calls.push("save"),
    newTab: () => calls.push("new"),
    closeTab: () => calls.push("close"),
    cycle: (step) => calls.push(String(step)),
  });
  const release = attach("a");
  expect(press("Mod-Enter")).toBe(true);
  release();
  expect(press("Mod-Enter")).toBe(false);
  const detach = attach("b");
  for (const key of ["Mod-Enter", "Mod-e", "Mod-Shift-e", "Mod-s", "Mod-t", "Mod-Shift-w", "Mod-Shift-]", "Mod-Shift-["]) {
    expect(press(key)).toBe(true);
  }
  detach();
  expect(calls).toEqual(["a", "b", "estimated", "analyze", "save", "new", "close", "1", "-1"]);
});

test("the editor composes a production toolbar and one initial scratch tab without taking a run during render", () => {
  openEditor({ kind: "saved", name: "totals", run: true });
  const request = getState().editorRequest;
  const html = renderToStaticMarkup(<Editor connection={connection} />);
  expect(html).toContain('class="editor-tabs is-production"');
  expect(html.match(/role="tab"/g)).toHaveLength(1);
  expect(html).toContain('class="editor-host"');
  expect(getState().editorRequest).toBe(request);
});

test("closing background, active and final tabs retains an editable selection without modifying the original list", () => {
  const tabs: EditorTabs = { tabs: [tab("a"), tab("b"), tab("c")], active: "b" };
  expect(withoutTab(tabs, "gone")).toBe(tabs);
  expect(withoutTab(tabs, "a").active).toBe("b");
  const remaining = withoutTab(tabs, "b");
  expect(remaining).toEqual({ tabs: [tab("a"), tab("c")], active: "a" });
  const last = withoutTab(remaining, "a");
  expect(last.active).toBe("c");
  const fresh = withoutTab(last, "c");
  expect(fresh.tabs).toHaveLength(1);
  expect(fresh.tabs[0]).toMatchObject({ id: fresh.active, saved: null, sql: "" });
  expect(fresh.active).not.toBe("c");
  expect(tabs.tabs).toHaveLength(3);
});

test("a Save As name belongs only to the draft that asked for it", () => {
  const draft = { tab: "a", name: "customer totals" };
  expect(namingFor(tab("a"), draft)).toBe("customer totals");
  expect(namingFor(tab("b"), draft)).toBeNull();
  expect(namingFor(tab("a"), null)).toBeNull();
});

test("an abandoned mount leaves the saved-query run for the surviving editor exactly once", async () => {
  openEditor({ kind: "saved", name: "totals", run: true });
  const request = getState().editorRequest!;
  const opened: string[] = [];
  const attempt = (id: string) => scheduleEditorRequest(request, connection, () => opened.push(id));
  attempt("abandoned")();
  attempt("current");
  attempt("duplicate");
  await Promise.resolve();
  expect(opened).toEqual(["current"]);
  expect(getState().editorRequest).toBeNull();
});

test("a replacement under the same alias cannot inherit a pending run or receive late writes", async () => {
  openEditor({ kind: "saved", name: "totals", run: true });
  const request = getState().editorRequest!;
  let runs = 0;
  scheduleEditorRequest(request, connection, () => runs++);
  expect(ownsEditor(connection)).toBe(true);
  const replacement = { ...connection, preference_scope: "orders-b" };
  setState({ active: replacement.name, connections: [replacement], view: "editor" });
  expect(ownsEditor(connection)).toBe(false);
  expect(ownsEditor(replacement)).toBe(true);
  await Promise.resolve();
  expect(runs).toBe(0);
  setState({ view: "dashboard" });
  expect(ownsEditor(replacement)).toBe(false);
});
