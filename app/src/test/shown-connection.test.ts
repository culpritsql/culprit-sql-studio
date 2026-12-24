// A connection's name can move to another server while a call waits. Code that acts on the connection on screen
// therefore looks it up first and passes that target on, so the call goes to the server that was shown, or nowhere.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { type ESTree, parseSync, Visitor } from "vite";
import { root, sourcePaths } from "./ui-sources";

const LATER = new Set(["then", "catch", "finally"]);

/** The lines that look up the shown connection after an `await`, or in the callback of a settled promise. */
function lateLookups(file: string, source: string): string[] {
  const { program, errors } = parseSync(file, source);
  if (errors.length) throw new Error(`${file} couldn't be read`);
  const found: string[] = [];
  const callbacks = new Set<ESTree.Node>();
  /** Whether each function around the code being read has waited by now. */
  const waited = [false];
  const enter = (node: ESTree.Node) => { waited.push(callbacks.has(node)); };
  const leave = () => { waited.pop(); };
  new Visitor({
    FunctionDeclaration: enter, "FunctionDeclaration:exit": leave,
    FunctionExpression: enter, "FunctionExpression:exit": leave,
    ArrowFunctionExpression: enter, "ArrowFunctionExpression:exit": leave,
    "AwaitExpression:exit"() { waited[waited.length - 1] = true; },
    CallExpression({ callee, arguments: args, start }) {
      if (callee.type === "MemberExpression" && callee.property.type === "Identifier" && LATER.has(callee.property.name)) {
        for (const arg of args) callbacks.add(arg);
      }
      if (callee.type !== "Identifier" || callee.name !== "shownConnection" || !waited.includes(true)) return;
      found.push(`${file}:${source.slice(0, start).split("\n").length}`);
    },
  }).visit(program);
  return found;
}

test("a call goes to the connection that was shown when it started", () => {
  const sources = sourcePaths().filter((file) => file.startsWith("app/src/") && !/\/(?:gen|test)\/|\.test\.tsx?$/.test(file))
    .map((file) => [file, readFileSync(join(root, file), "utf8")] as const).filter(([, source]) => source.includes("shownConnection("));
  expect(sources.length).toBeGreaterThan(8);
  expect(sources.flatMap(([file, source]) => lateLookups(file, source))).toEqual([]);
});

test("a lookup counts as late once its function, or one around it, has waited", () => {
  const late = (body: string) => lateLookups("call.ts", body).length;
  expect(late("async () => { const target = shownConnection(name); return (await api()).live(target); }")).toBe(0);
  expect(late("async () => { await send(shownConnection(name)); }")).toBe(0);
  expect(late("async () => { const run = async () => { await api(); }; run(); shownConnection(name); }")).toBe(0);
  expect(late("async () => (await api()).live(shownConnection(name))")).toBe(1);
  expect(late("async () => { const client = await api(); return client.live(shownConnection(name)); }")).toBe(1);
  expect(late("async () => { await api(); return rows.map((row) => shownConnection(row)); }")).toBe(1);
  expect(late("() => api().then((client) => client.live(shownConnection(name)))")).toBe(1);
});
