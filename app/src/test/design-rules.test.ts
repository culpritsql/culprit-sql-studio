// The design system holds only if every stylesheet speaks in its tokens, each rule has one owner and the shared kit
// stays free of the domain.
// These checks read the sources, so a stray `font-size: 14px` or a report import in components/ui fails here, not in
// a screenshot review.
import { expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const SRC = join(import.meta.dir, "..");
const VIEWER = join(SRC, "../../packages/culprit-plan-viewer/src");
/** The viewer's sheets the app imports. Its theme.css stays out: it holds the tokens of a viewer without a host. */
const VIEWER_SHEETS = ["controls.css", "styles.css"].map((name) => join(VIEWER, name));
const TOKEN_FILES = new Set([join("styles", "design-system.css"), join("styles", "foundation.css")]);

function files(dir: string, extension: RegExp): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === "gen" ? [] : files(path, extension);
    return extension.test(name) ? [path] : [];
  });
}

/** A stylesheet with its comments blanked, so every line keeps its number. */
function readSheet(path: string): string {
  return readFileSync(path, "utf8").replace(/\/\*[\s\S]*?\*\//g, (comment) => comment.replace(/[^\n]/g, " "));
}

/** Each `property: value` declaration in the stylesheets outside the token files, with where it is. */
function declarations(property: string): Array<{ at: string; value: string }> {
  return [...files(SRC, /\.css$/), ...VIEWER_SHEETS].flatMap((path) => {
    const file = relative(SRC, path);
    if (TOKEN_FILES.has(file)) return [];
    const source = readSheet(path);
    return [...source.matchAll(new RegExp(`(?:^|[;{\\s])${property}\\s*:\\s*([^;}]+)`, "g"))].map((match) => ({
      at: `${file}:${source.slice(0, match.index).split("\n").length}`,
      value: match[1]!.trim(),
    }));
  });
}

function offScale(property: string, allowed: (value: string) => boolean): string[] {
  return declarations(property).filter(({ value }) => !allowed(value)).map(({ at, value }) => `${at} ${property}: ${value}`);
}

test("no stylesheet comment holds a rule, so an unclosed one can't switch rules off", () => {
  const holding = [...files(SRC, /\.css$/), ...files(VIEWER, /\.css$/)].flatMap((path) => {
    const css = readFileSync(path, "utf8");
    return [...css.matchAll(/\/\*[\s\S]*?(?:\*\/|$)/g)].filter(([comment]) => comment.includes("{"))
      .map((comment) => `${relative(SRC, path)}:${css.slice(0, comment.index).split("\n").length} ${comment[0].split("\n")[0]}`);
  });
  expect(holding).toEqual([]);
});

test("every font size is a step of the type scale", () => {
  const allowed = (value: string) => /^var\(--fs-[a-z0-9-]+\)$/.test(value) || ["inherit", "1em", "100%"].includes(value);
  expect(offScale("font-size", allowed)).toEqual([]);
});

test("font weights are 400, 500 or 600", () => {
  const allowed = (value: string) => /^(400|500|600|normal|inherit|var\(--[a-z0-9-]+\))$/.test(value);
  expect(offScale("font-weight", allowed)).toEqual([]);
});

test("corner radii come from the radius tokens", () => {
  const radius = /^(0|50%|999px|inherit|var\(--r-[a-z]+\))$/;
  const allowed = (value: string) => value.split(/\s+/).every((part) => radius.test(part));
  expect(offScale("border-radius", allowed)).toEqual([]);
});

test("the shared kit in components/ui knows nothing about reports, engines, the store or the views", () => {
  const domain = /from "(?:\.\.\/)+(?:gen|views)\/|from "(?:\.\.\/)+lib\/(?!format"|i18n"|clipboard"|message-format"|keys"|focus"|keep-inside")[^"]+"|from "\.\.\/(?!ui\/)[^".][^"]*"/;
  const leaks = files(join(SRC, "components/ui"), /\.tsx?$/).flatMap((path) =>
    readFileSync(path, "utf8").split("\n").filter((line) => line.startsWith("import") && domain.test(line)).map((line) => `${relative(SRC, path)}: ${line}`),
  );
  expect(leaks).toEqual([]);
});

/** One class, state or attribute of a selector, with what its parentheses hold. */
const PART = /[.#:]+[\w-]+(?:\((?:[^()]|\([^()]*\))*\))?|\[[^\]]*\]/g;
const COMPOUND = new RegExp(`(?:${PART.source})+`, "g");

/** One spelling for a selector: without its owner's `.culprit-pv` scope, and with each element's parts in order. */
function selectorKey(selector: string): string {
  return selector.replace(/\s*([>~+])\s*/g, " $1 ").replace(/\s+/g, " ").trim()
    .replace(/^\.culprit-pv(?:\s+|(?=[.#:[]))/, "")
    .replace(COMPOUND, (compound) => compound.match(PART)!.sort().join(""));
}

/** Every selector a sheet defines, inside `@media` and `@container` too, and every animation it names. */
function selectors(css: string): Array<{ key: string; line: number }> {
  return [...css.matchAll(/([^{};]+)\{/g)].flatMap((match) => {
    const prelude = match[1]!;
    const line = css.slice(0, match.index + prelude.search(/\S/)).split("\n").length;
    if (/^\s*@keyframes/.test(prelude)) return [{ key: prelude.trim(), line }];
    if (/^\s*(@|from\b|to\b|\d+%)/.test(prelude)) return [];
    return [...prelude.matchAll(/(?:[^,()]|\((?:[^()]|\([^()]*\))*\))+/g)].map(([selector]) => ({ key: selectorKey(selector), line }));
  });
}

test("a selector reads the same however its owner scopes or orders it", () => {
  const keys = (css: string) => selectors(css).map(({ key }) => key);
  expect(keys(".culprit-pv .btn:hover:not(:disabled), .culprit-pv.nd { color: red }")).toEqual(keys(".btn:not(:disabled):hover, .nd { top: 0 }"));
  expect(keys("@container (max-width: 1px) {\n  .ops .col-read, .cost-bar>* { top: 0 }\n}")).toEqual([".ops .col-read", ".cost-bar > *"]);
  expect(keys("@keyframes in { from { top: 0 } 50% { top: 1px } }")).toEqual(["@keyframes in"]);
  expect(selectorKey(".qp-plan .plan")).not.toBe(selectorKey(".plan"));
});

test("the app defines no selector that the plan viewer owns", () => {
  const owned = new Map(VIEWER_SHEETS.flatMap((path) =>
    selectors(readSheet(path)).map(({ key, line }) => [key, `${relative(VIEWER, path)}:${line}`] as const)));
  expect(owned.size).toBeGreaterThan(400);
  const again = files(SRC, /\.css$/).flatMap((path) => selectors(readSheet(path))
    .filter(({ key }) => owned.has(key))
    .map(({ key, line }) => `${relative(SRC, path)}:${line} ${key} (owned by the viewer's ${owned.get(key)})`));
  expect(again).toEqual([]);
});
