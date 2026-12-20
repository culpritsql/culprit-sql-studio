// The design system holds only if every stylesheet speaks in its tokens and the shared kit stays free of the domain.
// These checks read the sources, so a stray `font-size: 14px` or a report import in components/ui fails here, not in
// a screenshot review.
import { expect, test } from "bun:test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const SRC = join(import.meta.dir, "..");
const TOKEN_FILES = new Set([join("styles", "design-system.css"), join("styles", "foundation.css")]);

function files(dir: string, extension: RegExp): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === "gen" ? [] : files(path, extension);
    return extension.test(name) ? [path] : [];
  });
}

/** Each `property: value` declaration in the app's stylesheets outside the token files, with where it is. */
function declarations(property: string): Array<{ at: string; value: string }> {
  return files(SRC, /\.css$/).flatMap((path) => {
    const file = relative(SRC, path);
    if (TOKEN_FILES.has(file)) return [];
    const source = readFileSync(path, "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
    return [...source.matchAll(new RegExp(`(?:^|[;{\\s])${property}\\s*:\\s*([^;}]+)`, "g"))].map((match) => ({
      at: `${file}:${source.slice(0, match.index).split("\n").length}`,
      value: match[1]!.trim(),
    }));
  });
}

function offScale(property: string, allowed: (value: string) => boolean): string[] {
  return declarations(property).filter(({ value }) => !allowed(value)).map(({ at, value }) => `${at} ${property}: ${value}`);
}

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
