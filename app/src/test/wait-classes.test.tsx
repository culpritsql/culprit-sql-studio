// Rust decides what kind of waiting a wait is, and sends the class with its words. The app shows them.
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { Visitor, parseSync } from "vite";
import { WaitsCard } from "../components/Waits";
import type { ServerInfo } from "../gen/ServerInfo";
import type { WaitClass } from "../gen/WaitClass";
import type { WaitsReport } from "../gen/WaitsReport";
import { waitWords } from "../lib/query-progress";
import { waitColor } from "../lib/waits";
import { partial } from "./fixtures";
import { root, sourcePaths } from "./ui-sources";

const read = (file: string) => readFileSync(join(root, file), "utf8");
const classes = [...read("app/src/gen/WaitClass.ts").matchAll(/"([^"]+)"/g)].map((match) => match[1]!);

test("the waits card shows the class, words and share the report gives", () => {
  const value = partial<WaitsReport>({
    categories: [
      { key: "workers", label: "Words for workers", share: 0.7 },
      { key: "log-governance", label: "Words for log governance", share: 0.3 },
    ],
  });
  const html = renderToStaticMarkup(<WaitsCard server={partial<ServerInfo>({ engine: "mssql" })} waits={{ status: "ready", value }} onOpen={() => {}} />);
  expect(html).toContain(">Words for workers<");
  expect(html).toContain(`background:${waitColor("workers")}`);
  expect(html).toContain("</i>Words for log governance 30%");
});

test("a running statement's wait is described by the class it came with, whatever the wait is called", () => {
  expect(waitWords("LWLock: WALWrite", "log")).toBe("waiting for the transaction log");
  expect(waitWords("Any name", "lock")).toBe("waiting for another session's lock");
  expect(waitWords("LCK_M_X", null)).toBe("Waiting on LCK_M_X");
  expect(waitWords("PAGELATCH_EX", "latch")).toBe("Waiting on PAGELATCH_EX");
});

test("no view reads a report's raw waits", () => {
  const readers = sourcePaths().filter((file) => file.startsWith("app/src/") && !/\/(?:gen|test)\/|\.test\.tsx?$/.test(file)).flatMap((file) => {
    const source = read(file);
    const called = new Set<unknown>();
    const lines: string[] = [];
    new Visitor({
      CallExpression({ callee }) { called.add(callee); },
      MemberExpression(node) {
        if (node.property.type !== "Identifier" || node.property.name !== "waits" || called.has(node)) return;
        lines.push(`${file}:${source.slice(0, node.start).split("\n").length}`);
      },
    }).visit(parseSync(file, source).program);
    return lines;
  });
  expect(readers).toEqual([]);
});

test("every wait class has a color of its own in light and dark", () => {
  expect(classes).toContain("cpu" satisfies WaitClass);
  const css = read("app/src/styles/waits.css");
  const dark = read("app/src/styles/dark-palette.css");
  const missing = classes.filter((key) => css.split(`\n  --wait-${key}: #`).length !== 2
    || css.split(` --wait-${key}: var(--theme-dark-wait-${key});`).length !== 3
    || !dark.includes(`--theme-dark-wait-${key}: #`));
  expect(missing).toEqual([]);
  const colors = [...css.matchAll(/--wait-[a-z-]+: (#\w+);/g)].map((match) => match[1]);
  expect(new Set(colors).size).toBe(classes.length);
});
