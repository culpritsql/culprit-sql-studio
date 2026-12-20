// Every value in gen/format-cases.json (written by `dev/generated_bindings.py` from culprit_model::format) must read
// the same here, so a metric in the app says what the finding's prose and brief say.
import { PlanViewerHostProvider, usePlanViewer } from "@culpritsql/plan-viewer";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "bun:test";
import cases from "../gen/format-cases.json";
import { bytes, count, days, decimal, digits, duration, percent, percentValue, rowCount, storageLatency } from "./format";
import * as i18n from "./i18n";
import { svgPoint } from "./svg";
import { fromRust } from "../test/fixtures";

function PlanCosts() {
  const { comparisonCost } = usePlanViewer();
  return `${comparisonCost(1.25)} / ${comparisonCost(12000)}`;
}

test("format.ts writes digits with the language's separators and units in its words", () => {
  i18n.registerCatalogs({
    xx: {
      _meta: { name: "Test", english_name: "Test", plural: "fr", decimal: ",", group: "." },
      "ui.format.days": "{n, plural, one {{count} jour} other {{count} jours}}",
      "ui.format.count.thousands": "{value} k",
    },
  });
  try {
    i18n.setLanguage("xx");
    expect(svgPoint(1.25, 2.43)).toBe("1.3,2.4");
    expect([decimal(1.25, 1), decimal(1, 1), decimal(1, 1, { omitZeroFraction: true }), decimal(10, 0, { omitZeroFraction: true })])
      .toEqual(["1,2", "1,0", "1", "10"]);
    const viewer = <PlanViewerHostProvider i18n={i18n}><PlanCosts /></PlanViewerHostProvider>;
    expect(renderToStaticMarkup(viewer)).toBe("1,250 / 12 k");
    expect([duration(2590), bytes(1536), count(1234), days(1.5), days(12), percentValue(12.345), rowCount(1500), digits("1,234,567.5"), storageLatency(1.44), storageLatency(0.125)])
      .toEqual(["2,6 s", "1,5 KB", "1,2 k", "1,5 jour", "12 jours", "12,35%", "1,5 k rows", "1.234.567,5", "1,4 ms", "125 µs"]);
  } finally {
    i18n.setLanguage("en");
    Reflect.deleteProperty(navigator, "languages");
  }
  expect([duration(2590), count(1234), days(1.5), rowCount(1), digits("1,234,567.5")]).toEqual(["2.6 s", "1.2K", "1.5 days", "1 row", "1,234,567.5"]);
});

test("format.ts reads every shared case as culprit_model::format does", () => {
  const formatters: Record<string, (value: number) => string> = { storage_latency: storageLatency, duration, bytes, count, percent, percent_value: percentValue, days };
  const failures: string[] = [];
  let checked = 0;
  for (const [name, list] of Object.entries(fromRust<Record<string, [number, string][]>>(cases))) {
    const format = formatters[name];
    if (!format) {
      failures.push(`format.ts has no ${name}`);
      continue;
    }
    for (const [value, rust] of list) {
      checked++;
      const app = format(value);
      if (app !== rust) failures.push(`${name}(${value}): format.ts says "${app}", culprit_core::format "${rust}"`);
    }
  }
  if (failures.length > 0) {
    throw new Error(`format.ts reads numbers differently from culprit_core::format:\n${failures.join("\n")}`);
  }
  if (checked === 0) throw new Error("gen/format-cases.json has no cases; regenerate it with `cargo test -p culprit-core`");
  if ([null, undefined, NaN, Infinity].some((value) => percentValue(value) !== "—")) throw new Error("Missing percentages must stay unavailable");
});


test("Storage averages retain tiny measurements and canonicalize invalid numbers", () => {
  expect([storageLatency(null), storageLatency(undefined)]).toEqual(["—", "—"]);
  for (const invalid of [NaN, Infinity, -Infinity, -1, 0]) expect(storageLatency(invalid)).toBe("0 ms");
  expect(storageLatency(0.0000001)).toBe("1 µs");
  expect(duration(0.5)).toBe("0.50 ms");
});
