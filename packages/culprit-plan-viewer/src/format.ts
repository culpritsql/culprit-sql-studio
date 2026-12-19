import type { Translate } from "./messages.js";
import type { ViewerLocaleMeta } from "./defaults.js";

function fixed(x: number, places: number): string {
  const text = x.toFixed(places);
  const halves = Math.abs(x) * 2 ** (places + 1);
  if (!Number.isInteger(halves) || halves % 2 !== 1) return text;
  const scale = 10 ** places;
  const up = Math.round(Math.abs(Number(text)) * scale);
  if (up % 2 === 0) return text;
  return `${x < 0 ? "-" : ""}${((up - 1) / scale).toFixed(places)}`;
}

function roundHalfAway(x: number): number {
  return Math.sign(x) * Math.round(Math.abs(x));
}

const BYTES_PER_KB = 1024;
const KB_PER_MB = 1024;
const KB_PER_GB = KB_PER_MB * 1024;

export function numberFormats(t: Translate, locale: () => ViewerLocaleMeta) {
  function digits(text: string): string {
    const { decimal, group } = locale();
    if (decimal === "." && group === ",") return text;
    return text.replace(/[.,]/g, (c) => (c === "." ? decimal : group));
  }

  /** Memory grants report whole KB. Byte counters retain one decimal after scaling. */
  function dataSize(value: number, unit: "bytes" | "kb"): string {
    if (unit === "bytes" && value < BYTES_PER_KB) return t("ui.format.bytes.b", { value: digits(fixed(value, 0)) });
    const kb = unit === "kb" ? value : value / BYTES_PER_KB;
    if (kb >= KB_PER_GB) return t("ui.format.bytes.gb", { value: digits(fixed(kb / KB_PER_GB, 1)) });
    if (kb >= KB_PER_MB) {
      const mb = kb / KB_PER_MB;
      const places = unit === "kb" && mb >= 10 ? 0 : 1;
      return t("ui.format.bytes.mb", { value: digits(fixed(mb, places)) });
    }
    return t("ui.format.bytes.kb", { value: digits(fixed(kb, unit === "kb" ? 0 : 1)) });
  }

  function count(value: number | null | undefined): string {
    if (value == null) return "—";
    const n = value === 0 ? 0 : value;
    const v = Math.abs(n);
    if (v >= 1e9) return t("ui.format.count.billions", { value: digits(fixed(n / 1e9, 1)) });
    if (v >= 1e6) return t("ui.format.count.millions", { value: digits(fixed(n / 1e6, 1)) });
    if (v >= 1e4) return t("ui.format.count.thousands", { value: digits(fixed(n / 1e3, 0)) });
    if (v >= 1e3) return t("ui.format.count.thousands", { value: digits(fixed(n / 1e3, 1)) });
    if (v >= 100 || Number.isInteger(n)) return digits(fixed(n, 0));
    return digits(fixed(n, 1));
  }

  function rowCount(value: number | null | undefined): string {
    return t("ui.format.row_count", { n: value ?? Number.NaN, count: count(value) });
  }

  function percent(ratio: number | null | undefined): string {
    if (ratio == null) return "—";
    const p = ratio * 100;
    if (p > 0 && p < 1) return t("ui.format.percent.under", { value: digits("1") });
    return t("ui.format.percent.value", { value: digits(fixed(p, 0)) });
  }

  function exact(value: number | null): string {
    if (value == null || !Number.isFinite(value)) return "—";
    if (Math.abs(value) >= 100 || Number.isInteger(value)) return digits(Math.round(value).toLocaleString("en-US"));
    return digits(value.toLocaleString("en-US", { maximumFractionDigits: 2 }));
  }

  function planCost(value: number): string {
    return digits(fixed(value, value < 10 ? 3 : 1));
  }

  /** Comparison cards keep more precision than operator labels at small costs. */
  function comparisonCost(value: number): string {
    if (value >= 10_000) return count(value);
    return digits(fixed(value, value < 10 ? 3 : value < 100 ? 1 : 0));
  }

  function comparisonRatio(value: number): string {
    if (value >= 1_000) return `${count(value)}×`;
    return `${digits(fixed(value, value >= 10 ? 0 : 1))}×`;
  }

  function cost(value: number): string {
    if (value === 0) return "0";
    if (Math.abs(value) >= 1000) return count(value);
    return digits(Number(value.toPrecision(3)).toLocaleString("en-US"));
  }

  function rows(value: number | null): string {
    if (value == null) return "—";
    return value >= 10 ? count(Math.round(value)) : count(Math.round(value * 10) / 10);
  }

  function propValue(value: string): string {
    const trimmed = value.trim();
    if (/^-?\d+(\.\d+)?(e[+-]?\d+)?$/i.test(trimmed)) {
      const n = Number(trimmed);
      if (Number.isFinite(n)) return Math.abs(n) >= 1e4 || Number.isInteger(n) ? exact(n) : digits(Number(n.toPrecision(4)).toLocaleString("en-US"));
    }
    if (trimmed === "1" || trimmed.toLowerCase() === "true") return t("ui.plan_format.true");
    if (trimmed.toLowerCase() === "false") return t("ui.plan_format.false");
    return value;
  }

  return { count, rowCount, percent, digits, dataSize, exact, planCost, comparisonCost, comparisonRatio, cost, rows, propValue };
}

export function timeFormats(t: Translate, digits: (text: string) => string, language: () => string) {
  function dateLocale(): string {
    const code = language();
    const base = code.split("-")[0];
    const system = typeof navigator === "undefined" ? [] : (navigator.languages ?? [navigator.language]);
    return system.find((tag) => tag && (tag === code || tag.split("-")[0] === base)) ?? code;
  }

  function duration(ms: number | null | undefined): string {
    if (ms == null) return "—";
    const v = Math.max(0, ms);
    if (v === 0) return t("ui.format.duration.ms", { value: "0" });
    if (v < 0.01) return t("ui.format.duration.us", { value: digits(fixed(Math.max(1, v * 1000), 0)) });
    if (v < 1) return t("ui.format.duration.ms", { value: digits(fixed(v, 2)) });
    if (v < 9.95) {
      const tenths = fixed(v, 1);
      return t("ui.format.duration.ms", { value: digits(tenths.endsWith(".0") ? tenths.slice(0, -2) : tenths) });
    }
    if (v < 1000) return t("ui.format.duration.ms", { value: digits(fixed(v, 0)) });
    const s = v / 1000;
    if (s < 60) return t("ui.format.duration.s", { value: digits(fixed(s, 1)) });
    const m = s / 60;
    if (m < 60) return t("ui.format.duration.min", { value: digits(fixed(m, 0)) });
    const h = m / 60;
    if (h < 48) {
      const whole = Math.floor(h);
      const minutes = roundHalfAway((h - whole) * 60);
      return minutes >= 1 ? t("ui.format.duration.h_min", { hours: whole, minutes }) : t("ui.format.duration.h", { hours: whole });
    }
    const dayStr = fixed(h / 24, 1);
    return t("ui.format.days", { n: Number(dayStr), count: digits(dayStr) });
  }

  function when(iso: string | null | undefined, now = new Date()): { short: string; full: string } {
    if (!iso) return { short: "", full: "" };
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return { short: iso, full: iso };
    const loc = dateLocale();
    const time = d.toLocaleTimeString(loc, { hour: "numeric", minute: "2-digit" });
    const day = (x: Date) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const diffDays = Math.round((day(now) - day(d)) / 86_400_000);
    const short =
      diffDays === 0
        ? t("ui.format.when.today", { time })
        : diffDays === 1
          ? t("ui.format.when.yesterday", { time })
          : d.getFullYear() === now.getFullYear()
            ? t("ui.format.when.this_year", { date: d.toLocaleDateString(loc, { month: "short", day: "numeric" }), time })
            : d.toLocaleDateString(loc, { month: "short", day: "numeric", year: "numeric" });
    return { short, full: d.toLocaleString(loc, { dateStyle: "full", timeStyle: "short" }) };
  }

  return { dateLocale, duration, when };
}
