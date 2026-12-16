import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { ReadPeriod, TimedText } from "../components/ui/When";
import { moment, readBetween } from "./format";

const today = new Date();
const at = (dayOffset: number, minute: number) =>
  new Date(today.getFullYear(), today.getMonth(), today.getDate() + dayOffset, 10, minute).toISOString();
const RECORDED = at(-1, 0).replace(/\.\d+Z$/, ".123456789Z");
const LATER_SAME_DAY = at(-1, 5);
const NEXT_DAY = at(0, 0);

test("a recorded time reads as people say it, never as the raw ISO value", () => {
  expect(moment(RECORDED)).not.toContain("T10:00");
  expect(moment(RECORDED)).not.toBe("");
  expect(moment(null)).toBe("");
  expect(moment("not a date")).toBe("not a date");
});

test("a read period names its day once when both bounds share it", () => {
  const sameDay = readBetween(RECORDED, LATER_SAME_DAY);
  expect(sameDay).toContain(moment(RECORDED));
  expect(sameDay).not.toContain(moment(LATER_SAME_DAY));
  expect(readBetween(RECORDED, NEXT_DAY)).toContain(moment(NEXT_DAY));
});

test("timed text keeps the exact recorded values on hover and other arguments as given", () => {
  const html = renderToStaticMarkup(<TimedText message="ui.app.cumulative_since" times={{ time: RECORDED }} args={{ source: "pg_stat_io" }} />);
  expect(html).toContain(`title="${RECORDED}"`);
  expect(html).toContain(moment(RECORDED));
  expect(html).toContain("pg_stat_io");
  expect(html).not.toContain(`>${RECORDED}`);
});

test("a read period keeps both exact bounds on hover and omits the title when nothing was recorded", () => {
  expect(renderToStaticMarkup(<ReadPeriod from={RECORDED} until={NEXT_DAY} />)).toContain(`title="${RECORDED} – ${NEXT_DAY}"`);
  expect(renderToStaticMarkup(<ReadPeriod from={null} until={undefined} />)).not.toContain("title=");
});
