import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { CloudSeries } from "../gen/CloudSeries";
import type { CloudSignals } from "../gen/CloudSignals";
import { partial } from "../test/fixtures";
import { CloudChart } from "./CloudLimits";

test("an hour without measurements is a gap, not a steady load", () => {
  const signals = partial<CloudSignals>({ period_seconds: 60, episodes: [] });
  const stretches = (...minutes: number[]) => {
    const points = minutes.map((minute) => ({ at: new Date(minute * 60_000).toISOString(), value: 40 }));
    const html = renderToStaticMarkup(<CloudChart series={partial<CloudSeries>({ metric: "cpu", label: "CPU", unit: "percent", points })} signals={signals} />);
    return html.match(/class="cloud-line" d="([^"]*)"/)![1]!.split("M").length - 1;
  };
  expect(stretches(0, 1, 2, 3)).toBe(1);
  expect(stretches(0, 1, 62, 63)).toBe(2);
});
