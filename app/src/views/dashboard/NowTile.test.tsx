import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { Activity } from "./NowTile";

test("the activity line goes by time and doesn't bridge a pause", () => {
  const line = (...seconds: number[]) => {
    const samples = seconds.map((second) => ({ at: second * 1000, active: 1, blocked: 0 }));
    return renderToStaticMarkup(<Activity samples={samples} />).match(/class="line" d="([^"]*)"/)![1]!;
  };
  const steady = line(0, 5, 10), paused = line(0, 5, 205, 210);
  expect(steady.split("M")).toHaveLength(2);
  expect(paused.split("M")).toHaveLength(3);
  // 210 of 300 seconds are 70% of the width, however few samples there are.
  expect(paused).toStartWith("M60.0,");
});
