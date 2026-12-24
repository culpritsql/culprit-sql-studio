/** SVG path data uses decimal points in every locale. One tenth of a pixel is enough for chart paths. */
export function svgPoint(x: number, y: number): string {
  return `${x.toFixed(1)},${y.toFixed(1)}`;
}

/** The usual time between two measurements: a source can answer less often than it was asked. */
export function usualStep(times: readonly number[]): number {
  const steps = times.slice(1).map((at, i) => at - times[i]!).sort((a, b) => a - b);
  return steps[Math.floor(steps.length / 2)] ?? 0;
}

type SeriesScale = {
  x: (at: number) => number;
  y: (value: number) => number;
  /** Where the filled area ends. */
  floor: number;
  /** The longest time between two points that belong together. A longer one means that something wasn't measured. */
  longest?: number;
};

/** The line and the filled area of a series over time. Where a value is missing, or nothing was measured for longer
 * than `longest`, both leave a gap: nobody knows what happened there. A point alone between two gaps is a line of no
 * length: the line's style needs a round cap to show it. */
export function svgSeries(points: readonly { at: number; value: number | null }[], { x, y, floor, longest = Infinity }: SeriesScale): { line: string; area: string } {
  const runs: { at: number; value: number }[][] = [];
  let previous: number | null = null;
  for (const { at, value } of points) {
    if (value != null) {
      if (previous == null || at - previous > longest) runs.push([]);
      runs[runs.length - 1]!.push({ at, value });
    }
    previous = value == null ? null : at;
  }
  const path = (run: (typeof runs)[number]) => run.map(({ at, value }, i) => `${i ? "L" : "M"}${svgPoint(x(at), y(value))}`).join("");
  return {
    line: runs.map((run) => run.length > 1 ? path(run) : `${path(run)}h0`).join(""),
    area: runs.map((run) => `${path(run)}L${svgPoint(x(run[run.length - 1]!.at), floor)}L${svgPoint(x(run[0]!.at), floor)}Z`).join(""),
  };
}
