/** SVG path data uses decimal points in every locale. One tenth of a pixel is enough for chart paths. */
export function svgPoint(x: number, y: number): string {
  return `${x.toFixed(1)},${y.toFixed(1)}`;
}

/** A line through the values of a series at the places `x` and `y` give. A missing value leaves a gap, never a zero. */
export function svgLine(values: readonly (number | null)[], x: (index: number) => number, y: (value: number) => number): string {
  return values
    .map((value, i) => (value == null ? "" : `${i > 0 && values[i - 1] != null ? "L" : "M"}${svgPoint(x(i), y(value))}`))
    .join("");
}
