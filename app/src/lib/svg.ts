/** SVG path data uses decimal points in every locale. One tenth of a pixel is enough for chart paths. */
export function svgPoint(x: number, y: number): string {
  return `${x.toFixed(1)},${y.toFixed(1)}`;
}
