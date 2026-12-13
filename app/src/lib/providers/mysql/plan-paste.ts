export function matchesPlanPaste(text: string): boolean {
  return /"query_block"\s*:/.test(text) || /^(EXPLAIN: )?-> .+\(cost=/m.test(text);
}
