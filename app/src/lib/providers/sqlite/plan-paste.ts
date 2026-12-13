export function matchesPlanPaste(text: string): boolean {
  return /^QUERY PLAN\s*\n[|`]--/.test(text);
}
