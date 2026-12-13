export function matchesPlanPaste(text: string): boolean {
  return /"Plan"\s*:\s*\{/.test(text) || /\(cost=[\d.]+\.\.[\d.]+ rows=/.test(text);
}
