/**
 * A finding's summary as a lead and the rest: the first sentence a non-DBA reads, then the detail behind it. Sentences
 * are found by the language's own rules (`Intl.Segmenter`); a break inside a `code span` is not a sentence end.
 */
export function splitLead(text: string, locale: string): { lead: string; rest: string } {
  const whole = { lead: text.trim(), rest: "" };
  if (typeof Intl.Segmenter !== "function") return whole;
  const segments = [...new Intl.Segmenter(locale, { granularity: "sentence" }).segment(text)];
  let lead = "";
  for (const [index, { segment }] of segments.entries()) {
    lead += segment;
    const insideCode = (lead.split("`").length - 1) % 2 === 1;
    if (!insideCode) {
      const rest = segments.slice(index + 1).map((s) => s.segment).join("").trim();
      return { lead: lead.trim(), rest };
    }
  }
  return whole;
}
