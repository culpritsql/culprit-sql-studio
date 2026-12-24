import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { IndexAdvice } from "../gen/IndexAdvice";
import type { Report } from "../gen/Report";
import type { UnjudgedAdvice } from "../gen/UnjudgedAdvice";
import { t } from "../lib/i18n";
import { partial } from "../test/fixtures";
import { Advice } from "./IndexAdvisor";

test("the advisor gives its check mark only when it could judge every list", () => {
  const report = partial<Report>({ snapshot: { indexes: [], tables: [], server: { capabilities: [] } } });
  const said = (unjudged: UnjudgedAdvice[]) => renderToStaticMarkup(
    <Advice report={report} onOpenTable={() => {}} advice={partial<IndexAdvice>({
      candidates: [], cleanups: [], tables: [], rewrites: [], notes: ["NOTE"], unjudged, totals: {},
    })} />);
  expect(said([])).toContain("ia-empty-mark");
  const young = said([{ list: "cleanups", gap: "young-usage-counters", why: "TOO YOUNG" }]);
  expect(young).toContain("TOO YOUNG");
  expect(young).not.toContain("ia-empty-mark");
  expect(young).not.toContain(t("ui.index_advisor.tile.nothing_idle"));
  const unread = said([{ list: "candidates", gap: "definitions", why: "UNREAD" }]);
  expect(unread).toContain("NOTE");
  expect(unread).not.toContain("ia-empty-mark");
});
