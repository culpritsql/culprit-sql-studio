import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Report } from "../gen/Report";
import { partial } from "../test/fixtures";
import { OperationalHealth } from "../views/report-evidence";

test("the operational-health slot includes a finding and prioritizes its sequence without a check-name list", () => {
  const report = partial<Report>({
    snapshot: {
      observations: ["order_number", "invoice_number"].map((name) => ({
        source: "sequence catalog", scope: "database",
        body: { kind: "sequence", data: { name, current: "1", increment: "1", minimum: "1", maximum: "100", cycles: false } },
      })),
    },
    findings: [
      { id: "orders", check: "unrelated-check", subject: { name: "order_number" }, title: "Unrelated finding" },
      {
        id: "invoices", check: "new-sequence-check", subject: { name: "invoice_number" }, title: "Sequence needs attention",
        actionability: "needs-attention", facts: { signal_slot: "operational-health" },
      },
    ],
  });
  const markup = renderToStaticMarkup(<OperationalHealth report={report} />);
  expect(markup).toContain("Sequence needs attention");
  expect(markup).not.toContain("Unrelated finding");
  expect(markup.indexOf("<h4>invoice_number</h4>")).toBeLessThan(markup.indexOf("<h4>order_number</h4>"));
});
