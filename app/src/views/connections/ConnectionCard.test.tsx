import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import { t } from "../../lib/i18n";
import { partial } from "../../test/fixtures";
import { ConnectionCard } from "./ConnectionCard";

const card = (report: Partial<ConnectionInfo>) =>
  renderToStaticMarkup(<ConnectionCard connection={partial<ConnectionInfo>({
    name: "orders", engine: "postgres", environment: "production", host: "db.example", port: 5432, database: "orders",
    auth: "password", has_secret: true, display: "db.example:5432/orders", last_report: null, agent_access: "off",
    query_log: null, ...report,
  })} />);

test("a report that can't be read says why and isn't offered as a first scan", () => {
  const why = "Can't read /reports/latest.json";
  const damaged = card({ last_report_error: why });
  expect(damaged).toContain(`>${why.replace("'", "&#x27;")}</span>`);
  expect(damaged).toContain(t("ui.connection_card.unreadable_report").replace("'", "&#x27;"));
  expect(damaged).not.toContain(t("ui.connection_card.no_report"));
  expect(damaged).not.toContain(t("ui.connection_card.first_scan"));

  const never = card({});
  expect(never).toContain(t("ui.connection_card.no_report"));
  expect(never).toContain(t("ui.connection_card.first_scan"));
});
