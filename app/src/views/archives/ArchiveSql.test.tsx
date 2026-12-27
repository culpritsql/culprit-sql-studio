import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { DefinitionPayload } from "../../gen/DefinitionPayload";
import { t } from "../../lib/i18n";
import { ArchiveSql } from "./ArchiveSql";

test("a statement that is cut ends with an ellipsis and says so", () => {
  const whole: DefinitionPayload = { state: "available", text: "SELECT total FROM invo", sha256: "a".repeat(64), redaction_version: 2 };
  const shown = (sql: DefinitionPayload) => renderToStaticMarkup(<ArchiveSql sql={sql} />);
  expect(shown(whole)).toBe("<pre>SELECT total FROM invo</pre>");
  const note = `<p class="muted">${t("ui.sql_is_cut")}</p>`;
  expect(shown({ ...whole, is_cut: true })).toBe(`<pre>SELECT total FROM invo…</pre>${note}`);
  expect(shown({ ...whole, text: "SELECT … WHERE name = …", is_cut: true })).toBe(`<pre>SELECT … WHERE name = …</pre>${note}`);
});
