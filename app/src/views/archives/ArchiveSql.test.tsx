import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { DefinitionPayload } from "../../gen/DefinitionPayload";
import { ArchiveSql } from "./ArchiveSql";

test("a statement that its server has cut ends with an ellipsis", () => {
  const whole: DefinitionPayload = { state: "available", text: "SELECT total FROM invo", sha256: "a".repeat(64), redaction_version: 2 };
  const shown = (sql: DefinitionPayload) => renderToStaticMarkup(<ArchiveSql sql={sql} />);
  expect(shown(whole)).toBe("<pre>SELECT total FROM invo</pre>");
  expect(shown({ ...whole, cut_by_source: true })).toBe("<pre>SELECT total FROM invo…</pre>");
  expect(shown({ ...whole, text: "SELECT … WHERE name = …", cut_by_source: true })).toBe("<pre>SELECT … WHERE name = …</pre>");
});
