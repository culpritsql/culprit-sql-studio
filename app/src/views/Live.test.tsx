import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { t } from "../lib/i18n";
import { NoSessions } from "./Live";

test("a limited read that saw no sessions doesn't call the database quiet", () => {
  const said = (incomplete: boolean) => renderToStaticMarkup(<NoSessions incomplete={incomplete} />);
  expect(said(false)).toContain(t("ui.live.quiet"));
  expect(said(true)).toContain(t("ui.live.none_seen"));
  expect(said(true)).not.toContain(t("ui.live.quiet"));
});
