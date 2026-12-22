import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Tile } from "../gen/Tile";
import { blockingEvidence } from "../test/blocking";
import { partial } from "../test/fixtures";
import { NowTile } from "../views/dashboard/NowTile";
import { t } from "./i18n";

test("the tile offers blocking whenever the read has a chain, however urgent it is", () => {
  const tile = partial<Tile>({ key: "now", title: "", status: "watch", takeaway: "", detail: null, metrics: [], items: [] });
  const state = blockingEvidence();
  const markup = () => renderToStaticMarkup(
    <NowTile sessions tile={tile} live={{ dashboard: null, state, error: null, hidden: false, history: [], age: 1 }} />,
  );
  for (const status of ["info", "watch", "bad"] as const) {
    state.blocking!.chains[0]!.status = status;
    expect(markup()).toContain(t("ui.dashboard.action.blocking"));
  }
  state.blocking = null;
  expect(markup()).toContain(t("ui.dashboard.action.sessions"));
});
