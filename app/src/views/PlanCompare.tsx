import { PlanDiffViewer, type PlanDiffNavigation } from "@culpritsql/plan-viewer";
import { ArrowLeftRight, ClipboardCopy, FileCode, Info } from "lucide-react";
import { useMemo } from "react";
import { ShareMenu } from "../components/ShareMenu";
import { hostApi, type ApiError } from "../lib/api";
import { engineFacts } from "../lib/engines";
import { useHotkeys } from "../lib/hotkeys";
import { t, useLanguage } from "../lib/i18n";
import { comparePlans, comparisonFor, type Comparison } from "../lib/plan-comparison";
import { SAMPLES, setSide, swapSides, trySample, usePlans } from "../lib/plans";
import { remember, rememberedChoice } from "../lib/prefs";
import { deliver, exportOptions } from "../lib/share";
import { useResource } from "../lib/use-resource";

const LOOK_KEY = "culprit.plan.look";
const SYNC_KEY = "culprit.compare.sync";

export function PlanCompare() {
  const a = usePlans((state) => state.items.find((item) => item.id === state.a));
  const b = usePlans((state) => state.items.find((item) => item.id === state.b));
  const language = useLanguage();
  const comparison = useMemo(() => (a && b ? comparisonFor(a, b) : null), [a, b, language]);
  const result = useResource(comparison, comparePlans);
  if (!comparison) return <div className="empty">{t("ui.plan_compare.pick_two")}</div>;
  engineFacts(comparison.a.plan.engine);
  engineFacts(comparison.b.plan.engine);

  return (
    <PlanDiffViewer
      className="plans-compare"
      a={comparison.a.plan} b={comparison.b.plan}
      nameA={comparison.a.name} nameB={comparison.b.name}
      queryA={comparison.a.query} queryB={comparison.b.query}
      diff={result.status === "ready" ? result.value : null}
      comparisonStatus={result.status === "error" ? <ComparisonFailure error={result.error} retry={result.reload} /> : <LoadingComparison />}
      toolbarStart={(navigation) => <PlanPickers comparison={comparison} navigation={navigation} />}
      toolbarActions={<ShareComparison comparison={comparison} />}
      shortcuts={{ changes: "C", why: "W", props: "P", step: "J / K" }}
      defaultLook={rememberedChoice(LOOK_KEY, "diagram", ["diagram", "tree"] as const)}
      defaultSync={rememberedChoice(SYNC_KEY, "on", ["on", "off"] as const) === "on"}
      onLookChange={(next) => remember(LOOK_KEY, next)}
      onSyncChange={(on) => remember(SYNC_KEY, on ? "on" : "off")}
    />
  );
}

function PlanPickers({ comparison, navigation }: { comparison: Comparison; navigation: PlanDiffNavigation }) {
  const { step, tab, selectTab } = navigation;
  useHotkeys({
    j: () => step(1),
    k: () => step(-1),
    ArrowDown: () => tab === "changes" && step(1),
    ArrowUp: () => tab === "changes" && step(-1),
    c: () => selectTab("changes"),
    w: () => selectTab("why"),
    p: () => selectTab("props"),
    x: swapSides,
  });
  return (
    <>
      <SidePicker side="A" value={comparison.a.id} onChange={(id) => setSide("a", id)} />
      <button type="button" className="btn icon ghost" title={t("ui.plan_compare.swap_title", { key: "X" })} aria-label={t("ui.common.swap_sides")} onClick={swapSides}>
        <ArrowLeftRight size={14} />
      </button>
      <SidePicker side="B" value={comparison.b.id} onChange={(id) => setSide("b", id)} />
    </>
  );
}

function SidePicker({ side, value, onChange }: { side: "A" | "B"; value: string; onChange: (id: string) => void }) {
  const items = usePlans((s) => s.items);
  return (
    <label className="side-picker">
      <span className="side-badge">{side}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)} aria-label={t("ui.plan_compare.side", { side })}>
        {items.map((p) => (
          <option key={p.id} value={p.id}>
            {p.origin === p.name ? p.name : `${p.name} — ${p.origin}`}
          </option>
        ))}
      </select>
    </label>
  );
}

function ShareComparison({ comparison }: { comparison: Comparison }) {
  const { a, b, nameA, nameB, sources } = comparison;
  const exportDiff = (format: "markdown" | "html", redact: boolean) =>
    hostApi().then((client) => client.exportDiff(a.plan, b.plan, nameA, nameB, format, exportOptions(redact), sources));
  return (
    <ShareMenu actions={[
      {
        id: "md",
        icon: <ClipboardCopy size={15} />,
        label: t("ui.common.share.copy_pr"),
        hint: t("ui.plan_compare.share.copy_pr_hint"),
        redacts: true,
        run: (redact) => deliver(exportDiff("markdown", redact), "copy", redact),
      },
      {
        id: "html",
        icon: <FileCode size={15} />,
        label: t("ui.common.share.save_html"),
        hint: t("ui.plan_compare.share.save_html_hint"),
        redacts: true,
        run: (redact) => deliver(exportDiff("html", redact), "save", redact),
      },
    ]} />
  );
}

function LoadingComparison() {
  return (
    <div className="culprit-pv cmp-verdict" aria-busy="true">
      <div className="skeleton" style={{ height: 22, width: "62%" }} />
      <div className="skeleton" style={{ height: 15, width: "38%", marginTop: 10 }} />
      <div className="skeleton" style={{ height: 44, width: "100%", marginTop: 14 }} />
    </div>
  );
}

function ComparisonFailure({ error, retry }: { error: ApiError; retry: () => void }) {
  const unsupported = error.code === "unsupported";
  return (
    <div className={unsupported ? "cmp-info" : "notice error"} role="alert">
      {unsupported && <Info size={16} />}
      <div>
        <b>{error.message}</b>
        {error.hint && <div className="muted">{error.hint}</div>}
        {unsupported ? (
          <div className="cmp-samples">
            {t("ui.plan_compare.try_sample")}{" "}
            {SAMPLES.map((sample) => (
              <button type="button" key={sample.id} className="link" onClick={() => trySample(sample.id)}>
                {sample.label}
              </button>
            ))}
          </div>
        ) : (
          <button type="button" className="btn" onClick={retry}>{t("ui.common.try_again")}</button>
        )}
      </div>
    </div>
  );
}
