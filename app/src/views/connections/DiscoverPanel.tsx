import { Search } from "lucide-react";
import { useEffect, useEffectEvent, useRef, useState } from "react";
import { EngineBadge } from "../../components/EngineBadge";
import type { Cloud as CloudKind } from "../../gen/Cloud";
import type { ConnectionReview } from "../../gen/ConnectionReview";
import type { ImportSelection } from "../../gen/ImportSelection";
import type { ImportCandidate } from "../../gen/ImportCandidate";
import type { ImportSource } from "../../gen/ImportSource";
import { api, errorMessage, type ApiError } from "../../lib/api";
import { admitEngine, engineLabel, unsupportedEngineMessage } from "../../lib/engines";
import { t } from "../../lib/i18n";
import { discoveryKey, preselectedDiscoveries, type DiscoveryPage } from "../../lib/discovery-results";
import { LatestRequest } from "../../lib/requests";
import { loadConnections } from "../../lib/store";
import { remember, remembered } from "../../lib/prefs";
import { slot, withElements } from "../../lib/message-parts";

const TERMS_KEY: Record<CloudKind, string> = { azure: "culprit.discover.terms", aws: "culprit.discover.aws.terms" };
const REGIONS_KEY = "culprit.discover.aws.regions";

const words = (text: string) => text.split(/[\s,]+/).filter(Boolean);

/** What the panel says for each cloud; `heading` has a slot for the login command. */
function cloudCopy(cloud: CloudKind): { heading: string; login: string; busy: string; note: string } {
  return cloud === "azure"
    ? {
        heading: t("ui.discover_panel.azure.heading", { login: slot(0) }),
        login: "az login",
        busy: t("ui.discover_panel.azure.busy"),
        note: t("ui.discover_panel.azure.note"),
      }
    : {
        heading: t("ui.discover_panel.aws.heading", { login: slot(0) }),
        login: "aws login",
        busy: t("ui.discover_panel.aws.busy"),
        note: t("ui.discover_panel.aws.note"),
      };
}

type Candidate = Pick<ImportCandidate, "candidate_id" | "alias" | "environment" | "saved_as" | "engine">;

function canSelect(row: Candidate): row is Candidate & { candidate_id: string } {
  return row.candidate_id !== undefined && !row.saved_as && admitEngine(row.engine) !== undefined;
}

function selections(rows: Candidate[], aliases: Record<string, string>): ImportSelection[] {
  return rows.filter(canSelect).map(({ candidate_id, alias, environment }) => ({
    candidate_id, alias: aliases[candidate_id] ?? alias, environment,
  }));
}

type DiscoverState = { status: "idle" } | { status: "busy" } | ({ status: "done" } & DiscoveryPage) | { status: "error"; error: ApiError };

export function DiscoverPanel({ cloud, onDone }: { cloud: CloudKind; onDone: () => void }) {
  const copy = cloudCopy(cloud);
  const [terms, setTerms] = useState(() => remembered(TERMS_KEY[cloud]) ?? "");
  const [regions, setRegions] = useState(() => (cloud === "aws" ? (remembered(REGIONS_KEY) ?? "") : ""));
  const [state, setDiscover] = useState<DiscoverState>({ status: "idle" });
  const [picked, setPicked] = useState<Record<string, boolean>>({});
  const [aliases, setAliases] = useState<Record<string, string>>({});
  const [adding, setAdding] = useState(false);

  const requests = useRef(new LatestRequest());
  const pending = useRef<AbortController | null>(null);
  const keyOf = discoveryKey;

  const resetResults = () => {
    requests.current.invalidate();
    pending.current?.abort();
    pending.current = null;
    setDiscover({ status: "idle" });
    setPicked({});
    setAliases({});
  };

  const search = async () => {
    remember(TERMS_KEY[cloud], terms);
    if (cloud === "aws") remember(REGIONS_KEY, regions);
    const current = requests.current.start();
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setDiscover({ status: "busy" });
    setPicked({});
    setAliases({});
    try {
      const client = await api();
      if (!current()) return;
      const page = cloud === "aws" ? await client.discoverAws(words(terms), words(regions), controller.signal) : await client.discoverAzure(words(terms), controller.signal);
      if (!current()) return;
      setDiscover({ status: "done", ...page });
      setPicked(preselectedDiscoveries(page, terms));
    } catch (e) {
      if (current()) setDiscover({ status: "error", error: errorMessage(e) });
    } finally {
      if (pending.current === controller) pending.current = null;
    }
  };

  // The panel opens with a search for the remembered terms.
  const searchOnOpen = useEffectEvent(() => void search());
  useEffect(() => {
    searchOnOpen();
    return () => {
      requests.current.invalidate();
      pending.current?.abort();
      pending.current = null;
    };
  }, []);

  const selected = state.status === "done" ? state.items.filter((d) => picked[keyOf(d)] && canSelect(d)) : [];

  const add = async () => {
    const current = requests.current.start();
    setAdding(true);
    try {
      const client = await api();
      if (!current()) return;
      const saved = await client.addDiscovered(selections(selected, aliases));
      await loadConnections(saved);
      if (current()) onDone();
    } catch (e) {
      if (current()) setDiscover({ status: "error", error: errorMessage(e) });
    } finally {
      if (current()) setAdding(false);
    }
  };

  return (
    <div className="cloud-discovery" style={{ marginTop: 18 }}>
      <div className="eyebrow" style={{ marginBottom: 8 }}>
        {withElements(copy.heading, [<span key="login" className="mono">{copy.login}</span>])}
      </div>
      <label className="smart-input discovery-search">
        <Search size={16} color="var(--text-3)" />
        <input value={terms} aria-label={t("ui.discover_panel.search_label")} disabled={adding} placeholder={t("ui.discover_panel.search_placeholder")}
          onChange={(e) => { resetResults(); setTerms(e.target.value); }} onKeyDown={(e) => e.key === "Enter" && !adding && search()} />
        {cloud === "aws" && (
          <input
            value={regions}
            aria-label={t("ui.discover_panel.regions_label")}
            disabled={adding}
            className="discovery-regions"
            placeholder={t("ui.discover_panel.regions_placeholder")}
            title={t("ui.discover_panel.regions_title")}
            onChange={(e) => { resetResults(); setRegions(e.target.value); }}
            onKeyDown={(e) => e.key === "Enter" && !adding && search()}
          />
        )}
        <button type="button" className="btn" disabled={adding} onClick={search}>
          {t("ui.common.search")}
        </button>
      </label>
      {state.status === "busy" && (
        <div className="empty" style={{ padding: 24 }}>
          <div className="spinner" />
          {copy.busy}
        </div>
      )}
      {state.status === "error" && (
        <div className="notice error" style={{ marginTop: 12 }}>
          <div>
            <b>{state.error.message}</b>
            {state.error.hint && <div>{state.error.hint}</div>}
            <button type="button" className="btn small" onClick={search}>{t("ui.common.try_again")}</button>
          </div>
        </div>
      )}
      {state.status === "done" && (
        <div className="discover-list">
          {state.items.length === 0 && <div className="muted" style={{ padding: 12 }}>{state.has_more ? t("ui.discover_panel.incomplete_no_match") : t("ui.discover_panel.no_match")}</div>}
          {state.has_more && (
            <p className="discover-more muted" role="status">
              {t("ui.discover_panel.more", { count: state.items.length })}
            </p>
          )}
          {state.warnings.length > 0 && <div className="notice" role="status"><div>{state.warnings.map((warning) => <p key={warning}>{warning}</p>)}</div></div>}
          {state.items.map((d) => {
            const key = keyOf(d);
            const supported = Boolean(admitEngine(d.engine));
            const selectable = canSelect(d);
            const target = d.review ?? d;
            return (
              <div key={key}>
                <label className={`discover-row ${d.saved_as ? "saved" : ""}`}>
                  <input type="checkbox" disabled={adding || !selectable} checked={!!d.saved_as || (selectable && !!picked[key])} onChange={(e) => setPicked((p) => ({ ...p, [key]: e.target.checked }))} />
                  <EngineBadge engine={target.engine} environment={d.environment} />
                  {d.saved_as ? (
                    <span className="alias">{d.saved_as}</span>
                  ) : (
                    <input className="alias-input" disabled={adding || !selectable} value={aliases[key] ?? d.alias} onChange={(e) => setAliases((a) => ({ ...a, [key]: e.target.value }))} />
                  )}
                  <span className="where muted" title={target.host}>
                    {d.server} · {engineLabel(target.engine)} · {reviewedTarget(target, d.review?.default_port)} · {d.review?.aws_region ?? d.location}
                    {target.auth === "aws-iam" ? ` · ${t("ui.discover_panel.auth_iam")}` : target.auth === "password" ? ` · ${t("ui.discover_panel.auth_password")}` : ""}
                  </span>
                  <span className="muted">{!supported ? unsupportedEngineMessage(d.engine) : d.saved_as ? t("ui.discover_panel.saved") : t("ui.common.environment", { environment: d.environment })}</span>
                </label>
                {d.review && !d.saved_as && <ReviewSecurity review={d.review} />}
              </div>
            );
          })}
          {state.items.length > 0 && <>
            <p className="connection-review-policy muted">{t("ui.discover_panel.tls_policy")}</p>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center", padding: "10px 4px 2px" }}>
              <button type="button" className="btn primary" disabled={selected.length === 0 || adding} onClick={add}>
                {t("ui.discover_panel.add", { count: selected.length })}
              </button>
              <span className="muted">{copy.note}</span>
            </div>
          </>}
        </div>
      )}
    </div>
  );
}

const SOURCE_LABEL: Record<ImportSource, string> = { ads: "Azure Data Studio", vscode: "VS Code", dbeaver: "DBeaver", datagrip: "DataGrip" };
const SOURCES: ImportSource[] = ["ads", "vscode", "dbeaver", "datagrip"];
/** Personal tool lists are short; past this, nothing is pre-ticked. Production connections are never pre-ticked. */
const IMPORT_PRESELECT_LIMIT = 25;

type ImportState = { status: "busy" } | { status: "done"; items: ImportCandidate[] } | { status: "error"; error: ApiError };

function reviewedTarget(row: Pick<ConnectionReview, "host" | "port" | "database">, defaultPort?: number): string {
  const port = row.port ?? defaultPort;
  return `${row.host}${port ? `:${port}` : ""}${row.database ? `/${row.database}` : ""}`;
}

function importKey(c: ImportCandidate): string {
  return c.candidate_id ?? `${c.source}/${c.engine}/${reviewedTarget(c)}/${c.user ?? ""}`;
}

function importNote(candidate: ImportCandidate): string | null {
  switch (candidate.notice) {
    case "windows-authentication": return t("engine.import.windows_auth");
    case "entra-from-another-host": return t("engine.import.entra_elsewhere");
    default: return candidate.note;
  }
}

/** Connections saved in Azure Data Studio, VS Code, DBeaver and DataGrip on this computer. Metadata only; never passwords. */
export function ImportPanel({ onDone }: { onDone: () => void }) {
  const [state, setImport] = useState<ImportState>({ status: "busy" });
  const [source, setSource] = useState<ImportSource | null>(null);
  const [picked, setPicked] = useState<Record<string, boolean>>({});
  const [aliases, setAliases] = useState<Record<string, string>>({});
  const [adding, setAdding] = useState(false);

  const requests = useRef(new LatestRequest());
  const scan = async () => {
    const current = requests.current.start();
    setImport({ status: "busy" });
    setSource(null);
    try {
      const client = await api();
      if (!current()) return;
      const items = await client.importCandidates(null);
      if (!current()) return;
      setImport({ status: "done", items });
      const fresh = items.filter((c) => c.environment !== "production" && canSelect(c));
      setPicked(fresh.length <= IMPORT_PRESELECT_LIMIT ? Object.fromEntries(fresh.map((c) => [importKey(c), true])) : {});
      setAliases({});
    } catch (e) {
      if (current()) setImport({ status: "error", error: errorMessage(e) });
    }
  };
  const scanOnOpen = useEffectEvent(() => void scan());
  useEffect(() => {
    scanOnOpen();
    return () => requests.current.invalidate();
  }, []);

  const items = state.status === "done" ? state.items : [];
  const shown = items.filter((c) => source === null || c.source === source);
  const selected = items.filter((c) => picked[importKey(c)] && canSelect(c));
  const selectedElsewhere = source === null ? [] : selected.filter((c) => c.source !== source);
  const counts = Object.fromEntries(SOURCES.map((s) => [s, items.filter((c) => c.source === s).length]));

  const add = async () => {
    const current = requests.current.start();
    setAdding(true);
    try {
      const client = await api();
      if (!current()) return;
      const saved = await client.importConnections(selections(selected, aliases));
      await loadConnections(saved);
      if (current()) onDone();
    } catch (e) {
      if (current()) setImport({ status: "error", error: errorMessage(e) });
    } finally {
      if (current()) setAdding(false);
    }
  };

  const renderRow = (c: ImportCandidate) => {
    const key = importKey(c);
    const supported = Boolean(admitEngine(c.engine));
    const selectable = canSelect(c);
    const target = c.review ?? c;
    return (
      <div key={key}>
        <label className={`discover-row ${c.saved_as ? "saved" : ""}`}>
          <input type="checkbox" disabled={adding || !selectable} checked={!!c.saved_as || (selectable && !!picked[key])} onChange={(e) => setPicked((p) => ({ ...p, [key]: e.target.checked }))} />
          <EngineBadge engine={target.engine} environment={c.environment} />
          {c.saved_as ? (
            <span className="alias">{c.saved_as}</span>
          ) : (
            <input className="alias-input" disabled={adding || !selectable} value={aliases[key] ?? c.alias} onChange={(e) => setAliases((a) => ({ ...a, [key]: e.target.value }))} />
          )}
          <span className="where muted" title={t("ui.import_panel.origin", { origin: c.origin, tool: SOURCE_LABEL[c.source], file: c.file })}>
            {engineLabel(target.engine)} · {reviewedTarget(target, c.review?.default_port)}
            {target.auth === "entra" ? " · Entra ID" : target.user ? ` · ${target.user}` : ""}
          </span>
          <span className="muted">{!supported ? unsupportedEngineMessage(c.engine) : c.saved_as ? t("ui.discover_panel.saved") : t("ui.common.environment", { environment: c.environment })}</span>
        </label>
        {c.review && !c.saved_as && <ReviewSecurity review={c.review} />}
        {(c.notice || c.note) && !c.saved_as && <div className="import-note">{importNote(c)}</div>}
      </div>
    );
  };

  return (
    <div style={{ marginTop: 18 }}>
      <div className="eyebrow" style={{ marginBottom: 8 }}>
        {t("ui.import_panel.heading")}
      </div>
      {state.status === "done" && items.length > 0 && (
        <div className="import-sources">
          <div className="seg">
            <button type="button" className={source === null ? "on" : ""} onClick={() => setSource(null)}>
              {t("ui.import_panel.all", { count: items.length })}
            </button>
            {SOURCES.filter((s) => (counts[s] ?? 0) > 0).map((s) => (
              <button type="button" key={s} className={source === s ? "on" : ""} onClick={() => setSource(s)}>
                {SOURCE_LABEL[s]} {counts[s] ?? 0}
              </button>
            ))}
          </div>
        </div>
      )}
      {state.status === "busy" && (
        <div className="empty" style={{ padding: 24 }}>
          <div className="spinner" />
          {t("ui.import_panel.busy")}
        </div>
      )}
      {state.status === "error" && (
        <div className="notice error" style={{ marginTop: 12 }}>
          <div>
            <b>{state.error.message}</b>
            {state.error.hint && <div>{state.error.hint}</div>}
            <button type="button" className="btn small" onClick={scan}>{t("ui.common.try_again")}</button>
          </div>
        </div>
      )}
      {state.status === "done" && items.length === 0 && (
        <div className="notice" style={{ marginTop: 12 }}>
          <div>
            {withElements(t("ui.import_panel.none", { command: slot(0) }), [<span key="command" className="mono">culprit conn import --file …</span>])}
          </div>
        </div>
      )}
      {(shown.length > 0 || selectedElsewhere.length > 0) && (
        <div className="discover-list">
          {shown.map(renderRow)}
          {selectedElsewhere.length > 0 && <>
            <p className="discover-more muted">{t("ui.import_panel.selected_elsewhere")}</p>
            {selectedElsewhere.map(renderRow)}
          </>}
          <p className="connection-review-policy muted">{t("ui.import_panel.tls_policy")}</p>
          <div style={{ display: "flex", gap: 8, alignItems: "center", padding: "10px 4px 2px" }}>
            <button type="button" className="btn primary" disabled={selected.length === 0 || adding} onClick={add}>
              {t("ui.import_panel.import", { count: selected.length })}
            </button>
            <span className="muted">{t("ui.import_panel.credentials")}</span>
          </div>
        </div>
      )}
    </div>
  );
}

function ReviewField({ label, value }: { label: string; value: string }) {
  return <div><dt>{label}</dt><dd>{value}</dd></div>;
}

function ReviewSecurity({ review }: { review: ConnectionReview }) {
  const mode = review.tls_mode;
  const ca = review.bundled_rds_ca ? t("ui.discover_panel.aws.ca_certificate") : review.ca_certificate;
  if (mode.kind === "not_applicable" && !review.application_intent) return null;
  return <div className="connection-review">
    <dl>
      {mode.kind === "explicit" && <ReviewField label={t("ui.connection_security.tls_mode")} value={t(mode.label_key)} />}
      {mode.kind === "default" && <ReviewField label={t("ui.connection_security.tls_mode")} value={t("ui.connection_security.import_default", { mode: t(mode.label_key) })} />}
      {ca && <ReviewField label={t("ui.connection_security.ca_certificate")} value={ca} />}
      {review.certificate_hostname && <ReviewField label={t("ui.connection_security.hostname")} value={review.certificate_hostname} />}
      {review.trust_server_certificate !== null && <ReviewField label={t("ui.connection_security.trust")} value={review.trust_server_certificate ? t("ui.common.yes") : t("ui.common.no")} />}
      {review.application_intent && <ReviewField label={t("ui.import_panel.application_intent")} value={review.application_intent} />}
    </dl>
    {ca && review.ca_extends_default_roots && <p>{t("ui.connection_security.ca_extends_default_roots")}</p>}
    {mode.kind === "explicit" && review.source_tls_not_imported && <p>{t("ui.connection_security.source_tls_not_imported")}</p>}
    {review.weaker_than_default && <span className="tag medium connection-review-caution">{t("ui.connection_security.weaker_than_default")}</span>}
  </div>;
}
