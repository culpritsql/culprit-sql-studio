import { Search } from "lucide-react";
import { useEffect, useEffectEvent, useId, useRef, useState } from "react";
import { EngineBadge } from "../../components/EngineBadge";
import type { Cloud as CloudKind } from "../../gen/Cloud";
import type { ConnectionReview } from "../../gen/ConnectionReview";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { ImportSelection } from "../../gen/ImportSelection";
import type { ImportCandidate } from "../../gen/ImportCandidate";
import type { ImportSource } from "../../gen/ImportSource";
import type { SkippedImport } from "../../gen/SkippedImport";
import { api, errorMessage, type ApiError } from "../../lib/api";
import { admitEngine, engineLabel, unsupportedEngineMessage } from "../../lib/engines";
import { hostAndPort } from "../../lib/format";
import { t } from "../../lib/i18n";
import { discoveryKey, preselectedDiscoveries, type DiscoveryPage } from "../../lib/discovery-results";
import { LatestRequest } from "../../lib/requests";
import { loadConnections, notifyError, recordConnectionSaves } from "../../lib/store";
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

function showCommittedSave(saved: ConnectionInfo[], close?: () => void) {
  recordConnectionSaves(saved);
  close?.();
  void loadConnections((error) => notifyError(errorMessage(error)));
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
      showCommittedSave(saved, current() ? onDone : undefined);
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
            const target = d.review ?? d;
            return (
              <CandidateRow key={key} row={d} alias={aliases[key] ?? d.alias} checked={Boolean(picked[key])} busy={adding}
                identity={reviewedIdentity(target, d.server, d.review?.aws_region ?? d.location)}
                onPick={(checked) => setPicked((p) => ({ ...p, [key]: checked }))}
                onAlias={(alias) => setAliases((a) => ({ ...a, [key]: alias }))} />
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

type ImportState =
  | { status: "busy" }
  | { status: "done"; items: ImportCandidate[]; skipped: SkippedImport[] }
  | { status: "error"; error: ApiError };

function reviewedTarget(row: Pick<ConnectionReview, "host" | "port" | "database"> & { default_port?: number }): string {
  return `${hostAndPort(row.host, row.port ?? row.default_port)}${row.database ? `/${row.database}` : ""}`;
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
      const skipped = (await client.importSkipped?.()) ?? [];
      if (!current()) return;
      setImport({ status: "done", items, skipped });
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
  const allSkipped = state.status === "done" ? state.skipped : [];
  const shown = items.filter((c) => source === null || c.source === source);
  const shownSkipped = allSkipped.filter((s) => source === null || s.source === source);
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
      showCommittedSave(saved, current() ? onDone : undefined);
    } catch (e) {
      if (current()) setImport({ status: "error", error: errorMessage(e) });
    } finally {
      if (current()) setAdding(false);
    }
  };

  const renderRow = (c: ImportCandidate) => {
    const key = importKey(c);
    return (
      <CandidateRow key={key} row={c} alias={aliases[key] ?? c.alias} checked={Boolean(picked[key])} busy={adding}
        identity={reviewedIdentity(c.review ?? c)} note={(c.notice || c.note) && !c.saved_as ? importNote(c) : null}
        title={t("ui.import_panel.origin", { origin: c.origin, tool: SOURCE_LABEL[c.source], file: c.file })}
        onPick={(checked) => setPicked((p) => ({ ...p, [key]: checked }))}
        onAlias={(alias) => setAliases((a) => ({ ...a, [key]: alias }))} />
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
      {state.status === "done" && items.length === 0 && allSkipped.length === 0 && (
        <div className="notice" style={{ marginTop: 12 }}>
          <div>
            {withElements(t("ui.import_panel.none", { command: slot(0) }), [<span key="command" className="mono">culprit conn import --file …</span>])}
          </div>
        </div>
      )}
      {shownSkipped.length > 0 && <SkippedImportNotices items={shownSkipped} />}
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

function authLabel(auth: ConnectionReview["auth"]): string | undefined {
  switch (auth) {
    case "aws-iam": return t("ui.discover_panel.auth_iam");
    case "password": return t("ui.discover_panel.auth_password");
    case "entra": return t("ui.discover_panel.auth_entra");
    case "none": return undefined;
  }
}

function reviewedIdentity(target: Pick<ConnectionReview, "engine" | "host" | "port" | "database" | "default_port" | "auth" | "user">, server?: string, location?: string): string {
  return [server, engineLabel(target.engine), reviewedTarget(target), location, target.user, authLabel(target.auth)].filter(Boolean).join(" · ");
}

type CandidateRowProps = {
  row: Candidate & { review?: ConnectionReview; options_not_imported?: string[]; unnamed_options_not_imported?: number };
  alias: string;
  checked: boolean;
  busy: boolean;
  identity: string;
  title?: string;
  note?: string | null;
  onPick: (checked: boolean) => void;
  onAlias: (alias: string) => void;
};

export function SkippedImportNotices({ items }: { items: SkippedImport[] }) {
  if (items.length === 0) return null;
  return (
    <div className="notice" style={{ marginTop: 12 }}>
      <div>
        <b>{t("ui.import_panel.skipped_heading", { count: items.length })}</b>
        {items.map((item) => (
          <div key={`${item.source}/${item.file}/${item.alias}`} className="import-note">
            {item.message}
          </div>
        ))}
      </div>
    </div>
  );
}

export function CandidateRow({ row, alias, checked, busy, identity, title, note, onPick, onAlias }: CandidateRowProps) {
  const id = useId();
  const identityId = `${id}-identity`;
  const review = row.saved_as ? undefined : row.review;
  const notImported = row.saved_as ? [] : (row.options_not_imported ?? []);
  const unnamedNotImported = row.saved_as ? 0 : (row.unnamed_options_not_imported ?? 0);
  const unavailable = !row.saved_as && !row.review && row.candidate_id === undefined;
  const reviewId = unavailable || (review && hasReviewDetails(review, notImported, unnamedNotImported)) ? `${id}-review` : undefined;
  const selectable = canSelect(row);
  return <div role="group" aria-labelledby={identityId}>
    <div className={`discover-row ${row.saved_as ? "saved" : ""}`}>
      <input type="checkbox" aria-label={t("ui.discover_panel.select_connection", { name: alias })} aria-describedby={reviewId}
        disabled={busy || !selectable} checked={Boolean(row.saved_as) || (selectable && checked)} onChange={(e) => onPick(e.target.checked)} />
      <EngineBadge engine={review?.engine ?? row.engine} environment={row.environment} />
      {row.saved_as ? <span className="alias">{row.saved_as}</span> : <input className="alias-input" aria-label={t("ui.connection_card.name")}
        disabled={busy || !selectable} value={alias} onChange={(e) => onAlias(e.target.value)} />}
      <span className="where muted" id={identityId} title={title ?? identity}>{identity}</span>
      <span className="muted">{!admitEngine(row.engine) ? unsupportedEngineMessage(row.engine) : row.saved_as ? t("ui.discover_panel.saved") : t("ui.common.environment", { environment: row.environment })}</span>
    </div>
    {review && reviewId && <ReviewSecurity review={review} id={reviewId} optionsNotImported={notImported} unnamedOptionsNotImported={unnamedNotImported} />}
    {unavailable && <p className="connection-review" id={reviewId}>{t("ui.discover_panel.review_unavailable")}</p>}
    {note && <div className="import-note">{note}</div>}
  </div>;
}

function ReviewField({ label, value }: { label: string; value: string }) {
  return <div><dt>{label}</dt><dd>{value}</dd></div>;
}

function hasReviewDetails(review: ConnectionReview, optionsNotImported: string[], unnamedOptionsNotImported: number): boolean {
  return review.tls_mode.kind !== "not_applicable"
    || review.source_tls_not_imported
    || Boolean(review.application_intent)
    || optionsNotImported.length > 0
    || unnamedOptionsNotImported > 0;
}

function formatOptionsNotImported(names: string[], unnamed: number): string | null {
  const parts = [...names];
  if (unnamed > 0) parts.push(t("ui.import_panel.options_not_imported_more", { count: unnamed }));
  return parts.length > 0 ? parts.join(", ") : null;
}

function ReviewSecurity({
  review,
  id,
  optionsNotImported,
  unnamedOptionsNotImported,
}: {
  review: ConnectionReview;
  id: string;
  optionsNotImported: string[];
  unnamedOptionsNotImported: number;
}) {
  const mode = review.tls_mode;
  const ca = review.bundled_rds_ca ? t("ui.discover_panel.aws.ca_certificate") : review.ca_certificate;
  const omittedOptions = formatOptionsNotImported(optionsNotImported, unnamedOptionsNotImported);
  return <div className="connection-review" id={id}>
    <dl>
      {mode.kind === "explicit" && <ReviewField label={t("ui.connection_security.tls_mode")} value={t(mode.label_key)} />}
      {mode.kind === "default" && <ReviewField label={t("ui.connection_security.tls_mode")} value={t("ui.connection_security.import_default", { mode: t(mode.label_key) })} />}
      {ca && <ReviewField label={t("ui.connection_security.ca_certificate")} value={ca} />}
      {review.certificate_hostname && <ReviewField label={t("ui.connection_security.hostname")} value={review.certificate_hostname} />}
      {review.trust_server_certificate !== null && <ReviewField label={t("ui.connection_security.trust")} value={review.trust_server_certificate ? t("ui.common.yes") : t("ui.common.no")} />}
      {review.application_intent && <ReviewField label={t("ui.import_panel.application_intent")} value={review.application_intent} />}
      {omittedOptions && <ReviewField label={t("ui.import_panel.options_not_imported")} value={omittedOptions} />}
    </dl>
    {ca && review.ca_extends_default_roots && <p>{t("ui.connection_security.ca_extends_default_roots")}</p>}
    {review.source_tls_not_imported && <p>{t("ui.connection_security.source_tls_not_imported")}</p>}
    {review.weaker_than_default && <span className="tag medium connection-review-caution">{t("ui.connection_security.weaker_than_default")}</span>}
  </div>;
}
