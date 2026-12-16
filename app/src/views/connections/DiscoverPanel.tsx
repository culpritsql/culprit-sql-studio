import { Spinner } from "../../components/ui/Spinner";
import { TestResult } from "../../components/ui/TestResult";
import "./discover-panel.css";
import { Search } from "lucide-react";
import { useEffect, useMemo, useId, useRef, useState } from "react";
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
import { t, useLanguage } from "../../lib/i18n";
import { useResource } from "../../lib/use-resource";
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

type Save = { status: "idle" | "saving" } | { status: "error"; error: ApiError };
type SaveProps = { adding: boolean; save: (rows: ImportSelection[]) => void };

/** Writes start only on a user action. A committed save updates the global list
 * even if its original panel has since closed. */
function useCandidateSave(method: "addDiscovered" | "importConnections", onDone: () => void) {
  const [state, setState] = useState<Save>({ status: "idle" });
  const owner = useRef(new LatestRequest());
  useEffect(() => () => owner.current.invalidate(), []);
  const adding = state.status === "saving";
  async function save(rows: ImportSelection[]) {
    if (adding || !rows.length) return;
    const current = owner.current.start();
    setState({ status: "saving" });
    try {
      const client = await api();
      if (!current()) return;
      const saved = await client[method](rows);
      showCommittedSave(saved, current() ? onDone : undefined);
      if (current()) setState({ status: "idle" });
    } catch (reason) {
      if (current()) setState({ status: "error", error: errorMessage(reason) });
    }
  }
  return { adding, save, error: state.status === "error" ? state.error : null, reset: () => setState({ status: "idle" }) };
}

/** The review unmounts with its preview, including its choices and alias edits. */
function useCandidateSelection<T extends Candidate>(items: T[], keyOf: (row: T) => string, initial: () => Record<string, boolean>) {
  const [picked, setPicked] = useState(initial);
  const [aliases, setAliases] = useState<Record<string, string>>({});
  const selected = items.filter((row) => picked[keyOf(row)] && canSelect(row));
  function review(row: T) {
    const key = keyOf(row);
    return {
      row, checked: Boolean(picked[key]), alias: aliases[key] ?? row.alias,
      onPick: (checked: boolean) => setPicked((before) => ({ ...before, [key]: checked })),
      onAlias: (alias: string) => setAliases((before) => ({ ...before, [key]: alias })),
    };
  }
  return { selected, review, selection: selections(selected, aliases) };
}

function PreviewNotice({ loading, error, retry }: { loading: string | null; error: ApiError | null; retry: () => void }) {
  if (loading) return <p className="discover-loading" role="status"><Spinner />{loading}</p>;
  if (!error) return null;
  return <TestResult outcome={{
    kind: "error", message: error.message, hint: error.hint,
    action: <button type="button" className="btn small" onClick={retry}>{t("ui.common.try_again")}</button>,
  }} />;
}

export function DiscoverPanel({ cloud, onDone }: { cloud: CloudKind; onDone: () => void }) {
  const copy = cloudCopy(cloud);
  const [terms, setTerms] = useState(() => remembered(TERMS_KEY[cloud]) ?? "");
  const [regions, setRegions] = useState(() => (cloud === "aws" ? (remembered(REGIONS_KEY) ?? "") : ""));
  const language = useLanguage();
  const write = useCandidateSave("addDiscovered", onDone);
  const { adding } = write;
  const [submitted, setSubmitted] = useState<{ terms: string; regions: string } | null>(() => ({ terms, regions }));
  const request = useMemo(() => submitted && { ...submitted, cloud, language }, [submitted, cloud, language]);
  const result = useResource(request, async (query, signal) => {
    const client = await api(signal);
    return query.cloud === "aws"
      ? client.discoverAws(words(query.terms), words(query.regions), signal)
      : client.discoverAzure(words(query.terms), signal);
  });

  function resetResults() {
    write.reset();
    setSubmitted(null);
  }

  function search() {
    remember(TERMS_KEY[cloud], terms);
    if (cloud === "aws") remember(REGIONS_KEY, regions);
    write.reset();
    setSubmitted({ terms, regions });
  }

  return (
    <div className="discover-panel">
      <h2 className="discover-title">
        {withElements(copy.heading, [<span key="login" className="mono">{copy.login}</span>])}
      </h2>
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
      <PreviewNotice loading={result.status === "loading" ? copy.busy : null}
        error={result.status === "error" ? result.error : write.error} retry={search} />
      {result.status === "ready" && !write.error &&
        <DiscoveryResults page={result.value} terms={terms} note={copy.note} adding={adding} save={write.save} />}
    </div>
  );
}

function DiscoveryResults({ page, terms, note, adding, save }: SaveProps & { page: DiscoveryPage; terms: string; note: string }) {
  const { selected, review, selection } = useCandidateSelection(page.items, discoveryKey, () => preselectedDiscoveries(page, terms));
  return (
  <div className="discover-list">
    {page.items.length === 0 && <div className="muted discover-empty">{page.has_more ? t("ui.discover_panel.incomplete_no_match") : t("ui.discover_panel.no_match")}</div>}
    {page.has_more && (
      <p className="discover-more muted" role="status">
        {t("ui.discover_panel.more", { count: page.items.length })}
      </p>
    )}
    {page.warnings.length > 0 && <div className="notice" role="status"><div>{page.warnings.map((warning) => <p key={warning}>{warning}</p>)}</div></div>}
    {page.items.map((d) => {
      const key = discoveryKey(d);
      const target = d.review ?? d;
      return (
        <CandidateRow key={key} {...review(d)} busy={adding}
          identity={reviewedIdentity(target, d.server, d.review?.aws_region ?? d.location)} />
      );
    })}
    {page.items.length > 0 && <>
      <p className="connection-review-policy muted">{t("ui.discover_panel.tls_policy")}</p>
      <div className="discover-actions">
        <button type="button" className="btn primary" disabled={selected.length === 0 || adding} onClick={() => save(selection)}>
          {t("ui.discover_panel.add", { count: selected.length })}
        </button>
        <span className="muted">{note}</span>
      </div>
    </>}
  </div>
  );
}

const SOURCE_LABEL: Record<ImportSource, string> = { ads: "Azure Data Studio", vscode: "VS Code", dbeaver: "DBeaver", datagrip: "DataGrip" };
const SOURCES: ImportSource[] = ["ads", "vscode", "dbeaver", "datagrip"];
/** Personal tool lists are short; past this, nothing is pre-ticked. Production connections are never pre-ticked. */
const IMPORT_PRESELECT_LIMIT = 25;

function reviewedTarget(row: Pick<ConnectionReview, "host" | "port" | "database"> & { default_port?: number }): string {
  return `${hostAndPort(row.host, row.port ?? row.default_port)}${row.database ? `/${row.database}` : ""}`;
}

function importKey(c: ImportCandidate): string {
  return c.candidate_id ?? `${c.source}/${c.engine}/${reviewedTarget(c)}/${c.user ?? ""}`;
}

/** Connections saved in Azure Data Studio, VS Code, DBeaver and DataGrip on this computer. Metadata only; never passwords. */
export function ImportPanel({ onDone }: { onDone: () => void }) {
  const language = useLanguage();
  const write = useCandidateSave("importConnections", onDone);
  const result = useResource(language, async (_, signal) => {
    const client = await api(signal);
    const items = await client.importCandidates(null);
    signal.throwIfAborted();
    const skipped = await client.importSkipped?.() ?? [];
    return { items, skipped };
  });
  return (
    <div className="discover-panel">
      <h2 className="discover-title">{t("ui.import_panel.heading")}</h2>
      <PreviewNotice loading={result.status === "loading" ? t("ui.import_panel.busy") : null}
        error={result.status === "error" ? result.error : write.error}
        retry={() => { write.reset(); result.reload(); }} />
      {result.status === "ready" && !write.error &&
        <ImportResults {...result.value} adding={write.adding} save={write.save} />}
    </div>
  );
}

function ImportResults({ items, skipped: allSkipped, adding, save }: SaveProps & { items: ImportCandidate[]; skipped: SkippedImport[] }) {
  const [source, setSource] = useState<ImportSource | null>(null);
  const { selected, review, selection } = useCandidateSelection(items, importKey, () => {
    const fresh = items.filter((c) => c.environment !== "production" && canSelect(c));
    return fresh.length <= IMPORT_PRESELECT_LIMIT ? Object.fromEntries(fresh.map((c) => [importKey(c), true])) : {};
  });
  const shown = items.filter((c) => source === null || c.source === source);
  const shownSkipped = allSkipped.filter((s) => source === null || s.source === source);
  const selectedElsewhere = source === null ? [] : selected.filter((c) => c.source !== source);
  const counts = Object.fromEntries(SOURCES.map((s) => [s, items.filter((c) => c.source === s).length]));

  const renderRow = (c: ImportCandidate) => {
    const key = importKey(c);
    return (
      <CandidateRow key={key} {...review(c)} busy={adding}
        identity={reviewedIdentity(c.review ?? c)} note={c.note && !c.saved_as ? c.note : null}
        title={t("ui.import_panel.origin", { origin: c.origin, tool: SOURCE_LABEL[c.source], file: c.file })}
      />
    );
  };

  return (
    <>
      {items.length > 0 && (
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
      {items.length === 0 && allSkipped.length === 0 && (
        <div className="notice">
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
          <div className="discover-actions">
            <button type="button" className="btn primary" disabled={selected.length === 0 || adding} onClick={() => save(selection)}>
              {t("ui.import_panel.import", { count: selected.length })}
            </button>
            <span className="muted">{t("ui.import_panel.credentials")}</span>
          </div>
        </div>
      )}
    </>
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

/**
 * Where a candidate connects. `summary` is what tells the rows apart: the server and region of a discovered database,
 * the address of an imported one, then who signs in and how. `full` adds the engine and the whole address, for the
 * tooltip; the engine's icon already shows which it is.
 */
type CandidateIdentity = { summary: string; full: string };

function reviewedIdentity(target: Pick<ConnectionReview, "engine" | "host" | "port" | "database" | "default_port" | "auth" | "user">, server?: string, location?: string): CandidateIdentity {
  const signIn = [target.user, authLabel(target.auth)];
  return {
    summary: [server ?? reviewedTarget(target), location, ...signIn].filter(Boolean).join(" · "),
    full: [server, engineLabel(target.engine), reviewedTarget(target), location, ...signIn].filter(Boolean).join(" · "),
  };
}

type CandidateRowProps = {
  row: Candidate & { review?: ConnectionReview; options_not_imported?: string[]; unnamed_options_not_imported?: number };
  alias: string;
  checked: boolean;
  busy: boolean;
  identity: CandidateIdentity;
  title?: string;
  note?: string | null;
  onPick: (checked: boolean) => void;
  onAlias: (alias: string) => void;
};

export function SkippedImportNotices({ items }: { items: SkippedImport[] }) {
  if (items.length === 0) return null;
  return (
    <div className="notice">
      <div>
        <b>{t("ui.import_panel.skipped_heading", { count: items.length })}</b>
        {items.map((item, index) => (
          <div key={`${item.source}/${item.file}/${item.alias}/${index}`} className="import-note">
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
  // Line one: pick it, what it is, what to call it, its environment. Line two, under the name: where it connects and
  // how it will be secured.
  return <div role="group" aria-labelledby={identityId} className={`candidate ${row.saved_as ? "saved" : ""}`}>
    <input type="checkbox" aria-label={t("ui.discover_panel.select_connection", { name: alias })} aria-describedby={reviewId}
      disabled={busy || !selectable} checked={Boolean(row.saved_as) || (selectable && checked)} onChange={(e) => onPick(e.target.checked)} />
    <EngineBadge engine={review?.engine ?? row.engine} environment={row.environment} />
    {row.saved_as ? <span className="alias">{row.saved_as}</span> : <input className="alias-input" aria-label={t("ui.connection_card.name")}
      disabled={busy || !selectable} value={alias} onChange={(e) => onAlias(e.target.value)} />}
    <span className="candidate-status">{!admitEngine(row.engine) ? unsupportedEngineMessage(row.engine) : row.saved_as ? t("ui.discover_panel.saved") : t("ui.common.environment", { environment: row.environment })}</span>
    <div className="candidate-meta">
      <span className="where" id={identityId} title={title ?? identity.full}>{identity.summary}</span>
      {review && reviewId && <ReviewSecurity review={review} id={reviewId} optionsNotImported={notImported} unnamedOptionsNotImported={unnamedNotImported} />}
      {unavailable && <p className="connection-review" id={reviewId}>{t("ui.discover_panel.review_unavailable")}</p>}
      {note && <div className="import-note">{note}</div>}
    </div>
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
