//! Shared identity tokenization and catalog-aware disclosure helpers across report, finding, section, and MCP projections.

use culprit_model::redact::public;
use std::collections::BTreeMap;

use culprit_core::{Finding, SnapshotDraft};
use culprit_model::{
    ActivityKey, FindingId, GenericSection, JobEntryRow, JobsSection, LocalizedText, Metric, NativeActivityIdentity,
    SectionCell, coverage::SourceOutcome, i18n::Message, identity::NativeIdentity, plan::ActivityClient,
};
use culprit_model::{
    REDACTED_PLACEHOLDER, RedactionToken, SectionBody, SectionColumn, SectionEntry, SectionHeader, SectionProvenance,
    SectionReason, SectionTable, SectionValue, SensitiveKind,
    disclosure::SqlDisclosure,
    redact::{identity_kind_for_key, shown_argument},
    redaction_token::StampLookup,
};

use crate::redaction_ingress::RedactionIngress;

/// Shows a name, and replaces a label that holds customer data: with a connection-scoped token when one was provisioned
/// or stamped, else with [`REDACTED_PLACEHOLDER`].
pub struct IdentityMasker<'a> {
    inner: IdentityMaskerInner<'a>,
}

enum IdentityMaskerInner<'a> {
    Unstamped,
    Stamps(StampLookup<'a>),
    Keyed(RedactionIngress),
}

impl IdentityMasker<'static> {
    pub fn unstamped() -> Self {
        Self::new(IdentityMaskerInner::Unstamped)
    }

    pub(crate) fn keyed(ingress: RedactionIngress) -> Self {
        Self::new(IdentityMaskerInner::Keyed(ingress))
    }
}

impl<'a> IdentityMasker<'a> {
    fn new(inner: IdentityMaskerInner<'a>) -> Self {
        Self { inner }
    }

    pub fn for_report(report: &'a culprit_core::Report) -> Self {
        Self::from_snapshot(&report.snapshot)
    }

    pub fn from_snapshot(snapshot: &'a SnapshotDraft) -> Self {
        match snapshot.redaction_stamps.as_ref() {
            Some(stamps) => Self::new(IdentityMaskerInner::Stamps(stamps.lookup())),
            None => Self::new(IdentityMaskerInner::Unstamped),
        }
    }

    pub fn is_keyed(&self) -> bool {
        matches!(self.inner, IdentityMaskerInner::Keyed(_))
    }

    pub fn stamp(&self, kind: SensitiveKind, raw: &str) -> Option<RedactionToken> {
        match &self.inner {
            IdentityMaskerInner::Keyed(ingress) => Some(ingress.stamp_kind(kind, raw)),
            IdentityMaskerInner::Stamps(..) | IdentityMaskerInner::Unstamped => None,
        }
    }

    pub fn mask(&self, kind: SensitiveKind, raw: &str) -> String {
        if raw.is_empty() || !kind.hides() {
            return culprit_model::without_secrets(raw).into_owned();
        }
        match &self.inner {
            IdentityMaskerInner::Keyed(ingress) => ingress.stamp_kind(kind, raw).as_str().to_owned(),
            IdentityMaskerInner::Stamps(lookup) => lookup.mask(kind, raw),
            IdentityMaskerInner::Unstamped => REDACTED_PLACEHOLDER.to_owned(),
        }
    }

    pub(crate) fn mask_scan_id(&self, id: &mut String) {
        if !is_timestamp_scan_id(id) {
            *id = self.mask(SensitiveKind::ScanId, id);
        }
    }

    pub fn mask_if(&self, policy: SqlDisclosure, kind: SensitiveKind, raw: &str) -> String {
        if policy.allows_original() { raw.to_owned() } else { self.mask(kind, raw) }
    }

    pub fn mask_opt(&self, policy: SqlDisclosure, kind: SensitiveKind, raw: Option<&str>) -> Option<String> {
        raw.map(|value| self.mask_if(policy, kind, value))
    }
}

impl crate::Workspace {
    /// Only admitted saved routes can select a key. Losing it invalidates identity publication.
    pub(crate) fn identity_masker_for_route(
        &self,
        route: &crate::connection::SavedRoute,
    ) -> culprit_model::Result<IdentityMasker<'static>> {
        let ingress = RedactionIngress::for_connection(&self.paths.config, self.secrets.as_ref(), &route.stored)?;
        Ok(IdentityMasker::keyed(ingress))
    }
}

/// True when `value` is a bounded ASCII signed integer, decimal, or grouped integer (such as `format::digits`).
///
/// Enforces a strict grammar: optional leading `-`, digits only (1..=39 digits, `<= 64` bytes total),
/// at most one `.` with digits on both sides, and grouping separators only between integer digits
/// (never leading, trailing, consecutive, or after `.`).
pub fn is_exact_measurement(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    let body = trimmed.strip_prefix('-').unwrap_or(trimmed);
    let mut digits = 0usize;
    let mut saw_dot = false;
    let mut prev_was_digit = false;
    for ch in body.chars() {
        if ch.is_ascii_digit() {
            digits += 1;
            if digits > culprit_model::redact::MAX_VALID_DIGITS {
                return false;
            }
            prev_was_digit = true;
        } else if ch == '.' && !saw_dot && prev_was_digit {
            saw_dot = true;
            prev_was_digit = false;
        } else if matches!(ch, ',' | '_' | ' ' | '\u{a0}' | '\u{202f}') && !saw_dot && prev_was_digit {
            prev_was_digit = false;
        } else {
            return false;
        }
    }
    digits > 0 && prev_was_digit
}

/// True when `value` is a validated ISO-8601 / RFC-3339 or SQL offset-free timestamp (`YYYY-MM-DD[T ]HH:MM:SS...`).
pub fn is_timestamp(value: &str) -> bool {
    culprit_model::redact::is_valid_timestamp(value)
}

/// Whether a scan ID is only the time of the scan, so it can be shown.
pub fn is_timestamp_scan_id(value: &str) -> bool {
    is_timestamp(value) || crate::reports::id_time(value).is_some()
}

/// A finding's ID is its check and the name of its subject, and a shared report shows both.
pub fn mask_finding_id(finding: &Finding, _: SqlDisclosure, _: &IdentityMasker<'_>) -> FindingId {
    finding.id.clone()
}

/// As [`mask_finding_id`], as text.
pub fn mask_finding_id_for_redaction(finding: &Finding, _: &IdentityMasker<'_>) -> String {
    finding.id.to_string()
}

/// As [`mask_finding_id`], for a link to a finding.
pub fn mask_finding_id_str(
    raw: &str,
    _: SqlDisclosure,
    _: &IdentityMasker<'_>,
    _: Option<&BTreeMap<String, String>>,
) -> String {
    raw.to_owned()
}

/// The finding that a published ID names. Verification can see the same ID in both scans.
pub(crate) fn unique_finding_match<'f>(
    findings: impl IntoIterator<Item = &'f Finding>,
    requested: &str,
) -> Option<(usize, &'f Finding)> {
    findings.into_iter().enumerate().find(|(_, finding)| finding.id == requested)
}

fn mask_message(message: &mut Message, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    culprit_model::redact::redact_message_with(message, &mut |arg_name, raw| {
        if let Some(kind) = identity_kind_for_key(arg_name) {
            masker.mask(kind, raw)
        } else {
            // This callback receives only free-form Text. Model validates the typed Digits, Timestamp and Number.
            shown_argument(arg_name, raw, policy.grammar()).unwrap_or_else(|| policy.opaque(raw).to_owned())
        }
    });
}

/// What a session waits for, in our words, or the engine's own name for the wait when nothing more was read.
pub(crate) fn shown_wait(
    words: &culprit_model::i18n::ReportText,
    session: Option<&culprit_protocol::Session>,
    policy: SqlDisclosure,
) -> culprit_model::i18n::ReportText {
    if session.and_then(|session| session.wait.as_deref()) == Some(words.as_str()) {
        return words.clone();
    }
    policy.report_text(words)
}

/// Immediate reports retain the recipe only in memory. Treat imported text,
/// including a string that resembles a key, as an opaque display value.
pub(crate) fn project_report_text(
    text: &culprit_model::i18n::ReportText,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> culprit_model::i18n::ReportText {
    if policy.allows_original() {
        return text.clone();
    }
    let Some(source) = text.source().filter(|message| message.is_our_sentence()) else {
        return culprit_model::i18n::ReportText::display_only(policy.opaque(text));
    };
    let mut recipe = source.clone();
    mask_message(&mut recipe, policy, masker);
    recipe.into()
}

/// Mask a [`LocalizedText`] per disclosure level: catalog-built text keeps its catalog key with arguments masked by kind;
/// uncataloged free text is the opaque cut (`"…"` when non-empty), not a value replaced inside kept structure.
pub fn mask_localized_text(text: &mut LocalizedText, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    if policy.allows_original() {
        return;
    }
    if text.source().is_some() {
        text.redact(|message| mask_message(message, policy, masker));
    } else {
        *text = LocalizedText::engine(policy.opaque(text.text()).to_owned());
    }
}

pub fn mask_section_cell(cell: &mut SectionCell, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    if policy.allows_original() {
        return;
    }
    match cell {
        SectionCell::Missing => {}
        SectionCell::Text { text } => mask_localized_text(text, policy, masker),
        SectionCell::Number { value, unit } => public((value, unit)),
        SectionCell::Counter { value: number } | SectionCell::Code { code: number } => public(number),
        SectionCell::Time { at } => public(at),
        SectionCell::LocalTime { at } => {
            if !is_timestamp(at) {
                *at = policy.opaque(at).to_owned();
            }
        }
        SectionCell::Private { identity, value } => *value = masker.mask(*identity, value),
    }
}

fn project_section_source(
    source: &mut culprit_model::SourceId,
    owner: &culprit_model::EngineId,
    masker: &IdentityMasker<'_>,
) {
    if !culprit_core::redact::public_source_name(owner, source.as_str()) {
        *source = culprit_model::SourceId::try_from(masker.mask(SensitiveKind::SourceName, source.as_str()))
            .expect("source tokens are bounded, nonempty identifiers");
    }
}

pub(super) fn project_section_header(header: &mut SectionHeader, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let SectionHeader { id, title, provenance, status, sources, observed_rows, unavailable_reasons, limitations } =
        header;
    public((id, status, observed_rows));
    let SectionProvenance { engine, scan_id, database, taken_at } = provenance;
    public((database, taken_at));
    if policy.allows_original() {
        return;
    }
    if let Some(id) = scan_id {
        masker.mask_scan_id(id);
    }
    mask_localized_text(title, policy, masker);
    for culprit_model::SectionSource { source, state } in sources {
        public(state);
        project_section_source(source, engine, masker);
    }
    for SectionReason { source, message } in unavailable_reasons {
        project_section_source(source, engine, masker);
        mask_localized_text(message, policy, masker);
    }
    for limitation in limitations {
        mask_localized_text(limitation, policy, masker);
    }
}

fn project_section_value(value: &mut SectionValue, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let SectionValue { key, label, cell } = value;
    public(key);
    mask_localized_text(label, policy, masker);
    mask_section_cell(cell, policy, masker);
}

fn project_section_entry(entry: &mut SectionEntry, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let SectionEntry { title, explanation, values, investigation, verification } = entry;
    mask_localized_text(title, policy, masker);
    mask_localized_text(explanation, policy, masker);
    for value in values {
        project_section_value(value, policy, masker);
    }
    for step in investigation {
        mask_localized_text(step, policy, masker);
    }
    for step in verification {
        mask_localized_text(step, policy, masker);
    }
}

/// Exhaustively project a [`GenericSection`] according to `policy` and `masker`.
pub fn project_generic_section(section: &mut GenericSection, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    let GenericSection { header, body } = section;
    project_section_header(header, policy, masker);
    if policy.allows_original() {
        return;
    }
    if !culprit_core::redact::public_source_name(&header.provenance.engine, &header.id) {
        header.id = masker.mask(SensitiveKind::SourceName, &header.id);
    }
    let SectionBody { summary, values, entries, tables, prose } = body;
    if let Some(summary) = summary {
        mask_localized_text(summary, policy, masker);
    }
    for value in values {
        project_section_value(value, policy, masker);
    }
    for entry in entries {
        project_section_entry(entry, policy, masker);
    }
    for SectionTable { columns, rows } in tables {
        for SectionColumn { key, label } in columns {
            public(key);
            mask_localized_text(label, policy, masker);
        }
        for row in rows {
            for cell in row.values_mut() {
                mask_section_cell(cell, policy, masker);
            }
        }
    }
    for line in prose {
        mask_localized_text(line, policy, masker);
    }
}

/// Exhaustively project a [`JobsSection<JobEntryRow>`] according to `policy` and `masker`.
pub fn project_jobs_section(
    section: &mut JobsSection<JobEntryRow>,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) {
    let JobsSection { header, rows } = section;
    project_section_header(header, policy, masker);
    if policy.allows_original() {
        return;
    }
    for JobEntryRow { source, job_id, observation_key, state, occurred_at, entry, metrics } in rows {
        public((state, occurred_at));
        project_section_source(source, &header.provenance.engine, masker);
        if let Some(id) = job_id {
            *id = masker.mask(SensitiveKind::NativeIdentity, id);
        }
        *observation_key = masker.mask(SensitiveKind::ObservationId, observation_key);
        project_section_entry(entry, policy, masker);
        for Metric { label, value, unit, text, key } in metrics {
            public((label, value, unit, key));
            if let Some(raw) = text
                && !is_exact_measurement(raw)
                && !is_timestamp(raw)
            {
                *raw = policy.opaque(raw).to_owned();
            }
        }
    }
}

pub fn mask_activity_identity(
    identity: &NativeActivityIdentity,
    id_kind: SensitiveKind,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> NativeActivityIdentity {
    if policy.allows_original() {
        return identity.clone();
    }
    NativeActivityIdentity {
        id: masker.mask(id_kind, &identity.id),
        generation: masker.mask(SensitiveKind::SessionGeneration, &identity.generation),
    }
}

pub fn mask_activity_key(key: &ActivityKey, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> ActivityKey {
    if policy.allows_original() {
        return key.clone();
    }
    ActivityKey {
        session: mask_activity_identity(&key.session, SensitiveKind::SessionId, policy, masker),
        request: key
            .request
            .as_ref()
            .map(|req| mask_activity_identity(req, SensitiveKind::NativeIdentity, policy, masker)),
        transaction: key.transaction.as_deref().map(|tx| masker.mask(SensitiveKind::NativeIdentity, tx)),
    }
}

/// The client as its engine reports it, without a password in its name. A stored record keeps the name as it was, and a
/// password is shown to nobody.
pub(crate) fn shown_client(client: Option<&ActivityClient>) -> Option<ActivityClient> {
    client.map(ActivityClient::shown)
}

pub fn mask_native_identity(
    identity: &NativeIdentity,
    kind: SensitiveKind,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> NativeIdentity {
    if policy.allows_original() {
        return identity.clone();
    }
    NativeIdentity {
        id: masker.mask(kind, &identity.id),
        qualifiers: identity
            .qualifiers
            .iter()
            .map(|(k, v)| (k.clone(), masker.mask(SensitiveKind::NativeQualifierValue, v)))
            .collect(),
    }
}

pub fn mask_source_outcome(
    outcome: &SourceOutcome,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> SourceOutcome {
    if policy.allows_original() {
        return outcome.clone();
    }
    let mut masked = outcome.clone();
    masked.reason = masked.reason.and_then(|mut text| {
        if text.source().is_some() {
            mask_localized_text(&mut text, policy, masker);
            Some(text)
        } else {
            None
        }
    });
    masked
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::i18n::{Message, MessageValue};
    use culprit_model::redact::shows_argument;

    #[test]
    fn a_shared_section_names_its_sources_and_hides_raw_text() {
        let wire: culprit_core::Report = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/report-sections/mssql-agent-and-suspect-pages.report.json"
        )))
        .unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let policy = SqlDisclosure::redacted(roster.require(&wire.snapshot.server.engine).unwrap());
        let masker = IdentityMasker::unstamped();
        let mut jobs = wire.sections.jobs().unwrap().clone();
        let registered = jobs.header.sources[0].source.clone();
        let other = culprit_model::SourceId::from_static("section-source-735");
        jobs.header.sources.push(culprit_model::SectionSource {
            source: other.clone(),
            state: Some(culprit_model::SourceState::Unavailable),
        });
        jobs.header
            .unavailable_reasons
            .push(SectionReason { source: other.clone(), message: LocalizedText::engine("private-section-error-217") });
        jobs.rows[0].source = other.clone();
        project_jobs_section(&mut jobs, policy, &masker);
        assert_eq!(jobs.header.sources[0].source, registered);
        for source in [&jobs.header.sources[1].source, &jobs.header.unavailable_reasons[0].source, &jobs.rows[0].source]
        {
            assert_eq!(source, &other);
        }
        assert!(!serde_json::to_string(&jobs).unwrap().contains("private-section-error-217"));

        let mut generic = wire.sections.generic().next().unwrap().clone();
        generic.header.id = other.as_str().to_owned();
        project_generic_section(&mut generic, policy, &masker);
        assert_eq!(generic.header.id, other.as_str());
    }

    fn redacted_pg() -> SqlDisclosure {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        SqlDisclosure::redacted(engine)
    }

    #[test]
    fn report_projection_rerenders_valid_recipes_and_withholds_imported_or_malformed_text() {
        use culprit_model::i18n::ReportText;

        let policy = redacted_pg();
        let masker = IdentityMasker::unstamped();
        let secret = "PRIVATE-NATIVE-DESCRIPTION-307";
        let count = "9007199254740993";
        let source = culprit_model::message!(
            "view.incident_history.revision",
            condition = MessageValue::private_engine_text(secret),
            revision = MessageValue::Digits(count.into())
        );
        let report = ReportText::from(source);
        let shown = project_report_text(&report, policy, &masker);
        assert!(report.contains(secret));
        assert!(!shown.contains(secret));
        assert!(shown.contains(count));
        assert!(shown.source().unwrap().matches_rendering(&shown));

        let malformed = culprit_model::message!(
            "view.incident_history.revision",
            condition = secret,
            revision = MessageValue::Digits(secret.into())
        );
        for text in [ReportText::display_only(report.as_str()), malformed.into()] {
            let opaque = project_report_text(&text, policy, &masker);
            assert_eq!(opaque.as_str(), "…");
            assert!(opaque.source().is_none());
        }
    }

    #[test]
    fn a_shared_text_shows_a_session_or_a_node_however_its_number_is_written() {
        use culprit_model::message;

        let id = "731204";
        let digits = || MessageValue::Digits(id.into());
        let policy = redacted_pg();
        for message in [
            message!("view.task_space.entry.title", session = digits(), request = digits(), task = digits()),
            message!(
                "check.memory_queue.recorded.identity.value",
                session = digits(),
                session_generation = digits(),
                request = digits(),
                request_generation = digits()
            ),
            message!("provider.postgres.session.own", pid = digits()),
            message!("incident.pg_cleanup.data", owner = digits(), xid = digits()),
            message!(
                "model.workload.source.ysql",
                scope = MessageValue::keyword("node"),
                node = digits(),
                limited = MessageValue::keyword("yes"),
                role = digits()
            ),
        ] {
            let original = culprit_model::i18n::ReportText::from(message);
            assert!(original.contains(id));
            let public = project_report_text(&original, policy, &IdentityMasker::unstamped());
            assert_eq!(public, original);
            assert_eq!(public.source(), original.source());
        }
    }

    #[test]
    fn a_shared_section_keeps_a_cell_by_its_type_whatever_its_key_says() {
        use culprit_model::{Counter, Unit, UtcInstant, message};
        let name = "731204";
        let policy = redacted_pg();
        let kept = [
            SectionCell::Missing,
            SectionCell::Text {
                text: message!("view.tuning.summary.rows", count = MessageValue::Digits("42".into())).into(),
            },
            SectionCell::Number { value: 0.5, unit: Unit::Ratio },
            SectionCell::Counter { value: Counter::new(u64::MAX) },
            SectionCell::Code { code: Counter::new(824) },
            SectionCell::Time { at: UtcInstant::parse("2026-10-11T12:00:00Z").unwrap() },
            SectionCell::LocalTime { at: "2026-10-11T12:00:00.123".into() },
        ];
        let named = SectionCell::Private { identity: SensitiveKind::SessionId, value: name.into() };
        let cell = |value: &str| SectionCell::Private { identity: SensitiveKind::PartitionId, value: value.into() };
        let withheld = SectionCell::Text { text: LocalizedText::engine("…") };
        let cases = kept.into_iter().map(|cell| (cell.clone(), cell)).chain([
            (named.clone(), named),
            // A partition is named after the values in it.
            (cell("customer-804512"), cell(REDACTED_PLACEHOLDER)),
            // A number or a time in untyped text says nothing about what it is.
            (SectionCell::Text { text: LocalizedText::engine(name) }, withheld.clone()),
            (SectionCell::Text { text: LocalizedText::engine("2026-10-11T12:00:00Z") }, withheld),
            (SectionCell::LocalTime { at: name.into() }, SectionCell::LocalTime { at: "…".into() }),
        ]);
        for (cell, shared) in cases {
            for key in ["session_id", "rows"] {
                let mut value =
                    SectionValue { key: key.into(), label: LocalizedText::engine("…"), cell: cell.clone() };
                project_section_value(&mut value, policy, &IdentityMasker::unstamped());
                assert_eq!(value.cell, shared, "{key}");
            }
        }
    }

    #[test]
    fn a_shared_text_hides_an_argument_whose_role_is_unknown() {
        use culprit_model::i18n::ReportText;

        let source = ReportText::from(culprit_model::message!(
            "view.metadata_queue.mechanism",
            gate = "91721",
            mode = "805877",
            resource = culprit_model::message!(
                "view.metadata_queue.resource.native_relation",
                database = "60587",
                relation = "78616"
            ),
            holders = 2
        ));
        let share = |text: &ReportText| project_report_text(text, redacted_pg(), &IdentityMasker::unstamped());
        // A session, the mode of a lock and the object that it is on are names.
        assert_eq!(share(&source), source.as_str());

        let source = ReportText::from(culprit_model::message!(
            "core.plan_compare.parallelism.blocked",
            plan = "orders.sqlplan",
            reason = "customer 805877"
        ));
        let public = share(&source);
        assert!(source.contains("805877"));
        assert!(!public.contains("805877") && public.contains("orders.sqlplan"), "{public}");
        assert!(public.source().unwrap().matches_rendering(&public));
    }

    #[test]
    fn mask_message_rejects_unregistered_keys_arbitrary_separators_and_invalid_digits_or_dates() {
        let policy = redacted_pg();
        let masker = IdentityMasker::unstamped();

        // 1. Unregistered catalog key must never render verbatim.
        let mut unregistered = LocalizedText::new(Message::catalog("SELECT 'secret-catalog-key'", &[]));
        mask_localized_text(&mut unregistered, policy, &masker);
        assert!(
            !unregistered.text().contains("secret-catalog-key"),
            "unregistered catalog key leaked: {}",
            unregistered.text()
        );
        assert_eq!(unregistered.text(), REDACTED_PLACEHOLDER);

        // 2. Arbitrary Sequence separator must never survive redaction.
        let mut bad_sep = LocalizedText::new(Message::sequence(
            vec![
                culprit_model::message!("view.tuning.forced.title"),
                culprit_model::message!("view.tuning.hint.title"),
            ],
            " SECRET_SEPARATOR_CANARY ",
        ));
        mask_localized_text(&mut bad_sep, policy, &masker);
        assert!(!bad_sep.text().contains("SECRET_SEPARATOR_CANARY"), "arbitrary separator leaked: {}", bad_sep.text());

        // 3. Invalid Digits argument must never pass arbitrary text through.
        let mut bad_digits = LocalizedText::new(culprit_model::message!(
            "view.tuning.summary.rows",
            count = MessageValue::Digits("SELECT 'secret-digits-canary'".into())
        ));
        mask_localized_text(&mut bad_digits, policy, &masker);
        assert!(
            !bad_digits.text().contains("secret-digits-canary"),
            "invalid Digits argument leaked: {}",
            bad_digits.text()
        );

        // 4. Invalid DateSpan bounds must never pass arbitrary text through.
        let mut bad_dates = LocalizedText::new(culprit_model::message!(
            "model.scans.over_when",
            span = culprit_model::message!("model.span.hours", n = 24.0, count = MessageValue::Count(24.0)),
            when =
                MessageValue::DateSpan { from: "secret-date-from-canary".into(), to: "secret-date-to-canary".into() }
        ));
        mask_localized_text(&mut bad_dates, policy, &masker);
        assert!(!bad_dates.text().contains("secret-date-from-canary"), "invalid DateSpan leaked: {}", bad_dates.text());
        assert!(!bad_dates.text().contains("secret-date-to-canary"), "invalid DateSpan leaked: {}", bad_dates.text());

        // Positive controls: registered key, allow-listed separator, valid digits, and valid RFC-3339 date span stay.
        let mut good = LocalizedText::new(Message::sequence(
            vec![
                culprit_model::message!("view.tuning.summary.rows", count = MessageValue::Digits("42".into())),
                culprit_model::message!(
                    "model.scans.over_when",
                    span = culprit_model::message!("model.span.hours", n = 24.0, count = MessageValue::Count(24.0)),
                    when = MessageValue::DateSpan {
                        from: "2026-10-01T00:00:00Z".into(),
                        to: "2026-10-02T00:00:00Z".into(),
                    }
                ),
            ],
            " · ",
        ));
        let original = good.text().to_owned();
        mask_localized_text(&mut good, policy, &masker);
        assert_eq!(good.text(), original);
    }

    #[test]
    fn finding_projection_and_message_masking_preserve_select_branches_and_closed_codes() {
        let policy = redacted_pg();
        let masker = IdentityMasker::unstamped();

        // 1. Historical failing_query recorded message must keep past tense ("failed") and "every", while masking engine error.
        let report_fixture: culprit_core::Report = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/mysql-demo.report.json"
        )))
        .unwrap();
        let mut snapshot = report_fixture.snapshot;
        snapshot.taken_at = "2026-10-20T12:00:00Z".into();
        let workload = snapshot.workload.as_mut().unwrap();
        workload.window_start = Some("2026-10-01T00:00:00Z".into());
        workload.window_end = Some("2026-10-20T12:00:00Z".into());
        workload.window_hours = Some(19.5 * 24.0);
        workload.queries.truncate(1);
        let q = &mut workload.queries[0];
        q.executions = 500.0;
        q.first_seen = Some("2026-10-01T00:00:00Z".into());
        q.last_seen = Some("2026-10-02T00:00:00Z".into());
        let costs = q.costs.get_or_insert_default();
        costs.failed = Some(500.0);
        costs.aborted = None;
        costs.top_error = Some("DETAIL: Key (email)=(alice@secret.invalid) already exists".into());
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
        let mysql_policy = SqlDisclosure::redacted(owner);
        let report = culprit_core::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        let failing =
            report.findings.iter().find(|f| f.check == "failing-query").expect("historical failing-query finding");
        assert!(failing.title.contains("failed"), "fixture must produce past-tense title: {}", failing.title);
        let admitted = crate::resolve_report(&report, &roster).unwrap();
        let failing = crate::presentation::findings::shown(&admitted, failing, mysql_policy, &masker).unwrap();
        assert!(!failing.title.contains("alice@secret.invalid"), "leaked error: {}", failing.title);
        assert!(
            failing.title.contains("failed"),
            "redacted historical failing-query title lost past-tense select branch: {}",
            failing.title
        );

        // 2. Documented MSSQL Query Store failure code NO_INDEX must survive redaction in tuning messages,
        //    while arbitrary engine error text is withheld.
        let known_val = culprit_mssql::workload_advice::FailureReason::classify("NO_INDEX").to_message_value();
        let mut forced_known = LocalizedText::new(culprit_model::message!(
            "check.tuning_advice.forcing_fails.title",
            statement = "SELECT * FROM orders",
            n = 5,
            count = MessageValue::Count(5.0),
            reason = known_val
        ));
        mask_localized_text(&mut forced_known, policy, &masker);
        assert!(
            forced_known.text().contains("NO_INDEX"),
            "documented NO_INDEX code was erased on redaction: {}",
            forced_known.text()
        );
        let unknown_val =
            culprit_mssql::workload_advice::FailureReason::classify("secret driver error for alice@corp.invalid")
                .to_message_value();
        let mut forced_unknown = LocalizedText::new(culprit_model::message!(
            "check.tuning_advice.forcing_fails.title",
            statement = "SELECT * FROM orders",
            n = 5,
            count = MessageValue::Count(5.0),
            reason = unknown_val
        ));
        mask_localized_text(&mut forced_unknown, policy, &masker);
        assert!(!forced_unknown.text().contains("alice@corp.invalid"));
        assert!(forced_unknown.text().contains(REDACTED_PLACEHOLDER));
    }

    #[test]
    fn mask_message_shows_only_the_arguments_that_name_something() {
        use std::collections::BTreeMap;
        const CANARY: &str = "CANARY_MASK_MSG_ARG_9876543";
        let policy = redacted_pg();
        let ingress = RedactionIngress::from_test_secret(&culprit_model::Secret::from("51".repeat(32))).unwrap();
        let masker = IdentityMasker::keyed(ingress);
        let english = culprit_model::i18n::english();

        for key in english.keys() {
            let template = english.message(key).expect("english key has template");
            let arg_kinds = culprit_model::i18n::argument_kinds(template).expect("english template parses");
            // PostgreSQL keeps no declared parameters.
            let declared = ["declaration", "declarations", "parameters"];
            let shows_argument = |role: &str| !declared.contains(&role) && shows_argument(role);
            // Some of these roles hold SQL, of which only a statement can be read.
            let argument = |role: &str| if shows_argument(role) { "SELECT * FROM shop_archive" } else { CANARY };
            let arguments: BTreeMap<String, MessageValue> =
                arg_kinds.keys().map(|role| (role.clone(), MessageValue::Text(argument(role).into()))).collect();
            let named = arg_kinds.keys().any(|role| shows_argument(role));
            let mut text = LocalizedText::new(Message::Catalog { key: key.to_owned(), arguments });
            mask_localized_text(&mut text, policy, &masker);
            let wire = serde_json::to_string(&text).unwrap();
            assert!(!wire.contains(CANARY), "mask_localized_text leaked canary in wire for {key}: {wire}");
            assert_eq!(wire.contains("shop_archive"), named, "mask_localized_text hid a name in {key}: {wire}");
            assert!(
                !text.text().contains(CANARY),
                "mask_localized_text leaked canary in text for {key}: {}",
                text.text()
            );
        }

        // Exact measurements and timestamps enforce tight digit bounds, strict separator grammar, and calendar/clock validation.
        for valid in ["0", "-42", "1,234,567", "1,234.56", "1_000_000", "1\u{a0}000\u{202f}000.25"] {
            assert!(is_exact_measurement(valid), "valid measurement `{valid}` rejected");
        }
        assert!(is_exact_measurement(&"9".repeat(39)));
        assert!(!is_exact_measurement(&"9".repeat(40)));
        for invalid in ["1.", "-1.", ".5", "-.5", "1,,2", "1,", ",1", "1.2,3", "1._2", "1.2_", "1,_ \u{a0}\u{202f},_"] {
            assert!(!is_exact_measurement(invalid), "malformed measurement `{invalid}` was accepted");
        }
        assert!(!is_exact_measurement(&format!("1{}", ",".repeat(50))));
        assert!(is_timestamp("2026-02-28T23:59:59.123456789Z"));
        assert!(!is_timestamp("9999-99-99T99:99:99Z"));
        assert!(!is_timestamp("2026-01-01T00:00:00.1234567891Z"));
        assert!(is_timestamp_scan_id("20261011T120001.123456789Z"));
        assert!(!is_timestamp_scan_id("99999999T999999Z"));
        assert!(!is_timestamp_scan_id("20260229T120001Z"));
        assert!(!is_timestamp_scan_id("20261011T120001.1234567890Z"));

        // Depth 1, 2, 3 nested Text leaves and raw forms are withheld through mask_localized_text.
        let (sample_key, sample_arg) = english
            .keys()
            .find_map(|key| {
                let template = english.message(key)?;
                let arg_kinds = culprit_model::i18n::argument_kinds(template).ok()?;
                let arg = arg_kinds.keys().find(|arg| {
                    let probe = Message::Catalog {
                        key: key.to_owned(),
                        arguments: BTreeMap::from([(arg.to_string(), MessageValue::Text(CANARY.to_owned()))]),
                    };
                    probe.render().contains(CANARY)
                })?;
                Some((key.to_owned(), arg.clone()))
            })
            .expect("catalog has at least one key that renders a text argument");
        let depth_3 = Message::Catalog {
            key: sample_key.clone(),
            arguments: BTreeMap::from([(
                sample_arg.clone(),
                MessageValue::Message(Box::new(Message::Sequence {
                    messages: vec![Message::Text { text: CANARY.to_owned() }],
                    separator: ", ".to_owned(),
                })),
            )]),
        };
        assert!(
            depth_3.render().contains(CANARY),
            "depth-3 sample key `{sample_key}` arg `{sample_arg}` must interpolate into render() before masking"
        );
        let depth_values = [
            (1, MessageValue::Message(Box::new(Message::Text { text: CANARY.to_owned() }))),
            (
                2,
                MessageValue::Message(Box::new(Message::Sequence {
                    messages: vec![Message::Text { text: CANARY.to_owned() }],
                    separator: " ".to_owned(),
                })),
            ),
            (3, MessageValue::Message(Box::new(depth_3))),
        ];
        for key in english.keys() {
            let template = english.message(key).expect("english key has template");
            let arg_kinds = culprit_model::i18n::argument_kinds(template).expect("english template parses");
            for (depth, val) in &depth_values {
                let mut arguments: BTreeMap<String, MessageValue> =
                    arg_kinds.keys().map(|name| (name.clone(), val.clone())).collect();
                arguments.insert("extra_undeclared".to_owned(), val.clone());
                let mut text = LocalizedText::new(Message::Catalog { key: key.to_owned(), arguments });
                mask_localized_text(&mut text, policy, &masker);
                let wire = serde_json::to_string(&text).unwrap();
                assert!(!wire.contains(CANARY), "mask_localized_text leaked depth-{depth} in wire for {key}: {wire}");
                assert!(
                    !text.text().contains(CANARY),
                    "mask_localized_text leaked depth-{depth} in text for {key}: {}",
                    text.text()
                );
            }
        }
        for mut raw in [
            LocalizedText::new(Message::Text { text: CANARY.to_owned() }),
            LocalizedText::new(Message::Sequence {
                messages: vec![Message::Text { text: CANARY.to_owned() }],
                separator: " ".to_owned(),
            }),
            LocalizedText::engine(CANARY),
        ] {
            mask_localized_text(&mut raw, policy, &masker);
            assert!(!raw.text().contains(CANARY));
            assert!(!serde_json::to_string(&raw).unwrap().contains(CANARY));
        }
    }
}
