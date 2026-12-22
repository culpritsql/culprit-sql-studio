//! Shared identity tokenization and catalog-aware disclosure helpers across report, finding, section, and MCP projections.

use culprit_model::redact::public;
use std::collections::{BTreeMap, BTreeSet};

use culprit_core::{Finding, SnapshotDraft};
use culprit_model::{
    ActivityKey, FindingId, GenericSection, JobEntryRow, JobsSection, LocalizedText, Metric, NativeActivityIdentity,
    SectionCell, coverage::SourceOutcome, finding::SubjectKind, i18n::Message, identity::NativeIdentity,
};
use culprit_model::{
    REDACTED_PLACEHOLDER, RedactionToken, SectionBody, SectionColumn, SectionEntry, SectionHeader, SectionProvenance,
    SectionReason, SectionTable, SectionValue, SensitiveKind, disclosure::SqlDisclosure, redact::identity_kind_for_key,
    redaction_token::StampLookup,
};

use crate::redaction_ingress::RedactionIngress;

/// Resolves raw identities to connection-scoped redaction tokens (when provisioned), pre-stamped tokens,
/// or [`REDACTED_PLACEHOLDER`] when unstamped.
pub struct IdentityMasker<'a> {
    inner: IdentityMaskerInner<'a>,
    finding_aliases: BTreeMap<String, String>,
}

enum IdentityMaskerInner<'a> {
    Unstamped,
    /// The saved stamps, and the name of the scanned database.
    Stamps(StampLookup<'a>, &'a str),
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
        Self { inner, finding_aliases: BTreeMap::new() }
    }

    pub fn for_report(report: &'a culprit_core::Report) -> Self {
        let mut masker = Self::from_snapshot(&report.snapshot).with_findings(&report.findings);
        // Untrusted originals, including placeholder lookalikes, have already been reserved.
        // On replay restore only the precise aliases the previous projection actually issued.
        if let Some(stamps) = &report.snapshot.redaction_stamps {
            for finding in &report.findings {
                if stamps.issued_alias(&finding.id)
                    && let Some((check, _)) = finding_mask_input(finding)
                    && finding.id.split_once(':').is_some_and(|(prefix, _)| prefix == check)
                {
                    let id = finding.id.to_string();
                    masker.finding_aliases.insert(id.clone(), id);
                }
            }
        }
        masker
    }

    /// Without a key, distinct subjects of a check can share a placeholder. Assign public
    /// ordinals in report order, before filtering or pagination. No label bytes enter the ordinal.
    pub fn with_findings<'f>(mut self, findings: impl IntoIterator<Item = &'f Finding>) -> Self {
        if self.is_keyed() {
            return self;
        }
        self.finding_aliases.clear();
        let mut groups = BTreeMap::<String, Vec<&str>>::new();
        let mut original_ids = BTreeSet::new();
        let mut reserved = BTreeSet::new();
        for finding in findings {
            if !original_ids.insert(finding.id.as_str()) {
                continue;
            }
            let projected = mask_finding_id_for_redaction(finding, &self);
            reserved.insert(projected.clone());
            if finding_mask_input(finding).is_some() {
                groups.entry(projected).or_default().push(finding.id.as_str());
            }
        }
        for (placeholder, originals) in groups {
            // Never make a real subject a valid selector for a redacted identity.
            if originals.len() == 1 && !original_ids.contains(placeholder.as_str()) {
                continue;
            }
            let mut ordinal = 0;
            for original in originals {
                loop {
                    ordinal += 1;
                    let public = format!("{placeholder}-{ordinal}");
                    if !original_ids.contains(public.as_str()) && reserved.insert(public.clone()) {
                        self.finding_aliases.insert(original.to_owned(), public);
                        break;
                    }
                }
            }
        }
        self
    }

    pub fn from_snapshot(snapshot: &'a SnapshotDraft) -> Self {
        match snapshot.redaction_stamps.as_ref() {
            Some(stamps) => Self::new(IdentityMaskerInner::Stamps(stamps.lookup(), &snapshot.server.database)),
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
        if raw.is_empty() {
            return String::new();
        }
        match &self.inner {
            IdentityMaskerInner::Keyed(ingress) => ingress.stamp_kind(kind, raw).as_str().to_owned(),
            IdentityMaskerInner::Stamps(lookup, _) => lookup.mask(kind, raw),
            IdentityMaskerInner::Unstamped => REDACTED_PLACEHOLDER.to_owned(),
        }
    }

    pub(crate) fn mask_file_reference(&self, file: &mut culprit_model::resources::FileReference) {
        let selected = match &self.inner {
            IdentityMaskerInner::Stamps(_, database) => Some(*database),
            IdentityMaskerInner::Keyed(_) | IdentityMaskerInner::Unstamped => None,
        };
        file.redact_labels(selected, |kind, raw| self.mask(kind, raw));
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

/// True when `scan_id` is strictly a validated product timestamp-shaped scan ID (`YYYYMMDDTHHMMSS[.f{1..=9}][Z]` or RFC-3339).
pub fn is_timestamp_scan_id(value: &str) -> bool {
    if is_timestamp(value) {
        return true;
    }
    let bytes = value.as_bytes();
    if bytes.len() < 15 || bytes[8] != b'T' {
        return false;
    }
    let parse = |slice: &[u8]| -> Option<u16> {
        let mut out = 0u16;
        for &b in slice {
            if !b.is_ascii_digit() {
                return None;
            }
            out = out.checked_mul(10)?.checked_add(u16::from(b - b'0'))?;
        }
        Some(out)
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse(&bytes[0..4]),
        parse(&bytes[4..6]),
        parse(&bytes[6..8]),
        parse(&bytes[9..11]),
        parse(&bytes[11..13]),
        parse(&bytes[13..15]),
    ) else {
        return false;
    };
    if !culprit_model::redact::is_valid_calendar_clock(year, month, day, hour, minute, second) {
        return false;
    }
    let mut rest = &bytes[15..];
    if let Some(after_dot) = rest.strip_prefix(b".") {
        let frac = after_dot.iter().take_while(|b| b.is_ascii_digit()).count();
        if !(1..=9).contains(&frac) {
            return false;
        }
        rest = &after_dot[frac..];
    }
    rest.is_empty() || rest == b"Z"
}

/// Whether `finding.id` (`<check>:<subject_key>`) embeds a database, table, index, file, or holder identity.
///
/// Decided strictly from the typed [`SubjectKind`]; never from string heuristics.
pub fn finding_id_embeds_identity(finding: &Finding) -> bool {
    match finding.subject.kind {
        SubjectKind::Query | SubjectKind::Setting => false,
        SubjectKind::Table | SubjectKind::Index | SubjectKind::Database => true,
    }
}

/// Fallback classifier when only an untyped finding-ID string is available without a [`Finding`].
///
/// Always fails closed (`true`) so unknown or unparseable IDs are treated as carrying identity.
pub fn finding_id_str_embeds_identity(_id: &str) -> bool {
    true
}

/// Mask an identity-bearing [`FindingId`] under `!policy.allows_original()`, keeping identity-free IDs unchanged.
pub fn mask_finding_id(finding: &Finding, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> FindingId {
    if policy.allows_original() {
        return finding.id.clone();
    }
    let public = mask_finding_id_for_redaction(finding, masker);
    FindingId::parse(&public).unwrap_or_else(|_| FindingId::from_static("finding:[redacted]"))
}

/// The prefix is public only when it names a registered check. Typed query and
/// setting subjects may also use their plug-in's own check ID. An unrecognized
/// identity-bearing ID is private in its entirety, including the prefix.
pub(crate) fn finding_mask_input(finding: &Finding) -> Option<(&str, &str)> {
    let raw = finding.id.as_str();
    if let Some((check, subject)) = raw.split_once(':') {
        let registered = culprit_core::analysis::is_builtin_check_id(check);
        if !finding_id_embeds_identity(finding) && (registered || finding.check == check) {
            return None;
        }
        if registered {
            return Some((check, subject));
        }
    }
    Some(("finding", raw))
}

/// Mask the typed subject using the published identifier for this report.
pub fn mask_finding_id_for_redaction(finding: &Finding, masker: &IdentityMasker<'_>) -> String {
    let Some((check, private)) = finding_mask_input(finding) else {
        return finding.id.as_str().to_owned();
    };
    if let Some(alias) = masker.finding_aliases.get(finding.id.as_str()) {
        return alias.clone();
    }
    let token = masker.mask(SensitiveKind::NativeIdentity, private);
    format!("{check}:{token}")
}

/// Mask a finding ID string using an optional precomputed map from original finding IDs to projected IDs.
pub fn mask_finding_id_str(
    raw: &str,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
    known: Option<&BTreeMap<String, String>>,
) -> String {
    if policy.allows_original() {
        return raw.to_owned();
    }
    if let Some(mapped) = known.and_then(|map| map.get(raw)) {
        return mapped.clone();
    }
    if !finding_id_str_embeds_identity(raw) {
        return raw.to_owned();
    }
    match raw.split_once(':') {
        Some((check, suffix)) if culprit_core::analysis::is_builtin_check_id(check) => {
            let token = masker.mask(SensitiveKind::NativeIdentity, suffix);
            format!("{check}:{token}")
        }
        _ => REDACTED_PLACEHOLDER.to_owned(),
    }
}

/// Resolve either a raw finding ID (when `allows_original`), the id publication actually prints, or a
/// workspace-keyed token. Under `!allows_original`, a raw identity-bearing ID is refused.
pub fn matches_finding_id(
    finding: &Finding,
    requested: &str,
    allows_original: bool,
    masker: &IdentityMasker<'_>,
) -> bool {
    if allows_original && finding.id == requested {
        return true;
    }
    let Some((check, private)) = finding_mask_input(finding) else {
        return finding.id == requested;
    };
    let Some((candidate, supplied)) = requested.split_once(':') else {
        return false;
    };
    if check != candidate {
        return false;
    }
    if let Some(expected) = masker.stamp(SensitiveKind::NativeIdentity, private) {
        return RedactionToken::parse(supplied).is_ok_and(|value| expected.ct_eq(&value));
    }
    if finding.id == requested {
        return false;
    }
    let public = mask_finding_id_for_redaction(finding, masker);
    let Some((_, suffix)) = public.split_once(':') else { return false };
    match RedactionToken::parse(suffix) {
        Ok(expected) => RedactionToken::parse(supplied).is_ok_and(|value| expected.ct_eq(&value)),
        Err(_) => supplied == suffix,
    }
}

/// A match is useful only when it names one original. Verification can see the same ID in
/// both scans, but a placeholder shared by distinct originals must never select the first.
pub(crate) fn unique_finding_match<'f>(
    findings: impl IntoIterator<Item = &'f Finding>,
    requested: &str,
    allows_original: bool,
    masker: &IdentityMasker<'_>,
) -> Option<(usize, &'f Finding)> {
    unique_scoped_finding_match(findings.into_iter().map(|finding| (finding, masker)), requested, allows_original)
}

/// Each finding must be resolved using the aliases of the scan that produced it.
pub(crate) fn unique_scoped_finding_match<'f, 'm, 's: 'm>(
    findings: impl IntoIterator<Item = (&'f Finding, &'m IdentityMasker<'s>)>,
    requested: &str,
    allows_original: bool,
) -> Option<(usize, &'f Finding)> {
    let mut matching = findings
        .into_iter()
        .enumerate()
        .filter(|(_, (finding, masker))| matches_finding_id(finding, requested, allows_original, masker))
        .map(|(index, (finding, _))| (index, finding));
    let selected = matching.next()?;
    matching.all(|(_, other)| other.id == selected.1.id).then_some(selected)
}

fn mask_message(message: &mut Message, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    culprit_model::redact::redact_message_with(message, &mut |arg_name, raw| {
        if let Some(kind) = identity_kind_for_key(arg_name) {
            masker.mask(kind, raw)
        } else {
            // This callback receives only free-form Text. Typed Digits, Timestamp and Number
            // values are validated by Model. A numeric session ID is still an identity.
            policy.opaque(raw).to_owned()
        }
    });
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
    let Some(source) = text.source().filter(|message| message.is_catalog_message()) else {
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
        *text = LocalizedText::raw(policy.opaque(text.text()).to_owned());
    }
}

pub fn mask_section_cell(key: &str, cell: &mut SectionCell, policy: SqlDisclosure, masker: &IdentityMasker<'_>) {
    if policy.allows_original() {
        return;
    }
    let identity = identity_kind_for_key(key);
    match cell {
        SectionCell::Number { value, unit } => {
            public(unit);
            if identity.is_some() {
                *value = None;
            }
        }
        SectionCell::Text { text } => {
            if let Some(kind) = identity {
                *text = LocalizedText::raw(masker.mask(kind, text.text()));
            } else if text.source().is_some() {
                mask_localized_text(text, policy, masker);
            } else if !is_exact_measurement(text.text()) && !is_timestamp(text.text()) {
                *text = LocalizedText::raw(policy.opaque(text.text()).to_owned());
            }
        }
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
    public(taken_at);
    *database = None;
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
    mask_localized_text(label, policy, masker);
    mask_section_cell(key, cell, policy, masker);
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
            for (col_key, cell) in row.iter_mut() {
                mask_section_cell(col_key, cell, policy, masker);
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
            public((value, unit, key));
            *label = policy.opaque(label).to_owned();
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
    use culprit_model::{FindingId, LocalizedText, finding::SubjectKind};

    use super::*;
    use culprit_model::i18n::{Message, MessageValue};

    #[test]
    fn only_registered_sources_survive_in_section_headers_reasons_and_rows() {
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
        let private = culprit_model::SourceId::from_static("section-source-private-735");
        jobs.header.sources.push(culprit_model::SectionSource {
            source: private.clone(),
            state: Some(culprit_model::SourceState::Unavailable),
        });
        jobs.header
            .unavailable_reasons
            .push(SectionReason { source: private.clone(), message: LocalizedText::raw("private-section-error-217") });
        jobs.rows[0].source = private.clone();
        project_jobs_section(&mut jobs, policy, &masker);
        assert_eq!(jobs.header.sources[0].source, registered);
        assert_eq!(jobs.header.sources[1].source, jobs.rows[0].source);
        assert_eq!(jobs.header.unavailable_reasons[0].source, jobs.rows[0].source);
        assert_eq!(jobs.rows[0].source.as_str(), REDACTED_PLACEHOLDER);
        let wire_text = serde_json::to_string(&jobs).unwrap();
        assert!(!wire_text.contains(private.as_str()));
        assert!(!wire_text.contains("private-section-error-217"));

        let mut generic = wire.sections.generic().next().unwrap().clone();
        generic.header.id = private.as_str().to_owned();
        project_generic_section(&mut generic, policy, &masker);
        assert_eq!(generic.header.id, REDACTED_PLACEHOLDER);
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
    fn activity_and_login_identities_use_the_same_domains_as_their_structured_fields() {
        use culprit_model::message;

        for (role, domain) in [
            ("pid", SensitiveKind::SessionId),
            ("session_generation", SensitiveKind::SessionGeneration),
            ("request_generation", SensitiveKind::SessionGeneration),
            ("request", SensitiveKind::NativeIdentity),
            ("task", SensitiveKind::NativeIdentity),
            ("xid", SensitiveKind::NativeIdentity),
            ("role", SensitiveKind::LoginName),
        ] {
            assert_eq!(identity_kind_for_key(role), Some(domain));
        }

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
            assert!(message.matches_rendering(&message.render()));
            assert!(message.render().contains(id));
            let original = culprit_model::i18n::ReportText::from(message);
            let public = project_report_text(&original, policy, &IdentityMasker::unstamped());
            let recipe = public.source().unwrap();
            assert!(recipe.matches_rendering(&public));
            assert!(!serde_json::to_string(recipe).unwrap().contains(id));
            assert!(original.contains(id));
        }
    }

    #[test]
    fn identity_columns_cannot_publish_typed_numbers_or_localized_measurements() {
        let session = "731204";
        let masker = IdentityMasker::unstamped();
        let policy = redacted_pg();
        for cell in [
            SectionCell::Number { value: Some(731204.0), unit: culprit_model::Unit::Count },
            SectionCell::Text {
                text: culprit_model::message!("view.tuning.summary.rows", count = MessageValue::Digits(session.into()))
                    .into(),
            },
            SectionCell::Text { text: LocalizedText::raw(session) },
        ] {
            let mut hidden = cell.clone();
            mask_section_cell("session_id", &mut hidden, policy, &masker);
            assert!(!serde_json::to_string(&hidden).unwrap().contains(session));
            let mut measured = cell.clone();
            mask_section_cell("rows", &mut measured, policy, &masker);
            assert_eq!(measured, cell);
        }
    }

    #[test]
    fn numeric_node_names_keep_their_scoped_token_but_measurements_cannot_impersonate_nodes() {
        let ingress = RedactionIngress::from_test_secret(&culprit_model::Secret::from("51".repeat(32))).unwrap();
        let masker = IdentityMasker::keyed(ingress);
        let policy = redacted_pg();
        let node = "731204";
        let mut named = culprit_model::message!("incident.native.tserver.limit", node = node);
        let mut measurement =
            culprit_model::message!("incident.native.tserver.limit", node = MessageValue::Digits(node.into()));
        mask_message(&mut named, policy, &masker);
        mask_message(&mut measurement, policy, &masker);
        assert_eq!(
            named.render(),
            culprit_model::t!("incident.native.tserver.limit", node = masker.mask(SensitiveKind::Node, node))
        );
        assert_eq!(
            measurement.render(),
            culprit_model::t!("incident.native.tserver.limit", node = REDACTED_PLACEHOLDER)
        );
        assert!(!serde_json::to_string(&measurement).unwrap().contains(node));
    }

    #[test]
    fn catalog_prose_keeps_typed_counts_but_never_treats_digit_shaped_text_as_a_measurement() {
        use culprit_model::i18n::ReportText;

        let ingress = RedactionIngress::from_test_secret(&culprit_model::Secret::from("51".repeat(32))).unwrap();
        let masker = IdentityMasker::keyed(ingress);
        let policy = redacted_pg();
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
        let public = project_report_text(&source, policy, &masker);
        let object = culprit_model::t!(
            "view.metadata_queue.resource.native_relation",
            database = masker.mask(SensitiveKind::DatabaseName, "60587"),
            relation = masker.mask(SensitiveKind::NativeIdentity, "78616")
        );
        assert_eq!(
            public,
            culprit_model::t!(
                "view.metadata_queue.mechanism",
                gate = masker.mask(SensitiveKind::SessionId, "91721"),
                mode = "…",
                resource = object,
                holders = 2
            )
        );
        assert!(source.contains("805877"));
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
        let mut failing = report
            .findings
            .iter()
            .find(|f| f.check == "failing-query")
            .expect("historical failing-query finding")
            .clone();
        assert!(failing.title.contains("failed"), "fixture must produce past-tense title: {}", failing.title);
        crate::presentation::findings::project_with(
            &mut failing,
            mysql_policy,
            crate::presentation::findings::FixSql::ReportGrammar,
            &masker,
        )
        .unwrap();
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
    fn finding_id_classification_uses_typed_subject_and_fails_closed_on_unknown_or_unparseable_ids() {
        let policy = redacted_pg();
        let masker = IdentityMasker::unstamped();
        let make = |id: &str, kind: SubjectKind, name: &str| -> Finding {
            Finding::from(culprit_model::finding::Finding {
                id: FindingId::parse(id).unwrap(),
                check: culprit_model::CheckId::parse(id.split_once(':').unwrap().0).unwrap(),
                category: culprit_model::finding::Category::Configuration,
                severity: culprit_model::Severity::Low,
                actionability: Default::default(),
                confidence: culprit_model::finding::Confidence::Medium,
                title: "Test".into(),
                summary: "Test".into(),
                subject: culprit_model::finding::Subject { kind, name: name.into() },
                impact: Default::default(),
                metrics: vec![],
                queries: vec![],
                fix: None,
                verify: vec![],
                verification_basis: Default::default(),
                caveats: vec![],
                last_seen: None,
                inactive: false,
                facts: Default::default(),
            })
        };

        // Typed SubjectKind governs identity classification (never punctuation or check-name heuristics).
        assert!(finding_id_embeds_identity(&make("held-cleanup:secret_slot_name", SubjectKind::Database, "other")));
        assert!(finding_id_embeds_identity(&make("sql-agent:nightly_payroll_job", SubjectKind::Database, "other")));
        assert!(finding_id_embeds_identity(&make("missing-index:shop.orders", SubjectKind::Table, "shop.orders")));
        assert!(finding_id_embeds_identity(&make("unused-index:ix_orders", SubjectKind::Index, "ix_orders")));
        assert!(!finding_id_embeds_identity(&make("heavy-query:42", SubjectKind::Query, "42")));
        assert!(!finding_id_embeds_identity(&make("config:work_mem", SubjectKind::Setting, "work_mem")));

        // String-only fallback has no leaky heuristics and fails closed on unknown, colon-less, or `:query-N` IDs.
        for raw in [
            "custom-check:secret_schema.secret_table:query-42",
            "config:secret_table_name",
            "heavy-query:secret_table_name",
            "colonless_secret_id",
            "bad\nsecret_id",
        ] {
            assert!(finding_id_str_embeds_identity(raw), "{raw} must be treated as identity-bearing");
            let masked = mask_finding_id_str(raw, policy, &masker, None);
            assert!(!masked.contains("secret"), "mask_finding_id_str leaked `{raw}` -> `{masked}`");
            assert_ne!(masked, raw, "mask_finding_id_str returned raw `{raw}`");
        }

        // When masking a typed FindingId would fail FindingId::parse (> 512 bytes), return a safe sentinel, never raw.
        let long_check = "c".repeat(490);
        let raw_long = format!("{long_check}:secret_table");
        let long_finding = make(&raw_long, SubjectKind::Table, "secret_table");
        let ingress = RedactionIngress::from_test_secret(&culprit_model::Secret::from("42".repeat(32))).unwrap();
        let keyed_masker = IdentityMasker::keyed(ingress);
        let masked_long = mask_finding_id(&long_finding, policy, &keyed_masker);
        assert!(
            !masked_long.as_str().contains("secret_table"),
            "mask_finding_id fell back to raw finding.id on parse failure: {masked_long}"
        );
        assert_ne!(masked_long, long_finding.id);
    }

    #[test]
    fn mask_message_masks_every_text_arg_and_bounds_measurements_and_timestamps() {
        use std::collections::BTreeMap;
        const CANARY: &str = "CANARY_MASK_MSG_ARG_9876543";
        let policy = redacted_pg();
        let ingress = RedactionIngress::from_test_secret(&culprit_model::Secret::from("51".repeat(32))).unwrap();
        let masker = IdentityMasker::keyed(ingress);
        let english = culprit_model::i18n::english();

        for key in english.keys() {
            let template = english.message(key).expect("english key has template");
            let arg_kinds = culprit_model::i18n::argument_kinds(template).expect("english template parses");
            let arguments: BTreeMap<String, MessageValue> =
                arg_kinds.keys().map(|name| (name.clone(), MessageValue::Text(CANARY.to_owned()))).collect();
            let mut text = LocalizedText::new(Message::Catalog { key: key.to_owned(), arguments });
            mask_localized_text(&mut text, policy, &masker);
            let wire = serde_json::to_string(&text).unwrap();
            assert!(!wire.contains(CANARY), "mask_localized_text leaked canary in wire for {key}: {wire}");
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
        assert!(!is_timestamp("2026-01-01T00:00:00.1234567890Z"));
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
            LocalizedText::raw(CANARY),
        ] {
            mask_localized_text(&mut raw, policy, &masker);
            assert!(!raw.text().contains(CANARY));
            assert!(!serde_json::to_string(&raw).unwrap().contains(CANARY));
        }
    }

    #[test]
    fn mask_finding_id_str_only_preserves_registered_check_ids_and_for_redaction_covers_all_subjects() {
        let policy = redacted_pg();
        let masker = IdentityMasker::unstamped();

        // R44b-H8: arbitrary pre-colon prefixes (hostnames, 3-part names, unregistered slugs) must NOT leak.
        for hostile in [
            "prod-billing-01.corp.internal:5432",
            "secret_db.dbo.customers:ix_1",
            "unregistered-check-slug:secret_target",
        ] {
            let masked = mask_finding_id_str(hostile, policy, &masker, None);
            assert_eq!(
                masked, REDACTED_PLACEHOLDER,
                "unregistered pre-colon prefix `{hostile}` must withhold whole id to placeholder, got `{masked}`"
            );
            assert!(!masked.contains("prod-billing-01"));
            assert!(!masked.contains("secret_db"));
            assert!(!masked.contains("unregistered-check-slug"));
        }

        // Registered built-in check IDs retain `<check>:<token>` while masking the target suffix.
        for (raw, check) in [
            ("missing-index:dbo.secret_orders", "missing-index"),
            ("unused-index:public.ix_secret", "unused-index"),
            ("config:work_mem", "config"),
        ] {
            let masked = mask_finding_id_str(raw, policy, &masker, None);
            assert!(
                masked.starts_with(&format!("{check}:")),
                "registered check id `{check}` should keep prefix in `{masked}`"
            );
            assert!(!masked.contains("secret_orders") && !masked.contains("ix_secret"));
        }

        // R43b-H14 / R44a-L1: direct coverage of mask_finding_id_for_redaction across all 5 SubjectKinds + colon-less ID.
        let make = |id: &str, kind: SubjectKind, name: &str| -> Finding {
            let check = id.split_once(':').map_or("config", |(prefix, _)| prefix);
            Finding::from(culprit_model::finding::Finding {
                id: FindingId::parse(id).unwrap(),
                check: culprit_model::CheckId::parse(check).unwrap(),
                category: culprit_model::finding::Category::Configuration,
                severity: culprit_model::Severity::Low,
                actionability: Default::default(),
                confidence: culprit_model::finding::Confidence::Medium,
                title: "Test".into(),
                summary: "Test".into(),
                subject: culprit_model::finding::Subject { kind, name: name.into() },
                impact: Default::default(),
                metrics: vec![],
                queries: vec![],
                fix: None,
                verify: vec![],
                verification_basis: Default::default(),
                caveats: vec![],
                last_seen: None,
                inactive: false,
                facts: Default::default(),
            })
        };
        let table = make("missing-index:dbo.secret_orders", SubjectKind::Table, "dbo.secret_orders");
        let index = make("unused-index:public.ix_secret", SubjectKind::Index, "public.ix_secret");
        let db = make("replication-slot:billing_slot", SubjectKind::Database, "billing_slot");
        let query = make("heavy-query:q_1", SubjectKind::Query, "q_1");
        let setting = make("config:work_mem", SubjectKind::Setting, "work_mem");
        // A saved finding id is always `<check>:<subject>`. A colon-less string never becomes a Finding;
        // the string door is what refuses it.
        assert_eq!(mask_finding_id_str("opaque-colonless-id", policy, &masker, None), REDACTED_PLACEHOLDER);

        assert_eq!(
            mask_finding_id_for_redaction(&table, &masker),
            format!("missing-index:{}", masker.mask(SensitiveKind::NativeIdentity, "dbo.secret_orders"))
        );
        assert_eq!(
            mask_finding_id_for_redaction(&index, &masker),
            format!("unused-index:{}", masker.mask(SensitiveKind::NativeIdentity, "public.ix_secret"))
        );
        // This synthetic prefix is absent from the built-in registry. Bind the complete
        // identifier so two plug-ins with the same private suffix stay distinguishable.
        assert_eq!(mask_finding_id_for_redaction(&db, &masker), "finding:[redacted]");
        let ingress = RedactionIngress::from_test_secret(&culprit_model::Secret::from("42".repeat(32))).unwrap();
        let keyed = IdentityMasker::keyed(ingress);
        let mut hostile = make("private.db.internal:billing_slot", SubjectKind::Database, "billing_slot");
        hostile.check = culprit_model::CheckId::parse("test.plugin").unwrap();
        let rows = [&db, &hostile];
        for (index, row) in rows.iter().enumerate() {
            let public = mask_finding_id_for_redaction(row, &keyed);
            let expected = keyed.mask(SensitiveKind::NativeIdentity, row.id.as_str());
            assert_eq!(public, format!("finding:{expected}"));
            assert!(!public.contains("private.db.internal"));
            assert_eq!(unique_finding_match(rows, &public, false, &keyed).map(|(i, _)| i), Some(index));
            assert!(unique_finding_match(rows, row.id.as_str(), false, &keyed).is_none());
        }
        assert_eq!(mask_finding_id_for_redaction(&query, &masker), "heavy-query:q_1");
        assert_eq!(mask_finding_id_for_redaction(&setting, &masker), "config:work_mem");

        // A stored subject can itself look like a public placeholder or public ordinal.
        let placeholder = make("config:[redacted]", SubjectKind::Database, "private_1");
        let ordinal = make("config:[redacted]-1", SubjectKind::Database, "private_2");
        let public_setting = make("config:[redacted]", SubjectKind::Setting, "public");
        let hidden = make("config:private_3", SubjectKind::Database, "private_3");
        let published = |rows: &[&Finding], expected: &[&str]| {
            let masker = IdentityMasker::unstamped().with_findings(rows.iter().copied());
            for (index, (finding, id)) in rows.iter().zip(expected).enumerate() {
                assert_eq!(mask_finding_id_for_redaction(finding, &masker), *id);
                let found = unique_finding_match(rows.iter().copied(), id, false, &masker);
                assert_eq!(found.map(|(position, _)| position), Some(index));
                if finding_id_embeds_identity(finding) {
                    assert!(unique_finding_match(rows.iter().copied(), finding.id.as_str(), false, &masker).is_none());
                }
            }
        };
        published(&[&placeholder], &["config:[redacted]-1"]);
        published(&[&ordinal, &hidden], &["config:[redacted]-2", "config:[redacted]-3"]);
        published(&[&hidden, &public_setting], &["config:[redacted]-1", "config:[redacted]"]);
    }

    #[test]
    fn an_unstamped_published_id_selects_its_finding_and_the_raw_id_does_not() {
        let masker = IdentityMasker::unstamped();
        let finding = Finding::from(culprit_model::finding::Finding {
            id: FindingId::parse("config:sqlite-statistics").unwrap(),
            check: culprit_model::CheckId::parse("config").unwrap(),
            category: culprit_model::finding::Category::Configuration,
            severity: culprit_model::Severity::Low,
            actionability: Default::default(),
            confidence: culprit_model::finding::Confidence::Medium,
            title: "Test".into(),
            summary: "Test".into(),
            subject: culprit_model::finding::Subject { kind: SubjectKind::Database, name: "demo.db".into() },
            impact: Default::default(),
            metrics: vec![],
            queries: vec![],
            fix: None,
            verify: vec![],
            verification_basis: Default::default(),
            caveats: vec![],
            last_seen: None,
            inactive: false,
            facts: Default::default(),
        });
        let published = mask_finding_id_for_redaction(&finding, &masker);
        assert_eq!(published, "config:[redacted]");
        assert!(
            matches_finding_id(&finding, &published, false, &masker),
            "the id findings publishes must open the finding"
        );
        assert!(
            !matches_finding_id(&finding, "config:sqlite-statistics", false, &masker),
            "a raw database id stays refused when the publication is unstamped"
        );
        let mut other = finding.clone();
        other.id = FindingId::parse("config:other-database").unwrap();
        assert!(unique_finding_match([&finding, &other], &published, false, &masker).is_none());
        assert_eq!(
            unique_finding_match([&finding, &finding], &published, false, &masker).map(|(index, _)| index),
            Some(0),
        );
    }
}
