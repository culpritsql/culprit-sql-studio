//! Open provider source labels are data. Only registered terminology is public.
//! A single projection keeps each coverage outcome joined to its notes and retained rows.
use crate::Observation;
use culprit_model::redact::DetachedLabels;
use culprit_model::{CollectorNote, EngineId, coverage::SourceOutcome};
use culprit_model::{SensitiveKind, SourceId, StampLookup};

/// Shared by snapshot redaction and every display projection of a source reference.
pub fn public_source_name(owner: &EngineId, source: &str) -> bool {
    registered_source(owner, crate::engines::native_spec_for_id(owner), source)
}

fn registered_source(owner: &EngineId, native: &dyn crate::engines::NativeEngineSpec, source: &str) -> bool {
    source == owner.as_str()
        || matches!(source, crate::observation::SOURCE_ACQUISITION | crate::observation::PROVIDER_ACQUISITION)
        || crate::source_id::ALL.iter().any(|id| culprit_model::coverage::same_source(id, source))
        || native.declares_native_source(source)
        || !native.public_evidence_issues(source).is_empty()
}

pub(crate) struct SourceLabels<'a, 's> {
    owner: &'a EngineId,
    native: &'static dyn crate::engines::NativeEngineSpec,
    lookup: &'a StampLookup<'s>,
    detached: DetachedLabels,
}

impl<'a, 's> SourceLabels<'a, 's> {
    pub(super) fn new(owner: &'a EngineId, lookup: &'a StampLookup<'s>) -> Self {
        Self { owner, native: crate::engines::native_spec_for_id(owner), lookup, detached: DetachedLabels::default() }
    }

    /// Only published reads occupy local ordinals. If the post-projection check refuses a
    /// read, a second sharing pass will see only the gap and must assign the same labels.
    pub(crate) fn try_read<T>(
        &mut self,
        project: impl FnOnce(&mut Self) -> culprit_model::error::Result<T>,
    ) -> culprit_model::error::Result<T> {
        let start = self.detached.checkpoint();
        let result = project(self);
        if result.is_err() {
            self.detached.rollback(start);
        }
        result
    }

    /// A detached publication can use the same placeholder for distinct databases.
    /// Check the original request first and roll back all reserved labels if either shape fails.
    pub(crate) fn project_database_read<T>(
        &mut self,
        read: &mut T,
        database: &str,
        valid: impl Fn(&T, &str) -> bool,
        project: impl FnOnce(&mut T, &mut Self),
    ) -> culprit_model::error::Result<()> {
        self.try_read(|labels| {
            if !valid(read, database) {
                return Err(culprit_protocol::CollectionStop::InvalidPage.error());
            }
            project(read, labels);
            let projected_database = labels.lookup.mask(SensitiveKind::DatabaseName, database);
            if !valid(read, &projected_database) {
                return Err(culprit_protocol::CollectionStop::InvalidPage.error());
            }
            Ok(())
        })
    }

    pub(super) fn owner(&self) -> &EngineId {
        self.owner
    }

    pub(crate) fn name(&mut self, source: &str) -> String {
        if registered_source(self.owner, self.native, source) {
            return source.to_owned();
        }
        self.detached.distinct(SensitiveKind::SourceName, source, self.lookup)
    }

    /// A native sample can hold both registered source names and open provider keys.
    pub(super) fn project(&mut self, kind: SensitiveKind, value: &str) -> String {
        match kind {
            SensitiveKind::SourceName => self.name(value),
            _ => self.detached.distinct(kind, value, self.lookup),
        }
    }

    /// A registered key never authorizes retaining the caller's cached text or arguments.
    fn public_evidence_issue(&self, source: &str, message: Option<&culprit_model::i18n::Message>) -> bool {
        let Some(culprit_model::i18n::Message::Catalog { key, arguments }) = message else { return false };
        if !arguments.is_empty() {
            return false;
        }
        let key = key.as_str();
        matches!(
            (source, key),
            (crate::source_id::SESSIONS, "view.connection_outcomes.invalid")
                | (crate::source_id::RESOURCES, "collection.invalid_source")
                | (crate::source_id::WAITS, "view.wait_counters.invalid")
                | (culprit_postgres_knowledge::retention::RetentionCoverage::SOURCE, "view.cleanup.invalid")
        ) || self
            .native
            .public_evidence_issues(source)
            .iter()
            .any(|declared| culprit_model::i18n::catalog_key_text(declared) == key)
    }

    pub(super) fn note(&mut self, note: &mut CollectorNote, grammar: &culprit_model::dialect::grammar::GrammarProfile) {
        if note.table.is_none() && self.public_evidence_issue(&note.collector, note.message.source()) {
            note.refresh_language();
        } else {
            note.message.set(culprit_model::message!("core.redact.collection_omitted"));
        }
        note.collector = self.name(&note.collector);
        note.table = note
            .table
            .as_deref()
            .and_then(|table| culprit_model::sql::redact_identifier_chain_for_grammar(table, grammar));
    }

    pub(super) fn outcome(&mut self, source: &mut SourceOutcome) {
        if self.public_evidence_issue(
            &source.source,
            source.reason.as_ref().and_then(culprit_model::LocalizedText::source),
        ) {
            source.refresh_language();
        } else if let Some(reason) = &mut source.reason {
            reason.set(culprit_model::message!("core.redact.collection_omitted"));
        }
        source.source =
            SourceId::try_from(self.name(&source.source)).expect("a valid source ID or a bounded public label");
    }

    pub(super) fn observation(&mut self, observation: &mut Observation) {
        // A snapshot slot cannot claim a captured sample's key or timing. Validate before
        // dropping the optional private identity so a malformed receipt cannot become valid.
        if !observation.is_valid_sample() {
            observation.key.clear();
            observation.window = None;
        } else if observation.body.has_provider_sample_key() {
            observation.key = self.project(SensitiveKind::ObservationId, &observation.key);
        }
        observation.identity = None;
        observation.source = self.name(&observation.source).into();
        if let Some(coverage) = &mut observation.coverage {
            self.outcome(coverage);
        }
    }
}

impl culprit_mssql::redact::snapshot::SourceLabels for SourceLabels<'_, '_> {
    type Row = Observation;

    fn name(&mut self, raw: &str) -> String {
        Self::name(self, raw)
    }

    fn observation(&mut self, row: &mut Observation) {
        Self::observation(self, row);
    }
}

#[cfg(test)]
mod tests;
