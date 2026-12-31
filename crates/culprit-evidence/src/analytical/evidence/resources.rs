//! Publication search yields opaque hints. Only the existing committed-manifest/publication verifier grants labels.
use super::{CollectedEvidenceMetrics, DamagedRowSet, EvidenceReadBudget, damaged::Listed};
use crate::{analytical::ranked_answers::AnalysisRules, delivery::contract::Contract};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_model::{Result, valid_digest};
use culprit_protocol::{IncidentDatabaseSelector, source_observation::PublishedLogRead};
use culprit_protocol::{PublishedResourceCursor, PublishedResourcePosition, PublishedResourceRequest};
use serde_json::{Map, Value};

/// Opaque consistency identity of the selected read contract and the actually opened recovery namespace.
pub fn resource_namespace_id(contract: &Contract, recovery_store_id: &str) -> Result<String> {
    contract.validate()?;
    if !valid_digest(recovery_store_id) {
        return Err(locate_error!(invalid()));
    }
    Ok(digest(
        &serde_json::to_vec(&("published-resource-namespace-v1", contract.id()?, recovery_store_id))
            .map_err(|_| locate_error!(invalid()))?,
    ))
}

/// Candidate discovery policy only. Exact immutable native clocks are rechecked by the window resolver.
#[derive(Clone, Copy, Debug, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PublishedResourceClock {
    Acquisition,
    /// Late historical/derived captures and unknown native clocks remain candidates. No acquisition window
    /// may erase a native history interval, a retained catalog ancestor or an empty derived evaluation.
    NativeWindowCandidates,
}

/// Selection of existing published headers, never an inference from a provider/source display name.
#[derive(Clone, Copy, Debug, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PublishedResourceContent {
    All,
    DerivedDiagnosis,
    /// The analyses with the newest finding of each early warning that still stands at the end of the window.
    EarlyWarnings,
    QueryHistory,
    /// The polls of what runs. Each says on which server the database ran.
    Activity,
    /// The reads of the files of a server's log.
    LoggedFailures,
    /// Those of them that found a failure.
    FoundFailures,
    /// Those of them that found entries that they couldn't use.
    UnusableEntries,
}
impl PublishedResourceContent {
    pub fn observation_kind(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::DerivedDiagnosis | Self::EarlyWarnings => Some("derived-diagnosis"),
            Self::QueryHistory => Some("query-history"),
            Self::Activity => Some("activity"),
            Self::LoggedFailures | Self::FoundFailures | Self::UnusableEntries => Some("file-feed"),
        }
    }
    /// A filter on the publication is only a hint. Enforce it again against the
    /// committed, typed source before admitting any evidence from the candidate.
    pub fn accepts_source(self, source: &impl crate::analytical::publication::PublishedSource) -> bool {
        use culprit_protocol::{DatasetFields, source_observation::SourceObservationEnvelope};

        match self {
            Self::All => true,
            Self::DerivedDiagnosis | Self::EarlyWarnings => source.observation_envelope().diagnosis().is_some(),
            Self::QueryHistory => matches!(source.observation_envelope(), SourceObservationEnvelope::QueryHistory(_)),
            Self::Activity => matches!(source.observation_envelope(), SourceObservationEnvelope::Activity(_)),
            Self::LoggedFailures | Self::FoundFailures | Self::UnusableEntries => {
                matches!(source.observation_envelope(), SourceObservationEnvelope::StateSnapshot(read)
                if matches!(read.dataset, DatasetFields::NativeFailures)
                    && self.accepts_log(Some(PublishedLogRead::of_sources(read.records, &read.sources))))
            }
        }
    }
    pub fn accepts_publication(self, values: &Map<String, Value>) -> bool {
        let Some(kind) = self.observation_kind() else { return true };
        let source = values.get("SourceDescription");
        source.and_then(|source| source.pointer("/observation/kind")).and_then(Value::as_str) == Some(kind)
            && self.accepts_log(source.and_then(PublishedLogRead::of_publication))
    }
    fn accepts_log(self, read: Option<PublishedLogRead>) -> bool {
        match self {
            Self::FoundFailures => read.is_some_and(|read| read.failures > 0),
            Self::UnusableEntries => read.is_some_and(|read| read.unusable.is_some()),
            Self::All
            | Self::DerivedDiagnosis
            | Self::EarlyWarnings
            | Self::QueryHistory
            | Self::Activity
            | Self::LoggedFailures => true,
        }
    }
}

/// A database seldom runs on more servers than this in the time that somebody asks about.
pub const MAX_SERVERS_OF_A_DATABASE: usize = 8;

/// Which kinds of targets a search may find.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Targets {
    /// A list for people has the databases.
    Databases,
    /// Who knows a selector or a name already may mean a whole server, pool, cluster or node.
    Any,
}

#[derive(Clone, Debug)]
pub struct PublishedResourceQuery {
    pub selection: PublishedResourceRequest,
    pub recovery_store_id: String,
    /// Without it only databases are found.
    pub database: Option<IncidentDatabaseSelector>,
    /// Servers of this database, whose captures are wanted too.
    pub servers: Vec<IncidentDatabaseSelector>,
    pub clock: PublishedResourceClock,
    pub content: PublishedResourceContent,
    /// Those of the reader. Of several analyses of one read, theirs count first.
    pub rules: AnalysisRules,
}
impl PublishedResourceQuery {
    /// What was asked for. The servers aren't part of it, because they follow from the database and the window.
    pub fn key(&self, contract: &Contract) -> Result<String> {
        Ok(digest(
            &serde_json::to_vec(&(
                "published-resource-selection-v4",
                contract.id()?,
                &self.recovery_store_id,
                &self.selection.as_of,
                &self.selection.window,
                &self.database,
                self.clock,
                self.content,
                &self.rules,
            ))
            .map_err(|_| locate_error!(invalid()))?,
        ))
    }
    pub fn validate(&self, contract: &Contract) -> Result<()> {
        contract.validate()?;
        self.selection.validate()?;
        let needs_a_window = self.clock == PublishedResourceClock::NativeWindowCandidates
            || self.content == PublishedResourceContent::EarlyWarnings;
        if needs_a_window && (self.database.is_none() || self.selection.window.is_none())
            || self.database.is_none() && !self.servers.is_empty()
            || self.servers.len() > MAX_SERVERS_OF_A_DATABASE
            || !valid_digest(&self.recovery_store_id)
            || self
                .selection
                .after
                .as_ref()
                .is_some_and(|cursor| self.key(contract).ok().as_ref() != Some(&cursor.selection_key))
        {
            return Err(locate_error!(invalid()));
        }
        Ok(())
    }
    /// The database, and then its servers. Without any, every database is meant.
    pub fn selectors(&self) -> impl Iterator<Item = &IncidentDatabaseSelector> {
        self.database.iter().chain(&self.servers)
    }
    pub(super) fn targets(&self) -> Targets {
        if self.database.is_some() { Targets::Any } else { Targets::Databases }
    }
    pub fn accepts(&self, hint: &PublishedResourceHint) -> bool {
        let mut cutoff = self.selection.clone();
        cutoff.window = None;
        if !cutoff.accepts_acquisition(&hint.collected_from, &hint.collected_until) {
            return false;
        }
        match self.clock {
            PublishedResourceClock::Acquisition => {
                self.selection.accepts_acquisition(&hint.collected_from, &hint.collected_until)
            }
            PublishedResourceClock::NativeWindowCandidates => match (&hint.interval, &self.selection.window) {
                (Some(interval), Some(window)) => interval.is_valid() && overlaps(interval, window),
                (None, Some(_)) => true,
                _ => false,
            },
        }
    }
    pub fn within_budget(&self, contract: &Contract, budget: EvidenceReadBudget) -> Result<Self> {
        self.validate(contract)?;
        budget.validate()?;
        let mut request = self.clone();
        request.selection.page_rows =
            request.selection.page_rows.min(budget.page_rows).min(budget.max_rows.saturating_sub(1));
        if request.selection.page_rows == 0 {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(request)
    }
}

#[derive(Clone, Debug)]
pub struct PublishedResourceHint {
    pub database: Option<IncidentDatabaseSelector>,
    pub interval: Option<culprit_protocol::PublishedResourceWindow>,
    pub position: PublishedResourcePosition,
    pub logical_source_id: String,
    pub manifest_sha256: String,
    pub collected_from: String,
    pub collected_until: String,
    /// Only of a read of a server's log.
    pub log: Option<PublishedLogRead>,
}
impl PublishedResourceHint {
    pub(super) fn from_values(
        contract: &Contract,
        request: &PublishedResourceQuery,
        targets: Targets,
        values: &Map<String, Value>,
    ) -> Result<Self> {
        let interval = match (nullable_text(values, "IntervalFrom")?, nullable_text(values, "IntervalUntil")?) {
            (None, None) => None,
            (Some(from), Some(until)) => {
                Some(culprit_protocol::PublishedResourceWindow { from: from.into(), until: until.into() })
            }
            _ => return Err(locate_error!(invalid())),
        };
        let hint = Self {
            database: nullable_text(values, "DatabaseSelector")?.map(IncidentDatabaseSelector::from_key).transpose()?,
            interval,
            position: PublishedResourcePosition {
                resource_id: text(values, "ResourceId")?.into(),
                source_id: text(values, "SourceId")?.into(),
                range_id: text(values, "RangeId")?.into(),
            },
            logical_source_id: text(values, "LogicalSourceId")?.into(),
            manifest_sha256: text(values, "ManifestSha256")?.into(),
            collected_from: text(values, "CollectedFrom")?.into(),
            collected_until: text(values, "CollectedUntil")?.into(),
            log: values.get("SourceDescription").and_then(PublishedLogRead::of_publication),
        };
        if text(values, "ContractId")? != contract.id()?
            || text(values, "SchemaDigest")? != contract.schema_digest()
            || text(values, "RecoveryStoreId")? != request.recovery_store_id
            || hint.database.is_none()
            || targets == Targets::Databases && text(values, "ResourceKind")? != "database"
            || !hint.position.is_valid()
            || !valid_digest(&hint.logical_source_id)
            || !valid_digest(&hint.manifest_sha256)
            || hint.interval.as_ref().is_some_and(|interval| !interval.is_valid())
            || !request.accepts(&hint)
            || !request.content.accepts_publication(values)
            || request.database.is_some() && !request.selectors().any(|own| hint.database.as_ref() == Some(own))
        {
            return Err(locate_error!(invalid()));
        }
        Ok(hint)
    }
}

pub struct ResourceDiscoveryPage {
    pub candidates: Vec<PublishedResourceHint>,
    pub next: Option<PublishedResourceCursor>,
    pub charged_candidate_rows: u32,
    pub damaged: DamagedRowSet,
    pub metrics: CollectedEvidenceMetrics,
}
pub(super) fn page(
    contract: &Contract,
    request: &PublishedResourceQuery,
    page: Listed<PublishedResourceHint>,
) -> Result<ResourceDiscoveryPage> {
    let Listed { rows: mut candidates, has_more, charged_rows: charged_candidate_rows, damaged, metrics } = page;
    request.validate(contract)?;
    // Two copies of one row that differ are next to each other. They name the same original, which tells what is right.
    candidates.dedup_by(|later, earlier| later.position == earlier.position);
    let mut previous = request.selection.after.as_ref().map(|cursor| &cursor.position);
    for candidate in &candidates {
        if previous.is_some_and(|position| position >= &candidate.position) {
            return Err(locate_error!(invalid()));
        }
        previous = Some(&candidate.position);
    }
    // Without a row that can be read there is no place to go on from.
    let next = match candidates.last().filter(|_| has_more) {
        Some(last) => {
            Some(PublishedResourceCursor { selection_key: request.key(contract)?, position: last.position.clone() })
        }
        None => None,
    };
    Ok(ResourceDiscoveryPage { candidates, next, charged_candidate_rows, damaged, metrics })
}

fn overlaps(a: &culprit_protocol::PublishedResourceWindow, b: &culprit_protocol::PublishedResourceWindow) -> bool {
    let at = |value: &str| culprit_model::parse_utc_instant(value).ok();
    at(&a.from)
        .zip(at(&a.until))
        .zip(at(&b.from).zip(at(&b.until)))
        .is_some_and(|((start, end), (from, until))| start <= until && end >= from)
}
fn nullable_text<'a>(values: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>> {
    match values.get(key) {
        Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        _ => Err(locate_error!(invalid())),
    }
}

fn text<'a>(values: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    values.get(key).and_then(Value::as_str).ok_or_else(|| locate_error!(invalid()))
}
fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests;
