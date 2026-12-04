//! Nearby native point context is selected by original identity and UTC, never by display name or current lookup.
use super::*;
use crate::failure::sqlite_failure;
use culprit_model::locate_error;
use rusqlite::{Connection, Transaction};
use std::collections::BTreeMap;
mod counter_history;
mod replication;
mod selection;

// This bounds retained enrichment freshness, not native sampling/causal duration or source cost.
const MAX_POINT_DISTANCE_SECONDS: i64 = 300;
// Same-owner statement definitions and prior counter rosters run on slower hourly/baseline cadences.
const MAX_STATEMENT_CONTEXT_SECONDS: i64 = 86_400;

// Two adjacent per-call intervals share their middle counter capture.
pub(super) const STATEMENT_COMPARISON_CAPTURES: u32 = 3;
pub(super) fn is_statement_counter(source: &CollectionDescription) -> bool {
    dataset(source) == Some(SnapshotDataset::StatementCounters)
}

mod mssql;
mod mysql;
mod postgres;

#[derive(Clone, Copy, PartialEq, Eq)]
enum PointFamily {
    Commit,
    ReplicationGroup,
    TransactionMetadata,
    Statement,
}
impl PointFamily {
    fn for_dataset(dataset: SnapshotDataset) -> Option<Self> {
        match dataset {
            SnapshotDataset::Operational
            | SnapshotDataset::Cleanup
            | SnapshotDataset::Replication
            | SnapshotDataset::MaintenanceProgress => Some(Self::Commit),
            SnapshotDataset::StatementCounters | SnapshotDataset::StatementDefinitions => Some(Self::Statement),
            SnapshotDataset::Mssql(dataset) => mssql::point_family(dataset),
            SnapshotDataset::Mysql(dataset) => mysql::point_family(dataset),
            SnapshotDataset::Postgres(dataset) => Some(postgres::point_family(dataset)),
            _ => None,
        }
    }
}
fn dataset(source: &CollectionDescription) -> Option<SnapshotDataset> {
    let dataset = source.observation.snapshot()?.dataset;
    let family = PointFamily::for_dataset(dataset)?;
    if source.observation.source_read_header().is_some() {
        let question = source.observation.source_read_question()?;
        return (family == PointFamily::TransactionMetadata && question.accepts_dataset(dataset)).then_some(dataset);
    }
    (family != PointFamily::TransactionMetadata).then_some(dataset)
}
fn family(source: &CollectionDescription) -> Result<String> {
    let dataset = dataset(source).ok_or_else(|| locate_error!(integrity()))?;
    let mut sources = source
        .observation
        .snapshot()
        .ok_or_else(|| locate_error!(integrity()))?
        .sources
        .iter()
        .map(|coverage| coverage.source.as_str())
        .collect::<Vec<_>>();
    sources.sort_unstable();
    crate::synthesis::synthesis_metadata_key(&("synthesis-native-point-family-v1", dataset, &source.source, sources))
}
fn native(source: &CollectionDescription) -> Option<NativeReadContext> {
    if let Some(context) = replication_trend_context(source) {
        return Some(context);
    }
    let context = match source.observation.snapshot_acquisition_context() {
        Some(context) => context.clone(),
        None => SourceReadExecutionScope::context_from_source(source).ok()?,
    };
    context.has_qualified_local_owner().then_some(context)
}
fn scope(context: &NativeReadContext) -> Result<Option<String>> {
    let kind = match &context.target {
        CollectionTarget::Database(_) => "database",
        CollectionTarget::ConfiguredConnection(_) => return Ok(None),
        CollectionTarget::Shared(_) => "shared",
    };
    if !context.has_qualified_local_owner() {
        return Ok(None);
    }
    crate::synthesis::synthesis_metadata_key(&(
        "synthesis-native-point-scope-v1",
        kind,
        &context.target,
        &context.partition,
    ))
    .map(Some)
}
pub(super) fn retain(
    tx: &Transaction<'_>,
    original: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    from: &str,
    until: &str,
) -> Result<()> {
    if dataset(source).is_none() {
        return Ok(());
    }
    let Some(context) = native(source) else {
        return Ok(());
    };
    let Some(scope) = scope(&context)? else {
        return Ok(());
    };
    heads::retain(tx, original, source, &scope, &family(source)?, from, until)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    CommitPipeline,
    TransactionMetadata,
    CommitAndTransaction,
    StatementWorkload,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "purpose", rename_all = "kebab-case", deny_unknown_fields)]
enum PointWitness {
    CommitWait { row: Box<DiagnosticEvidenceRef> },
    TransactionWait { row: Box<DiagnosticEvidenceRef> },
    TransactionMetadata,
    StatementWorkload,
    ReplicationHistory,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FrozenPoint {
    pub point: String,
    pub anchor: DiagnosticCaptureRef,
    witness: PointWitness,
}

impl FrozenPoint {
    pub fn is_valid(&self) -> bool {
        self.anchor.is_valid()
            && match &self.witness {
                PointWitness::CommitWait { row } | PointWitness::TransactionWait { row } => {
                    row.is_valid() && row.capture_ref() == self.anchor
                }
                _ => true,
            }
    }

    fn wait<'a>(
        &self,
        original: &'a SynthesisCapture,
        row: &DiagnosticEvidenceRef,
    ) -> Result<Option<&'a ActivityWait>> {
        if row.capture_ref() != *original.original() {
            return Ok(None);
        }
        for (index, record) in original.records().iter().enumerate() {
            if record.record_id.is_some() && record.record.stream() == row.stream && original.reference(index)? == *row
            {
                return Ok(eligible_wait(&record.record));
            }
        }
        Ok(None)
    }

    /// Validate the stored selection without interpreting a native wait or looking up its owner.
    pub fn matches_structure(&self, point: &SynthesisCapture, original: &SynthesisCapture) -> Result<bool> {
        if original.original() != &self.anchor || point.original() == &self.anchor {
            return Ok(false);
        }
        let binding = match &self.witness {
            PointWitness::CommitWait { row } => match self.wait(original, row)? {
                Some(wait)
                    if wait.class.and_then(TransactionMetadataWait::from_class).is_none()
                        && (wait.class == Some(ActivityWaitClass::LogRateGovernance) || wait.native_type.is_some()) =>
                {
                    activity_anchor(original, Purpose::CommitPipeline)?
                }
                _ => return Ok(false),
            },
            PointWitness::TransactionWait { row } => match self.wait(original, row)? {
                Some(wait) if wait.class.and_then(TransactionMetadataWait::from_class).is_some() => {
                    activity_anchor(original, Purpose::TransactionMetadata)?
                }
                _ => return Ok(false),
            },
            PointWitness::TransactionMetadata => {
                if dataset(original.source()).and_then(PointFamily::for_dataset)
                    != Some(PointFamily::TransactionMetadata)
                {
                    return Ok(false);
                }
                capture_anchor(original, Purpose::TransactionMetadata)?
            }
            PointWitness::StatementWorkload => {
                if !is_statement_counter(original.source()) {
                    return Ok(false);
                }
                capture_anchor(original, Purpose::StatementWorkload)?
            }
            PointWitness::ReplicationHistory => {
                let history = ReplicationHistory::select(original.source(), [(0, point.source())])?;
                return Ok(history.preceding.contains(&0));
            }
        };
        Ok(matches_bound_anchor(point, Ok(binding)))
    }

    /// The authenticated native row must still mean the recorded purpose under its admitted owner.
    pub fn matches_native_purpose(
        &self,
        original: &SynthesisCapture,
        owner: Option<culprit_model::ResolvedEngine>,
    ) -> Result<bool> {
        match &self.witness {
            PointWitness::CommitWait { row } => Ok(self.wait(original, row)?.is_some_and(|wait| {
                wait.class == Some(ActivityWaitClass::LogRateGovernance)
                    || wait.native_type.as_deref().is_some_and(|native| commit_wait(original, owner, native))
            })),
            _ => Ok(true),
        }
    }
}
impl Purpose {
    fn including(self, other: Self) -> Self {
        match (self, other) {
            (Self::CommitPipeline, Self::CommitPipeline) => Self::CommitPipeline,
            (Self::TransactionMetadata, Self::TransactionMetadata) => Self::TransactionMetadata,
            (Self::StatementWorkload, Self::StatementWorkload) => Self::StatementWorkload,
            _ => Self::CommitAndTransaction,
        }
    }
}
struct Anchor {
    context: NativeReadContext,
    at: chrono::DateTime<chrono::FixedOffset>,
    purpose: Purpose,
    capture: DiagnosticCaptureRef,
}
impl Anchor {
    fn accepts(&self, dataset: SnapshotDataset) -> bool {
        matches!(
            (self.purpose, PointFamily::for_dataset(dataset)),
            (Purpose::TransactionMetadata, Some(PointFamily::TransactionMetadata))
                | (Purpose::StatementWorkload, Some(PointFamily::Statement))
                | (Purpose::CommitPipeline, Some(PointFamily::Commit))
                | (Purpose::CommitAndTransaction, Some(PointFamily::Commit | PointFamily::TransactionMetadata))
        )
    }
}
enum AnchorSelection {
    NotRequired,
    Unavailable(SynthesisContextIssue),
    Ready(Box<Anchor>),
}
fn eligible_wait(row: &TelemetryRecord) -> Option<&ActivityWait> {
    let TelemetryRecord::Activity(actor) = row else { return None };
    if actor.idle
        || actor.key.request.is_none()
        || matches!(actor.scope, ActivityScopeBasis::OtherDatabase | ActivityScopeBasis::BlockingReference)
    {
        return None;
    }
    actor.wait.as_ref()
}

fn activity_purpose(row: &TelemetryRecord, is_commit_wait: impl FnOnce(&str) -> bool) -> Option<Purpose> {
    let wait = eligible_wait(row)?;
    if wait.class.and_then(TransactionMetadataWait::from_class).is_some() {
        return Some(Purpose::TransactionMetadata);
    }
    (wait.class == Some(ActivityWaitClass::LogRateGovernance)
        || wait.native_type.as_deref().is_some_and(is_commit_wait))
    .then_some(Purpose::CommitPipeline)
}
fn commit_wait(capture: &SynthesisCapture, owner: Option<culprit_model::ResolvedEngine>, native: &str) -> bool {
    let owner =
        owner.or_else(|| culprit_portable_roster::builtin_roster().resolve(&capture.source().target.engine()).ok());
    owner.is_some_and(|owner| culprit_core::native_spec(owner).commit_wait_stage(native).is_some())
}
fn anchor(capture: &SynthesisCapture, owner: Option<culprit_model::ResolvedEngine>) -> Result<AnchorSelection> {
    let is_commit_wait = |native: &str| commit_wait(capture, owner, native);
    anchor_with(capture, |row| activity_purpose(row, is_commit_wait))
}

fn anchor_with(
    capture: &SynthesisCapture,
    purpose_of: impl Fn(&TelemetryRecord) -> Option<Purpose>,
) -> Result<AnchorSelection> {
    if dataset(capture.source()).and_then(PointFamily::for_dataset) == Some(PointFamily::TransactionMetadata) {
        return capture_anchor(capture, Purpose::TransactionMetadata);
    }
    if dataset(capture.source()) == Some(SnapshotDataset::StatementCounters) {
        return capture_anchor(capture, Purpose::StatementWorkload);
    }
    let purpose = capture.records().iter().filter_map(|record| purpose_of(&record.record)).reduce(Purpose::including);
    let Some(purpose) = purpose else { return Ok(AnchorSelection::NotRequired) };
    activity_anchor(capture, purpose)
}

fn capture_anchor(capture: &SynthesisCapture, purpose: Purpose) -> Result<AnchorSelection> {
    let Some(context) = native(capture.source()) else {
        return Ok(AnchorSelection::Unavailable(SynthesisContextIssue::UnqualifiedPointScope));
    };
    let clock = if purpose == Purpose::StatementWorkload { &context.observed_until } else { &context.observed_from };
    let at = instant(clock).ok_or_else(|| locate_error!(integrity()))?;
    Ok(AnchorSelection::Ready(Box::new(Anchor { context, at, purpose, capture: capture.original().clone() })))
}

fn activity_anchor(capture: &SynthesisCapture, purpose: Purpose) -> Result<AnchorSelection> {
    let Some(header) = capture.source().observation.activity() else { return Ok(AnchorSelection::NotRequired) };
    if ObservationBounds::new(&header.at, &header.at).is_none() {
        return Ok(AnchorSelection::Unavailable(SynthesisContextIssue::UnknownPointClock));
    }
    let context = NativeReadContext::from_activity(capture.source())?;
    Ok(AnchorSelection::Ready(Box::new(Anchor {
        context,
        at: instant(&header.at).ok_or_else(|| locate_error!(integrity()))?,
        purpose,
        capture: capture.original().clone(),
    })))
}

/// Freeze predecessors before a later collection or retention pass can change the candidate roster.
pub(in crate::outbox) fn pin_diagnostic_history(
    tx: &Transaction<'_>,
    capture: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    from: &str,
    until: &str,
) -> Result<()> {
    if counter_history_source(source) || counter_history_barrier(source) {
        return counter_history::pin_and_retain(tx, capture, source, from, until);
    }
    let Some(context) = replication_trend_context(source) else { return Ok(()) };
    let selection = replication::select(tx, source, capture, &context)?;
    for hint in selection.hints {
        tx.execute(
            "INSERT OR IGNORE INTO diagnostic_pins VALUES(?1,?2)",
            rusqlite::params![format!("input:{}", capture.capture.observation_id), hint.capture.capture.observation_id],
        )
        .map_err(|sqlite| sqlite_failure(locate_error!(storage()), &sqlite))?;
    }
    retain(tx, capture, source, from, until)?;
    journal::enforce_metadata_bound(tx)
}

pub(super) struct PointSelection {
    pub hints: Vec<heads::Hint>,
    pub issues: Vec<SynthesisContextIssue>,
}
pub(super) struct FrozenPointSelection {
    pub hints: Vec<(heads::Hint, FrozenPoint)>,
    pub issues: Vec<SynthesisContextIssue>,
}

pub(super) fn select(
    conn: &Connection,
    capture: &SynthesisCapture,
    owner: Option<culprit_model::ResolvedEngine>,
) -> Result<FrozenPointSelection> {
    let replication = replication_trend_context(capture.source());
    let chosen = if let Some(context) = &replication {
        replication::select(conn, capture.source(), capture.original(), context)?
    } else {
        match anchor(capture, owner)? {
            AnchorSelection::NotRequired => Ok(PointSelection { hints: vec![], issues: vec![] }),
            AnchorSelection::Unavailable(issue) => Ok(PointSelection { hints: vec![], issues: vec![issue] }),
            AnchorSelection::Ready(anchor) => selection::select(conn, &anchor),
        }?
    };
    let hints = chosen
        .hints
        .into_iter()
        .map(|hint| {
            let witness = if replication.is_some() {
                PointWitness::ReplicationHistory
            } else if is_statement_counter(capture.source()) {
                PointWitness::StatementWorkload
            } else if dataset(capture.source()).and_then(PointFamily::for_dataset)
                == Some(PointFamily::TransactionMetadata)
            {
                PointWitness::TransactionMetadata
            } else {
                let family = dataset(&hint.source)
                    .and_then(PointFamily::for_dataset)
                    .ok_or_else(|| locate_error!(integrity()))?;
                let purpose = if family == PointFamily::TransactionMetadata {
                    Purpose::TransactionMetadata
                } else {
                    Purpose::CommitPipeline
                };
                let position = capture
                    .records()
                    .iter()
                    .position(|row| {
                        activity_purpose(&row.record, |native| commit_wait(capture, owner, native)) == Some(purpose)
                    })
                    .ok_or_else(|| locate_error!(integrity()))?;
                let row = Box::new(capture.reference(position)?);
                match purpose {
                    Purpose::TransactionMetadata => PointWitness::TransactionWait { row },
                    _ => PointWitness::CommitWait { row },
                }
            };
            let binding = FrozenPoint { point: hint.capture.key()?, anchor: capture.original().clone(), witness };
            Ok((hint, binding))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(FrozenPointSelection { hints, issues: chosen.issues })
}
fn instant(value: &str) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    ObservationBounds::new(value, value)?;
    chrono::DateTime::parse_from_rfc3339(value).ok()
}
fn owner_matches(point: &NativeReadContext, anchor: &NativeReadContext) -> bool {
    if !point.has_qualified_local_owner() || !anchor.has_qualified_local_owner() || point.partition != anchor.partition
    {
        return false;
    }
    match (&point.target, &anchor.target) {
        (CollectionTarget::Database(_), CollectionTarget::Database(_)) => point.same_local_database_owner(anchor),
        (CollectionTarget::Shared(owner), _) => {
            matches!(&anchor.partition,SourcePartition::InstanceLocal {member:Some(member),..} if member==owner)
        }
        _ => false,
    }
}
fn role_matches(dataset: SnapshotDataset, point: &NativeReadContext, anchor: &NativeReadContext) -> bool {
    // The bounded transaction statistic can support producer subtraction only with known unchanged role.
    // Statement definitions and counter deltas also stay within the same observed primary/standby role.
    !(dataset == SnapshotDataset::Cleanup
        || matches!(PointFamily::for_dataset(dataset), Some(PointFamily::Statement | PointFamily::TransactionMetadata)))
        || point.database_writable.is_some() && point.database_writable == anchor.database_writable
}
fn near(point: &NativeReadContext, anchor: &Anchor) -> bool {
    let (Some(from), Some(until)) = (instant(&point.observed_from), instant(&point.observed_until)) else {
        return false;
    };
    if anchor.purpose == Purpose::StatementWorkload {
        return until <= anchor.at
            && anchor.at.signed_duration_since(until) <= chrono::Duration::seconds(MAX_STATEMENT_CONTEXT_SECONDS);
    }
    let distance = if anchor.at < from {
        from.signed_duration_since(anchor.at)
    } else if anchor.at > until {
        anchor.at.signed_duration_since(until)
    } else {
        chrono::Duration::zero()
    };
    distance <= chrono::Duration::seconds(MAX_POINT_DISTANCE_SECONDS)
}
fn matches_bound_anchor(point: &SynthesisCapture, anchor: Result<AnchorSelection>) -> bool {
    let (Some(dataset), Some(context), Ok(AnchorSelection::Ready(anchor))) =
        (dataset(point.source()), native(point.source()), anchor)
    else {
        return false;
    };
    anchor.accepts(dataset)
        && owner_matches(&context, &anchor.context)
        && role_matches(dataset, &context, &anchor.context)
        && near(&context, &anchor)
}
