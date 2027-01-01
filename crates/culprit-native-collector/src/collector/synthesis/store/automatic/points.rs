//! Nearby native point context is selected by original identity and UTC, never by display name or current lookup.

use super::*;
use crate::collector::outbox::repository::{CaptureTx, JournalRead};
use culprit_core::{asks_for_machines, retained_synthesis::collected_evidence::shows_kept_plans};
use culprit_evidence::original_projection::references::RefusedOriginal;
use culprit_model::locate_error;
use culprit_model::{ActivityScopeBasis, error::ReadInterval, time::ObservationBounds};
use culprit_protocol::replication_pressure::{ReplicationSource, replication_series};
use culprit_protocol::source_read::ReadQuestion;
use culprit_protocol::{
    ActivityWaitClass, CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext,
    RetainedPointFamily, SourcePartition,
};
use std::collections::BTreeMap;
mod counter_history;
pub(super) mod machines;
pub(super) mod replication;
mod selection;
pub(super) mod storage;

// This bounds retained enrichment freshness, not native sampling/causal duration or source cost.
const MAX_POINT_DISTANCE_SECONDS: i64 = 300;
// Same-owner statement definitions and prior counter rosters run on slower hourly/baseline cadences.
const MAX_STATEMENT_CONTEXT_SECONDS: i64 = 86_400;

// A comparison takes a counter capture and the one before. One more shows whether the time of that one is its own.
pub(super) const STATEMENT_COMPARISON_CAPTURES: u32 = 3;
pub(super) fn is_statement_counter(source: &CollectionDescription) -> bool {
    dataset(source) == Some(SnapshotDataset::StatementCounters)
}

fn dataset(source: &CollectionDescription) -> Option<SnapshotDataset> {
    let dataset = source.observation.snapshot()?.dataset;
    let family = dataset.retained_point_family()?;
    if source.observation.source_read_header().is_some() {
        let question = source.observation.source_read_question()?;
        return (family == RetainedPointFamily::TransactionMetadata && question.accepts_dataset(dataset))
            .then_some(dataset);
    }
    (family != RetainedPointFamily::TransactionMetadata).then_some(dataset)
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
    crate::collector::synthesis::synthesis_metadata_key(&(
        "synthesis-native-point-family-v1",
        dataset,
        &source.source,
        sources,
    ))
}
fn native(source: &CollectionDescription) -> Option<NativeReadContext> {
    if let Some(context) = source.replication_trend_context() {
        return Some(context);
    }
    let context = match source.observation.snapshot_acquisition_context() {
        Some(context) => context.clone(),
        None => source.source_read_context().ok()?,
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
    crate::collector::synthesis::synthesis_metadata_key(&(
        "synthesis-native-point-scope-v1",
        kind,
        &context.target,
        &context.partition,
    ))
    .map(Some)
}
/// An entry that stands where the queue keeps such a capture.
fn listed(hint: heads::Hint, scope: &str) -> Result<heads::Hint> {
    if retained_scope(&hint.source)?.as_deref() != Some(scope) || family(&hint.source)? != hint.family {
        return Err(locate_error!(integrity()));
    }
    Ok(hint)
}
fn retained_scope(source: &CollectionDescription) -> Result<Option<String>> {
    match native(source) {
        Some(context) => scope(&context),
        None => match replication::series(source)? {
            Some(series) => Ok(Some(series)),
            None => machines::scope(source),
        },
    }
}
pub(super) fn retain(
    tx: &CaptureTx<'_>,
    original: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    from: &str,
    until: &str,
) -> Result<()> {
    let Some(dataset) = dataset(source) else { return Ok(()) };
    if dataset == SnapshotDataset::RetainedPlans && !shows_kept_plans(source) {
        return Ok(());
    }
    let Some(scope) = retained_scope(source)? else { return Ok(()) };
    if asks_for_machines(source) {
        machines::keep_for_incidents(tx, original, source, &scope)?;
    }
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
    CommitWait {
        row: Box<DiagnosticEvidenceRef>,
    },
    TransactionWait {
        row: Box<DiagnosticEvidenceRef>,
    },
    TransactionMetadata,
    StatementWorkload,
    ReplicationHistory,
    MachinesAtTheBeginning {
        read: ReadInterval,
    },
    /// The statements that ran on a server before its files were read.
    StatementsOfTheServer,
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

    /// When the machines were read, if that is what this capture was chosen for.
    pub fn machines_at(&self) -> Option<&ReadInterval> {
        let PointWitness::MachinesAtTheBeginning { read } = &self.witness else { return None };
        Some(read)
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
                    if !wait.class.is_some_and(ActivityWaitClass::is_transaction_metadata)
                        && (wait.class == Some(ActivityWaitClass::LogRateGovernance) || wait.native_type.is_some()) =>
                {
                    activity_anchor(original, Purpose::CommitPipeline)?
                }
                _ => return Ok(false),
            },
            PointWitness::TransactionWait { row } => match self.wait(original, row)? {
                Some(wait) if wait.class.is_some_and(ActivityWaitClass::is_transaction_metadata) => {
                    activity_anchor(original, Purpose::TransactionMetadata)?
                }
                _ => return Ok(false),
            },
            PointWitness::TransactionMetadata => {
                if dataset(original.source()).and_then(SnapshotDataset::retained_point_family)
                    != Some(RetainedPointFamily::TransactionMetadata)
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
                let series = replication_series(original.source(), [(0, point.source())])?;
                return Ok(series.preceding.contains(&0));
            }
            PointWitness::MachinesAtTheBeginning { read } => return Ok(machines::belongs(point, original, read)),
            PointWitness::StatementsOfTheServer => return storage::belongs(point.source(), original),
        };
        Ok(matches_bound_anchor(point, Ok(binding)))
    }

    /// The authenticated native row must still mean the recorded purpose under its admitted owner.
    pub fn matches_native_purpose(&self, original: &SynthesisCapture, owner: culprit_model::Engine) -> Result<bool> {
        match &self.witness {
            PointWitness::CommitWait { row } => Ok(self.wait(original, row)?.is_some_and(|wait| {
                wait.class == Some(ActivityWaitClass::LogRateGovernance)
                    || wait.native_type.as_deref().is_some_and(|native| commit_wait(owner, native))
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
    began: chrono::DateTime<chrono::Utc>,
    at: chrono::DateTime<chrono::Utc>,
    purpose: Purpose,
    capture: DiagnosticCaptureRef,
}
impl Anchor {
    fn new(context: NativeReadContext, at: &str, purpose: Purpose, capture: &SynthesisCapture) -> Result<Self> {
        let time = |at: &str| instant(at).ok_or_else(|| locate_error!(integrity()));
        let (began, at) = (time(&context.observed_from)?, time(at)?);
        Ok(Self { context, began, at, purpose, capture: capture.original().clone() })
    }

    fn accepts(&self, dataset: SnapshotDataset) -> bool {
        matches!(
            (self.purpose, dataset.retained_point_family()),
            (Purpose::TransactionMetadata, Some(RetainedPointFamily::TransactionMetadata))
                | (Purpose::StatementWorkload, Some(RetainedPointFamily::Statement))
                | (Purpose::CommitPipeline, Some(RetainedPointFamily::Commit))
                | (
                    Purpose::CommitAndTransaction,
                    Some(RetainedPointFamily::Commit | RetainedPointFamily::TransactionMetadata)
                )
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
    if wait.class.is_some_and(ActivityWaitClass::is_transaction_metadata) {
        return Some(Purpose::TransactionMetadata);
    }
    (wait.class == Some(ActivityWaitClass::LogRateGovernance)
        || wait.native_type.as_deref().is_some_and(is_commit_wait))
    .then_some(Purpose::CommitPipeline)
}
fn commit_wait(owner: culprit_model::Engine, native: &str) -> bool {
    culprit_core::own_policies(&owner.id()).wait_rules.commit_stage(native).is_some()
}
fn anchor(capture: &SynthesisCapture, owner: culprit_model::Engine) -> Result<AnchorSelection> {
    let is_commit_wait = |native: &str| commit_wait(owner, native);
    anchor_with(capture, |row| activity_purpose(row, is_commit_wait))
}

fn anchor_with(
    capture: &SynthesisCapture,
    purpose_of: impl Fn(&TelemetryRecord) -> Option<Purpose>,
) -> Result<AnchorSelection> {
    if dataset(capture.source()).and_then(SnapshotDataset::retained_point_family)
        == Some(RetainedPointFamily::TransactionMetadata)
    {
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
    let at = clock.clone();
    Ok(AnchorSelection::Ready(Box::new(Anchor::new(context, &at, purpose, capture)?)))
}

fn activity_anchor(capture: &SynthesisCapture, purpose: Purpose) -> Result<AnchorSelection> {
    let Some(header) = capture.source().observation.activity() else { return Ok(AnchorSelection::NotRequired) };
    if ObservationBounds::new(&header.at, &header.at).is_none() {
        return Ok(AnchorSelection::Unavailable(SynthesisContextIssue::UnknownPointClock));
    }
    let context = capture.source().activity_read_context()?;
    Ok(AnchorSelection::Ready(Box::new(Anchor::new(context, &header.at, purpose, capture)?)))
}

/// Freeze predecessors before a later collection or retention pass can change the candidate roster.
pub(crate) fn pin_diagnostic_history(
    tx: &CaptureTx<'_>,
    capture: &DiagnosticCaptureRef,
    source: &CollectionDescription,
    from: &str,
    until: &str,
) -> Result<()> {
    if counter_history_source(source) || counter_history_barrier(source) {
        return counter_history::pin_and_retain(tx, capture, source, from, until);
    }
    let Some(scope) = replication::series(source)? else { return Ok(()) };
    let selection = replication::select(tx, source, capture, &scope, replication::Before::Measures)?;
    for hint in selection.hints {
        capture_journal::pin(
            tx,
            &format!("input:{}", capture.capture.observation_id),
            &hint.capture.capture.observation_id,
        )?;
    }
    retain(tx, capture, source, from, until)
}

pub(super) struct PointSelection {
    pub hints: Vec<heads::Hint>,
    /// What the queue remembers of these can't be right, so nobody can say whether one of them would have been chosen.
    pub broken: Vec<RefusedOriginal>,
    pub issues: Vec<SynthesisContextIssue>,
}
impl PointSelection {
    fn nothing(issue: Option<SynthesisContextIssue>) -> Self {
        Self { hints: vec![], broken: vec![], issues: issue.into_iter().collect() }
    }
}
#[derive(Default)]
pub(super) struct FrozenPointSelection {
    pub hints: Vec<(heads::Hint, FrozenPoint)>,
    pub broken: Vec<RefusedOriginal>,
    pub issues: Vec<SynthesisContextIssue>,
}

/// What a capture is compared with. An error says that the capture itself can't be right.
enum Beside {
    /// The earlier ones of its series.
    Replication(String),
    Near(AnchorSelection),
}
impl Beside {
    fn of(capture: &SynthesisCapture, owner: culprit_model::Engine) -> Result<Self> {
        let source = capture.source();
        let Some(scope) = replication::series(source)? else { return anchor(capture, owner).map(Self::Near) };
        replication::check(source)?;
        Ok(Self::Replication(scope))
    }
}

/// Whether somebody can say what this capture is compared with, before the queue is asked for it.
pub(super) fn check(capture: &SynthesisCapture, owner: culprit_model::Engine) -> Result<()> {
    Beside::of(capture, owner).map(drop)
}

pub(super) fn select(
    conn: &JournalRead<'_>,
    capture: &SynthesisCapture,
    owner: culprit_model::Engine,
) -> Result<FrozenPointSelection> {
    let beside = Beside::of(capture, owner)?;
    let mut chosen = match &beside {
        Beside::Replication(scope) => {
            replication::select(conn, capture.source(), capture.original(), scope, replication::Before::Trouble)?
        }
        Beside::Near(AnchorSelection::NotRequired) => PointSelection::nothing(None),
        Beside::Near(AnchorSelection::Unavailable(issue)) => PointSelection::nothing(Some(issue.clone())),
        Beside::Near(AnchorSelection::Ready(anchor)) => selection::select(conn, anchor)?,
    };
    // It looked for earlier numbers and found none, so it also says if the queue had no room for them.
    if chosen.hints.is_empty()
        && !chosen.issues.is_empty()
        && let Some(scope) = retained_scope(capture.source())?
        && !heads::dropped(conn, &scope, capture.original())?.is_empty()
    {
        chosen.issues.push(SynthesisContextIssue::CatalogDropped);
    }
    let hints = chosen
        .hints
        .into_iter()
        .map(|hint| {
            let witness = if matches!(beside, Beside::Replication(_)) {
                PointWitness::ReplicationHistory
            } else if is_statement_counter(capture.source()) {
                PointWitness::StatementWorkload
            } else if dataset(capture.source()).and_then(SnapshotDataset::retained_point_family)
                == Some(RetainedPointFamily::TransactionMetadata)
            {
                PointWitness::TransactionMetadata
            } else {
                let family = dataset(&hint.source)
                    .and_then(SnapshotDataset::retained_point_family)
                    .ok_or_else(|| locate_error!(integrity()))?;
                let purpose = if family == RetainedPointFamily::TransactionMetadata {
                    Purpose::TransactionMetadata
                } else {
                    Purpose::CommitPipeline
                };
                let position = capture
                    .records()
                    .iter()
                    .position(|row| activity_purpose(&row.record, |native| commit_wait(owner, native)) == Some(purpose))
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
    Ok(FrozenPointSelection { hints, broken: chosen.broken, issues: chosen.issues })
}
fn instant(value: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    culprit_model::parse_utc_instant(value).ok()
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
/// The bounded transaction statistic can support producer subtraction only with known unchanged role. What belongs to
/// statements also stays within the role that the read observed, if its server has one: a read that names its owner was
/// only accepted without a role if there is none.
fn role_matches(source: &CollectionDescription, point: &NativeReadContext, anchor: &NativeReadContext) -> bool {
    let Some(dataset) = dataset(source) else { return false };
    let known = point.database_writable.is_some();
    let settled = match dataset.retained_point_family() {
        Some(RetainedPointFamily::Statement) => known || source.observation.snapshot_acquisition_context().is_some(),
        Some(RetainedPointFamily::TransactionMetadata) => known,
        _ if dataset == SnapshotDataset::Cleanup => known,
        _ => return true,
    };
    settled && point.database_writable == anchor.database_writable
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
        && role_matches(point.source(), &context, &anchor.context)
        && near(&context, &anchor)
}
