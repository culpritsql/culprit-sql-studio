//! Match each observation to the selection and budget that authorized it.
//! These checks run after the outer request, subject and partition have been admitted.
mod history;
mod reads;

use super::{
    AcquisitionPolicy, ActivityScope, BlockingReceipt, CollectionSource, ReadScope, RequestReceipt, SampleScope,
    SnapshotProof, SourceObservation,
};
use crate::{
    ActivityCaptureHeader, CollectionRequestFields, CollectionSubject, CollectionTarget, FocusedSnapshotHeader,
    PagedCaptureHeader, SnapshotCaptureHeader, SourcePartition,
    activity::{
        ActivityBlockingFocusResult, ActivityFocusSource, ActivityLock, ActivityRequestFocus, RequestPoint,
        RequestSession, SnapshotSelectionFocus,
    },
    collection_selection::{CollectionSelection, SelectionTarget, SnapshotAdmission, SnapshotInput},
    connection_control::{COLLECTOR_CONNECTION_SOURCE, CollectorConnectionDescription},
    request_work::{FocusedRequestResult, RequestCapture},
};
use crate::{
    ActivitySnapshotDescription, CollectionBudget, CollectionStop, DatasetFields, DiagnosticCaptureDescription,
    DiagnosticCaptureRef, DiagnosticScopeKey, NativeDatasetRules, PagedSnapshotDescription,
    derived_diagnosis::DerivedDiagnosisDescription,
    invalid_page,
    source_read::{ReadQuestion, SelectedRead, SharedReadAuthority, SourceReadExecutionScope},
};
use culprit_model::{CaptureIdentity, Result, SourceContinuity, SourceState, StateSourceCoverage, locate_error};

type SelectedRequest<D, Row, Target, Focus, Execution> =
    CollectionRequestFields<CollectionSelection<D, Row, Target, Focus, Execution>>;

impl<D, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<D, Settings, Profile, Request, Blocking, Scope, Fact>
{
    /// Configured attempt receipts must never acquire a native database's scope.
    pub fn connection_attempt_header<'a>(
        source: &'a impl CollectionSource<Observation = Self>,
    ) -> Option<&'a CollectorConnectionDescription>
    where
        Self: 'a,
    {
        let Self::CollectorConnection(header) = source.observation() else { return None };
        let (target, partition) = source.target_partition();
        (header.is_valid()
            && source.source_name() == COLLECTOR_CONNECTION_SOURCE
            && matches!(target, CollectionTarget::ConfiguredConnection(route) if route.is_valid())
            && *partition == SourcePartition::Target
            && *source.continuity() == SourceContinuity::Unverified)
            .then_some(header)
    }

    pub fn matches_connection_attempt(
        source: &impl CollectionSource<Observation = Self>,
        attempt: &CaptureIdentity,
    ) -> Result<()> {
        let description = Self::connection_attempt_header(source)
            .ok_or_else(|| locate_error!(invalid_page(), "telemetry.request.connection_source_matches"))?;
        if &description.attempt != attempt {
            return Err(locate_error!(invalid_page(), "telemetry.request.connection_attempt_matches"));
        }
        Ok(())
    }
}

impl ActivitySnapshotDescription {
    /// The server can have more rows than a read may take. The read then has to say that it stopped at its limit.
    pub fn matches_census(&self, source: &impl super::CollectionSource, budget: &CollectionBudget) -> Result<()> {
        if !self.is_valid() {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_snapshot_valid"));
        }
        if self.coverage.source != source.source_name() {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_coverage_source_matches"));
        }
        if self.observations > budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_observation_limit"));
        }
        let stopped_at_limit =
            self.coverage.state == SourceState::Partial && self.coverage.stopped == Some(CollectionStop::RowLimit);
        if self.native_rows > budget.max_snapshot_rows && !stopped_at_limit {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_native_row_limit"));
        }
        Ok(())
    }
}

impl DerivedDiagnosisDescription {
    pub fn matches_analysis(&self, analysis_id: &str, budget: &CollectionBudget) -> Result<()> {
        if !self.is_valid() {
            return Err(locate_error!(invalid_page(), "telemetry.request.derived_description_valid"));
        }
        if self.analysis_id != analysis_id {
            return Err(locate_error!(invalid_page(), "telemetry.request.derived_analysis_matches"));
        }
        if self.counts.total().is_none_or(|rows| rows > budget.max_snapshot_rows) {
            return Err(locate_error!(invalid_page(), "telemetry.request.derived_row_limit"));
        }
        Ok(())
    }
}

impl<Scope: DiagnosticScopeKey> DiagnosticCaptureDescription<Scope> {
    pub fn matches_step(
        &self,
        parent: &DiagnosticCaptureRef,
        controller_version: u32,
        step_id: &str,
        budget: &CollectionBudget,
    ) -> Result<()> {
        if !self.is_valid() {
            return Err(locate_error!(invalid_page(), "telemetry.request.diagnostics_description_valid"));
        }
        if &self.parent != parent {
            return Err(locate_error!(invalid_page(), "telemetry.request.diagnostics_parent_matches"));
        }
        if self.controller_version != controller_version {
            return Err(locate_error!(invalid_page(), "telemetry.request.diagnostics_controller_matches"));
        }
        if self.step_id != step_id {
            return Err(locate_error!(invalid_page(), "telemetry.request.diagnostics_step_matches"));
        }
        if self.records.saturating_add(self.checkpoint_records) > budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.diagnostics_row_limit"));
        }
        Ok(())
    }
}

impl<D: PartialEq> PagedSnapshotDescription<D> {
    pub fn matches_dataset(&self, dataset: D) -> Result<()> {
        if !self.is_valid() {
            return Err(locate_error!(invalid_page(), "telemetry.request.paged_snapshot_valid"));
        }
        if self.dataset != dataset {
            return Err(locate_error!(invalid_page(), "telemetry.request.paged_snapshot_dataset_matches"));
        }
        Ok(())
    }
}

impl<D, Settings, Profile, N, L, Scope, Fact>
    SourceObservation<
        DatasetFields<D>,
        Settings,
        Profile,
        FocusedRequestResult<RequestPoint<N, L>>,
        ActivityBlockingFocusResult<RequestPoint<N, L>>,
        Scope,
        Fact,
    >
where
    D: NativeDatasetRules + PartialEq + AcquisitionPolicy<Settings>,
    Fact: ReadScope
        + SnapshotProof<DatasetFields<D>>
        + SampleScope
        + ActivityScope<ActivityBlockingFocusResult<RequestPoint<N, L>>>,
    Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
    N: RequestSession,
    L: ActivityLock,
    ActivityBlockingFocusResult<RequestPoint<N, L>>: BlockingReceipt,
    FocusedRequestResult<RequestPoint<N, L>>: RequestReceipt<DatasetFields<D>, Profile>,
    Scope: DiagnosticScopeKey,
{
    /// Admit the actual recorded observation before comparing the selected family,
    /// its row budget and any additional owner-specific authority.
    pub fn matches_request<Focus, Shared>(
        source: &Fact::Source,
        request: &SelectedRequest<D, RequestPoint<N, L>, Fact, Focus, SourceReadExecutionScope<Shared>>,
    ) -> Result<()>
    where
        D: SnapshotAdmission<RequestPoint<N, L>>,
        Fact: SelectionTarget<RequestPoint<N, L>, Dataset = D>
            + SnapshotProof<DatasetFields<D>, Row = RequestPoint<N, L>>,
        Fact::Question: ReadQuestion<SharedAuthority = Shared>,
        Fact::Source: RequestCapture<D, RequestPoint<N, L>, Observation = Self>,
        Focus: SelectedRead<Dataset = D, Question = Fact::Question, Scope = Fact>,
        Shared: SharedReadAuthority,
        RequestPoint<N, L>: PartialEq,
    {
        request.validate_source(source)?;
        let observation = source.observation();
        if matches!(&request.selection, CollectionSelection::SourceRead { .. }) {
            return Self::matches_source_read_request(source, request);
        }
        match (observation, &request.selection) {
            (
                Self::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { .. }), .. },
                CollectionSelection::Activity { focus: Some(_), .. },
            ) => Self::matches_focused_blocking(source, request),
            (
                Self::Activity { snapshot, header: None, scope: None },
                CollectionSelection::Activity { focus: None, .. },
            ) => snapshot.matches_census(source, &request.budget),
            (Self::CollectorConnection(_), CollectionSelection::CollectorConnection { attempt }) => {
                Self::matches_connection_attempt(source, attempt)
            }
            (Self::DerivedDiagnosis(description), CollectionSelection::DerivedDiagnosis { analysis_id }) => {
                description.matches_analysis(analysis_id, &request.budget)
            }
            (
                Self::Diagnostics(description),
                CollectionSelection::Diagnostics { parent, controller_version, step_id },
            ) => description.matches_step(parent, *controller_version, step_id, &request.budget),
            (Self::Snapshot { snapshot, header: None, scope: Some(scope) }, selected) => {
                let accepted = matches!(selected,
                    CollectionSelection::Snapshot { dataset, input }
                        if *dataset == snapshot.dataset
                            && snapshot.records <= request.budget.max_snapshot_rows
                            && scope.matches_selection_scope(source, snapshot, &request.subject, input.as_ref())
                );
                if !accepted {
                    return Err(locate_error!(invalid_page(), "telemetry.request.scoped_snapshot_matches"));
                }
                Ok(())
            }
            (
                Self::Snapshot {
                    header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile, .. })),
                    scope: None,
                    ..
                },
                CollectionSelection::Snapshot {
                    dataset,
                    input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(_), partition: None }),
                },
            ) if (*dataset == DatasetFields::MaintenanceProgress && profile.is_none())
                || (*dataset == DatasetFields::CurrentRequestWork && profile.is_some()) =>
            {
                Self::matches_focused_snapshot(source, request)
            }
            (
                Self::Snapshot {
                    header:
                        None
                        | Some(
                            SnapshotCaptureHeader::Acquisition { .. }
                            | SnapshotCaptureHeader::LocalResource { .. }
                            | SnapshotCaptureHeader::FileFeed(_),
                        ),
                    scope: None,
                    snapshot,
                },
                CollectionSelection::Snapshot { dataset, input: None | Some(SnapshotInput::After(_)) },
            ) => {
                let asked = request.selection.catalog_position();
                if snapshot.sources.iter().any(|source| start(source) != asked) {
                    return Err(locate_error!(invalid_page(), "telemetry.request.catalog_part_matches"));
                }
                observation.matches_completed_snapshot(*dataset, &request.budget)
            }
            (
                Self::PagedSnapshot {
                    snapshot,
                    header: None | Some(PagedCaptureHeader::Acquisition { .. }),
                    scope: None,
                },
                CollectionSelection::Snapshot { dataset, input: None | Some(SnapshotInput::After(_)) },
            ) => snapshot.matches_dataset(*dataset),
            _ => Self::matches_history_request(source, request),
        }
    }

    /// A focused result cannot supply a different partition, generation or native role.
    pub fn focused_partition(source: &impl RequestCapture<D, RequestPoint<N, L>, Observation = Self>) -> Option<bool> {
        let observation = source.observation();
        let (target, partition) = source.target_partition();
        match observation {
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::SourceRead(header)), scope } => Some(
                observation.covers_request()
                    && observation.matches_read_source(source)
                    && scope.as_ref().is_some_and(|scope| scope.accepts_activity_source(source, snapshot))
                    && &header.execution.target == target
                    && &header.execution.partition == partition
                    && header.execution.database_writable == snapshot.database_writable,
            ),
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => Some(
                observation.covers_request()
                    && result.is_valid_source(source, snapshot)
                    && matches!(partition,SourcePartition::InstanceLocal { epoch, .. } if epoch==&snapshot.epoch),
            ),
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { result, .. })),
                scope: None,
            } => Some(observation.covers_request() && result.is_valid_source(source, snapshot)),
            _ => None,
        }
    }

    pub fn matches_focused_blocking<Target, Focus, Execution>(
        source: &impl ActivityFocusSource<Observation = Self>,
        request: &SelectedRequest<D, RequestPoint<N, L>, Target, Focus, Execution>,
    ) -> Result<()>
    where
        RequestPoint<N, L>: PartialEq,
    {
        let observation = source.observation();
        let Some((snapshot, result)) = observation.focused_blocking_result().filter(|_| observation.covers_request())
        else {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_covers_request"));
        };
        if !result.is_valid_source(source, snapshot) {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_source_valid"));
        }
        if !matches!(
            &request.selection,
            CollectionSelection::Activity { focus: Some(focus), chain }
                if focus.as_ref() == &result.focus
                    && chain.left_out == result.left_out
                    && focus.is_answered_by(chain, &result.answers)
        ) {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_focus_matches"));
        }
        if request.subject != CollectionSubject::Database {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_database_subject"));
        }
        if snapshot.coverage.source != source.source_name() {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_coverage_source_matches"));
        }
        if snapshot.observations > request.budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_blocking_observation_limit"));
        }
        Ok(())
    }

    pub fn matches_focused_snapshot<Target, Focus, Execution>(
        source: &impl RequestCapture<D, RequestPoint<N, L>, Observation = Self>,
        request: &SelectedRequest<D, RequestPoint<N, L>, Target, Focus, Execution>,
    ) -> Result<()>
    where
        RequestPoint<N, L>: PartialEq,
    {
        let observation = source.observation();
        let (snapshot, result) = match observation {
            Self::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { result, .. })),
                ..
            } if observation.covers_request() => (snapshot, result),
            _ => return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_covers_request")),
        };
        if !result.is_valid_source(source, snapshot) {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_source_valid"));
        }
        let focus = match &request.selection {
            CollectionSelection::Snapshot {
                dataset,
                input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), partition: None }),
            } if *dataset == snapshot.dataset && result.focus.as_ref() == Some(focus) => focus,
            _ => return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_focus_matches")),
        };
        if request.subject != CollectionSubject::Database {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_database_subject"));
        }
        focus.validate_snapshot_target(source)?;
        if snapshot.records > request.budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_row_limit"));
        }
        Ok(())
    }

    pub fn matches_completed_snapshot(&self, dataset: DatasetFields<D>, budget: &CollectionBudget) -> Result<()> {
        let Some(snapshot) = self.snapshot().filter(|_| self.covers_request()) else {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_covers_request"));
        };
        if snapshot.dataset != dataset {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_dataset_matches"));
        }
        if snapshot.records > budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_row_limit"));
        }
        Ok(())
    }
}

impl<Row> ActivityRequestFocus<Row> {
    /// Database-local results must preserve the identity of the originally selected target.
    pub fn validate_snapshot_target(&self, source: &impl super::CollectionSource) -> Result<()> {
        if !self.target.same_resource(source.target_partition().0) {
            return Err(locate_error!(invalid_page(), "telemetry.request.focused_snapshot_target_matches"));
        }
        Ok(())
    }
}

/// Behind which row this source was read.
fn start(source: &StateSourceCoverage) -> Option<&Vec<i32>> {
    source.part.as_ref()?.after.as_ref()
}
