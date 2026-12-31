//! Match native responses against the question, selected resource and budget
//! in the original request. A provisional page carries no final record count.
use super::SelectedRequest;
use crate::{
    ActivityCaptureHeader, CollectionBudget, DatasetFields, DiagnosticScopeKey, NativeDatasetRules, PagedCaptureHeader,
    SnapshotCaptureHeader, SourcePartition, SourceReadHeader,
    activity::ActivityFocusSource,
    collection_selection::CollectionSelection,
    invalid_page,
    source_observation::{
        AcquisitionPolicy, ActivityScope, BlockingReceipt, ReadScope, RequestReceipt, SampleScope, SnapshotProof,
        SourceObservation,
    },
    source_read::{ReadQuestion, SelectedRead, SourceReadExecutionScope},
};
use culprit_model::{Result, locate_error};

fn invalid_read_shape() -> culprit_model::Error {
    locate_error!(invalid_page(), "telemetry.request.snapshot_read_shape")
}

impl<D, Settings, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Request, Blocking, Scope, Fact>
where
    D: NativeDatasetRules + PartialEq + AcquisitionPolicy<Settings>,
    Fact: ReadScope + SnapshotProof<DatasetFields<D>> + SampleScope + ActivityScope<Blocking>,
    Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
    Blocking: BlockingReceipt,
    Request: RequestReceipt<DatasetFields<D>>,
    Scope: DiagnosticScopeKey,
{
    pub fn matches_source_read_request<Row, Target, Focus>(
        source: &impl ActivityFocusSource<Observation = Self>,
        request: &SelectedRequest<D, Row, Target, Focus, SourceReadExecutionScope>,
    ) -> Result<()>
    where
        Focus: SelectedRead<Dataset = D, Question = Fact::Question, Scope = Fact>,
    {
        let CollectionSelection::SourceRead { focus, execution } = &request.selection else {
            return Err(invalid_read_shape());
        };
        match source.observation() {
            Self::Activity { .. } => Self::matches_activity_read(source, focus.as_ref(), execution, &request.budget),
            _ => source.observation().matches_snapshot_read(source, focus.as_ref(), execution, &request.budget),
        }
    }

    fn snapshot_read_header(&self) -> Result<(DatasetFields<D>, Option<u32>, &SourceReadHeader)> {
        match self {
            Self::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), scope: Some(_) } => {
                if !self.covers_request() {
                    return Err(locate_error!(
                        invalid_page(),
                        "telemetry.request.completed_snapshot_read_covers_request"
                    ));
                }
                Ok((snapshot.dataset, Some(snapshot.records), header))
            }
            Self::PagedSnapshot { snapshot, header: Some(PagedCaptureHeader::SourceRead(header)), scope: Some(_) } => {
                if !snapshot.is_valid() {
                    return Err(locate_error!(invalid_page(), "telemetry.request.paged_snapshot_read_valid"));
                }
                Ok((snapshot.dataset, None, header))
            }
            _ => Err(invalid_read_shape()),
        }
    }

    fn matches_snapshot_read(
        &self,
        source: &impl ActivityFocusSource,
        focus: &impl SelectedRead<Dataset = D, Question = Fact::Question>,
        expected: &SourceReadExecutionScope,
        budget: &CollectionBudget,
    ) -> Result<()> {
        let (dataset, rows, header) = self.snapshot_read_header()?;
        let (target, partition) = source.target_partition();
        let question = focus.question();
        if self.source_read_question() != Some(question) {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_question_matches"));
        }
        if !question.accepts_dataset(dataset) {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_dataset_matches"));
        }
        if !focus.selection_key().is_ok_and(|key| key == header.focus_key) {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_focus_key_matches"));
        }
        if !expected.accepts_question(question) {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_execution_question_matches"));
        }
        // A provisional page doesn't say yet what its server hides.
        let is_answer = match rows {
            Some(_) => expected.accepts_answer(&header.execution, self.hidden_start()),
            None => expected.is_place_of(&header.execution),
        };
        if !is_answer {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_execution_context_matches"));
        }
        if !expected.matches_target(target) {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_execution_target_matches"));
        }
        if *partition != SourcePartition::Target {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_target_partition"));
        }
        if rows.is_some_and(|count| count > budget.max_snapshot_rows) {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_row_limit"));
        }
        Ok(())
    }

    fn matches_activity_read(
        source: &impl ActivityFocusSource<Observation = Self>,
        focus: &impl SelectedRead<Dataset = D, Question = Fact::Question, Scope = Fact>,
        expected: &SourceReadExecutionScope,
        budget: &CollectionBudget,
    ) -> Result<()> {
        let observation = source.observation();
        let Self::Activity { snapshot, header: Some(ActivityCaptureHeader::SourceRead(header)), scope: Some(scope) } =
            observation
        else {
            return Err(invalid_read_shape());
        };
        let question = focus.question();
        if observation.source_read_question() != Some(question) {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_question_matches"));
        }
        if !focus.matches_activity_scope(scope) {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_focus_scope_matches"));
        }
        if !focus.selection_key().is_ok_and(|key| key == header.focus_key) {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_focus_key_matches"));
        }
        Self::validate_activity_read_source(source)?;
        observation.validate_activity_read_coverage()?;
        expected.validate_activity_read_question(question)?;
        if !expected.accepts_answer(&header.execution, observation.hidden_start()) {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_execution_context_matches"));
        }
        let (target, partition) = source.target_partition();
        if !expected.matches_target(target) {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_execution_target_matches"));
        }
        if expected.partition() != partition {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_execution_partition_matches"));
        }
        if snapshot.coverage.source != source.source_name() {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_coverage_source_matches"));
        }
        if snapshot.observations > budget.max_snapshot_rows {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_observation_limit"));
        }
        Ok(())
    }

    pub fn validate_activity_read_source(source: &impl ActivityFocusSource<Observation = Self>) -> Result<()> {
        if matches!(source.observation(),
            Self::Activity { snapshot, header: Some(ActivityCaptureHeader::SourceRead(_)), scope: Some(scope) }
                if scope.accepts_activity_source(source, snapshot)
        ) {
            return Ok(());
        }
        Err(locate_error!(invalid_page(), "telemetry.request.activity_read_source_valid"))
    }

    pub fn validate_activity_read_coverage(&self) -> Result<()> {
        if matches!(self.activity_header(), Some(ActivityCaptureHeader::SourceRead(_))) && self.covers_request() {
            return Ok(());
        }
        Err(locate_error!(invalid_page(), "telemetry.request.activity_read_covers_request"))
    }
}

impl SourceReadExecutionScope {
    pub fn validate_activity_read_question(&self, question: impl ReadQuestion) -> Result<()> {
        if self.accepts_question(question) {
            return Ok(());
        }
        Err(locate_error!(invalid_page(), "telemetry.request.activity_read_execution_question_matches"))
    }
}
