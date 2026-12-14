//! Match native responses against the question, selected resource and budget
//! in the original request. A provisional page carries no final record count.
use crate::{
    ActivityCaptureHeader, CollectionBudget, CollectionRequestFields, DatasetFields, DiagnosticScopeKey,
    NativeDatasetRules, PagedCaptureHeader, SnapshotCaptureHeader, SourcePartition, SourceReadHeader,
    activity::ActivityFocusSource,
    collection_selection::{CollectionSelection, SelectedRead},
    invalid_page,
    source_observation::{
        AcquisitionPolicy, ActivityScope, BlockingReceipt, ReadScope, RequestReceipt, SampleScope, SnapshotProof,
        SourceObservation,
    },
    source_read::{ReadQuestion, SharedReadAuthority, SourceReadExecutionScope},
};
use culprit_model::{Result, locate_error};

type Execution<Q> = SourceReadExecutionScope<<Q as ReadQuestion>::SharedAuthority>;

impl<D, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Profile, Request, Blocking, Scope, Fact>
where
    D: NativeDatasetRules + PartialEq + AcquisitionPolicy<Settings>,
    Fact: ReadScope + SnapshotProof<DatasetFields<D>> + SampleScope + ActivityScope<Blocking>,
    Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
    Blocking: BlockingReceipt,
    Request: RequestReceipt<DatasetFields<D>, Profile>,
    Scope: DiagnosticScopeKey,
{
    pub fn matches_source_read_request<Row, Target, Focus>(
        &self,
        source: &impl ActivityFocusSource,
        request: &CollectionRequestFields<CollectionSelection<D, Row, Target, Focus, Execution<Fact::Question>>>,
    ) -> Result<()>
    where
        Focus: SelectedRead<D, Question = Fact::Question, Scope = Fact>,
    {
        let CollectionSelection::SourceRead { focus, execution } = &request.selection else {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_shape"));
        };
        match self {
            Self::Activity { .. } => self.matches_activity_read(source, focus.as_ref(), execution, &request.budget),
            _ => self.matches_snapshot_read(source, focus.as_ref(), execution, &request.budget),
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
            _ => Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_shape")),
        }
    }

    fn matches_snapshot_read(
        &self,
        source: &impl ActivityFocusSource,
        focus: &impl SelectedRead<D, Question = Fact::Question>,
        expected: &Execution<Fact::Question>,
        budget: &CollectionBudget,
    ) -> Result<()> {
        let (dataset, rows, header) = self.snapshot_read_header()?;
        let (target, partition) = source.target_partition();
        let question = focus.selected_question();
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
        if !expected.matches_context(&header.execution) {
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
        &self,
        source: &impl ActivityFocusSource,
        focus: &impl SelectedRead<D, Question = Fact::Question, Scope = Fact>,
        expected: &Execution<Fact::Question>,
        budget: &CollectionBudget,
    ) -> Result<()> {
        let Self::Activity { snapshot, header: Some(ActivityCaptureHeader::SourceRead(header)), scope: Some(scope) } =
            self
        else {
            return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_shape"));
        };
        let question = focus.selected_question();
        if self.source_read_question() != Some(question) {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_question_matches"));
        }
        if !focus.matches_activity_scope(scope) {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_focus_scope_matches"));
        }
        if !focus.selection_key().is_ok_and(|key| key == header.focus_key) {
            return Err(locate_error!(invalid_page(), "telemetry.request.activity_read_focus_key_matches"));
        }
        self.validate_activity_read_source(source)?;
        self.validate_activity_read_coverage()?;
        expected.validate_activity_read_question(question)?;
        if !expected.matches_context(&header.execution) {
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

    pub fn validate_activity_read_source(&self, source: &impl ActivityFocusSource) -> Result<()> {
        if matches!(self,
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

impl<Shared: SharedReadAuthority> SourceReadExecutionScope<Shared> {
    pub fn validate_activity_read_question(&self, question: impl ReadQuestion<SharedAuthority = Shared>) -> Result<()> {
        if self.accepts_question(question) {
            return Ok(());
        }
        Err(locate_error!(invalid_page(), "telemetry.request.activity_read_execution_question_matches"))
    }
}
