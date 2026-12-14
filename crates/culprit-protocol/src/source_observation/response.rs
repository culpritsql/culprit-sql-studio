//! The same recorded header governs a new source answer and a reopened one.
//! A gap in the archive may hide rows, never the source, execution or native coverage.
use super::{CollectionSource, ReadScope, SourceObservation};
use crate::{
    ActivityCaptureHeader, DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, ExportedRecord,
    NativeDatasetRules, NativeReadContext, RequiredRows, ResponseRows, RetainedRecord, SnapshotCaptureHeader,
    SourceReadHeader, StateSnapshotDescription, invalid_page,
    source_read::{ReadQuestion, SelectedRead, SnapshotReceipts, SourceReadExecutionScope},
};
use culprit_model::{Result, SourceState};

type Execution<Q> = SourceReadExecutionScope<<Q as ReadQuestion>::SharedAuthority>;

impl<D, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Profile, Request, Blocking, Scope, Fact>
where
    D: NativeDatasetRules,
    Fact: ReadScope,
    Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
{
    /// Standalone point checks and replay require the same admitted header.
    pub fn bound_read_snapshot<'a>(
        source: &'a impl CollectionSource<Observation = Self>,
        expected: Fact::Question,
    ) -> Option<(&'a StateSnapshotDescription<DatasetFields<D>>, &'a SourceReadHeader)>
    where
        Self: 'a,
    {
        let observation = source.observation();
        let Self::Snapshot { snapshot, header: Some(SnapshotCaptureHeader::SourceRead(header)), scope: Some(_) } =
            observation
        else {
            return None;
        };
        (expected.accepts_dataset(snapshot.dataset)
            && observation.source_read_question() == Some(expected)
            && source.partition_is_consistent())
        .then_some((snapshot, header))
    }

    /// A native point is positive evidence only for a snapshot that declared its sole row.
    /// Coverage is local to that source, even if the acquisition stopped partway through.
    pub fn bound_read_point<'a>(
        source: &'a impl CollectionSource<Observation = Self>,
        expected: Fact::Question,
    ) -> Option<(&'a NativeReadContext, SourceState)>
    where
        Self: 'a,
    {
        let (snapshot, header) = Self::bound_read_snapshot(source, expected)?;
        let [coverage] = snapshot.sources.as_slice() else { return None };
        (snapshot.records == 1 && coverage.admits_row()).then_some((header.execution.as_ref(), coverage.state))
    }

    fn selected_response<'a>(
        source: &'a impl CollectionSource<Observation = Self>,
        focus: &impl SelectedRead<Dataset = D, Question = Fact::Question, Scope = Fact>,
    ) -> Result<Option<(&'a SourceReadHeader, SourceState)>>
    where
        Self: 'a,
    {
        let observation = source.observation();
        let question = focus.question();
        let (header, state) = match observation {
            Self::Activity {
                snapshot,
                header: Some(ActivityCaptureHeader::SourceRead(header)),
                scope: Some(scope),
            } if observation.source_read_question() == Some(question)
                && source.partition_is_consistent()
                && focus.matches_activity_scope(scope) =>
            {
                (header, snapshot.coverage.state)
            }
            _ => {
                let Some((snapshot, header)) = Self::bound_read_snapshot(source, question) else { return Ok(None) };
                (header, snapshot.coverage_state()?)
            }
        };
        Ok((header.focus_key == focus.selection_key()?).then_some((header, state)))
    }

    pub fn response_scope(
        source: &impl CollectionSource<Observation = Self>,
        focus: &impl SelectedRead<Dataset = D, Question = Fact::Question, Scope = Fact>,
        context: &NativeReadContext,
        expected: SourceState,
    ) -> Result<Option<Execution<Fact::Question>>> {
        let Some((header, state)) = Self::selected_response(source, focus)? else { return Ok(None) };
        if header.execution.as_ref() != context || state != expected {
            return Ok(None);
        }
        Ok(Execution::<Fact::Question>::from_context(focus.question(), context)
            .ok()
            .filter(|scope| focus.validated_target().is_some_and(|target| scope.matches_target(target))))
    }

    /// The caller authenticates the original trigger separately. A response
    /// receipt cannot authorize a new acquisition or prove a missing trigger.
    pub fn response_records<'a, Row: RetainedRecord<Source: CollectionSource<Observation = Self>>>(
        source: &'a Row::Source,
        focus: &impl SelectedRead<Dataset = D, Question = Fact::Question, Scope = Fact>,
        basis_context: NativeReadContext,
        capture: &DiagnosticCaptureRef,
        rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord<Row>)],
        required: RequiredRows,
    ) -> Result<(SnapshotReceipts, ResponseRows<'a, Row>)> {
        let (header, source_state) = Self::selected_response(source, focus)?.ok_or_else(invalid_page)?;
        let basis = focus.basis();
        let target = focus.validated_target().ok_or_else(invalid_page)?;
        if !target.same_resource(&header.execution.target)
            || !capture.follows_native_read(target.engine(), basis, &basis_context, &header.execution)
        {
            return Err(invalid_page());
        }
        let admitted = ResponseRows::from_exports(source, capture, rows, required)?;
        let receipts = SnapshotReceipts {
            basis: basis.clone(),
            basis_context,
            result: capture.clone(),
            result_context: header.execution.as_ref().clone(),
            source_state,
        };
        Ok((receipts, admitted))
    }
}
