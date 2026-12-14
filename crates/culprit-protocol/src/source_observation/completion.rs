//! A final snapshot may add counts and an end time. It cannot change which
//! data, native execution or settings decoder the provisional read declared.
use super::{AcquisitionPolicy, ReadScope, SourceObservation};
use crate::{
    CollectionTarget, DatasetFields, PagedCaptureHeader, QueryHistoryDescription, SnapshotCompletionHeader,
    SourcePartition, StateSnapshotDescription, invalid_page,
    source_read::{ReadQuestion, SourceReadExecutionScope},
    subject::same_time,
};
use culprit_model::Result;

impl<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<Dataset, Settings, Profile, Request, Blocking, Scope, Fact>
{
    pub fn requires_completion(&self) -> bool {
        matches!(self, Self::PagedSnapshot { .. })
            || matches!(self, Self::QueryHistory(history) if history.acquisition_owner.is_some())
    }

    pub fn completed_history(&self, history: QueryHistoryDescription) -> Result<Self> {
        match self {
            Self::QueryHistory(initial) if initial.accepts_completion(&history) => Ok(Self::QueryHistory(history)),
            _ => Err(invalid_page()),
        }
    }
}

impl<D, Settings, Profile, Request, Blocking, Scope, Fact>
    SourceObservation<DatasetFields<D>, Settings, Profile, Request, Blocking, Scope, Fact>
where
    D: Copy + PartialEq + AcquisitionPolicy<Settings>,
    Settings: PartialEq,
    Fact: ReadScope,
    Fact::Question: ReadQuestion<Dataset = DatasetFields<D>>,
{
    /// Only the provisional header can select which evidence the native recheck supplies.
    pub fn recheck_header(
        &self,
        execution: Option<Box<crate::NativeReadContext>>,
        settings: Option<Settings>,
    ) -> Result<Option<SnapshotCompletionHeader<Settings>>> {
        let Self::PagedSnapshot { header, scope, snapshot } = self else { return Err(invalid_page()) };
        let header = match (header, scope, execution, settings) {
            (None, None, None, None) => return Ok(None),
            (None, None, Some(execution), None) => SnapshotCompletionHeader::LocalResource { execution },
            (Some(PagedCaptureHeader::Acquisition { .. }), None, Some(execution), settings_context)
                if settings_context.is_none() || snapshot.dataset == DatasetFields::Settings =>
            {
                SnapshotCompletionHeader::Acquisition { execution, settings_context }
            }
            (Some(PagedCaptureHeader::SourceRead(_)), Some(_), Some(execution), None) => {
                SnapshotCompletionHeader::SourceRead { execution }
            }
            _ => return Err(invalid_page()),
        };
        Ok(Some(header))
    }

    /// A changed native owner retires the live read without a result. A claimed
    /// final snapshot must retain the original owner and bind in the same namespace.
    pub fn completed_snapshot(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        snapshot: StateSnapshotDescription<DatasetFields<D>>,
        header: Option<SnapshotCompletionHeader<Settings>>,
    ) -> Result<Option<Self>> {
        let Self::PagedSnapshot { snapshot: declared, header: provisional, scope } = self else {
            return Err(invalid_page());
        };
        if !declared.accepts_completion(&snapshot) {
            return Err(invalid_page());
        }
        match (provisional, scope, header) {
            (None, None, None) => Ok(Some(Self::plain_snapshot(snapshot))),
            (None, None, Some(SnapshotCompletionHeader::LocalResource { execution })) => {
                if !execution.has_qualified_local_owner()
                    || execution.target != *target
                    || execution.partition != *partition
                    || !same_time(&snapshot.observed_from, &execution.observed_from)
                    || !same_time(&snapshot.observed_until, &execution.observed_until)
                    || !D::accepts_local_catalog(snapshot.dataset, &execution)
                {
                    return Err(invalid_page());
                }
                Ok(Some(Self::local_resource(snapshot, execution.database_writable.ok_or_else(invalid_page)?)))
            }
            (
                Some(PagedCaptureHeader::Acquisition { execution: initial, settings_context: initial_settings }),
                None,
                Some(SnapshotCompletionHeader::Acquisition { execution, settings_context }),
            ) => {
                if !execution.completes_read(initial) {
                    return Ok(None);
                }
                if initial_settings != &settings_context {
                    return Err(invalid_page());
                }
                Ok(Some(Self::snapshot_acquisition(snapshot, execution, settings_context)))
            }
            (
                Some(PagedCaptureHeader::SourceRead(initial)),
                Some(_),
                Some(SnapshotCompletionHeader::SourceRead { execution }),
            ) => {
                let question = self.source_read_question().ok_or_else(invalid_page)?;
                let owner =
                    SourceReadExecutionScope::<<Fact::Question as ReadQuestion>::SharedAuthority>::from_context(
                        question,
                        &initial.execution,
                    )?;
                if !question.accepts_dataset(snapshot.dataset) {
                    return Err(invalid_page());
                }
                if !owner.matches_context(&execution) {
                    return Ok(None);
                }
                if !execution.preserves_read_window(&initial.execution) {
                    return Err(invalid_page());
                }
                Ok(Some(Self::source_read(snapshot, question, initial.focus_key.clone(), execution)))
            }
            _ => Err(invalid_page()),
        }
    }
}
