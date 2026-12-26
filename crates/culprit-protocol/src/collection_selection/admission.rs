//! Operational selections share one envelope with declared engine requests.
//! Native types decide only which of their own subjects and inputs are admissible.
use super::{CollectionSelection, SelectionTarget, SnapshotInput};
use crate::{
    CollectionRequestFields, CollectionSubject, DatasetFields, NativeDatasetRules, RequestBinding, SourcePartition,
    TelemetryCollection,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession, SnapshotSelectionFocus},
    event_history::valid_position,
    history_bounds, invalid_page,
    source_read::{ReadQuestion, SelectedRead, SharedReadAuthority, SourceReadExecutionScope},
    valid_key,
};
use chrono::{DateTime, Utc};
use culprit_model::{
    Error, Result, coverage::CatalogPart, identity::SharedResourceKind, locate_error, t, valid_digest,
};

pub trait SnapshotAdmission<Row>: NativeDatasetRules {
    fn permits_settings_source(source: &str, subject: &CollectionSubject) -> bool;

    fn validate_focus(
        dataset: DatasetFields<Self>,
        focus: &SnapshotSelectionFocus<Row>,
        partition: Option<&SourcePartition>,
        subject: &CollectionSubject,
    ) -> Result<()>;
}

impl<D, Row, Target, Focus, Execution> CollectionRequestFields<CollectionSelection<D, Row, Target, Focus, Execution>> {
    pub fn focus(&self) -> Option<&ActivityRequestFocus<Row>>
    where
        Target: SelectionTarget<Row>,
    {
        self.selection.focus()
    }

    pub fn collection(&self) -> TelemetryCollection<DatasetFields<D>>
    where
        D: Copy,
        Focus: SelectedRead<Dataset = D>,
    {
        self.selection.collection()
    }

    pub fn bounds(&self) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
        match &self.selection {
            CollectionSelection::QueryHistory { from, until }
            | CollectionSelection::ResourceHistory { from, until }
            | CollectionSelection::DeadlockHistory { from, until, .. } => history_bounds(from, until),
            _ => Err(Error::invalid(t!("collection.invalid_interval"))),
        }
    }
}

impl<D, Row, Target, Focus, Shared> CollectionSelection<D, Row, Target, Focus, SourceReadExecutionScope<Shared>>
where
    Focus: SelectedRead<Dataset = D, Question: ReadQuestion<SharedAuthority = Shared>>,
    Shared: SharedReadAuthority,
{
    /// Project the requested operation from an admitted collection. A reader
    /// cannot take the scope belonging to a different question.
    pub fn selected_read(&self, native: Focus::Question) -> Result<(&Focus, &SourceReadExecutionScope<Shared>)> {
        match self {
            Self::SourceRead { focus, execution } if focus.question() == native => Ok((focus, execution)),
            _ => Err(invalid_page()),
        }
    }

    pub fn local_read(&self, native: Focus::Question) -> Result<(&Focus, &crate::LocalResourceReadScope)> {
        let (focus, execution) = self.selected_read(native)?;
        Ok((focus, execution.local().ok_or_else(invalid_page)?))
    }

    /// The frozen result must have been collected on the admitted owner.
    /// The reader still names its actual operation when describing the snapshot.
    pub fn captured_read(&self, context: &crate::NativeReadContext) -> Result<&Focus> {
        let Self::SourceRead { focus, execution } = self else { return Err(invalid_page()) };
        if !execution.matches_context(context) {
            return Err(crate::CollectionStop::SourceChanged.error());
        }
        Ok(focus)
    }
}

impl<D, N, L, Target, Focus, Shared>
    CollectionRequestFields<CollectionSelection<D, RequestPoint<N, L>, Target, Focus, SourceReadExecutionScope<Shared>>>
where
    N: RequestSession,
    L: ActivityLock,
    D: SnapshotAdmission<RequestPoint<N, L>>,
    Target: SelectionTarget<RequestPoint<N, L>, Dataset = D>,
    Focus: SelectedRead<Dataset = D, Question: ReadQuestion<SharedAuthority = Shared>>,
    Shared: SharedReadAuthority,
{
    /// Establish request and target ownership before any family-specific check runs.
    pub fn validate_source(&self, source: &impl crate::source_observation::CollectionSource) -> Result<()> {
        self.validate().map_err(|_| locate_error!(invalid_page(), "telemetry.request.match_request_valid"))?;
        if source.source_name().is_empty() {
            return Err(locate_error!(invalid_page(), "telemetry.request.match_source_named"));
        }
        if !source.partition_is_consistent() {
            return Err(locate_error!(invalid_page(), "telemetry.request.match_partition_consistent"));
        }
        if !self.subject.accepts(source.target_partition().0) {
            return Err(locate_error!(invalid_page(), "telemetry.request.match_target_accepted"));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        let binding = match self.selection {
            CollectionSelection::CollectorConnection { .. } => RequestBinding::ConnectionAttempt,
            _ => RequestBinding::Evidence,
        };
        self.validate_frame(binding)?;
        let valid = match &self.selection {
            CollectionSelection::CollectorConnection { attempt } => attempt.is_valid(),
            CollectionSelection::SourceRead { focus, execution } => {
                if self.subject != execution.subject()
                    || !focus.validated_target().is_some_and(|target| {
                        execution.accepts_question(focus.question()) && execution.matches_target(target)
                    })
                {
                    return Err(locate_error!(invalid_page(), "telemetry.request.source_read_binding"));
                }
                true
            }
            CollectionSelection::Activity { focus: None, chain } => chain.is_empty(),
            CollectionSelection::Activity { focus: Some(focus), chain } => {
                self.subject.require_database()?;
                focus.has_others_to_ask_about() && focus.accepts_chain(chain)
            }
            CollectionSelection::Snapshot { dataset, input } => {
                return validate_snapshot(*dataset, input.as_ref(), &self.subject);
            }
            CollectionSelection::Diagnostics { parent, controller_version, step_id } => {
                parent.is_valid() && *controller_version > 0 && valid_digest(step_id)
            }
            CollectionSelection::DerivedDiagnosis { analysis_id } => valid_digest(analysis_id),
            CollectionSelection::DeadlockHistory { after: Some(position), .. } if !valid_position(position) => false,
            CollectionSelection::QueryHistory { .. }
            | CollectionSelection::ResourceHistory { .. }
            | CollectionSelection::DeadlockHistory { .. } => return self.bounds().map(drop),
        };
        valid.then_some(()).ok_or_else(|| locate_error!(invalid_page()))
    }
}

fn validate_snapshot<D: SnapshotAdmission<Row>, Row, Target: SelectionTarget<Row, Dataset = D>>(
    dataset: DatasetFields<D>,
    input: Option<&SnapshotInput<Row, Target>>,
    subject: &CollectionSubject,
) -> Result<()> {
    let valid = match input {
        None => match dataset {
            DatasetFields::Native(native) => return native.validate_plain_subject(subject),
            DatasetFields::Jobs => !matches!(
                subject, CollectionSubject::Shared {resource} if resource.kind != SharedResourceKind::Instance
            ),
            DatasetFields::MaintenanceProgress | DatasetFields::CurrentRequestWork => false,
            _ => true,
        },
        Some(SnapshotInput::Source(source)) => {
            matches!(dataset, DatasetFields::Settings)
                && valid_key(source)
                && D::permits_settings_source(source, subject)
        }
        Some(SnapshotInput::Focused { focus, partition }) => {
            return D::validate_focus(dataset, focus, partition.as_ref(), subject);
        }
        Some(SnapshotInput::Target(target)) => target.is_valid_snapshot_selection(subject, dataset),
        Some(SnapshotInput::After(row)) => {
            dataset.is_read_in_parts() && matches!(subject, CollectionSubject::Database) && CatalogPart::names_row(row)
        }
    };
    valid.then_some(()).ok_or_else(|| locate_error!(invalid_page()))
}
