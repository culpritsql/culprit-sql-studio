//! Attach YSQL row identities, settings and QPM counters to the selected host dataset.

use crate::telemetry::SnapshotInput;
use culprit_yugabyte_knowledge::{
    evidence::ysql_operational_source, maintenance_progress::YsqlMaintenanceProgressObservation,
};

use super::{PageBinding, SnapshotRecord};
use crate::{Observation, ObservationBody, telemetry::*};
use culprit_model::{error::Result, error_detail::CollectionStop, time::SourceContinuity};
use culprit_protocol::SourcePartition;
use culprit_protocol::read_metrics::ClientReadMetrics;
use culprit_read::NativePagedCapture;
use culprit_yugabyte_knowledge::paged_capture::{PageHeader, PageRow};
use std::convert::Infallible;

pub struct YugabytePageBinding;

impl<R> PageBinding<R> for YugabytePageBinding
where
    R: NativePagedCapture<Header = PageHeader, Row = PageRow, Settings = Infallible, Work = ClientReadMetrics>,
{
    fn description(&self, header: &PageHeader) -> Result<CollectionDescription> {
        Ok(CollectionDescription {
            partition: header.partition().clone(),
            target: header.target().clone().into(),
            source: header.source(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(header.snapshot()),
        })
    }

    fn record(&self, row: PageRow, header: &PageHeader, description: &CollectionDescription) -> Result<SnapshotRecord> {
        let source = header.native_source();
        let record = match row {
            PageRow::StatementCounters(sample) => {
                let sample = header.counters(sample)?;
                TelemetryRecord::Operational(Observation::sample(
                    source,
                    sample.key()?,
                    ObservationBody::StatementCounters(Box::new(sample)),
                ))
            }
            PageRow::StatementDefinition(id, row) => {
                object(source, ObjectDefinitionFact::Statement(Box::new(header.statement(id, row, description)?)))?
            }
            PageRow::RetainedPlan(row) => {
                object(source, ObjectDefinitionFact::RetainedPlan(Box::new(header.retained(row, description)?)))?
            }
            PageRow::Setting(row) => TelemetryRecord::Setting(header.setting(row)?),
            catalog @ (PageRow::Catalog(..) | PageRow::Relation(_)) => {
                TelemetryRecord::from_catalog(source, header.catalog(catalog)?)?
            }
        };
        Ok(SnapshotRecord { source: source.into(), record, complete_scope: true })
    }
}

fn object(source: &str, fact: ObjectDefinitionFact) -> Result<TelemetryRecord> {
    ObjectDefinitionRecord::new(source.into(), fact).map(TelemetryRecord::ObjectDefinition)
}

fn progress_focus(request: &CollectionRequest) -> Result<&ActivityRequestFocus> {
    request.validate()?;
    request.subject.require_database()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::MaintenanceProgress,
        input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), partition: None }),
    } = &request.selection
    else {
        return Err(CollectionStop::InvalidPage.error());
    };
    if !focus.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    culprit_yugabyte_knowledge::reads::progress::validate_origin(focus.request_origin())?;
    Ok(focus)
}
pub fn yugabyte_progress_origin(
    request: &CollectionRequest,
) -> Result<culprit_protocol::request_work::RequestOrigin<'_>> {
    Ok(progress_focus(request)?.request_origin())
}
pub fn bind_yugabyte_progress_snapshot(
    read: culprit_protocol::request_work::FocusedRequestRead<YsqlMaintenanceProgressObservation>,
    focus: &ActivityRequestFocus,
) -> Result<MaintenanceProgressSnapshot> {
    let source = read.coverage.source.clone();
    let result = FocusedRequestResult {
        focus: Some(Box::new(focus.clone())),
        database_writable: read.context.database_writable,
        binding: read.outcome.binding,
        membership: read.outcome.membership,
    };
    let observations = read
        .observations
        .into_iter()
        .map(|point| bind_yugabyte_maintenance(point, source.as_str()))
        .collect::<Result<_>>()?;
    let snapshot =
        MaintenanceProgressSnapshot { source, coverage: read.coverage, context: read.context, result, observations };
    if !snapshot.is_valid() {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(snapshot)
}
pub fn bind_yugabyte_progress(
    read: culprit_protocol::request_work::FocusedRequestRead<YsqlMaintenanceProgressObservation>,
    request: &CollectionRequest,
) -> Result<super::FrozenObservation> {
    let captured = bind_yugabyte_progress_snapshot(read, progress_focus(request)?)?;
    let records = captured.observations.into_iter().map(TelemetryRecord::Operational).collect::<Vec<_>>();
    let description = CollectionDescription {
        target: captured.context.target,
        partition: captured.context.partition,
        source: culprit_yugabyte_knowledge::reads::progress::SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::maintenance_progress(
            StateSnapshotDescription {
                dataset: SnapshotDataset::MaintenanceProgress,
                observed_from: captured.context.observed_from,
                observed_until: captured.context.observed_until,
                records: records.len() as u32,
                sources: vec![captured.coverage],
            },
            Box::new(captured.result),
        ),
    };
    if let Err(mismatch) = description.matches_request(request) {
        return Err(CollectionStop::SourceChanged.error().with_diagnostic_from(&mismatch));
    }
    Ok(super::FrozenObservation { description, records })
}

use culprit_yugabyte_knowledge::operational::{OperationalHeader, OperationalRead, OperationalRow};
pub struct YugabyteOperationalBinding;
impl<R> PageBinding<R> for YugabyteOperationalBinding
where
    R: NativePagedCapture<
            Header = OperationalHeader,
            Row = culprit_protocol::SnapshotRecord<OperationalRow>,
            Settings = Infallible,
            Work = ClientReadMetrics,
        >,
{
    fn description(&self, header: &OperationalHeader) -> Result<CollectionDescription> {
        Ok(CollectionDescription {
            target: header.target.clone().into(),
            partition: SourcePartition::Target,
            source: ysql_operational_source(&header.node),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: header.observed_from.clone(),
                sources: OperationalRead::ALL.iter().map(|kind| kind.source().into()).collect(),
            }),
        })
    }
    fn record(
        &self,
        row: culprit_protocol::SnapshotRecord<OperationalRow>,
        _: &OperationalHeader,
        _: &CollectionDescription,
    ) -> Result<SnapshotRecord> {
        row.bind(|source, record| {
            let point = match record {
                OperationalRow::Counters(set) => {
                    Observation::sample(source, set.key()?, ObservationBody::CounterSet(Box::new(set)))
                }
                OperationalRow::Termination(event) => Observation::sample(
                    source,
                    event.key()?,
                    ObservationBody::Engine(crate::facts::EngineFact::Yugabyte(
                        culprit_yugabyte_knowledge::evidence::YugabyteFact::Termination(Box::new(event)),
                    )),
                ),
            };
            Ok(TelemetryRecord::Operational(point))
        })
    }
}
