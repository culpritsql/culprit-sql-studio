//! Ask the engine of a capture which incidents it holds.
use super::{EngineIncident, OriginalObservationVerdict, ProviderIncidentSource};
#[cfg(engine_owns = "incidents")]
use crate::telemetry::ReplicationFact;
#[cfg(any(engine_owns = "incidents", engine_owns = "conditions"))]
use crate::{
    Observation,
    facts::EngineFact,
    telemetry::{NativeDataset, SnapshotCaptureHeader, SourceObservation},
};
use crate::{
    evidence::NativeProjection,
    telemetry::{CollectionDescription, TelemetryRecord},
};
#[cfg(any(engine_owns = "incidents", engine_owns = "conditions"))]
use culprit_check_kit::own_incidents::{IncidentRead, Recorded};
#[cfg(engine_owns = "incidents")]
use culprit_check_kit::own_incidents::{IncidentRow, OwnIncidents, ReplicaSample};
use culprit_check_kit::{incident_limit::Extent, own_incidents::CaptureContext};
use culprit_model::{EngineId, MeasurementScope, i18n::Message};
use culprit_protocol::diagnostic_revision::{Moment, WorkRow};
#[cfg(engine_owns = "incidents")]
use culprit_protocol::own_incidents::{IncidentFamily, OwnIncident};
#[cfg(any(engine_owns = "incidents", engine_owns = "conditions"))]
use culprit_protocol::own_rows::{FactOwner, Lends, RowView};
#[cfg(engine_owns = "incidents")]
use std::marker::PhantomData;
use std::{collections::BTreeMap, sync::LazyLock};

/// The incidents of a capture by the source and the key of their rows.
pub(in crate::telemetry::diagnostics::originals) type ByRow<'a> = BTreeMap<(&'a str, &'a str), EngineIncident>;

/// An engine's answers about its incidents, without the types of its facts.
pub(super) trait IncidentRules: Send + Sync {
    /// The one family that the capture can belong to, and what it measures.
    fn classify(&self, source: &CollectionDescription) -> Option<(ProviderIncidentSource, MeasurementScope)>;
    fn incident(
        &self,
        family: ProviderIncidentSource,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<EngineIncident>;
    fn incidents_of_all<'a>(
        &self,
        family: ProviderIncidentSource,
        source: &CollectionDescription,
        records: &[&'a TelemetryRecord],
    ) -> Option<ByRow<'a>>;
    fn still_says(
        &self,
        incident: &EngineIncident,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<bool>;
    fn moment(
        &self,
        incident: &EngineIncident,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Moment>;
    fn work(
        &self,
        family: ProviderIncidentSource,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<(Vec<String>, WorkRow)>;
    fn is_over(&self, family: ProviderIncidentSource, source: &CollectionDescription, record: &TelemetryRecord)
    -> bool;
    fn verdict(
        &self,
        incident: &EngineIncident,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<OriginalObservationVerdict>;
    fn detail(
        &self,
        incident: &EngineIncident,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Message>;
    fn extent(&self, source: &CollectionDescription, record: &TelemetryRecord) -> Option<Extent>;
    fn context<'a>(&self, original: &'a NativeProjection<'a>) -> Option<Box<dyn CaptureContext + 'a>>;
}

/// `None` for an engine that finds no incidents by itself. The generated list names the others.
pub(super) fn rules_of(engine: &EngineId) -> Option<&'static dyn IncidentRules> {
    static ENGINES: LazyLock<Vec<(EngineId, Box<dyn IncidentRules>)>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(incidents, [EngineFact], placed).into());
    ENGINES.iter().find(|(id, _)| id == engine).map(|(_, rules)| &**rules)
}

/// What the other rows of this capture add to the words about its incidents.
pub(crate) fn capture_context<'a>(original: &'a NativeProjection<'a>) -> Option<Box<dyn CaptureContext + 'a>> {
    rules_of(&original.source().target.engine())?.context(original)
}

#[cfg(engine_owns = "incidents")]
fn placed<Own: 'static>(engine: EngineId, _: fn(Own) -> EngineFact) -> (EngineId, Box<dyn IncidentRules>)
where
    Of<Own>: IncidentRules,
{
    (engine, Box::new(Of::<Own>(PhantomData)))
}

/// The capture as this engine sees it.
#[cfg(any(engine_owns = "incidents", engine_owns = "conditions"))]
pub(in crate::telemetry::diagnostics::originals) fn read_of<Own: FactOwner>(
    source: &CollectionDescription,
) -> Option<IncidentRead<'_, Own, CollectionDescription>>
where
    EngineFact: Lends<Own>,
    Option<Own::Dataset>: From<NativeDataset>,
{
    let snapshot = source.observation.snapshot()?;
    let recorded = match &source.observation {
        SourceObservation::Snapshot { header: None, scope: None, .. } => Recorded::Nothing,
        SourceObservation::Snapshot {
            header: Some(SnapshotCaptureHeader::Acquisition { .. }), scope: None, ..
        } => Recorded::Acquisition,
        SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => {
            Lends::<Own>::lend(scope).map_or(Recorded::Other, Recorded::Scope)
        }
        _ => Recorded::Other,
    };
    Some(IncidentRead { source, dataset: snapshot.dataset.try_map_native(Option::from)?, recorded })
}

#[cfg(any(engine_owns = "incidents", engine_owns = "conditions"))]
pub(in crate::telemetry::diagnostics::originals) fn view_of<Own>(row: &Observation) -> RowView<'_, Own, Observation>
where
    EngineFact: Lends<Own>,
{
    RowView { own: row.body.engine_fact().and_then(Lends::lend), row }
}

#[cfg(engine_owns = "incidents")]
struct Of<Own>(PhantomData<fn() -> Own>);

#[cfg(engine_owns = "incidents")]
type Incident<Own> = <Own as OwnIncidents<CollectionDescription, Observation>>::Incident;
#[cfg(engine_owns = "incidents")]
type Family<Own> = <Incident<Own> as OwnIncident>::Family;

#[cfg(engine_owns = "incidents")]
impl<Own> Of<Own>
where
    Own: OwnIncidents<CollectionDescription, Observation>,
    EngineFact: Lends<Own>,
    Option<Own::Dataset>: From<NativeDataset>,
{
    fn row(record: &TelemetryRecord) -> Option<IncidentRow<'_, Own, Observation>> {
        Some(match record {
            TelemetryRecord::Operational(row) => IncidentRow::Operational(view_of(row)),
            TelemetryRecord::Replication(row) => IncidentRow::Replica {
                source: &row.source,
                sample: match &row.fact {
                    ReplicationFact::Native(sample) => ReplicaSample::Shared(sample),
                    ReplicationFact::Engine(fact) => ReplicaSample::Own(Lends::<Own>::lend(fact)?),
                },
            },
            _ => return None,
        })
    }
}

#[cfg(engine_owns = "incidents")]
impl<Own> IncidentRules for Of<Own>
where
    Own: OwnIncidents<CollectionDescription, Observation> + 'static,
    EngineFact: Lends<Own>,
    Option<Own::Dataset>: From<NativeDataset>,
    for<'a> Option<&'a Family<Own>>: From<&'a ProviderIncidentSource>,
    for<'a> Option<&'a Incident<Own>>: From<&'a EngineIncident>,
    ProviderIncidentSource: From<Family<Own>>,
    EngineIncident: From<Incident<Own>>,
    OriginalObservationVerdict: From<<Incident<Own> as OwnIncident>::Verdict>,
{
    fn classify(&self, source: &CollectionDescription) -> Option<(ProviderIncidentSource, MeasurementScope)> {
        let read = read_of(source)?;
        let mut fitting = Own::families(&read).iter().filter_map(|&family| {
            let measurement = family.measurement(&source.target, &source.partition, &source.source)?;
            Some((family.into(), measurement))
        });
        let found = fitting.next()?;
        fitting.next().is_none().then_some(found)
    }

    fn incident(
        &self,
        family: ProviderIncidentSource,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<EngineIncident> {
        let family = *Option::<&Family<Own>>::from(&family)?;
        Own::incident(family, &read_of(source)?, &Self::row(record)?).map(EngineIncident::from)
    }

    fn incidents_of_all<'a>(
        &self,
        family: ProviderIncidentSource,
        source: &CollectionDescription,
        records: &[&'a TelemetryRecord],
    ) -> Option<ByRow<'a>> {
        let family = *Option::<&Family<Own>>::from(&family)?;
        let rows: Vec<_> = records.iter().map(|record| Some(view_of(record.operational()?))).collect();
        let found = Own::incidents_of_all(family, &read_of(source)?, &rows)?;
        let placed = |(place, incident): (usize, Incident<Own>)| {
            let row = records.get(place)?.operational()?;
            Some(((row.source.as_str(), row.key.as_str()), incident.into()))
        };
        Some(found.into_iter().filter_map(placed).collect())
    }

    fn still_says(
        &self,
        incident: &EngineIncident,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<bool> {
        let incident = Option::<&Incident<Own>>::from(incident)?;
        Own::still_says(incident, &read_of(source)?, &Self::row(record)?)
    }

    fn moment(
        &self,
        incident: &EngineIncident,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Moment> {
        let incident = Option::<&Incident<Own>>::from(incident)?;
        incident.moment(Own::dated_row(&read_of(source)?, &Self::row(record)?))
    }

    fn work(
        &self,
        family: ProviderIncidentSource,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<(Vec<String>, WorkRow)> {
        let family = *Option::<&Family<Own>>::from(&family)?;
        Own::work(family, &read_of(source)?, &Self::row(record)?)
    }

    fn is_over(
        &self,
        family: ProviderIncidentSource,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> bool {
        let asked = Option::<&Family<Own>>::from(&family).zip(read_of(source)).zip(Self::row(record));
        asked.is_some_and(|((&family, read), row)| Own::is_over(family, &read, &row))
    }

    fn verdict(
        &self,
        incident: &EngineIncident,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<OriginalObservationVerdict> {
        let incident = Option::<&Incident<Own>>::from(incident)?;
        Own::verdict(incident, &read_of(source)?, &Self::row(record)?).map(OriginalObservationVerdict::from)
    }

    fn detail(
        &self,
        incident: &EngineIncident,
        source: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Message> {
        let incident = Option::<&Incident<Own>>::from(incident)?;
        Own::detail(incident, &read_of(source)?, &Self::row(record)?)
    }

    fn extent(&self, source: &CollectionDescription, record: &TelemetryRecord) -> Option<Extent> {
        Own::extent(&read_of(source)?, &Self::row(record)?)
    }

    fn context<'a>(&self, original: &'a NativeProjection<'a>) -> Option<Box<dyn CaptureContext + 'a>> {
        let rows = original.records().iter().map(|record| Some(view_of(record.row().record.operational()?)));
        Own::context(&read_of(original.source())?, rows.collect(), original.is_read_complete())
    }
}
