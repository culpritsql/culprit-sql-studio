//! Incidents that an engine finds by itself in a sealed capture. Classification never opens a connection.
use super::{
    CollectionDescription, CounterIncidentInterval, Deserialize, ReplicationPressureTrigger, Serialize, TS,
    TelemetryRecord,
};
use culprit_check_kit::incident_limit::{DeclaredTrouble, Extent, IncidentLimit, LimitedIncident};
use culprit_check_kit::replication::OwnGauge;
use culprit_protocol::diagnostic_revision::{Moment, NativeIncident};

mod own;
mod presentation;
mod recovery;
#[cfg(test)]
mod replication_tests;
#[cfg(test)]
mod sequences_tests;
mod source;
mod verdict;

pub(super) use own::ByRow;
pub(crate) use own::capture_context;
#[cfg(engine_owns = "conditions")]
pub(super) use own::{read_of, view_of};
pub(super) use source::shared_extent;

culprit_knowledge_roster::engine_incidents! {
    /// The captures in which an engine finds incidents by itself.
    #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    #[ts(export)]
    #[engine_owners(owner = Self::owner)]
    pub enum ProviderIncidentSource;
    /// An incident that only its own engine knows. Its fields already say which one it is.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    #[ts(export)]
    pub enum EngineIncident;
    /// The reason that the server itself gave for an incident.
    #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(untagged)]
    #[ts(export)]
    pub enum OriginalObservationVerdict
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[engine_owners(owner = Self::admission_owner)]
pub enum ProviderIncident {
    ReplicationPressure {
        trigger: Box<ReplicationPressureTrigger>,
    },
    #[serde(untagged)]
    Engine(EngineIncident),
}

impl LimitedIncident for ProviderIncident {
    fn incident_limit(&self) -> IncidentLimit {
        match self {
            Self::ReplicationPressure { trigger } => trigger.gauge.incident_limit(),
            Self::Engine(incident) => incident.known().incident_limit(),
        }
    }

    fn incident_extent(&self) -> Extent {
        match self {
            Self::ReplicationPressure { trigger } => Extent::of_bytes(Some(trigger.confirmation.value.get())),
            Self::Engine(incident) => incident.known().incident_extent(),
        }
    }
}

#[cfg_attr(
    not(engine_owns = "incidents"),
    expect(unreachable_code, reason = "The native incident family has no variants.")
)]
impl ProviderIncident {
    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        self.source().owner()
    }

    pub(in crate::telemetry) fn counter_interval(&self) -> Option<CounterIncidentInterval<'_>> {
        let Self::Engine(incident) = self else { return None };
        CounterIncidentInterval::of(incident)
    }

    /// Neither report consumers nor lifecycle rules dispatch by engine.
    pub fn native(&self) -> &dyn NativeIncident {
        match self {
            Self::ReplicationPressure { trigger } => &**trigger,
            Self::Engine(incident) => incident.known(),
        }
    }

    pub(super) fn declared(&self) -> DeclaredTrouble {
        let native = self.native();
        DeclaredTrouble {
            of: native.trouble_of(),
            limit: self.incident_limit(),
            responsible: native.responsible(),
            trigger: native.trigger(),
            over: native.recovery_policy(),
        }
    }

    /// Match the original row at readback. Deriving a condition that depends on a complete roster
    /// or a predecessor still requires the authenticated capture or pair of captures.
    pub(super) fn matches_point(&self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        if ProviderIncidentSource::classify(source).is_none_or(|(kind, _)| kind != self.source()) {
            return false;
        }
        if let Some(interval) = self.counter_interval() {
            return interval.matches_after(source, row);
        }
        match self {
            Self::ReplicationPressure { trigger } => trigger.persists(source, row),
            Self::Engine(incident) => own::rules_of(&source.target.engine())
                .and_then(|rules| rules.still_says(incident, source, row))
                .unwrap_or_else(|| {
                    Self::from_record(self.source(), source, row).is_some_and(|shown| self.shows_again(&shown))
                }),
        }
    }

    /// Whether a row that shows `other` belongs to this incident. A moment comes again to the same subject.
    fn shows_again(&self, other: &Self) -> bool {
        match (self.native().happens_to(), other.native().happens_to()) {
            (Some(one), Some(another)) => {
                one == another && self.native().trigger().name() == other.native().trigger().name()
            }
            _ => self == other,
        }
    }

    pub(super) fn moment(&self, source: &CollectionDescription, record: &TelemetryRecord) -> Option<Moment> {
        let Self::Engine(incident) = self else { return None };
        own::rules_of(&source.target.engine())?.moment(incident, source, record)
    }

    pub(super) fn source(&self) -> ProviderIncidentSource {
        match self {
            Self::Engine(incident) => incident.family(),
            Self::ReplicationPressure { trigger } => trigger.gauge.incident_family(),
        }
    }

    /// The incident that this row shows by itself.
    pub(super) fn from_record(
        family: ProviderIncidentSource,
        header: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Self> {
        let source = match record {
            TelemetryRecord::Operational(row) => row.source.as_str(),
            TelemetryRecord::Replication(row) if row.fits_source(header) => row.source.as_str(),
            _ => return None,
        };
        if !header.observation.snapshot()?.accepts(record.stream(), source) {
            return None;
        }
        let incident = own::rules_of(&header.target.engine())?.incident(family, header, record)?;
        (incident.family() == family && incident.known().is_valid()).then_some(Self::Engine(incident))
    }
}
