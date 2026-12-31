//! A last-failure clock is positive evidence only for the same counter generation.
use super::PostgresIncidentFamily;
use crate::catalog_scan::{SEQUENCE_OBJECT, SEQUENCES_SOURCE};
use crate::diagnostic_incident::PostgresDiagnosticIncident;
use crate::operational::{ARCHIVER_SOURCE, SESSIONS_SOURCE};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, HappenedAt, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::catalog::NativeCatalogCounters;
use culprit_model::{
    derived_diagnosis::DerivedPartKind, i18n::MessageValue, ids::valid_evidence_key as valid_key, message,
};
use culprit_protocol::{
    NativeRecordIdentity,
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{AfterRestart, IncidentRecovery, Moment, OldMoment, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use std::collections::BTreeMap;
use ts_rs::TS;

#[cfg(test)]
use culprit_model::NativeIdentity;
use culprit_model::native_counters::{CounterNature, CounterUnit, NativeCounterSet};
use culprit_model::{Counter, MeasurementScope, ObservationBounds, ResetMarker, UtcInstant, time::canonical_time};

pub enum FailurePopulation<'a> {
    Database(&'a str),
    Archiver,
}

/// The server found damaged data.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ChecksumFailure {
    pub at: UtcInstant,
}

impl DeclaredCase for ChecksumFailure {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        opened_by: crate::questions::OPERATIONAL,
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("the data may be damaged"),
        responsible: crate::who::DAMAGED_DATA,
        names: &[],
        // Damaged pages stay a finding for as long as the server counts them.
        over: IncidentRecovery::Moment(OldMoment::ShownElsewhere(HappenedAt::Kept(|case| Moment::at(&case.at)))),
        shown_by: |_| Some(Extent::default()),
        words: CaseWords {
            title: |case| {
                message!("core.engines.postgres.checksum_failed", at = MessageValue::Timestamp(case.at.to_string()))
            },
            next_step: |_| message!("incident.native.checksum.next"),
            verify: |_| message!("incident.native.checksum.verify"),
        },
    };
}

impl IncidentCase for ChecksumFailure {
    type Incident = PostgresDiagnosticIncident;

    fn family(&self) -> PostgresIncidentFamily {
        PostgresIncidentFamily::Database
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(SESSIONS_SOURCE)
    }

    /// It doesn't say enough to name its row.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(Vec::new())
    }
}

/// The server couldn't archive a file of its log.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ArchiveFailure {
    pub at: UtcInstant,
    pub wal: String,
}

impl DeclaredCase for ArchiveFailure {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: &[Opener::Read("postgres.instance-operational", First::All("The server has one archiver."))],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("without its archive the server fills its disk"),
        responsible: crate::who::ARCHIVING,
        // The name of the process in `pg_stat_activity`. `pg_stat_archiver` says that it failed, and on which file.
        names: &[Names::Part {
            kind: DerivedPartKind::Maintenance,
            shown_by: PartEvidence::EngineReported,
            name: |case| Some(PartName::new("archiver").on(&case.wal)),
        }],
        over: IncidentRecovery::Listed(AfterRestart::GoesOn),
        shown_by: |case| valid_key(&case.wal).then(Extent::default),
        words: CaseWords {
            title: |case| {
                message!(
                    "core.engines.postgres.archive_failed",
                    at = MessageValue::Timestamp(case.at.to_string()),
                    wal = MessageValue::name(&case.wal)
                )
            },
            next_step: |_| message!("incident.native.archive.next"),
            verify: |_| message!("incident.native.archive.verify"),
        },
    };
}

impl IncidentCase for ArchiveFailure {
    type Incident = PostgresDiagnosticIncident;

    fn family(&self) -> PostgresIncidentFamily {
        PostgresIncidentFamily::Archiver
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(ARCHIVER_SOURCE)
    }

    /// It doesn't say enough to name its row.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    /// The file that waits for its archive changes while the trouble goes on.
    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(Vec::new())
    }
}

pub fn qualified_sequence(
    source: &str,
    point: &NativeCatalogCounters,
) -> Option<culprit_model::resources::SequenceCapacity> {
    let identity = &point.catalog.identity;
    let properties = &point.catalog.properties;
    if source != SEQUENCES_SOURCE
        || point.catalog.object_type != SEQUENCE_OBJECT
        || !positive(&identity.id)
        || !positive(identity.qualifiers.get("database_oid")?)
        || !matches!(properties.get("cycle")?.as_str(), "f" | "false" | "t" | "true")
    {
        return None;
    }
    crate::catalog_scan::project_sequence(properties)
}

/// Whether the server has archived a file after the last one that it couldn't archive.
pub fn archives_again(source: &str, counters: &NativeCounterSet) -> bool {
    let time = |name| counters.properties.get(name).and_then(|at| UtcInstant::parse(at).ok());
    source == ARCHIVER_SOURCE
        && counters.identity.id == source
        && counters.scope == MeasurementScope::Server
        && time("last_archived_time")
            .is_some_and(|archived| time("last_failed_time").is_none_or(|failed| archived > failed))
}

/// A file that couldn't be archived and got there later is no failure any more.
pub fn recorded_failure(
    population: FailurePopulation<'_>,
    source: &str,
    counters: &NativeCounterSet,
    observed_until: &str,
) -> Option<PostgresDiagnosticIncident> {
    if counters.identity.id != source {
        return None;
    }
    let (counter, last_failure) = match population {
        FailurePopulation::Database(database)
            if source == SESSIONS_SOURCE
                && counters.scope == MeasurementScope::Database
                && counters.properties.get("datname")?.as_str() == database
                && positive(counters.identity.qualifiers.get("dbid")?) =>
        {
            ("checksum_failures", "checksum_last_failure")
        }
        FailurePopulation::Archiver
            if source == ARCHIVER_SOURCE
                && counters.scope == MeasurementScope::Server
                && !archives_again(source, counters) =>
        {
            ("failed_count", "last_failed_time")
        }
        _ => return None,
    };
    let sample = counters.sample(counter, source, counter, CounterUnit::Count, CounterNature::Cumulative)?;
    let count = sample.value.integer()?;
    let reset = &sample.reset;
    let at = canonical_time(counters.properties.get(last_failure)?).ok()?;
    let boot = counters.identity.qualifiers.get("postmaster_started_at")?;
    if count == 0
        || !ObservationBounds::new(boot, observed_until)?.contains(&at)
        || matches!(reset, ResetMarker::At(reset) if ObservationBounds::new(reset, &at).is_none())
    {
        return None;
    }
    let at = at.try_into().ok()?;
    Some(match population {
        FailurePopulation::Database(_) => PostgresDiagnosticIncident::ChecksumFailure(ChecksumFailure { at }),
        FailurePopulation::Archiver => {
            let wal = counters.properties.get("last_failed_wal")?.clone();
            PostgresDiagnosticIncident::ArchiveFailure(ArchiveFailure { at, wal })
        }
    })
}

fn positive(value: &str) -> bool {
    Counter::parse(value).is_ok_and(|value| value.get() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_checksum_failure_requires_positive_counts_in_the_same_database_and_generation() {
        let native = NativeIdentity::new("pg_stat_database")
            .qualified("dbid", "7")
            .qualified("postmaster_started_at", "2020-01-01T10:00:00Z");
        let properties = BTreeMap::from([
            ("datname".into(), "invoice".into()),
            ("checksum_last_failure".into(), "2020-01-01T11:00:00Z".into()),
        ]);
        let mut counters = NativeCounterSet {
            identity: native,
            scope: MeasurementScope::Database,
            properties,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
        };
        let source = "pg_stat_database";
        let until = "2020-01-01T12:00:00Z";
        let reset = ResetMarker::At("2020-01-01T11:00:01Z".into());
        for (database, measurement, expected) in [
            ("invoice", Some((1, &ResetMarker::Unknown)), true),
            ("invoice", Some((0, &ResetMarker::Unknown)), false),
            ("invoice", Some((1, &reset)), false),
            ("invoice", None, false),
            ("other", Some((1, &ResetMarker::Unknown)), false),
        ] {
            counters.counters = measurement
                .into_iter()
                .map(|(value, reset)| {
                    let mut sample = culprit_model::native_counters::NativeCounterSample::gauge(
                        "checksum_failures",
                        value,
                        CounterUnit::Count,
                        MeasurementScope::Database,
                        source,
                        "checksum_failures",
                    );
                    sample.nature = CounterNature::Cumulative;
                    sample.reset = reset.clone();
                    sample
                })
                .collect();
            let failure = recorded_failure(FailurePopulation::Database(database), source, &counters, until);
            assert_eq!(matches!(failure, Some(PostgresDiagnosticIncident::ChecksumFailure(_))), expected);
        }
    }
}

#[cfg(test)]
mod evidence_tests;
