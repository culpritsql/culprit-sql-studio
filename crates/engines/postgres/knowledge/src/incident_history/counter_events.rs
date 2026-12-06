//! A last-failure clock is positive evidence only for the same counter generation.
use std::collections::BTreeMap;

use culprit_model::{Counter, MeasurementScope, NativeIdentity, ObservationBounds, ResetMarker, time::canonical_time};

pub enum FailurePopulation<'a> {
    Database(&'a str),
    Archiver,
}

pub struct OriginalCounters<'a> {
    pub source: &'a str,
    pub identity: &'a NativeIdentity,
    pub scope: MeasurementScope,
    pub properties: &'a BTreeMap<String, String>,
    pub observed_until: &'a str,
}

pub enum CounterFailure {
    Checksum { at: String },
    Archive { at: String, wal: String },
}

pub fn qualified_sequence(
    identity: &NativeIdentity,
    properties: &BTreeMap<String, String>,
) -> Option<culprit_model::resources::SequenceCapacity> {
    if !positive(&identity.id)
        || !positive(identity.qualifiers.get("database_oid")?)
        || !matches!(properties.get("cycle")?.as_str(), "f" | "false")
    {
        return None;
    }
    crate::catalog_scan::project_sequence(properties)
}

impl OriginalCounters<'_> {
    pub fn failure<'a>(
        &self,
        population: FailurePopulation<'_>,
        cumulative_count: impl FnOnce(&str) -> Option<(u64, &'a ResetMarker)>,
    ) -> Option<CounterFailure> {
        if self.identity.id != self.source {
            return None;
        }
        let (counter, last_failure) = match population {
            FailurePopulation::Database(database)
                if self.source == "pg_stat_database"
                    && self.scope == MeasurementScope::Database
                    && self.properties.get("datname")?.as_str() == database
                    && positive(self.identity.qualifiers.get("dbid")?) =>
            {
                ("checksum_failures", "checksum_last_failure")
            }
            FailurePopulation::Archiver
                if self.source == "pg_stat_archiver" && self.scope == MeasurementScope::Server =>
            {
                ("failed_count", "last_failed_time")
            }
            _ => return None,
        };
        let (count, reset) = cumulative_count(counter)?;
        let at = canonical_time(self.properties.get(last_failure)?).ok()?;
        let boot = self.identity.qualifiers.get("postmaster_started_at")?;
        if count == 0
            || !ObservationBounds::new(boot, self.observed_until)?.contains(&at)
            || matches!(reset, ResetMarker::At(reset) if ObservationBounds::new(reset, &at).is_none())
        {
            return None;
        }
        Some(match population {
            FailurePopulation::Database(_) => CounterFailure::Checksum { at },
            FailurePopulation::Archiver => {
                CounterFailure::Archive { at, wal: self.properties.get("last_failed_wal")?.clone() }
            }
        })
    }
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
        let original = OriginalCounters {
            source: "pg_stat_database",
            identity: &native,
            scope: MeasurementScope::Database,
            properties: &properties,
            observed_until: "2020-01-01T12:00:00Z",
        };
        let reset = ResetMarker::At("2020-01-01T11:00:01Z".into());
        for (database, measurement, expected) in [
            ("invoice", Some((1, &ResetMarker::Unknown)), true),
            ("invoice", Some((0, &ResetMarker::Unknown)), false),
            ("invoice", Some((1, &reset)), false),
            ("invoice", None, false),
            ("other", Some((1, &ResetMarker::Unknown)), false),
        ] {
            let failure = original.failure(FailurePopulation::Database(database), |key| {
                assert_eq!(key, "checksum_failures");
                measurement
            });
            assert_eq!(matches!(failure, Some(CounterFailure::Checksum { .. })), expected);
        }
    }
}
