//! Whose counters a read has.
use crate::{DiagnosticInputIneligibility, QueryIdGeneration, SourcePartition};
use culprit_model::{
    TelemetryInterval, UtcInstant, coverage::StateSourceCoverage, derived_diagnosis::CollectedQueryPopulation,
};

/// The read of an engine that has what each statement did, so that its hours can be ranked.
pub struct CountedSource {
    pub name: &'static str,
    /// Whose counters a read of this partition has. Refused if the read can't say which server it was, because then
    /// nobody can add up two of them.
    pub history: fn(&SourcePartition) -> Result<CountedHistory, DiagnosticInputIneligibility>,
    pub numbers: CountedNumbers,
}

/// What the numbers of one read are about.
#[derive(Clone, Copy)]
pub enum CountedNumbers {
    /// The server only adds up, so they are what was done since the read before. The rows say when that was.
    SinceReadBefore,
    /// The server has a log with each run, and a report reads the end of it beside other things. It has what was done in
    /// each full part of an hour there. The next report has some of these parts again.
    InParts(LoggedParts),
}

#[derive(Clone, Copy)]
pub struct LoggedParts {
    /// What the report calls the read of the log. The hours have this name too, because the report has others.
    pub log: &'static str,
    /// The parts that the log had for certain, the oldest first. Each begins where the one before it ends, and none is
    /// about two hours. It gets when the report began, and how far the log was read.
    pub of_read: fn(&UtcInstant, &StateSourceCoverage) -> Vec<TelemetryInterval>,
}

/// Two reads with the same answer count the same statements under the same IDs. A restart of the server doesn't change it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountedHistory {
    /// The server that counts, because each one has only its own work.
    pub population: CollectedQueryPopulation,
    pub query_ids: QueryIdGeneration,
}

impl CountedHistory {
    /// For an engine whose servers have an ID each. The namespace of that ID says where a statement keeps its own.
    pub fn of_server(partition: &SourcePartition) -> Result<Self, DiagnosticInputIneligibility> {
        let server = match partition {
            SourcePartition::InstanceLocal { member: Some(server), .. } if server.is_valid() => server,
            _ => return Err(DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable),
        };
        Ok(Self {
            population: CollectedQueryPopulation::Population { identity: server.native.clone() },
            query_ids: QueryIdGeneration::Known { id: server.namespace.id.clone() },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{EngineId, NativeIdentity, SharedResourceIdentity, SharedResourceKind};

    #[test]
    fn only_a_known_server_has_a_history() {
        let server = SharedResourceIdentity {
            engine: EngineId::from_static("test-owner"),
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("one-cluster"),
            native: NativeIdentity::new("one-server"),
        };
        let of = |member| {
            CountedHistory::of_server(&SourcePartition::InstanceLocal { member, epoch: Some("first-start".into()) })
        };
        let known = of(Some(server.clone())).unwrap();
        assert_eq!(known.query_ids, QueryIdGeneration::Known { id: "one-cluster".into() });
        assert_eq!(known.population, CollectedQueryPopulation::Population { identity: server.native });
        let unknown = Err(DiagnosticInputIneligibility::DatabaseReadOwnerUnavailable);
        assert_eq!((of(None), CountedHistory::of_server(&SourcePartition::Target)), (unknown.clone(), unknown));
    }
}
