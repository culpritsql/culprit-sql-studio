//! Host wire bindings for settled MySQL captures.

use super::FrozenObservation;
use crate::{
    Observation, Result,
    facts::{EngineFact, MysqlFact},
    telemetry::{
        CollectionDescription, CollectionTarget, MysqlDataset, SnapshotDataset, SourceContinuity, SourceObservation,
        SourcePartition, StateSnapshotDescription, StateSourceCoverage, TelemetryRecord,
    },
};
use culprit_mysql_knowledge::{frozen_capture::FrozenCapture, reads::sources};

pub fn bind_mysql_frozen(capture: FrozenCapture) -> Result<FrozenObservation> {
    match capture {
        FrozenCapture::ErrorLog { snapshot, complete_scope } => {
            let records = snapshot.observations.len() as u32;
            let resource = snapshot.resource.ok_or_else(super::invalid_source)?;
            let source = sources::NATIVE_FAILURES.name;
            let description = CollectionDescription {
                target: CollectionTarget::Shared(resource),
                partition: SourcePartition::Target,
                source: "mysql-error-log".into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                    dataset: SnapshotDataset::NativeFailures,
                    observed_from: snapshot.observed_from,
                    observed_until: snapshot.observed_until,
                    records,
                    sources: vec![StateSourceCoverage::observed(source.into(), records, complete_scope)],
                }),
            };
            let records = snapshot
                .observations
                .into_iter()
                .map(|row| {
                    Ok(TelemetryRecord::Operational(Observation::engine_sample(
                        source,
                        row.key()?,
                        EngineFact::Mysql(MysqlFact::MysqlErrorLog(Box::new(row))),
                    )))
                })
                .collect::<Result<_>>()?;
            Ok(FrozenObservation { description, records })
        }
        FrozenCapture::SessionMemory { snapshot, coverage } => {
            let description = CollectionDescription {
                target: CollectionTarget::Shared(snapshot.resource),
                partition: SourcePartition::Target,
                source: "mysql-session-memory".into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                    dataset: SnapshotDataset::Mysql(MysqlDataset::SessionMemory),
                    observed_from: snapshot.observed_from,
                    observed_until: snapshot.observed_until,
                    records: snapshot.observations.len() as u32,
                    sources: vec![coverage],
                }),
            };
            let records = snapshot
                .observations
                .into_iter()
                .map(|row| {
                    Ok(TelemetryRecord::Operational(Observation::engine_sample(
                        sources::SESSION_MEMORY.name,
                        row.key()?,
                        EngineFact::Mysql(MysqlFact::SessionMemory(Box::new(row))),
                    )))
                })
                .collect::<Result<_>>()?;
            Ok(FrozenObservation { description, records })
        }
    }
}
