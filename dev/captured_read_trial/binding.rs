//! Bind the row-level security predicates of one database to the installed snapshot format.
use super::capture_binding::{CaptureBinding, require_snapshot};
use super::{EngineFact, MssqlFact};
use crate::{Observation, ObservationBody, read_adapter::FrozenObservation, telemetry::*};
use culprit_model::{Result, time::SourceContinuity};
use culprit_mssql::catalog::reads::security_predicates::{SOURCE, SecurityPredicateFrame, SecurityPredicatesRequest};
use culprit_mssql_portable::capture::MssqlDataset;

const DATASET: SnapshotDataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::SecurityPredicates));

impl CaptureBinding for SecurityPredicatesRequest {
    type Frame = SecurityPredicateFrame;
    const ENVELOPE_BYTES: Option<usize> = Some(super::STATE_RECORD_ENVELOPE_BYTES);

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        require_snapshot(request, DATASET)?;
        Ok(Self)
    }

    fn bind(frame: SecurityPredicateFrame, _: &CollectionRequest) -> Result<FrozenObservation> {
        let records = frame
            .predicates
            .into_iter()
            .map(|predicate| {
                Ok(TelemetryRecord::Operational(Observation::sample(
                    SOURCE,
                    predicate.key()?,
                    ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlSecurityPredicate(Box::new(predicate)))),
                )))
            })
            .collect::<Result<Vec<_>>>()?;
        let snapshot = StateSnapshotDescription {
            dataset: DATASET,
            records: u32::try_from(records.len()).map_err(|_| culprit_mssql::row::invalid_data())?,
            observed_from: frame.window.observed_from.into_string(),
            observed_until: frame.window.observed_until.into_string(),
            sources: vec![frame.coverage],
        };
        let observation = match frame.local {
            true => SourceObservation::local_resource(snapshot, true),
            false => SourceObservation::plain_snapshot(snapshot),
        };
        Ok(FrozenObservation {
            records,
            description: CollectionDescription {
                target: frame.target,
                partition: frame.partition,
                source: "security-predicate-state".into(),
                continuity: SourceContinuity::Unverified,
                observation,
            },
        })
    }
}
