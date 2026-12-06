//! One admitted point capture owns its native source coverage and read qualification.
use super::{
    CollectionTarget, DeliveryProblem, EvidenceCapture, EvidenceFamily, ObjectDefinitionRecord, Observation,
    ObservationBounds, ReplicationObservation, Result, SettingObservation, SharedResourceIdentity, SharedResourceKind,
    SnapshotDataset, SourceOutcome, SourceState, StateSnapshotDescription, StateSourceCoverage, TelemetryRecord,
    TuningObservation, WaitCounterObservation, invalid,
};
use culprit_model::locate_error;

pub(super) struct CapturedState<'a> {
    capture: &'a EvidenceCapture,
    family: EvidenceFamily,
    pub native: &'a StateSnapshotDescription,
    pub coverage: &'a StateSourceCoverage,
}
impl<'a> CapturedState<'a> {
    pub fn new(capture: &'a EvidenceCapture, dataset: SnapshotDataset) -> Result<Self> {
        let family = EvidenceFamily::OperationalSamples;
        let native = native_state(capture, dataset, family)?;
        let [coverage] = native.sources.as_slice() else { return Err(locate_error!(invalid())) };
        Ok(Self { capture, family, native, coverage })
    }

    /// Independent native sources retain their individual coverage within one authenticated capture.
    pub fn sources(capture: &'a EvidenceCapture, dataset: SnapshotDataset) -> Result<Vec<Self>> {
        Self::sources_for(capture, dataset, EvidenceFamily::OperationalSamples)
    }

    pub fn sources_for(
        capture: &'a EvidenceCapture,
        dataset: SnapshotDataset,
        family: EvidenceFamily,
    ) -> Result<Vec<Self>> {
        let native = native_state(capture, dataset, family)?;
        Ok(native.sources.iter().map(|coverage| Self { capture, family, native, coverage }).collect())
    }

    pub fn shared(&self, kinds: &[SharedResourceKind]) -> Result<&'a SharedResourceIdentity> {
        let CollectionTarget::Shared(resource) = &self.capture.source().target else {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        };
        if !kinds.contains(&resource.kind) {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Ok(resource)
    }

    pub fn database(&self) -> Result<&'a crate::DatabaseIdentity> {
        self.capture.source().target.database().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())
    }

    pub fn bounds(&self) -> Result<ObservationBounds> {
        ObservationBounds::new(&self.native.observed_from, &self.native.observed_until)
            .ok_or_else(|| locate_error!(invalid()))
    }

    pub fn rows(&self) -> Result<Vec<&'a crate::Observation>> {
        if self.family != EvidenceFamily::OperationalSamples {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        self.capture
            .records()
            .iter()
            .filter_map(|record| {
                let TelemetryRecord::Operational(observation) = &record.row().record else {
                    return Some(Err(locate_error!(invalid())));
                };
                if observation.source != self.coverage.source {
                    return None;
                }
                Some(Ok(observation))
            })
            .collect()
    }

    /// A focused aggregate keeps its one native row or its independent read gap, never a selected prefix.
    pub fn single_row(&self) -> Result<Option<&'a crate::Observation>> {
        let rows = self.rows()?;
        match rows.as_slice() {
            [] => Ok(None),
            [row] => Ok(Some(*row)),
            _ => Err(locate_error!(invalid())),
        }
    }

    pub fn definitions(&self) -> Result<Vec<&'a ObjectDefinitionRecord>> {
        if self.family != EvidenceFamily::ObjectDefinitions {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        self.capture
            .records()
            .iter()
            .filter_map(|record| {
                let TelemetryRecord::ObjectDefinition(definition) = &record.row().record else {
                    return Some(Err(locate_error!(invalid())));
                };
                (definition.source == self.coverage.source).then_some(Ok(definition))
            })
            .collect()
    }

    pub fn settings(&self) -> Result<Vec<&'a SettingObservation>> {
        if self.family != EvidenceFamily::SettingObservations {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        self.capture
            .records()
            .iter()
            .filter_map(|record| {
                let TelemetryRecord::Setting(row) = &record.row().record else {
                    return Some(Err(locate_error!(invalid())));
                };
                (row.source == self.coverage.source).then_some(Ok(row))
            })
            .collect()
    }
    pub fn replication(&self) -> Result<Vec<&'a ReplicationObservation>> {
        if self.family != EvidenceFamily::ReplicationSamples {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        self.capture
            .records()
            .iter()
            .filter_map(|record| {
                let TelemetryRecord::Replication(observation) = &record.row().record else {
                    return Some(Err(locate_error!(invalid())));
                };
                (observation.source == self.coverage.source).then_some(Ok(observation))
            })
            .collect()
    }

    pub fn wait_counters(&self) -> Result<Vec<&'a WaitCounterObservation>> {
        if self.family != EvidenceFamily::WaitCounterSamples {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        self.capture
            .records()
            .iter()
            .filter_map(|record| {
                let TelemetryRecord::WaitCounter(row) = &record.row().record else {
                    return Some(Err(locate_error!(invalid())));
                };
                (row.source == self.coverage.source).then_some(Ok(row))
            })
            .collect()
    }

    pub fn tuning(&self) -> Result<Vec<&'a TuningObservation>> {
        if self.family != EvidenceFamily::TuningObservations {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        self.capture
            .records()
            .iter()
            .filter_map(|record| {
                let TelemetryRecord::Tuning(observation) = &record.row().record else {
                    return Some(Err(locate_error!(invalid())));
                };
                (observation.source == self.coverage.source).then_some(Ok(observation))
            })
            .collect()
    }

    pub fn outcome(&self, rows: usize) -> Result<SourceOutcome> {
        read_outcome(self.coverage, rows, self.capture.is_read_complete())
    }
}

/// One read qualification policy for authenticated archive selections and original local snapshots.
pub fn read_outcome(coverage: &StateSourceCoverage, rows: usize, read_complete: bool) -> Result<SourceOutcome> {
    if rows > coverage.records as usize {
        return Err(locate_error!(invalid()));
    }
    // A warehouse gap cannot turn an explicitly unavailable native source into a partially read population.
    let readable = match coverage.state {
        SourceState::Collected | SourceState::Empty | SourceState::Partial => true,
        SourceState::Unavailable | SourceState::NotApplicable => false,
    };
    let incomplete_read = readable && (!read_complete || rows != coverage.records as usize);
    Ok(SourceOutcome {
        source: crate::coverage::SourceId::parse(&coverage.source)?,
        state: if incomplete_read { SourceState::Partial } else { coverage.state },
        reason: incomplete_read
            .then(|| crate::LocalizedText::new(crate::message!("engine.collected_resources.incomplete_read"))),
    })
}

fn native_state(
    capture: &EvidenceCapture,
    dataset: SnapshotDataset,
    family: EvidenceFamily,
) -> Result<&StateSnapshotDescription> {
    let native = capture.source().observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    if native.dataset != dataset || dataset.stream() != family.stream() || !capture.families().contains(&family) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    if !capture.source().target.is_valid() || !native.is_valid() {
        return Err(locate_error!(invalid()));
    }
    for record in capture.records() {
        let source: &str = match (&record.row().record, family) {
            (TelemetryRecord::Operational(observation), EvidenceFamily::OperationalSamples)
                if observation.is_valid() =>
            {
                observation.source.as_str()
            }
            (TelemetryRecord::ObjectDefinition(definition), EvidenceFamily::ObjectDefinitions)
                if definition.is_valid() =>
            {
                &definition.source
            }
            (TelemetryRecord::Tuning(observation), EvidenceFamily::TuningObservations) if observation.is_valid() => {
                &observation.source
            }
            (TelemetryRecord::Replication(observation), EvidenceFamily::ReplicationSamples)
                if observation.is_valid() =>
            {
                &observation.source
            }
            (TelemetryRecord::Setting(row), EvidenceFamily::SettingObservations) if row.is_valid() => &row.source,
            (TelemetryRecord::WaitCounter(row), EvidenceFamily::WaitCounterSamples)
                if row.is_valid_for(capture.source().target.engine()) && row.fits_source(capture.source()) =>
            {
                &row.source
            }
            _ => return Err(locate_error!(invalid())),
        };
        if !native.sources.iter().any(|coverage| coverage.source == source) {
            return Err(locate_error!(invalid()));
        }
    }
    Ok(native)
}

#[cfg(test)]
#[test]
fn an_unread_point_is_partial_while_observed_empty_and_denied_stay_distinct() {
    let empty = StateSourceCoverage::observed("fixture".into(), 0, true);
    let point = StateSourceCoverage::observed("fixture".into(), 1, true);
    let denied = StateSourceCoverage::unavailable("fixture".into(), crate::ErrorCode::PermissionDenied, None);
    assert_eq!(read_outcome(&empty, 0, true).unwrap().state, SourceState::Empty);
    assert_eq!(read_outcome(&point, 0, false).unwrap().state, SourceState::Partial);
    assert_eq!(read_outcome(&denied, 0, false).unwrap().state, SourceState::Unavailable);
    assert!(read_outcome(&empty, 1, true).is_err());
}
