//! A source read is a new acquisition. Its focused source scope includes the question key,
//! so neither the original capture nor the original scope can be the result's receipt.
use super::SameAs;
use crate::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, LocalResourceReadScope, NativeReadContext, NativeRecordIdentity,
};
use culprit_model::{EngineId, ObservationBounds, Result, SourceState};

/// Shared input for a native answer. The host authenticates the two exports and coverage.
/// Each answer still proves its own native scope, timing and participant on construction and replay.
pub struct SnapshotReceipts {
    pub basis: DiagnosticEvidenceRef,
    pub basis_context: NativeReadContext,
    pub result: DiagnosticCaptureRef,
    pub result_context: NativeReadContext,
    pub source_state: SourceState,
}

impl DiagnosticEvidenceRef {
    /// A single-point read has no later ordinal, even when the response is partial.
    /// Receipt validity also binds the operational identity to the declared stream.
    pub fn singleton_operational_key(&self, source: &str) -> Option<&str> {
        match &self.native_key {
            NativeRecordIdentity::Operational { source: recorded, key }
                if recorded == source && self.row_ordinal == 0 && self.is_valid() =>
            {
                Some(key)
            }
            _ => None,
        }
    }
}

impl DiagnosticCaptureRef {
    /// The original source may have stopped before or after producing its only point.
    pub fn admits_operational_singleton(
        &self,
        source: &str,
        state: SourceState,
        observation: Option<&DiagnosticEvidenceRef>,
    ) -> bool {
        match observation {
            Some(point) => {
                matches!(state, SourceState::Collected | SourceState::Partial)
                    && point.belongs_to(self)
                    && point.singleton_operational_key(source).is_some()
            }
            None => match state {
                SourceState::Collected => false,
                SourceState::Partial | SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => {
                    true
                }
            },
        }
    }

    pub fn is_source_result_for(&self, basis: &DiagnosticEvidenceRef) -> bool {
        self.is_valid()
            && basis.is_valid()
            && self.capture != basis.capture
            && self.source_scope_id != basis.source_scope_id
    }

    /// The caller still proves the logical namespace or shared resource of this engine's read.
    pub fn follows_native_read(
        &self,
        engine: EngineId,
        basis: &DiagnosticEvidenceRef,
        original: &NativeReadContext,
        execution: &NativeReadContext,
    ) -> bool {
        self.is_source_result_for(basis)
            && execution.target.engine() == engine
            && original.target.engine() == engine
            && ObservationBounds::new(&original.observed_until, &execution.observed_from).is_some()
    }

    /// The answer comes from the database, member and process of the original. Only the answer has to know the role. If the
    /// server hides its start, the answer had to show when it came in that it's still the same process.
    pub fn follows_local_read(
        &self,
        engine: EngineId,
        basis: &DiagnosticEvidenceRef,
        original: &NativeReadContext,
        execution: &NativeReadContext,
    ) -> bool {
        let place = LocalResourceReadScope::for_question(SameAs::Run, execution);
        self.follows_read_at(place, (engine, basis), original, execution)
    }

    /// The same for a node of a cluster in which every node writes. It has no role to know.
    pub fn follows_node_read(
        &self,
        engine: EngineId,
        basis: &DiagnosticEvidenceRef,
        original: &NativeReadContext,
        execution: &NativeReadContext,
    ) -> bool {
        let place = LocalResourceReadScope::of_a_node(SameAs::Run, execution);
        self.follows_read_at(place, (engine, basis), original, execution)
    }

    fn follows_read_at(
        &self,
        place: Result<LocalResourceReadScope>,
        (engine, basis): (EngineId, &DiagnosticEvidenceRef),
        original: &NativeReadContext,
        execution: &NativeReadContext,
    ) -> bool {
        self.follows_native_read(engine, basis, original, execution)
            && execution.target == original.target
            && place.is_ok_and(|scope| scope.matches_original_context(original))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{REPRESENTATION_VERSION, SourcePartition, TelemetryStream, batch_id};
    use culprit_model::{
        CaptureIdentity, CaptureRevision, DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
        plan::digest,
    };

    const ENGINE: EngineId = EngineId::from_static("primary");

    fn row(read: &str) -> DiagnosticEvidenceRef {
        let revision = CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence: "1".into() };
        DiagnosticEvidenceRef {
            origin: Default::default(),
            batch_id: batch_id(read, TelemetryStream::OperationalSamples).unwrap(),
            capture: CaptureIdentity { observation_id: read.into(), revision: Some(revision) },
            manifest_sha256: digest(b"manifest").into(),
            source_scope_id: digest(read.as_bytes()),
            stream: TelemetryStream::OperationalSamples,
            native_key: NativeRecordIdentity::Operational { source: "samples".into(), key: read.into() },
            record_id: digest(b"record").into(),
            payload_sha256: digest(b"payload").into(),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: 0,
        }
    }

    /// One second of the minute that begins at 12:00.
    fn read(database: &str, epoch: &str, second: u32, database_writable: Option<bool>) -> NativeReadContext {
        let member = SharedResourceIdentity {
            engine: ENGINE,
            kind: SharedResourceKind::Node,
            namespace: NativeIdentity::new("cluster"),
            native: NativeIdentity::new("member"),
        };
        NativeReadContext {
            target: DatabaseIdentity::server(ENGINE, database, "fixture.invalid", 5432, None).into(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some(epoch.into()) },
            observed_from: format!("2026-11-15T12:00:{second:02}Z"),
            observed_until: format!("2026-11-15T12:00:{:02}Z", second + 1),
            database_writable,
        }
    }

    #[test]
    fn an_answer_comes_later_from_the_database_and_the_run_of_the_row() {
        let (basis, result) = (row("look"), row("answer").capture_ref());
        type Follows =
            fn(&DiagnosticCaptureRef, EngineId, &DiagnosticEvidenceRef, &NativeReadContext, &NativeReadContext) -> bool;
        let kinds: [(Follows, Option<bool>); 2] =
            [(DiagnosticCaptureRef::follows_local_read, Some(true)), (DiagnosticCaptureRef::follows_node_read, None)];
        for (follows, role) in kinds {
            let original = read("orders", "started", 10, role);
            let answers = |execution: NativeReadContext| follows(&result, ENGINE, &basis, &original, &execution);
            assert!(answers(read("orders", "started", 20, role)));
            for (execution, why) in [
                (read("orders", "started", 5, role), "before the row"),
                (read("another", "started", 20, role), "another database"),
                (read("orders", "started again", 20, role), "another run"),
            ] {
                assert!(!answers(execution), "{why}");
            }
        }
        let (original, copy) = (read("orders", "started", 10, Some(true)), read("orders", "started", 20, Some(false)));
        assert!(!result.follows_local_read(ENGINE, &basis, &original, &copy), "another role");
    }
}
