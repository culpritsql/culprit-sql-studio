use culprit_model::{RedactionToken, SensitiveValue};

/// Render a sensitive label in a shared artifact. For a typed field, use
/// [SensitiveValue::redact_for_share] to preserve the equality operand in the wire value.
pub fn shared_sensitive_label(value: &SensitiveValue) -> &str {
    value.token.as_ref().map(RedactionToken::as_str).unwrap_or("[redacted]")
}

#[cfg(test)]
mod tests {
    use super::{RedactionToken, SensitiveValue, shared_sensitive_label};

    #[test]
    fn shared_labels_never_take_plain_text_as_identity() {
        let unstamped = SensitiveValue { token: None, plain: Some("private label".into()) };
        let empty = unstamped.clone().into_shared();
        assert_eq!(shared_sensitive_label(&unstamped), "[redacted]");
        assert_eq!(shared_sensitive_label(&empty), "[redacted]");
        assert!(!unstamped.matches_token_in_same_workspace(&empty));
    }

    #[test]
    fn sharing_an_admitted_label_preserves_original_capture_ids_keys_and_digest() {
        use crate::{MeasurementScope, Observation, ObservationBody, telemetry::*};

        let native_id = "instance-41";
        let native = NativeIdentity::new(native_id);
        let target = SharedResourceIdentity {
            engine: crate::engine_ids::MSSQL,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("namespace-7"),
            native: native.clone(),
        };
        let source = "private-native-reader";
        let description = CollectionDescription {
            target: CollectionTarget::Shared(target.clone()),
            partition: SourcePartition::InstanceLocal { member: Some(target), epoch: Some("epoch-3".into()) },
            source: source.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Operational,
                observed_from: "2026-11-18T12:00:00Z".into(),
                observed_until: "2026-11-18T12:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(source.into(), 1)],
            }),
        };
        let sample = NativeCounterSet {
            identity: native,
            scope: MeasurementScope::Server,
            counters: vec![NativeCounterSample::gauge(
                "count",
                1,
                CounterUnit::Count,
                MeasurementScope::Server,
                "catalog",
                "entries",
            )],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: Default::default(),
        };
        let observation =
            Observation::sample(source, sample.key().unwrap(), ObservationBody::CounterSet(Box::new(sample)));
        let capture = CaptureIdentity {
            observation_id: "a".repeat(32),
            revision: Some(CaptureRevision {
                outbox_id: "test-outbox".into(),
                owner_epoch: "1".into(),
                sequence: "1".into(),
            }),
        };
        let roster = culprit_portable_roster::builtin_roster();
        let exported = ExportedRecord::new_in(
            &description,
            &capture,
            TelemetryRecord::Operational(observation.clone()),
            crate::test_support::engine(&roster, &description.target.engine()),
        )
        .unwrap();
        let reference = DiagnosticCaptureRef {
            capture,
            manifest_sha256: digest(b"immutable manifest"),
            source_scope_id: description.captured_range().unwrap().scope_id,
        };
        let position = CapturedSnapshotPosition::from_export(&exported, 0).unwrap();
        let original =
            CapturedOperationalRead::captured(description, reference, vec![position], vec![observation], true).unwrap();
        let before = serde_json::to_vec(&original).unwrap();
        let references = original.captured_references().unwrap();
        let original_key = original.observations[0].key.clone();

        // Only the display copy carries the stamp. The authenticated operand remains the original.
        let token = RedactionToken::parse(&format!("redacted-{}", "c".repeat(64))).unwrap();
        let raw = SensitiveValue { token: Some(token.clone()), plain: Some(original.description.source.clone()) };
        let shared = raw.clone().into_shared();
        assert_eq!(shared_sensitive_label(&shared), token.as_str());
        assert_eq!(shared.token, raw.token);
        assert!(shared.plain.is_none());
        assert_eq!(original.origin.capture.capture.observation_id, "a".repeat(32));
        let row = &original.observations[0];
        let ObservationBody::CounterSet(counters) = &row.body else {
            panic!("expected the original counter set");
        };
        assert_eq!(counters.identity.id, native_id);
        assert_eq!(row.key, original_key);
        assert_eq!(original.captured_references().unwrap(), references);
        let after = serde_json::to_vec(&original).unwrap();
        assert_eq!(digest(&before), digest(&after));
        assert_eq!(before, after);
    }
}
