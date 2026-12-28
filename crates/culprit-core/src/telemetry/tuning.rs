//! Native tuning evidence. Query/plan IDs here are unresolved native references within this observation.
#[cfg(test)]
export_bindings!(OwnStateObservation,);

use super::{Deserialize, Serialize, TS};
#[cfg(test)]
use {
    super::{
        CollectionDescription, ExportedRecord, SnapshotDataset, SourceObservation, StateSnapshotDescription,
        TelemetryRecord,
    },
    culprit_model::{
        CaptureIdentity,
        coverage::StateSourceCoverage,
        plan::{DefinitionPayload, REDACTION_VERSION},
        time::SourceContinuity,
    },
    culprit_mssql::workload_advice::originals::{NativeForcedPlan, NativeQueryHint},
    culprit_mssql_portable::capture::MssqlDataset,
    culprit_protocol::DefinitionContentKind,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct OwnStateObservation {
    pub source: String,
    pub fact: crate::facts::EngineFact,
}

impl OwnStateObservation {
    pub fn fact(&self) -> &crate::facts::EngineFact {
        &self.fact
    }

    pub fn own_fact(&self) -> &crate::facts::EngineFact {
        &self.fact
    }

    pub fn key(&self) -> String {
        #[cfg(engine_answers = "own_state")]
        use culprit_protocol::own_rows::OwnStateRow as _;
        crate::facts::ask!(own_state, &self.fact, |own| own.state_row_key(), None).unwrap_or_default()
    }

    /// Native positive facts remain valid when their plan attribution is unknown; that cannot establish complete scope.
    pub fn attribution_is_complete(&self) -> bool {
        #[cfg(engine_answers = "own_state")]
        use culprit_protocol::own_rows::OwnStateRow as _;
        crate::facts::ask!(own_state, &self.fact, |own| own.state_attribution_is_complete(), false)
    }

    pub fn redact_for_grammar(&mut self, grammar: &culprit_model::dialect::grammar::GrammarProfile) {
        self.fact.redact_sample(grammar);
    }

    pub fn is_valid(&self) -> bool {
        #[cfg(engine_answers = "own_state")]
        use culprit_protocol::own_rows::OwnStateRow as _;
        crate::facts::ask!(own_state, &self.fact, |own| own.is_valid_state_row(&self.source), false)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CaptureIdentity, CollectionDescription, DefinitionContentKind, DefinitionPayload, ExportedRecord, MssqlDataset,
        NativeForcedPlan, NativeQueryHint, OwnStateObservation, REDACTION_VERSION, SnapshotDataset, SourceContinuity,
        SourceObservation, StateSnapshotDescription, StateSourceCoverage, TelemetryRecord,
    };
    use crate::facts::{EngineFact, MssqlFact};
    use crate::telemetry::NativeDataset;
    use culprit_model::Counter;

    fn hint() -> EngineFact {
        let text = "OPTION(USE HINT('private-tuning-canary'))".to_string();
        EngineFact::Mssql(MssqlFact::MssqlTuningQueryHint(Box::new(NativeQueryHint {
            hint_id: "1".into(),
            query_id: "3".into(),
            scope: culprit_mssql_portable::reports::tuning::QueryStoreScope::ReplicaGroup { id: "1".into() },
            hint: DefinitionPayload::Available {
                sha256: culprit_model::Digest::sha256(text.as_bytes()),
                text,
                redaction_version: REDACTION_VERSION,
                recompile_on_execution: None,
                is_cut: false,
            },
            failures: Counter::new(9_007_199_254_740_993),
            last_failure_reason: None,
            native_source: Some(0),
            native_source_name: Some("USER".into()),
            reset: culprit_model::time::ResetMarker::Unknown,
        })))
    }
    fn source() -> CollectionDescription {
        CollectionDescription {
            partition: culprit_protocol::SourcePartition::Target,
            target: culprit_model::identity::DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "fixture",
                "fixture.invalid",
                1433,
                None,
            )
            .into(),
            source: "tuning-state".into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Tuning)),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(
                    culprit_mssql::read_sources::query_store::QUERY_HINTS.id.into(),
                    1,
                )],
            }),
        }
    }
    #[test]
    fn export_redacts_native_sql_preserves_exact_counts_and_requires_the_correct_source_profile() {
        let roster = culprit_portable_roster::builtin_roster();
        let mut source = source();
        let capture = CaptureIdentity { observation_id: "fixture-capture".into(), revision: None };
        let row = TelemetryRecord::Tuning(OwnStateObservation {
            source: culprit_mssql::read_sources::query_store::QUERY_HINTS.id.into(),
            fact: hint(),
        });
        let exported = ExportedRecord::new_in(
            &source,
            &capture,
            row.clone(),
            crate::test_support::engine(&roster, &source.target.engine()),
        )
        .unwrap();
        let json = serde_json::to_string(&exported).unwrap();
        assert!(!json.contains("private-tuning-canary"));
        assert!(json.contains("9007199254740993"));
        assert!(exported.record.is_valid());
        let fields = exported.record.definition_payloads().collect::<Vec<_>>();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].kind, DefinitionContentKind::Hint);
        let doc = serde_json::json!({ "record": &exported.record });
        assert_eq!(doc.pointer(fields[0].pointer.as_ref()).unwrap(), &serde_json::to_value(fields[0].payload).unwrap());
        let mut second = row.clone();
        let TelemetryRecord::Tuning(OwnStateObservation {
            fact: EngineFact::Mssql(MssqlFact::MssqlTuningQueryHint(value)),
            ..
        }) = &mut second
        else {
            panic!("hint")
        };
        value.scope = culprit_mssql_portable::reports::tuning::QueryStoreScope::ReplicaGroup { id: "2".into() };
        assert_ne!(
            exported.record_id,
            ExportedRecord::new_in(
                &source,
                &capture,
                second,
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .unwrap()
            .record_id
        );
        let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("snapshot") };
        snapshot.dataset = SnapshotDataset::Settings;
        assert!(
            ExportedRecord::new_in(
                &source,
                &capture,
                row,
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err()
        );
    }
    #[test]
    fn forced_plan_scopes_preserve_unknowns_and_cannot_share_a_native_key() {
        let mut keys = std::collections::BTreeSet::new();
        for scope in [
            culprit_mssql_portable::reports::tuning::QueryStoreScope::Local,
            culprit_mssql_portable::reports::tuning::QueryStoreScope::ReplicaGroup { id: "7".into() },
            culprit_mssql_portable::reports::tuning::QueryStoreScope::ReplicaGroup { id: "8".into() },
            culprit_mssql_portable::reports::tuning::QueryStoreScope::Unknown,
        ] {
            let obs = OwnStateObservation {
                source: culprit_mssql::read_sources::query_store::FORCED_PLANS.id.into(),
                fact: EngineFact::Mssql(MssqlFact::MssqlTuningForcedPlan(Box::new(NativeForcedPlan {
                    plan_scope: scope.clone(),
                    query_id: "3".into(),
                    plan_id: "9".into(),
                    failures: Counter::new(9_007_199_254_740_993),
                    last_failure_reason: None,
                    last_execution_at: None,
                    forcing: None,
                    reset: culprit_model::time::ResetMarker::Unknown,
                }))),
            };
            assert!(obs.is_valid());
            assert_eq!(
                obs.attribution_is_complete(),
                scope != culprit_mssql_portable::reports::tuning::QueryStoreScope::Unknown
            );
            assert!(keys.insert(obs.key()));
            let encoded = serde_json::to_value(&obs).unwrap();
            assert_eq!(encoded["fact"]["fact"]["data"]["plan_scope"], serde_json::to_value(scope).unwrap());
            assert_eq!(encoded["fact"]["fact"]["data"]["failures"], "9007199254740993");
            let mut invalid = obs;
            let EngineFact::Mssql(MssqlFact::MssqlTuningForcedPlan(value)) = &mut invalid.fact else { unreachable!() };
            value.plan_scope =
                culprit_mssql_portable::reports::tuning::QueryStoreScope::ReplicaGroup { id: "7; EXEC other".into() };
            assert!(!invalid.is_valid());
            assert!(!invalid.attribution_is_complete());
        }
    }

    #[test]
    fn missing_native_keys_are_rejected() {
        for field in ["hint_id", "query_id"] {
            let mut obs = OwnStateObservation {
                source: culprit_mssql::read_sources::query_store::QUERY_HINTS.id.into(),
                fact: hint(),
            };
            let EngineFact::Mssql(MssqlFact::MssqlTuningQueryHint(value)) = &mut obs.fact else { panic!("hint") };
            match field {
                "hint_id" => value.hint_id.clear(),
                _ => value.query_id = "unknown".into(),
            }
            assert!(!obs.is_valid());
        }
    }
}
