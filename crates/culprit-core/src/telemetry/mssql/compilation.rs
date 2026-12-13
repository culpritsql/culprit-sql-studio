//! Retained Query Store compilation totals have their own lifetime, independent of runtime intervals.
#[cfg(test)]
export_bindings!(CompilationSnapshot,);

use super::NativeReadContext;
use crate::telemetry::DatabaseIdentityExt;
use crate::telemetry::valid_key;
#[cfg(test)]
use culprit_model::native_counters::NativeCounterSet;
#[cfg(test)]
use culprit_model::{NativeIdentity, NativeQueryIdentity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;
#[cfg(test)]
use {
    crate::telemetry::TelemetryRecord,
    culprit_model::{
        native_counters::{CounterUnit, NativeCounterSample},
        plan::{DefinitionPayload, PayloadUnavailable, digest},
        workload::StatementOrigin,
    },
};
mod comparison;
pub use comparison::{
    compilation_baseline_from_observations, compilation_baseline_from_snapshot, compilation_counter_point,
};
pub use culprit_mssql::query_store::compilation::{
    MssqlCompilationStage, MssqlCompilationTimings, MssqlQueryCompilation, compilation_namespace,
};

pub use culprit_mssql::query_store::compilation::baseline::{
    CompilationBaseline, CompilationCounterPoint, MAX_COMPILATION_BASELINE_BYTES, MAX_QUERY_COMPILATION_OBSERVATIONS,
};
use culprit_mssql::query_store::compilation::{baseline::native_context_fits_database, capture::valid_read_bounds};

/// A read of retained query compilation entries. Acquisition bounds do not replace the entries' native lifetimes.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
pub struct CompilationSnapshot {
    pub source: String,
    /// Query Store's native logical database namespace and acquisition clocks, when the held reader acquired them.
    /// Client acquisition bounds below never establish this authority or a physical compiler-memory owner.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub context: Option<NativeReadContext>,
    pub observed_from: String,
    pub observed_until: String,
    pub observations: Vec<crate::Observation>,
}

impl CompilationSnapshot {
    pub fn matches_database_namespace(&self, database: &culprit_model::identity::DatabaseIdentity) -> bool {
        database.incarnation.is_some()
            && self
                .context
                .as_ref()
                .and_then(compilation_namespace)
                .zip(database.telemetry_id().ok())
                .is_some_and(|(observed, current)| observed == current)
    }

    pub fn fits_database(&self, database: &culprit_model::identity::DatabaseIdentity) -> bool {
        self.context.as_ref().is_none_or(|context| native_context_fits_database(context, database))
    }
    pub fn is_valid(&self) -> bool {
        let mut keys = BTreeSet::new();
        valid_key(&self.source)
            && valid_read_bounds(
                self.context.as_ref(),
                &self.observed_from,
                &self.observed_until,
                self.observations.len(),
            )
            && self.observations.iter().all(|row| {
                matches!(
                    &row.body,
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlQueryCompilation(_)
                    ))
                ) && row.is_valid()
                    && row.source == self.source
                    && keys.insert(&row.key)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CompilationSnapshot, CounterUnit, DefinitionPayload, MAX_QUERY_COMPILATION_OBSERVATIONS,
        MssqlCompilationTimings, MssqlQueryCompilation, NativeCounterSample, NativeCounterSet, NativeIdentity,
        NativeQueryIdentity, PayloadUnavailable, StatementOrigin, TelemetryRecord, digest,
    };
    pub(super) fn observation() -> MssqlQueryCompilation {
        MssqlQueryCompilation {
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            origin: StatementOrigin::Unknown,
            identity: NativeQueryIdentity {
                query_id: "3".into(),
                qualifiers: [
                    ("context_settings_id".into(), "5".into()),
                    ("object_id".into(), "0".into()),
                    ("query_hash".into(), "0123456789ABCDEF".into()),
                    ("initial_compile_at".into(), "2020-01-01T06:00:00.1533333Z".into()),
                ]
                .into(),
            },
            last_compile_at: "2020-01-01T06:01:00Z".into(),
            compilations: "9007199254740993".into(),
            average_duration_us: 1500.5,
            timings: MssqlCompilationTimings::default(),
            memory: Some(culprit_model::resources::CompilationMemory {
                average_kb: Some(4096.5),
                last_kb: Some(8192.0),
                maximum_kb: Some(16384.0),
            }),
            seconds_since_first_compile: -1,
            reset: culprit_model::time::ResetMarker::Unknown,
        }
    }

    #[test]
    fn native_lifetime_identity_preserves_exact_counts_and_clock_skew() {
        let value = observation();
        assert!(value.is_valid());
        let mut changed = value.clone();
        changed.compilations = "9007199254740994".into();
        assert_eq!(value.key().unwrap(), changed.key().unwrap());
        changed.memory.as_mut().unwrap().maximum_kb = Some(32768.0);
        assert_eq!(value.key().unwrap(), changed.key().unwrap());
        changed.identity.qualifiers.insert("initial_compile_at".into(), "2020-01-01T06:00:00.153333300+00:00".into());
        assert_eq!(value.key().unwrap(), changed.key().unwrap());
        changed.identity.qualifiers.insert("initial_compile_at".into(), "2020-01-01T06:00:01Z".into());
        assert_ne!(value.key().unwrap(), changed.key().unwrap());
        changed.average_duration_us = f64::NAN;
        assert!(!changed.is_valid());
    }

    #[test]
    fn complete_native_query_incarnation_distinguishes_reused_ids_and_compilation_contexts() {
        let value = observation();
        let original = value.key().unwrap();
        for (qualifier, changed) in [
            ("context_settings_id", "6"),
            ("object_id", "1999"),
            ("query_hash", "FEDCBA9876543210"),
            ("initial_compile_at", "2020-01-01T06:00:01Z"),
        ] {
            let mut other = value.clone();
            other.identity.qualifiers.insert(qualifier.into(), changed.into());
            assert!(other.is_valid(), "{qualifier}");
            assert_ne!(other.key().unwrap(), original, "{qualifier} is part of the native query identity");
        }
        let mut other = value.clone();
        other.identity.query_id = "4".into();
        assert_ne!(other.key().unwrap(), original);
        other = value;
        other.identity.qualifiers.insert("object_id".into(), "-2147483648".into());
        assert!(other.is_valid(), "native signed object identifiers must not be discarded");
    }

    #[test]
    fn missing_or_malformed_native_qualifiers_cannot_be_published_with_a_plausible_query_id() {
        for (qualifier, invalid) in [
            ("context_settings_id", "not-an-id"),
            ("object_id", "18446744073709551615"),
            ("query_hash", "short"),
            ("initial_compile_at", "2020-01-01T06:00:00"),
        ] {
            let mut row = observation();
            row.identity.qualifiers.remove(qualifier);
            assert!(!row.is_valid(), "missing {qualifier}");
            assert!(row.key().is_err());
            row.identity.qualifiers.insert(qualifier.into(), invalid.into());
            assert!(!row.is_valid(), "malformed {qualifier}");
            assert!(row.key().is_err());
        }
    }

    #[test]
    fn serialization_has_one_native_query_identity_and_one_initial_compilation_clock() {
        let row = observation();
        let json = serde_json::to_value(&row).unwrap();
        assert!(json.get("query_id").is_none());
        assert!(json.get("first_compile_at").is_none());
        assert_eq!(json["identity"]["query_id"], "3");
        assert_eq!(json["identity"]["qualifiers"]["initial_compile_at"], "2020-01-01T06:00:00.1533333Z");
        let restored: MssqlQueryCompilation = serde_json::from_value(json).unwrap();
        assert_eq!(restored, row);
        assert_eq!(restored.first_compile_at().unwrap(), "2020-01-01T06:00:00.153333300Z");
        assert_eq!(restored.key().unwrap(), row.key().unwrap());
    }

    #[test]
    fn compilation_statement_has_one_payload_path_and_redaction_preserves_native_origin_and_identity() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let mut native = observation();
        native.origin = StatementOrigin::Application;
        native.statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
            "SELECT id FROM dbo.orders WHERE id=912345 OPTION (RECOMPILE)",
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        );
        let key = native.key().unwrap();
        let mut fact = crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlQueryCompilation(Box::new(native)),
        ));
        fact.redact_sample(roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().spec());
        let record = TelemetryRecord::Operational(crate::Observation::sample("query-compilation", key.clone(), fact));
        let fields = record.definition_payloads().collect::<Vec<_>>();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].pointer, "/record/data/body/data/fact/data/statement");
        let DefinitionPayload::Available { text, recompile_on_execution, .. } = fields[0].payload else { panic!() };
        assert_eq!(*recompile_on_execution, Some(true));
        assert_eq!(text, "SELECT id FROM dbo.orders WHERE id=? …");
        assert!(!text.contains("912345"));
        assert!(!text.contains("OPTION"));
        let TelemetryRecord::Operational(crate::Observation {
            body:
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlQueryCompilation(native),
                )),
            ..
        }) = &record
        else {
            panic!()
        };
        assert_eq!(native.origin, StatementOrigin::Application);
        assert_eq!(native.key().unwrap(), key);
        let mut value = serde_json::to_value(native).unwrap();
        value["statement"]["sha256"] = serde_json::json!(digest(b"wrong-payload"));
        assert!(!serde_json::from_value::<MssqlQueryCompilation>(value).unwrap().is_valid());
    }

    fn captured() -> CompilationSnapshot {
        let native = observation();
        let source = "query compilations";
        CompilationSnapshot {
            context: None,
            source: source.into(),
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            observations: vec![crate::Observation::sample(
                source,
                native.key().unwrap(),
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlQueryCompilation(Box::new(native)),
                )),
            )],
        }
    }

    #[test]
    fn compiled_read_source_joins_are_scoped_once_and_survive_publication() {
        use crate::facts::mssql::{
            compiler_admission, query_compilation, set_compiler_admission, set_query_compilation,
        };

        const PRIVATE: &str = "private_compilation_source_71d";
        let roster = culprit_portable_roster::builtin_roster();
        for keyed in [false, true] {
            let mut original: crate::SnapshotDraft = serde_json::from_str(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/mssql-demo.json"
            )))
            .unwrap();
            let mut read = captured();
            read.source = PRIVATE.to_owned();
            let key = read.observations[0].key.clone();
            read.observations[0].source = PRIVATE.into();
            read.observations[0].coverage = Some(culprit_model::coverage::SourceOutcome {
                source: culprit_model::SourceId::parse(PRIVATE).unwrap(),
                state: culprit_model::coverage::SourceState::Partial,
                reason: Some(culprit_model::LocalizedText::raw(PRIVATE)),
            });
            assert!(read.is_valid());
            let admission = crate::telemetry::CompilerAdmissionSnapshot {
                source: PRIVATE.to_owned(),
                context: None,
                observations: Vec::new(),
            };
            assert!(admission.is_valid());
            set_query_compilation(&mut original, Some(read));
            set_compiler_admission(&mut original, Some(admission));
            if keyed {
                crate::redact::stamp_snapshot_for_test(&mut original);
            }

            let share =
                |input| crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, input)).unwrap();
            let public = share(&original);
            assert!(!serde_json::to_string(&public).unwrap().contains(PRIVATE));
            let read = query_compilation(&public).unwrap();
            assert!(read.is_valid());
            let row = &read.observations[0];
            assert_eq!(row.key, key);
            assert_eq!(row.source.as_str(), read.source);
            assert_eq!(row.coverage.as_ref().unwrap().source.as_str(), row.source.as_str());
            assert_eq!(compiler_admission(&public).unwrap().source, read.source);
            assert_eq!(culprit_model::RedactionToken::try_from(read.source.clone()).is_ok(), keyed);
            let projected = share(&public);
            assert_eq!(query_compilation(&projected), Some(read));
            assert_eq!(compiler_admission(&projected), compiler_admission(&public));
            assert_eq!(query_compilation(&original).unwrap().source, PRIVATE);
        }
    }

    #[test]
    fn publication_withdraws_foreign_compilation_samples_before_projecting_any_source_names() {
        use crate::facts::mssql::{
            compiler_admission, query_compilation, set_compiler_admission, set_query_compilation,
        };
        let roster = culprit_portable_roster::builtin_roster();
        let mut original: crate::SnapshotDraft =
            serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
                .unwrap();
        let mut read = captured();
        read.source = "private-compilation-foreign-source".into();
        assert!(!read.is_valid());
        let admission = crate::telemetry::CompilerAdmissionSnapshot {
            source: read.observations[0].source.as_str().into(),
            context: None,
            observations: read.observations.clone(),
        };
        assert!(!admission.is_valid());
        set_query_compilation(&mut original, Some(read));
        set_compiler_admission(&mut original, Some(admission));
        let share = |input| crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, input)).unwrap();
        let shared = share(&original);
        assert!(query_compilation(&shared).is_none());
        assert!(compiler_admission(&shared).is_none());
        assert!(!serde_json::to_string(&shared).unwrap().contains("private-compilation-foreign-source"));
        for (source, reason) in [
            (crate::source_id::QUERY_COMPILATION, culprit_model::t!("view.compilation.invalid")),
            (crate::source_id::COMPILATION_GATEWAYS, culprit_model::t!("view.compiler_admission.invalid")),
        ] {
            let gap = shared.sources.iter().find(|outcome| outcome.source == source).unwrap();
            assert_eq!(gap.state, culprit_model::coverage::SourceState::Unavailable);
            assert_eq!(gap.reason_text(), Some(reason.as_str()));
            assert_eq!(shared.notes.iter().filter(|note| note.collector == source).count(), 1);
        }
        assert_eq!(serde_json::to_value(&shared).unwrap(), serde_json::to_value(share(&shared)).unwrap());
    }

    #[test]
    fn retained_compilation_lifetime_stays_independent_of_the_snapshot_read_bounds() {
        let value = captured();
        assert!(value.is_valid(), "retained compilation clocks precede the acquisition interval");
        let restored: CompilationSnapshot = serde_json::from_value(serde_json::to_value(&value).unwrap()).unwrap();
        assert_eq!(restored, value);
        let mut skewed = value.clone();
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlQueryCompilation(native),
        )) = &mut skewed.observations[0].body
        else {
            panic!()
        };
        native.last_compile_at = "2020-01-01T12:00:02Z".into();
        native.seconds_since_first_compile = -1;
        assert!(skewed.is_valid(), "native clock skew remains recorded, not replaced by the collector clock");
        let mut snap: crate::SnapshotDraft =
            serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
                .unwrap();
        crate::facts::mssql::set_query_compilation(&mut snap, Some(value));
        assert!(crate::facts::mssql::query_compilation(&snap).is_some());
        assert!(serde_json::to_value(snap.counters_summary()).unwrap().get("query_compilation").is_none());
    }

    #[test]
    fn compilation_snapshots_reject_foreign_sources_keys_and_non_compilation_facts() {
        let value = captured();
        let mut changed = value.clone();
        changed.observations[0].source = "different source".into();
        assert!(changed.observations[0].is_valid());
        assert!(!changed.is_valid());
        changed = value.clone();
        changed.observations[0].key = digest(b"foreign native key");
        assert!(!changed.is_valid());
        changed = value.clone();
        let mut later = changed.observations[0].clone();
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlQueryCompilation(native),
        )) = &mut later.body
        else {
            panic!()
        };
        native.compilations = "9007199254740994".into();
        assert!(later.is_valid());
        changed.observations.push(later);
        assert!(!changed.is_valid(), "changing measurements does not create another native query incarnation");
        let counters = NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity::new("compiler gateway"),
            scope: culprit_model::MeasurementScope::Server,
            counters: vec![NativeCounterSample::gauge(
                "waiting",
                2,
                CounterUnit::Count,
                culprit_model::MeasurementScope::Server,
                "gateway",
                "waiter_count",
            )],
            properties: Default::default(),
        };
        changed = value;
        changed.observations[0].key = counters.key().unwrap();
        changed.observations[0].body = crate::ObservationBody::CounterSet(Box::new(counters));
        assert!(changed.observations[0].is_valid());
        assert!(!changed.is_valid(), "shared compiler admission is a different native fact");
    }

    #[test]
    fn compilation_snapshot_bounds_and_population_are_bounded_without_inventing_empty_history() {
        let value = captured();
        for (from, until) in
            [("2020-01-01T12:00:00", "2020-01-01T12:00:01Z"), ("2020-01-01T12:00:02Z", "2020-01-01T12:00:01Z")]
        {
            let mut changed = value.clone();
            changed.observed_from = from.into();
            changed.observed_until = until.into();
            assert!(!changed.is_valid());
        }
        let mut changed = value.clone();
        changed.observations = vec![value.observations[0].clone(); MAX_QUERY_COMPILATION_OBSERVATIONS + 1];
        assert!(!changed.is_valid());
        changed.observations.clear();
        assert!(changed.is_valid(), "source coverage determines what an empty successful read means");
        changed.source.clear();
        assert!(!changed.is_valid());
    }
}
