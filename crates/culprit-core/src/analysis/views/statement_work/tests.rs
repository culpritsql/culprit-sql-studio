use super::{Result, StatementCounterSnapshot, StatementWorkReport, t};
use culprit_model::MeasurementScope;
use culprit_model::SourceState;
use culprit_model::{coverage::SourceOutcome, time::ResetMarker};
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::NativeQueryIdentity,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
};
use culprit_protocol::{NativeReadContext, SourcePartition, StatementCounter, StatementCounterSample};

fn context() -> NativeReadContext {
    NativeReadContext {
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MYSQL,
            "db",
            "fixture.invalid",
            3306,
            None,
        )
        .into(),
        partition: SourcePartition::Target,
        observed_from: "2020-01-01T12:00:00Z".into(),
        observed_until: "2020-01-01T12:00:01Z".into(),
        database_writable: None,
    }
}

fn row(key: RuntimeMetricKey, value: u64) -> crate::Observation {
    let sample = StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity { query_id: "native-query".into(), qualifiers: Default::default() },
        scope: MeasurementScope::Database,
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00.123456789Z").unwrap(),
        reset: ResetMarker::Unknown,
        totals: vec![StatementCounter { key, unit: RuntimeMetricUnit::Count, total: MeasurementValue::count(value) }],
        distributions: vec![],
    };
    crate::Observation::sample(
        "arbitrary-native-source",
        sample.key().unwrap(),
        crate::ObservationBody::StatementCounters(Box::new(sample)),
    )
}

#[test]
fn statement_points_preserve_exact_identity_time_and_reset_and_reuse_native_temp_explanations() {
    let observation = row(RuntimeMetricKey::TemporaryDiskTables, 9_007_199_254_740_993);
    let report = report_for(&context(), &[&observation], None).unwrap();
    let entry = &report.entries[0];
    assert_eq!(entry.observation_key, observation.key);
    assert_eq!(entry.identity.query_id, "native-query");
    assert_eq!(entry.observed_at.as_str(), "2020-01-01T12:00:00.123456789Z");
    assert_eq!(entry.reset, ResetMarker::Unknown);
    assert_eq!(entry.work.len(), 1);
    assert!(entry.work[0].metrics.iter().any(|metric| metric.text.as_deref() == Some("9007199254740993")));
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert!(report.limitations.contains(&t!("view.statement_work.limit.source_partial")));
    let json = serde_json::to_value(&report).unwrap();
    assert!(json.get("snapshot").is_none() && json.get("workload").is_none());
    assert!(json["entries"][0].get("total_time_ms").is_none());
}

#[test]
fn recorded_zero_and_unmeasured_fields_remain_distinct_without_silently_hiding_a_statement() {
    let zero = row(RuntimeMetricKey::TemporaryTables, 0);
    let observed = report_for(&context(), &[&zero], None).unwrap();
    assert!(!observed.entries[0].work[0].metrics.is_empty());
    assert!(!observed.limitations.contains(&t!("view.statement_work.limit.unmeasured")));
    let unknown = row(RuntimeMetricKey::Executions, 0);
    let unknown = report_for(&context(), &[&unknown], None).unwrap();
    assert_eq!(unknown.entries.len(), 1);
    assert!(unknown.entries[0].work.is_empty());
    assert!(unknown.limitations.contains(&t!("view.statement_work.limit.unmeasured")));
}

#[test]
fn errors_only_points_and_warnings_keep_exact_native_counts_without_rates_or_temporary_work() {
    let errors = row(RuntimeMetricKey::Errors, 9_007_199_254_740_993);
    let report = report_for(&context(), &[&errors], None).unwrap();
    let entry = &report.entries[0];
    assert!(entry.work.is_empty());
    assert_eq!(entry.source, errors.source);
    assert_eq!(entry.outcomes.errors, Some(culprit_model::Counter::new(9_007_199_254_740_993)));
    assert_eq!(entry.outcomes.warnings, None);
    assert_eq!(entry.outcome_metrics[0].text.as_deref(), Some("9007199254740993"));
    assert!(report.limitations.contains(&t!("view.statement_work.limit.outcomes")));
    let warnings = row(RuntimeMetricKey::Warnings, u64::MAX);
    let report = report_for(&context(), &[&warnings], None).unwrap();
    assert_eq!(report.entries[0].outcomes.errors, None);
    assert_eq!(report.entries[0].outcomes.warnings, Some(culprit_model::Counter::new(u64::MAX)));
    assert_eq!(report.entries[0].reset, ResetMarker::Unknown);
    let zero = row(RuntimeMetricKey::Errors, 0);
    assert_eq!(
        report_for(&context(), &[&zero], None).unwrap().entries[0].outcomes.errors,
        Some(culprit_model::Counter::new(0))
    );
}

#[test]
fn original_counter_roster_survives_partial_read_without_fabricated_zero_or_healthy_empty() {
    let original = row(RuntimeMetricKey::Errors, 7);
    let snapshot = StatementCounterSnapshot {
        source: original.source.to_string(),
        context: Some(Box::new(context())),
        coverage: StateSourceCoverage::collected(original.source.to_string(), 1),
        observations: vec![],
    };
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MYSQL]).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(
        roster.require(&culprit_portable_roster::engine_ids::MYSQL).unwrap(),
    );
    let report = super::explain_in(&snapshot, false, access).unwrap();
    assert!(report.entries.is_empty());
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert_eq!(snapshot.coverage.records, 1);
    assert!(super::explain_in(&snapshot, true, access).is_err());
}

#[test]
fn conflicting_source_state_duplicate_identity_or_non_database_scope_is_rejected() {
    let observation = row(RuntimeMetricKey::TemporaryTables, 1);
    assert!(report_for(&context(), &[&observation, &observation], None).is_err());
    for state in [SourceState::Empty, SourceState::Unavailable, SourceState::NotApplicable] {
        let source = SourceOutcome {
            source: culprit_model::SourceId::parse(observation.source.as_ref()).unwrap(),
            state,
            reason: None,
        };
        assert!(report_for(&context(), &[&observation], Some(&source)).is_err());
    }
    for scope in [MeasurementScope::Server, MeasurementScope::Pool] {
        let mut changed = observation.clone();
        let crate::ObservationBody::StatementCounters(sample) = &mut changed.body else { panic!() };
        sample.scope = scope;
        assert!(report_for(&context(), &[&changed], None).is_err());
    }
    let source = SourceOutcome {
        source: culprit_model::SourceId::parse("another-source").expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    };
    assert!(report_for(&context(), &[&observation], Some(&source)).is_err());
}

#[test]
fn unavailable_empty_and_partial_native_reads_stay_explicit_without_manufacturing_work() {
    for state in [SourceState::Empty, SourceState::Unavailable, SourceState::NotApplicable, SourceState::Partial] {
        let source = SourceOutcome {
            source: culprit_model::SourceId::parse("arbitrary-native-source").expect("a valid source identifier"),
            state,
            reason: Some(culprit_model::LocalizedText::engine("native source qualification")),
        };
        let report = report_for(&context(), &[], Some(&source)).unwrap();
        assert_eq!(report.source_state, Some(state));
        assert_eq!(report.source_reason, None);
        assert!(report.entries.is_empty());
    }
}

fn node_context() -> NativeReadContext {
    let mut context = context();
    context.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::YUGABYTE,
        "db",
        "fixture.invalid",
        5433,
        None,
    )
    .into();
    context.partition = SourcePartition::InstanceLocal {
        member: culprit_yugabyte_knowledge::statements::node_member("0123456789abcdef0123456789abcdef"),
        epoch: Some("native-process-generation".into()),
    };
    context
}

fn node_row(user: &str, top: &str) -> crate::Observation {
    let sample = StatementCounterSample {
        member: culprit_yugabyte_knowledge::statements::node_member("0123456789abcdef0123456789abcdef"),
        identity: NativeQueryIdentity {
            query_id: "-42".into(),
            qualifiers: [
                ("node".into(), "0123456789abcdef0123456789abcdef".into()),
                ("database_oid".into(), "16384".into()),
                ("userid".into(), user.into()),
                ("toplevel".into(), top.into()),
            ]
            .into(),
        },
        scope: MeasurementScope::Node,
        observed_at: culprit_model::UtcInstant::parse("2020-01-01T12:00:00.123456789Z").unwrap(),
        reset: ResetMarker::Unknown,
        totals: vec![StatementCounter {
            key: RuntimeMetricKey::TemporaryBlocksWritten,
            unit: RuntimeMetricUnit::Pages { bytes_per_page: 8192 },
            total: MeasurementValue::count(9_007_199_254_740_993),
        }],
        distributions: vec![],
    };
    crate::Observation::sample(
        "source-owned-native-counters",
        sample.key().unwrap(),
        crate::ObservationBody::StatementCounters(Box::new(sample)),
    )
}

#[test]
fn statement_points_cannot_cross_their_recorded_population_scope() {
    let first = node_row("10", "true");
    let mut other = node_row("11", "true");
    other.scope = MeasurementScope::Database;
    for rows in [[&first, &other], [&other, &first]] {
        assert!(report_for(&node_context(), &rows, None).is_err());
    }
    assert_eq!(first.scope, MeasurementScope::Node);
    assert!(!other.is_valid());

    let mut database = row(RuntimeMetricKey::Errors, 1);
    assert_eq!(database.scope, MeasurementScope::Database);
    database.scope = MeasurementScope::Node;
    assert!(!database.is_valid());
    assert!(report_for(&context(), &[&database], None).is_err());
}

#[test]
fn qualified_node_points_keep_each_native_context_and_reset_without_combining_or_timing_them() {
    let rows = [node_row("10", "true"), node_row("11", "true"), node_row("10", "false")];
    let report = report_for(&node_context(), &rows.iter().collect::<Vec<_>>(), None).unwrap();
    assert_eq!(report.entries.len(), 3);
    assert!(report.entries.iter().all(|entry| entry.reset == ResetMarker::Unknown));
    for row in &rows {
        let entry = report.entries.iter().find(|entry| entry.observation_key == row.key).unwrap();
        let crate::ObservationBody::StatementCounters(sample) = &row.body else { panic!() };
        assert_eq!(entry.identity, sample.identity);
        assert!(entry.work[0].metrics.iter().any(|metric| metric.text.as_deref() == Some("9007199254740993")));
    }
    assert!(report.limitations.contains(&t!("view.statement_work.limit.node")));
    assert!(report.limitations.contains(&t!("view.statement_work.limit.reset")));
}

#[test]
fn node_labels_cannot_replace_matching_native_member_generation_or_observation_bounds() {
    let row = node_row("10", "true");
    for changed in ["target", "member", "epoch", "other-member", "other-engine", "time"] {
        let mut context = node_context();
        match changed {
            "target" => context.partition = SourcePartition::Target,
            "member" => {
                context.partition = SourcePartition::InstanceLocal { member: None, epoch: Some("epoch".into()) }
            }
            "epoch" => {
                context.partition = SourcePartition::InstanceLocal {
                    member: culprit_yugabyte_knowledge::statements::node_member("0123456789abcdef0123456789abcdef"),
                    epoch: None,
                }
            }
            "other-member" => {
                context.partition = SourcePartition::InstanceLocal {
                    member: culprit_yugabyte_knowledge::statements::node_member("11111111111111111111111111111111"),
                    epoch: Some("epoch".into()),
                }
            }
            "other-engine" => context.target = self::context().target,
            _ => context.observed_until = "2020-01-01T12:00:00.1Z".into(),
        }
        assert!(report_for(&context, &[&row], None).is_err(), "{changed}");
    }
}

#[test]
fn partial_node_visibility_keeps_positive_points_and_missing_rows_explicit() {
    let row = node_row("10", "true");
    let source = SourceOutcome {
        source: culprit_model::SourceId::parse(row.source.as_ref()).unwrap(),
        state: SourceState::Partial,
        reason: None,
    };
    let report = report_for(&node_context(), &[&row], Some(&source)).unwrap();
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert_eq!(report.entries.len(), 1);
    let missing = report_for(&node_context(), &[], Some(&source)).unwrap();
    assert_eq!(missing.source_state, Some(SourceState::Partial));
    assert!(missing.entries.is_empty());
}

fn report_for(
    context: &NativeReadContext,
    observations: &[&crate::Observation],
    source: Option<&SourceOutcome>,
) -> Result<StatementWorkReport> {
    let name = source
        .map(|source| source.source.as_str())
        .or_else(|| observations.first().map(|row| row.source.as_str()))
        .unwrap_or("arbitrary-native-source");
    let state = source.map_or(SourceState::Partial, |source| source.state);
    let snapshot = StatementCounterSnapshot {
        source: name.into(),
        context: Some(Box::new(context.clone())),
        coverage: StateSourceCoverage {
            source: name.into(),
            state,
            records: observations.len() as u32,
            complete_scope: matches!(state, SourceState::Collected | SourceState::Empty),
            error_code: None,
            missing_right: None,
            stopped: None,
            unread_counts: Vec::new(),
            costliest: None,
            failure_kinds: None,
            calls_without_entry: None,
            refused: None,
            unread_log: None,
            unread_lock_waits: None,
            unplaced: None,
            unread_blockers: Vec::new(),
            unread_transactions: None,
            unread_client_waits: None,
            query_memory: None,
            unread_texts: None,
            unread_use: None,
            other_members: None,
            unread_values: None,
            chosen_by: None,
            unproven_right: None,
            not_a_replica: false,
            unknown_rest: false,
            why_partial: None,
            server_started_at: None,
            all_rows: None,
            tables: None,
            unopened_tables: None,
            unmatched_tables: None,
            time_limit_ms: None,
            only_writer: false,
            hidden_start: None,
        },
        observations: observations.iter().map(|row| (*row).clone()).collect(),
    };
    let id = context.target.engine();
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&id)).unwrap();
    let access = culprit_model::engine_access::EngineAccess::admitted(roster.require(&id).unwrap());
    super::explain_in(&snapshot, true, access)
}
