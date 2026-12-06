use super::{DefinitionPayload, StatementOrigin, repeated_recompile};
use crate::analysis::views::compilation::tests::{explain_native as explain, native, observation};
use crate::{SourceOutcome, SourceState, telemetry::PayloadUnavailable};

pub(crate) fn measured_recompile() -> crate::Observation {
    let mut row = observation("12");
    let fact = native(&mut row);
    fact.average_duration_us = 1_000_000.0;
    fact.origin = StatementOrigin::Application;
    fact.statement = {
        let engine_id = crate::engine_ids::MSSQL;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        crate::telemetry::DefinitionPayload::sql_with_grammar(
            "SELECT id FROM dbo.orders WHERE customer_id = 91234 OPTION (RECOMPILE)",
            owner.grammar(),
        )
    };
    row
}

#[test]
fn expensive_explicit_statement_policy_uses_its_own_lifetime_and_keeps_cause_limits() {
    let mut row = measured_recompile();
    native(&mut row).seconds_since_first_compile = 90 * 24 * 60 * 60;
    let case = repeated_recompile(native(&mut row), crate::analysis::test_access(&crate::engine_ids::MSSQL).grammar())
        .unwrap();
    assert_eq!(case.total_milliseconds, 12_000.0);
    assert!(case.statement.contains("OPTION (RECOMPILE)"));
    assert!(!case.statement.contains("91234"));
    let source = SourceOutcome {
        source: culprit_model::SourceId::parse(row.source.as_ref()).unwrap(),
        state: SourceState::Partial,
        reason: None,
    };
    let report = explain(&[&row], Some(&source)).unwrap();
    assert!(report.entries[0].title.contains("OPTION (RECOMPILE)"));
    assert!(report.entries[0].explanation.contains(&crate::format::duration(12_000.0)));
    assert!(report.entries[0].investigation.contains("keep the hint if"));
    assert!(report.limitations.contains(&crate::t!("view.compilation.limit.policy")));
    assert!(report.limitations.contains(&crate::t!("view.compilation.limit.source_partial")));
    assert!(!report.limitations.contains(&crate::t!("view.compilation.limit.causes")));
    assert!(report.entries[0].metrics.iter().all(|metric| metric.unit != crate::Unit::Ratio));
}

#[test]
fn single_cheap_or_unbounded_measurements_do_not_become_expensive_repeated_policy() {
    for (count, mean) in [
        ("1", 10_000_000.0),
        ("100000", 100.0),
        ("2", 500_000.0),
        ("12", f64::NAN),
        ("12", f64::INFINITY),
        ("18446744073709551615", f64::MAX),
    ] {
        let mut row = measured_recompile();
        let fact = native(&mut row);
        fact.compilations = count.into();
        fact.average_duration_us = mean;
        assert!(
            repeated_recompile(fact, crate::analysis::test_access(&crate::engine_ids::MSSQL).grammar()).is_none(),
            "{count}/{mean}"
        );
    }
}

#[test]
fn comments_literals_another_statement_and_module_directives_cannot_supply_this_policy() {
    for sql in [
        "SELECT id FROM dbo.orders /* OPTION (RECOMPILE) */",
        "SELECT N'OPTION (RECOMPILE)' FROM dbo.orders",
        "SELECT id FROM dbo.orders; SELECT id FROM dbo.other_orders OPTION (RECOMPILE)",
        "CREATE PROCEDURE dbo.p WITH RECOMPILE AS SELECT id FROM dbo.orders",
        "SELECT id FROM dbo.orders",
    ] {
        let mut row = measured_recompile();
        native(&mut row).statement = {
            let engine_id = crate::engine_ids::MSSQL;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            crate::telemetry::DefinitionPayload::sql_with_grammar(sql, owner.grammar())
        };
        assert!(
            repeated_recompile(native(&mut row), crate::analysis::test_access(&crate::engine_ids::MSSQL).grammar())
                .is_none(),
            "{sql}"
        );
    }
}

#[test]
fn missing_protected_or_non_application_sql_preserves_measurements_without_policy() {
    for reason in [
        PayloadUnavailable::Missing,
        PayloadUnavailable::Restricted,
        PayloadUnavailable::Encrypted,
        PayloadUnavailable::Oversized,
        PayloadUnavailable::NotCollected,
    ] {
        let mut row = measured_recompile();
        native(&mut row).statement = DefinitionPayload::Unavailable { reason };
        assert!(
            repeated_recompile(native(&mut row), crate::analysis::test_access(&crate::engine_ids::MSSQL).grammar())
                .is_none()
        );
        let report = explain(&[&row], None).unwrap();
        assert_eq!(report.entries[0].identity, native(&mut row).identity);
        assert!(report.entries[0].metrics.iter().any(|metric| metric.is("view.compilation.metric.count")));
    }
    for origin in [
        StatementOrigin::Unknown,
        StatementOrigin::Culprit,
        StatementOrigin::CulpritMonitoring,
        StatementOrigin::EngineInternal,
    ] {
        let mut row = measured_recompile();
        native(&mut row).origin = origin;
        assert!(
            repeated_recompile(native(&mut row), crate::analysis::test_access(&crate::engine_ids::MSSQL).grammar())
                .is_none()
        );
    }
}
