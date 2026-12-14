use crate::analysis::views::compilation::tests::{explain_native as explain, native, observation};
use culprit_model::{
    coverage::{SourceOutcome, SourceState},
    plan::PayloadUnavailable,
};
use culprit_model::{plan::DefinitionPayload, workload::StatementOrigin};
use culprit_mssql::query_store::compilation::view::repeated_recompile;

pub(crate) fn measured_recompile() -> crate::Observation {
    let mut row = observation("12");
    let fact = native(&mut row);
    fact.average_duration_us = 1_000_000.0;
    fact.origin = StatementOrigin::Application;
    fact.statement = {
        let engine_id = culprit_portable_roster::engine_ids::MSSQL;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
        let owner = roster.require(&engine_id).unwrap();
        culprit_model::plan::DefinitionPayload::sql_with_grammar(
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
    assert_eq!(native(&mut row).statement.recompile_on_execution(), Some(true));
    let case = repeated_recompile(native(&mut row)).unwrap();
    assert_eq!(case.total_milliseconds, 12_000.0);
    assert_eq!(case.statement, "SELECT id FROM dbo.orders WHERE customer_id = ? …");
    assert!(!case.statement.contains("OPTION"));
    assert!(!case.statement.contains("91234"));
    let source = SourceOutcome {
        source: culprit_model::SourceId::parse(row.source.as_ref()).unwrap(),
        state: SourceState::Partial,
        reason: None,
    };
    let report = explain(&[&row], Some(&source)).unwrap();
    assert_eq!(
        report.entries[0].title,
        culprit_model::t!(
            "view.compilation.entry.recompile_title",
            statement = "SELECT id FROM dbo.orders WHERE customer_id = ? …"
        )
    );
    assert!(!report.entries[0].title.contains("OPTION"));
    assert!(report.entries[0].explanation.contains(&culprit_model::format::duration(12_000.0)));
    assert!(report.entries[0].investigation.contains("keep the hint if"));
    assert!(report.limitations.iter().any(|text| text.as_str() == culprit_model::t!("view.compilation.limit.policy")));
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.as_str() == culprit_model::t!("view.compilation.limit.source_partial"))
    );
    assert!(!report.limitations.iter().any(|text| text.as_str() == culprit_model::t!("view.compilation.limit.causes")));
    assert!(report.entries[0].metrics.iter().all(|metric| metric.unit != culprit_model::Unit::Ratio));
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
        assert!(repeated_recompile(fact).is_none(), "{count}/{mean}");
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
            let engine_id = culprit_portable_roster::engine_ids::MSSQL;
            let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine_id)).unwrap();
            let owner = roster.require(&engine_id).unwrap();
            culprit_model::plan::DefinitionPayload::sql_with_grammar(sql, owner.grammar())
        };
        assert_eq!(native(&mut row).statement.recompile_on_execution(), Some(false), "{sql}");
        assert!(repeated_recompile(native(&mut row)).is_none(), "{sql}");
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
        assert_eq!(native(&mut row).statement.recompile_on_execution(), None);
        assert!(repeated_recompile(native(&mut row)).is_none());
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
        assert!(repeated_recompile(native(&mut row)).is_none());
    }
}

#[test]
fn typed_recompile_fact_survives_re_redaction_and_is_absent_on_other_engines() {
    let mut row = measured_recompile();
    let engine_id = culprit_portable_roster::engine_ids::MSSQL;
    let roster = culprit_portable_roster::builtin_roster();
    let mssql = roster.require(&engine_id).unwrap();
    assert_eq!(native(&mut row).statement.recompile_on_execution(), Some(true));
    native(&mut row).statement.redact_for_grammar(mssql.grammar());
    assert_eq!(native(&mut row).statement.recompile_on_execution(), Some(true));
    assert!(repeated_recompile(native(&mut row)).is_some());

    let plain = DefinitionPayload::sql_with_grammar("SELECT id FROM dbo.orders WHERE id = 42", mssql.grammar());
    assert_eq!(plain.recompile_on_execution(), Some(false));
    let mut plain_again = plain.clone();
    plain_again.redact_for_grammar(mssql.grammar());
    assert_eq!(plain_again.recompile_on_execution(), Some(false));

    let pg = roster.require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
    let pg_payload = DefinitionPayload::sql_with_grammar("SELECT id FROM orders WHERE id = 42", pg.grammar());
    assert_eq!(pg_payload.recompile_on_execution(), None);
    assert!(serde_json::to_value(&pg_payload).unwrap().get("recompile_on_execution").is_none());
}

/// R49b-M7: the recompile fact is derived only at raw ingress. Re-redacting a payload whose fact is unknown
/// never reads (possibly already redacted) text to invent `Some(false)` or `Some(true)`.
#[test]
fn re_redaction_keeps_an_unknown_recompile_fact_unknown_r49b_m7() {
    let roster = culprit_portable_roster::builtin_roster();
    let mssql = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    for text in ["SELECT id FROM dbo.orders WHERE id = ?", "SELECT id FROM dbo.orders OPTION (RECOMPILE)"] {
        let mut unknown = DefinitionPayload::from_redacted_text(text.into());
        assert_eq!(unknown.recompile_on_execution(), None, "{text}");
        unknown.redact_for_grammar(mssql.grammar());
        assert_eq!(unknown.recompile_on_execution(), None, "{text}");
        let again = unknown.clone_redacted_for_grammar(mssql.grammar());
        assert_eq!(again.recompile_on_execution(), None, "{text}");
    }
}
