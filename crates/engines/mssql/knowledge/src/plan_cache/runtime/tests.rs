//! When two readings of the plan cache describe the same statement of the same plan.
use super::{
    CachedStatementContext,
    read::{StatementInput, cached_statement_read_key, runtime_point},
};
use crate::{
    authority::fixture,
    plan_cache::reads::{cached_runtime, cached_statements, grants::fixture::row},
    plan_capture::cache::CacheRead,
    reads::DeclaredRead,
    test_support::saved::{Fact, Source},
};

fn runtime() -> Source {
    let read = DeclaredRead::CachedRuntime;
    let mut source = Source::snapshot(fixture::local().0, read.dataset(), read.source(), 1, false);
    source.name = read.capture().into();
    source
}

fn definitions() -> Source {
    let read = CacheRead::Definitions;
    let mut source = Source::snapshot(fixture::local().0, read.dataset(), read.source(), 1, false);
    source.name = read.name().into();
    source
}

#[test]
fn another_plan_text_range_or_database_is_another_entry() {
    let mut context = cached_statements::context(&row()).unwrap();
    context.identity.plan_handle = "0x06ab".into();
    let mut spelled = context.clone();
    spelled.identity.plan_handle = "0x06AB".into();
    assert!(context.matches_locator(&spelled));
    type Change = fn(&mut CachedStatementContext);
    let changes: [(&str, Change); 5] = [
        ("plan", |other| other.identity.plan_handle = other.identity.sql_handle.clone()),
        ("text", |other| other.identity.sql_handle = other.identity.plan_handle.clone()),
        ("start", |other| other.identity.statement_start_bytes += 2),
        ("end", |other| other.identity.statement_end_bytes = 12),
        ("database", |other| other.database_id += 1),
    ];
    for (name, change) in changes {
        let mut other = context.clone();
        change(&mut other);
        assert!(other.is_valid(), "{name}");
        assert!(!context.matches_locator(&other), "{name}");
    }
}

#[test]
fn a_measurement_counts_only_under_its_own_key_and_source() {
    let sample = cached_runtime::decode(&cached_runtime::fixture::row()).unwrap();
    let fact = Fact::MssqlCachedRuntime(Box::new(sample));
    let source = runtime();
    let key = fact.sample_key().unwrap();
    assert!(runtime_point(&source, &source.row(key.clone(), fact.clone())).is_some());
    assert!(runtime_point(&source, &source.row("another-key", fact.clone())).is_none());
    let mut other = runtime();
    other.snapshot.sources[0].source = "another-source".into();
    assert!(runtime_point(&source, &other.row(key, fact)).is_none());
}

/// A read about one statement answers no question about the cache, and a definition is no measurement.
#[test]
fn a_statement_is_taken_only_from_a_plain_read_of_its_kind() {
    let kinds = |source: &Source| {
        [StatementInput::Runtime, StatementInput::Definitions].map(|input| input.snapshot(source).is_some())
    };
    assert_eq!(kinds(&runtime()), [true, false]);
    assert_eq!(kinds(&definitions()), [false, true]);
    assert_eq!(kinds(&runtime().scoped(Fact::ReadableSecondaryRecoveryScope)), [false, false]);
}

#[test]
fn the_key_of_a_read_needs_its_digest_and_a_read_of_statements() {
    let digest = culprit_model::plan::digest(b"read");
    let read = DeclaredRead::StatementGrants;
    let mut grants = Source::snapshot(fixture::local().0, read.dataset(), read.source(), 1, false);
    grants.name = read.capture().into();
    let has_key = |id: &str, source: &Source| cached_statement_read_key(id, source).is_ok();
    assert!(has_key(&digest, &runtime()) && has_key(&digest, &definitions()));
    assert!(!has_key("no digest", &runtime()) && !has_key(&digest, &grants));
}
