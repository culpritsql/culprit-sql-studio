//! Pure qualification, policy, coverage and timing presentation over SQL Server compilation observations.
use std::collections::BTreeSet;

use culprit_model::{
    Error, Metric, Result, SourceOutcome,
    coverage::consistent_source,
    dialect::GrammarProfile,
    format, key, locate_error,
    plan::DefinitionPayload,
    sql::{single_statement_for_grammar, without_parameter_list},
    t,
    workload::{QueryStat, StatementOrigin},
};

use super::MssqlQueryCompilation;
use super::baseline::MAX_QUERY_COMPILATION_OBSERVATIONS;
use crate::pressure_checks::compilation_policy::{CompilationCoverage, has_material_compile_cost};

#[derive(Clone, Copy)]
pub struct RepeatedRecompile<'a> {
    pub total_milliseconds: f64,
    pub statement: &'a str,
}

pub struct CompilationObservation<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub native: &'a MssqlQueryCompilation,
}

pub struct QualifiedCompilationCase<'a> {
    pub key: &'a str,
    pub native: &'a MssqlQueryCompilation,
    pub count: u64,
    pub first_compile_at: String,
    pub recompile: Option<RepeatedRecompile<'a>>,
}

pub fn repeated_recompile<'a>(
    native: &'a MssqlQueryCompilation,
    grammar: &GrammarProfile,
    has_recompile_hint: impl Fn(&str) -> bool,
) -> Option<RepeatedRecompile<'a>> {
    repeated_recompile_with_statement(native, &native.statement, native.origin, grammar, has_recompile_hint)
}

pub fn repeated_recompile_with_statement<'a>(
    native: &'a MssqlQueryCompilation,
    statement: &'a DefinitionPayload,
    origin: StatementOrigin,
    grammar: &GrammarProfile,
    has_recompile_hint: impl Fn(&str) -> bool,
) -> Option<RepeatedRecompile<'a>> {
    let statement = recompile_statement(native, statement, origin, grammar, has_recompile_hint)?;
    let count = native.compilations.parse::<u64>().ok()?;
    let total_milliseconds = native.average_duration_us / 1_000.0 * count as f64;
    has_material_compile_cost(count, native.average_duration_us, total_milliseconds)
        .then_some(RepeatedRecompile { total_milliseconds, statement })
}

pub fn recompile_statement<'a>(
    native: &'a MssqlQueryCompilation,
    statement: &'a DefinitionPayload,
    origin: StatementOrigin,
    grammar: &GrammarProfile,
    has_recompile_hint: impl Fn(&str) -> bool,
) -> Option<&'a str> {
    if !native.is_valid() || origin != StatementOrigin::Application {
        return None;
    }
    let DefinitionPayload::Available { text, .. } = statement else { return None };
    if single_statement_for_grammar(without_parameter_list(text), grammar).is_err() || !has_recompile_hint(text) {
        return None;
    }
    Some(text)
}

pub fn qualify_cases<'a>(
    observations: &[CompilationObservation<'a>],
    source: Option<&SourceOutcome>,
    grammar: &GrammarProfile,
    has_recompile_hint: impl Fn(&str) -> bool,
) -> Result<Vec<QualifiedCompilationCase<'a>>> {
    if observations.len() > MAX_QUERY_COMPILATION_OBSERVATIONS
        || !consistent_source(source, observations.iter().map(|row| row.source))
    {
        return Err(locate_error!(invalid()));
    }
    let mut keys = BTreeSet::new();
    observations
        .iter()
        .map(|row| {
            if !keys.insert(row.key) {
                return Err(locate_error!(invalid()));
            }
            let count = row.native.compilations.parse().map_err(|_| locate_error!(invalid()))?;
            let first_compile_at = row.native.first_compile_at().map_err(|_| locate_error!(invalid()))?;
            let recompile = repeated_recompile(row.native, grammar, &has_recompile_hint);
            Ok(QualifiedCompilationCase { key: row.key, native: row.native, count, first_compile_at, recompile })
        })
        .collect()
}

pub fn coverage(
    observations: &[&MssqlQueryCompilation],
    source: Option<&SourceOutcome>,
    statement_unavailable: bool,
) -> CompilationCoverage {
    let clock_regression = observations.iter().any(|native| native.seconds_since_first_compile < 0);
    CompilationCoverage { source: source.map(|source| source.state), clock_regression, statement_unavailable }
}

pub fn workload_query_for<'q, P, C, V, W, T>(
    queries: &'q [QueryStat<P, C, V, W, T>],
    native: &MssqlQueryCompilation,
) -> Option<&'q QueryStat<P, C, V, W, T>> {
    let mut matches = queries.iter().filter(|query| query.native_identity.as_ref() == Some(&native.identity));
    let query = matches.next()?;
    matches.next().is_none().then_some(query)
}

/// Display native phase facts independently; no totals, rates or stage-to-pressure inference.
pub fn timing_metrics(row: &MssqlQueryCompilation) -> Vec<Metric> {
    let native = &row.timings;
    [
        (key!("view.compilation.metric.last_duration"), native.last_duration_us.clone()),
        (
            key!("view.compilation.metric.average_bind_duration"),
            native.binding.average_duration_us.map(|value| value.to_string()),
        ),
        (key!("view.compilation.metric.last_bind_duration"), native.binding.last_duration_us.clone()),
        (
            key!("view.compilation.metric.average_bind_cpu"),
            native.binding.average_cpu_us.map(|value| value.to_string()),
        ),
        (key!("view.compilation.metric.last_bind_cpu"), native.binding.last_cpu_us.clone()),
        (
            key!("view.compilation.metric.average_optimize_duration"),
            native.optimization.average_duration_us.map(|value| value.to_string()),
        ),
        (key!("view.compilation.metric.last_optimize_duration"), native.optimization.last_duration_us.clone()),
        (
            key!("view.compilation.metric.average_optimize_cpu"),
            native.optimization.average_cpu_us.map(|value| value.to_string()),
        ),
        (key!("view.compilation.metric.last_optimize_cpu"), native.optimization.last_cpu_us.clone()),
    ]
    .into_iter()
    .map(|(key, value)| {
        Metric::said_text(
            key,
            value
                .map(|value| t!("common.duration.us", n = format::digits(value)))
                .unwrap_or_else(|| t!("view.compilation.timing_unknown")),
        )
    })
    .collect()
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.compilation.invalid"))
}
