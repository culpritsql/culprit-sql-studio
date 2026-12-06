//! Query compilation explanations and counter comparisons reference retained native facts independently of execution.
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    Metric, Result, SourceOutcome, SourceState,
    dialect::GrammarProfile,
    format,
    identity::{NativeQueryIdentity, ScanReference},
    key, locate_error,
    plan::{DefinitionPayload, PayloadUnavailable},
    t,
    time::canonical_time,
    workload::StatementOrigin,
};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{
    MssqlQueryCompilation,
    baseline::{CompilationBaseline, CompilationCounterPoint, MAX_QUERY_COMPILATION_OBSERVATIONS},
    compilation_namespace,
    view::{
        RepeatedRecompile, coverage, invalid, recompile_statement, repeated_recompile,
        repeated_recompile_with_statement, timing_metrics,
    },
};
use crate::query_store::statement_report::{
    QueryStoreDefinitionNamespace, QueryStoreDefinitionRead, QueryStoreStatementBinding,
    QueryStoreStatementExplanation, StatementEvidence,
};
use culprit_model::coverage::consistent_source;

mod elapsed_work;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilationReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<CompilationExplanation>,
    /// The optional definition selection has its own archive coverage. Its runtime history interval is not an
    /// acquisition clock or a compilation population; the SDK retains the complete original capture context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub definition_read: Option<Box<QueryStoreDefinitionRead>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub comparison: Option<CompilationComparisonReport>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum CompilationComparisonIssue {
    NativeContextUnavailable,
    NativeNamespaceUnavailable,
    DifferentSource,
    InvalidObservationOrder,
    SourceUnavailable,
    PartialRead,
    UnmatchedEntries,
    CounterChanged,
    NativeClockConflict,
}

/// Exact count changes have their own native observation bracket. They carry no duration, memory total or
/// execution-population share. Original archived capture proofs are retained by the SDK's enclosing context.
#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilationComparisonReport {
    pub baseline: Option<ScanReference>,
    pub observed_from: Option<String>,
    pub observed_until: Option<String>,
    pub missing_before: u32,
    pub missing_after: u32,
    pub issues: Vec<CompilationComparisonIssue>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<CompilationChange>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilationChange {
    /// Each side's exact native observation key; they are equal only within the separately qualified read pair.
    pub observation_key: String,
    pub baseline_observation_key: String,
    pub identity: NativeQueryIdentity,
    pub compilations: String,
    pub last_compile_at: String,
    pub explanation: String,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilationExplanation {
    pub observation_key: String,
    pub identity: NativeQueryIdentity,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
    pub investigation: String,
    pub verify: String,
    /// Derived statement authority, separate from the immutable native compiler counters and their origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub statement: Option<Box<QueryStoreStatementExplanation>>,
}

pub enum BoundStatement<'a> {
    Matched {
        sql: &'a DefinitionPayload,
        origin: StatementOrigin,
        monitoring_template_id: Option<&'a str>,
        reference: &'a DiagnosticEvidenceRef,
    },
    Unmatched(QueryStoreStatementBinding),
}

pub struct CompilationRow<'a> {
    pub source: &'a str,
    pub key: &'a str,
    pub native: &'a MssqlQueryCompilation,
    pub binding: Option<BoundStatement<'a>>,
}

pub fn check_row_limit(row_count: usize) -> Result<()> {
    if row_count > MAX_QUERY_COMPILATION_OBSERVATIONS {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

pub fn bind_cases<'a>(
    rows: Vec<CompilationRow<'a>>,
    source: Option<&SourceOutcome>,
) -> Result<Vec<BoundCompilationCase<'a>>> {
    check_row_limit(rows.len())?;
    if !consistent_source(source, rows.iter().map(|row| row.source)) {
        return Err(locate_error!(invalid()));
    }
    let mut keys = BTreeSet::new();
    rows.into_iter()
        .map(|row| {
            if !keys.insert(row.key) {
                return Err(locate_error!(invalid()));
            }
            Ok(BoundCompilationCase {
                observation_key: row.key,
                native: row.native,
                count: row.native.compilations.parse().map_err(|_| locate_error!(invalid()))?,
                first_compile_at: row.native.first_compile_at().map_err(|_| locate_error!(invalid()))?,
                binding: row.binding,
            })
        })
        .collect()
}

pub struct BoundCompilationCase<'a> {
    pub observation_key: &'a str,
    pub native: &'a MssqlQueryCompilation,
    pub count: u64,
    pub first_compile_at: String,
    pub binding: Option<BoundStatement<'a>>,
}

struct InterpretedStatement<'a> {
    payload: &'a DefinitionPayload,
    origin: StatementOrigin,
    report: Option<Box<QueryStoreStatementExplanation>>,
}

struct InterpretedCompilation<'a> {
    observation_key: &'a str,
    native: &'a MssqlQueryCompilation,
    count: u64,
    first_compile_at: String,
    recompile: Option<RepeatedRecompile<'a>>,
    statement: InterpretedStatement<'a>,
}

pub fn validate_context(context: Option<&NativeReadContext>) -> Result<()> {
    if context.is_some_and(|context| {
        !context.is_valid()
            || context.target.engine() != crate::ID
            || context.target.database().is_none()
            || context.partition != SourcePartition::Target
    }) {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

pub fn validate_bound_definition(
    native: &MssqlQueryCompilation,
    sql: &DefinitionPayload,
    origin: StatementOrigin,
) -> Result<()> {
    if matches!(
        (&native.statement, sql),
        (DefinitionPayload::Available { sha256: left, .. }, DefinitionPayload::Available { sha256: right, .. })
            if left != right
    ) || native.origin != StatementOrigin::Unknown && origin != StatementOrigin::Unknown && native.origin != origin
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

fn append_definition_limitations(read: &QueryStoreDefinitionRead, limitations: &mut Vec<String>) {
    limitations.push(t!("view.compilation.statement.limit.selection"));
    limitations.push(t!("view.compilation.statement.limit.continuity"));
    match read.namespace {
        QueryStoreDefinitionNamespace::Matched => (),
        QueryStoreDefinitionNamespace::Unverified => limitations.push(t!("view.compilation.statement.limit.namespace")),
        QueryStoreDefinitionNamespace::Changed => limitations.push(t!("view.compilation.statement.limit.changed")),
    }
    if !read.read_complete {
        limitations.push(t!("view.compilation.statement.limit.partial"));
    }
}

fn interpret<'a>(case: BoundCompilationCase<'a>, grammar: &GrammarProfile) -> InterpretedCompilation<'a> {
    let BoundCompilationCase { observation_key, native, count, first_compile_at, binding } = case;
    let (statement, recompile) = match binding {
        Some(binding) => {
            let statement = interpret_statement(native, binding);
            let recompile = repeated_recompile_with_statement(
                native,
                statement.payload,
                statement.origin,
                grammar,
                culprit_mssql_portable::has_mssql_recompile_hint,
            );
            (statement, recompile)
        }
        None => (
            captured_statement(native),
            repeated_recompile(native, grammar, culprit_mssql_portable::has_mssql_recompile_hint),
        ),
    };
    InterpretedCompilation { observation_key, native, count, first_compile_at, recompile, statement }
}

pub fn explain_cases(
    cases: Vec<BoundCompilationCase<'_>>,
    source: Option<&SourceOutcome>,
    definition_read: Option<QueryStoreDefinitionRead>,
    grammar: &GrammarProfile,
) -> CompilationReport {
    let count = cases.len();
    let mut interpreted = cases.into_iter().map(|case| interpret(case, grammar)).collect::<Vec<_>>();
    interpreted.sort_by(|left, right| left.observation_key.cmp(right.observation_key));
    let natives = interpreted.iter().map(|case| case.native).collect::<Vec<_>>();
    let mut limitations =
        coverage(&natives, source, interpreted.iter().any(|case| !case.statement.payload.is_available()))
            .limitations(interpreted.iter().any(|case| case.recompile.is_some()));
    if let Some(read) = &definition_read {
        append_definition_limitations(read, &mut limitations);
    }
    CompilationReport {
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        title: t!("view.compilation.title"),
        summary: if count == 0 {
            t!("view.compilation.summary.empty")
        } else {
            t!("view.compilation.summary.entries", n = count, count = format::digits(count.to_string()))
        },
        limitations,
        entries: interpreted.into_iter().map(render_entry).collect(),
        definition_read: definition_read.map(Box::new),
        comparison: None,
    }
}

fn render_entry(case: InterpretedCompilation<'_>) -> CompilationExplanation {
    let row = case.native;
    let count = format::digits(row.compilations.clone());
    let mut explanation = vec![match case.count {
        0 => t!("view.compilation.entry.zero"),
        1 => t!("view.compilation.entry.single"),
        _ => t!("view.compilation.entry.multiple", count = &count),
    }];
    let mut metrics = vec![
        Metric::said_text(key!("view.compilation.metric.count"), count),
        Metric::said_text(key!("view.compilation.metric.first"), case.first_compile_at),
        Metric::said_text(key!("view.compilation.metric.last"), row.last_compile_at.clone()),
        Metric::said_text(
            key!("view.compilation.metric.average_duration"),
            t!("common.duration.us", n = format::digits(row.average_duration_us.to_string())),
        ),
    ];
    metrics.extend(timing_metrics(row));
    if let Some(recompile) = case.recompile {
        explanation
            .push(t!("view.compilation.entry.recompile", total = format::duration(recompile.total_milliseconds)));
        metrics.push(Metric::said_text(
            key!("view.compilation.metric.lifetime_duration"),
            format::duration(recompile.total_milliseconds),
        ));
    }
    if let Some(memory) = row.memory {
        for (label, value) in [
            (key!("common.metric.compile_memory_average"), memory.average_kb),
            (key!("common.metric.compile_memory_last"), memory.last_kb),
            (key!("common.metric.compile_memory_maximum"), memory.maximum_kb),
        ] {
            if let Some(value) = value {
                metrics.push(Metric::said_text(label, t!("common.bytes.kib", n = format::digits(value.to_string()))));
            }
        }
    } else {
        explanation.push(t!("view.compilation.entry.memory_unknown"));
    }
    CompilationExplanation {
        observation_key: case.observation_key.to_owned(),
        identity: row.identity.clone(),
        title: if let Some(recompile) = case.recompile {
            const TITLE_CHARACTERS: usize = 160;
            let mut statement: String = recompile.statement.chars().take(TITLE_CHARACTERS).collect();
            if recompile.statement.chars().count() > TITLE_CHARACTERS {
                statement.push('…');
            }
            t!("view.compilation.entry.recompile_title", statement = statement)
        } else {
            t!("view.compilation.entry.title", query = &row.identity.query_id)
        },
        explanation: explanation.join(" "),
        metrics,
        investigation: if case.recompile.is_some() {
            t!("check.planning_time.fix.recompile_hint")
        } else if case.count > 1 {
            t!("view.compilation.investigate.multiple")
        } else {
            t!("view.compilation.investigate.retained")
        },
        verify: if case.recompile.is_some() {
            t!("view.compilation.verify.recompile")
        } else {
            t!("view.compilation.verify")
        },
        statement: case.statement.report,
    }
}

pub fn compare_cases(
    context: Option<&NativeReadContext>,
    cases: Vec<BoundCompilationCase<'_>>,
    source: Option<&SourceOutcome>,
    previous: &CompilationBaseline,
    grammar: &GrammarProfile,
) -> Result<CompilationComparisonReport> {
    if !previous.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let mut report = empty_comparison(previous);
    let Some(source) = source else {
        return Ok(unavailable_comparison(report, CompilationComparisonIssue::SourceUnavailable));
    };
    if *source.source != *previous.source {
        return Ok(unavailable_comparison(report, CompilationComparisonIssue::DifferentSource));
    }
    let (Some(before), Some(after)) = (&previous.context, context) else {
        return Ok(unavailable_comparison(report, CompilationComparisonIssue::NativeContextUnavailable));
    };
    let (Some(before_namespace), Some(after_namespace)) = (compilation_namespace(before), compilation_namespace(after))
    else {
        return Ok(unavailable_comparison(report, CompilationComparisonIssue::NativeNamespaceUnavailable));
    };
    if before_namespace != after_namespace {
        return Ok(unavailable_comparison(report, CompilationComparisonIssue::DifferentSource));
    }
    if instant(&before.observed_until)? > instant(&after.observed_from)?
        || instant(&before.observed_until)? >= instant(&after.observed_until)?
    {
        return Ok(unavailable_comparison(report, CompilationComparisonIssue::InvalidObservationOrder));
    }
    if !readable(previous.source_state) || !readable(Some(source.state)) {
        return Ok(unavailable_comparison(report, CompilationComparisonIssue::SourceUnavailable));
    }
    report.observed_from = Some(before.observed_from.clone());
    report.observed_until = Some(after.observed_until.clone());
    if previous.source_state == Some(SourceState::Partial) || source.state == SourceState::Partial {
        add_issue(&mut report, CompilationComparisonIssue::PartialRead);
    }
    let previous_points: BTreeMap<_, _> =
        previous.points.iter().map(|point| (point.observation_key.as_str(), point)).collect();
    let current_keys: BTreeSet<_> = cases.iter().map(|case| case.observation_key).collect();
    report.missing_after = previous_points.keys().filter(|key| !current_keys.contains(**key)).count() as u32;
    let mut estimated_work = false;
    for case in cases.into_iter().map(|case| interpret(case, grammar)) {
        let Some(before_point) = previous_points.get(case.observation_key) else {
            report.missing_before += 1;
            continue;
        };
        let before_count = before_point.compilations.parse::<u64>().map_err(|_| locate_error!(invalid()))?;
        let Some(delta) = case.count.checked_sub(before_count).filter(|_| before_point.reset == case.native.reset)
        else {
            add_issue(&mut report, CompilationComparisonIssue::CounterChanged);
            continue;
        };
        let before_compile = instant(&before_point.last_compile_at)?;
        let last_compile = instant(&case.native.last_compile_at)?;
        if before_compile > instant(&before.observed_until)?
            || before_compile < case.first_compile_at
            || last_compile < before_compile
            || last_compile > instant(&after.observed_until)?
            || delta == 0 && last_compile != before_compile
            || delta > 0 && last_compile < instant(&before.observed_from)?
        {
            add_issue(&mut report, CompilationComparisonIssue::NativeClockConflict);
            continue;
        }
        let work = elapsed_work::from_endpoints(before, after, before_point, case.native, delta);
        estimated_work |= work.is_some();
        report.entries.push(render_change(case, before_point, delta, work, grammar));
    }
    if estimated_work {
        report.limitations.push(t!("view.compilation.comparison.limit.estimated"));
    }
    if report.missing_before > 0 || report.missing_after > 0 {
        add_issue(&mut report, CompilationComparisonIssue::UnmatchedEntries);
    }
    report.entries.sort_by(|left, right| left.observation_key.cmp(&right.observation_key));
    report.summary = t!(
        "view.compilation.comparison.summary",
        n = report.entries.len(),
        count = format::digits(report.entries.len().to_string())
    );
    Ok(report)
}

fn interpret_statement<'a>(native: &'a MssqlQueryCompilation, binding: BoundStatement<'a>) -> InterpretedStatement<'a> {
    match binding {
        BoundStatement::Matched { sql, origin, monitoring_template_id, reference } => {
            if native.statement.is_available() {
                return captured_statement(native);
            }
            InterpretedStatement {
                payload: sql,
                origin,
                report: Some(Box::new(statement_report(
                    QueryStoreStatementBinding::Matched,
                    sql,
                    origin,
                    monitoring_template_id.map(str::to_owned),
                    Some(reference.clone()),
                ))),
            }
        }
        BoundStatement::Unmatched(state) => {
            if native.statement.is_available() {
                return captured_statement(native);
            }
            InterpretedStatement {
                payload: &native.statement,
                origin: native.origin,
                report: Some(Box::new(statement_report(state, &native.statement, native.origin, None, None))),
            }
        }
    }
}

fn captured_statement(native: &MssqlQueryCompilation) -> InterpretedStatement<'_> {
    let recorded =
        !matches!(native.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected });
    InterpretedStatement {
        payload: &native.statement,
        origin: native.origin,
        report: recorded.then(|| {
            Box::new(statement_report(
                QueryStoreStatementBinding::Captured,
                &native.statement,
                native.origin,
                None,
                None,
            ))
        }),
    }
}

fn statement_report(
    binding: QueryStoreStatementBinding,
    payload: &DefinitionPayload,
    origin: StatementOrigin,
    monitoring_template_id: Option<String>,
    definition: Option<DiagnosticEvidenceRef>,
) -> QueryStoreStatementExplanation {
    let binding_explanation = match binding {
        QueryStoreStatementBinding::Captured => t!("view.compilation.statement.captured"),
        QueryStoreStatementBinding::Matched => t!("view.compilation.statement.matched"),
        QueryStoreStatementBinding::IdentityUnavailable | QueryStoreStatementBinding::NotObserved => {
            t!("view.compilation.statement.not_observed")
        }
        QueryStoreStatementBinding::SourceUnverified => t!("view.compilation.statement.unverified"),
        QueryStoreStatementBinding::SourceChanged => t!("view.compilation.statement.changed"),
    };
    let provenance = match origin {
        StatementOrigin::Application => t!("view.compilation.statement.origin.application"),
        StatementOrigin::CulpritMonitoring | StatementOrigin::Culprit => {
            t!("view.compilation.statement.origin.culprit")
        }
        StatementOrigin::EngineInternal => t!("view.compilation.statement.origin.internal"),
        StatementOrigin::Unknown => t!("view.compilation.statement.origin.unknown"),
    };
    StatementEvidence { binding, payload, origin, monitoring_template_id, definition }
        .explanation(format!("{binding_explanation} {provenance}"))
}

fn readable(state: Option<SourceState>) -> bool {
    matches!(state, Some(SourceState::Collected | SourceState::Empty | SourceState::Partial))
}

fn instant(value: &str) -> Result<String> {
    canonical_time(value).map_err(|_| locate_error!(invalid()))
}

fn empty_comparison(previous: &CompilationBaseline) -> CompilationComparisonReport {
    CompilationComparisonReport {
        baseline: previous.reference.clone(),
        observed_from: None,
        observed_until: None,
        missing_before: 0,
        missing_after: 0,
        issues: vec![],
        entries: vec![],
        title: t!("view.compilation.comparison.title"),
        summary: t!("view.compilation.comparison.unavailable"),
        limitations: vec![
            t!("view.compilation.comparison.limit.interval"),
            t!("view.compilation.comparison.limit.cost"),
        ],
    }
}

fn unavailable_comparison(
    mut report: CompilationComparisonReport,
    issue: CompilationComparisonIssue,
) -> CompilationComparisonReport {
    add_issue(&mut report, issue);
    report
}

fn add_issue(report: &mut CompilationComparisonReport, issue: CompilationComparisonIssue) {
    if report.issues.contains(&issue) {
        return;
    }
    let text = match issue {
        CompilationComparisonIssue::NativeContextUnavailable => t!("view.compilation.comparison.issue.context"),
        CompilationComparisonIssue::NativeNamespaceUnavailable => t!("view.compilation.comparison.issue.namespace"),
        CompilationComparisonIssue::DifferentSource => t!("view.compilation.comparison.issue.source"),
        CompilationComparisonIssue::InvalidObservationOrder => t!("view.compilation.comparison.issue.order"),
        CompilationComparisonIssue::SourceUnavailable => t!("view.compilation.comparison.issue.unavailable"),
        CompilationComparisonIssue::PartialRead => t!("view.compilation.comparison.issue.partial"),
        CompilationComparisonIssue::UnmatchedEntries => t!("view.compilation.comparison.issue.entries"),
        CompilationComparisonIssue::CounterChanged => t!("view.compilation.comparison.issue.counter"),
        CompilationComparisonIssue::NativeClockConflict => t!("view.compilation.comparison.issue.clock"),
    };
    report.issues.push(issue);
    report.limitations.push(text);
}

fn render_change(
    case: InterpretedCompilation<'_>,
    previous: &CompilationCounterPoint,
    delta: u64,
    work: Option<elapsed_work::CompileWork>,
    grammar: &GrammarProfile,
) -> CompilationChange {
    let count = format::digits(delta.to_string());
    let mut explanation = if delta == 0 {
        t!("view.compilation.comparison.entry.unchanged")
    } else {
        t!("view.compilation.comparison.entry.changed", count = count)
    };
    let policy = delta > 0
        && recompile_statement(
            case.native,
            case.statement.payload,
            case.statement.origin,
            grammar,
            culprit_mssql_portable::has_mssql_recompile_hint,
        )
        .is_some();
    if policy {
        explanation.push(' ');
        explanation.push_str(&t!("view.compilation.comparison.entry.policy"));
    }
    if let Some(work) = &work {
        explanation.push(' ');
        explanation.push_str(&t!(
            "view.compilation.comparison.entry.elapsed",
            elapsed = format::duration(work.milliseconds())
        ));
        if let Some(rate) = work.hourly_rate() {
            explanation.push(' ');
            let rate = if rate < 0.1 { format::digits(format!("{rate:.2e}")) } else { format::count(rate) };
            explanation.push_str(&t!(
                "view.compilation.comparison.entry.cadence",
                span = format::duration(work.bracket_milliseconds()),
                rate = rate
            ));
        }
    } else if delta > 0 {
        explanation.push(' ');
        explanation.push_str(&t!("view.compilation.comparison.entry.elapsed_unavailable"));
    }
    CompilationChange {
        observation_key: case.observation_key.to_owned(),
        baseline_observation_key: previous.observation_key.clone(),
        identity: case.native.identity.clone(),
        compilations: delta.to_string(),
        last_compile_at: case.native.last_compile_at.clone(),
        explanation,
        investigation: if policy {
            t!("check.planning_time.fix.recompile_hint")
        } else if work.as_ref().is_some_and(elapsed_work::CompileWork::is_material) {
            t!("view.compilation.comparison.investigate.cadence")
        } else {
            t!("view.compilation.comparison.investigate")
        },
        verify: t!("view.compilation.comparison.verify"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query_store::compilation::MssqlCompilationTimings;
    use culprit_model::{ResetMarker, SourceId};

    fn sample(count: &str) -> MssqlQueryCompilation {
        MssqlQueryCompilation {
            identity: NativeQueryIdentity {
                query_id: "42".into(),
                qualifiers: [
                    ("context_settings_id".into(), "5".into()),
                    ("object_id".into(), "1999".into()),
                    ("initial_compile_at".into(), "2020-01-01T06:00:00Z".into()),
                ]
                .into(),
            },
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            origin: StatementOrigin::Unknown,
            last_compile_at: "2020-01-01T12:00:00Z".into(),
            compilations: count.into(),
            average_duration_us: 15_000.0,
            timings: MssqlCompilationTimings::default(),
            memory: None,
            seconds_since_first_compile: 21_600,
            reset: ResetMarker::Unknown,
        }
    }

    #[test]
    fn renders_empty_and_multiple_compilation_entries() {
        let grammar = culprit_mssql_portable::PROFILE.grammar();
        let source = SourceOutcome {
            source: SourceId::parse("query-store-compilation").unwrap(),
            state: SourceState::Collected,
            reason: None,
        };
        let empty = explain_cases(vec![], Some(&source), None, grammar);
        assert_eq!(empty.summary, t!("view.compilation.summary.empty"));

        let native = sample("5");
        let case = BoundCompilationCase {
            observation_key: "k1",
            native: &native,
            count: 5,
            first_compile_at: native.first_compile_at().unwrap(),
            binding: None,
        };
        let report = explain_cases(vec![case], Some(&source), None, grammar);
        assert_eq!(report.entries.len(), 1);
        assert!(report.entries[0].explanation.contains(&t!("view.compilation.entry.memory_unknown")));
        assert_eq!(report.entries[0].investigation, t!("view.compilation.investigate.multiple"));
    }
}
