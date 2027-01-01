//! Query compilation explanations and counter comparisons reference retained native facts independently of execution.
use culprit_model::i18n::{Message, ReportText};
use culprit_model::message;
use std::collections::{BTreeMap, BTreeSet};

use culprit_model::{
    Metric, Result, SourceOutcome, SourceState, UtcInstant, format, locate_error,
    plan::{DefinitionPayload, PayloadUnavailable},
    t,
    workload::StatementOrigin,
};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext};

use super::{
    MssqlQueryCompilation,
    baseline::{CompilationBaseline, CompilationCounterPoint, MAX_QUERY_COMPILATION_OBSERVATIONS, readable},
    capture::recorded_query_ids,
    compilation_owner,
    view::{
        RepeatedRecompile, compilation_summary, coverage, invalid, metrics, recompile_statement, recompile_title,
        repeated_recompile_with_statement,
    },
};
use crate::query_store::definitions::binding::{DefinitionBinding, DefinitionIndex};
use crate::query_store::statement_report::{
    QueryStoreDefinitionNamespace, QueryStoreDefinitionRead, QueryStoreStatementBinding,
    QueryStoreStatementExplanation, StatementEvidence,
};
use culprit_model::coverage::consistent_source;

mod elapsed_work;
pub mod evidence;

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.compilation.title"));

pub type CompilationReport =
    culprit_mssql_portable::reports::compilation::CompilationReport<culprit_protocol::DiagnosticEvidenceRef>;

pub use culprit_mssql_portable::reports::compilation::{
    CompilationChange, CompilationComparisonIssue, CompilationComparisonReport,
};

pub type CompilationExplanation =
    culprit_mssql_portable::reports::compilation::CompilationExplanation<culprit_protocol::DiagnosticEvidenceRef>;

pub(crate) fn bind_cases<'a, Row: super::capture::CompilationSample + 'a>(
    rows: impl ExactSizeIterator<Item = &'a Row> + Clone,
    definitions: Option<&DefinitionIndex<'a>>,
    source: Option<&SourceOutcome>,
) -> Result<Vec<BoundCompilationCase<'a>>> {
    if rows.len() > MAX_QUERY_COMPILATION_OBSERVATIONS
        || !consistent_source(source, rows.clone().map(|row| row.sample_identity().source.as_str()))
    {
        return Err(locate_error!(invalid()));
    }
    let mut keys = BTreeSet::new();
    rows.map(|row| {
        let observation_key = row.sample_identity().key;
        if !row.is_valid() || !keys.insert(observation_key) {
            return Err(locate_error!(invalid()));
        }
        let native = row.compilation().ok_or_else(|| locate_error!(invalid()))?;
        let binding = definitions.map(|index| index.resolve(Some(&native.identity), None)).transpose()?;
        if let Some(row) = binding.as_ref().and_then(DefinitionBinding::definition) {
            validate_bound_definition(native, &row.definition.sql, row.definition.origin)?;
        }
        Ok(BoundCompilationCase {
            observation_key,
            native,
            count: native.compilations.get(),
            first_compile_at: native.first_compile_at().map_err(|_| locate_error!(invalid()))?,
            binding,
        })
    })
    .collect()
}

pub struct BoundCompilationCase<'a> {
    pub observation_key: &'a str,
    pub native: &'a MssqlQueryCompilation,
    pub count: u64,
    pub first_compile_at: String,
    binding: Option<DefinitionBinding<'a>>,
}

impl BoundCompilationCase<'_> {
    /// The same counters together with the statement that they belong to.
    pub(super) fn with_statement(&self) -> MssqlQueryCompilation {
        let (statement, origin) = statement_of(self.native, self.binding.as_ref());
        MssqlQueryCompilation { statement: statement.clone(), origin, ..self.native.clone() }
    }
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

fn validate_bound_definition(
    native: &MssqlQueryCompilation,
    sql: &DefinitionPayload,
    origin: StatementOrigin,
) -> Result<()> {
    if matches!(
        (&native.statement, sql),
        (
            DefinitionPayload::Available { sha256: left, recompile_on_execution: left_recompile, .. },
            DefinitionPayload::Available { sha256: right, recompile_on_execution: right_recompile, .. },
        ) if left != right || left_recompile != right_recompile
    ) || native.origin != StatementOrigin::Unknown && origin != StatementOrigin::Unknown && native.origin != origin
    {
        return Err(locate_error!(invalid()));
    }
    Ok(())
}

fn append_definition_limitations(read: &QueryStoreDefinitionRead, limitations: &mut Vec<ReportText>) {
    limitations.push(ReportText::from(message!("view.compilation.statement.limit.selection")));
    limitations.push(ReportText::from(message!("view.compilation.statement.limit.continuity")));
    match read.namespace {
        QueryStoreDefinitionNamespace::Matched => (),
        QueryStoreDefinitionNamespace::Unverified => {
            limitations.push(ReportText::from(message!("view.compilation.statement.limit.namespace")))
        }
        QueryStoreDefinitionNamespace::Changed => {
            limitations.push(ReportText::from(message!("view.compilation.statement.limit.changed")))
        }
    }
    if !read.read_complete {
        limitations.push(ReportText::from(message!("view.compilation.statement.limit.partial")));
    }
}

fn interpret<'a>(case: BoundCompilationCase<'a>) -> InterpretedCompilation<'a> {
    let BoundCompilationCase { observation_key, native, count, first_compile_at, binding } = case;
    let statement = match binding {
        Some(binding) => interpret_statement(native, binding),
        None => captured_statement(native),
    };
    let recompile = repeated_recompile_with_statement(native, count, statement.payload, statement.origin);
    InterpretedCompilation { observation_key, native, count, first_compile_at, recompile, statement }
}

fn explain_cases(
    mut interpreted: Vec<InterpretedCompilation<'_>>,
    source: Option<&SourceOutcome>,
    definition_read: Option<QueryStoreDefinitionRead>,
    comparison: Option<CompilationComparisonReport>,
) -> CompilationReport {
    let count = interpreted.len();
    interpreted.sort_by(|left, right| left.observation_key.cmp(right.observation_key));
    let mut limitations = coverage(
        interpreted.iter().map(|case| case.native),
        source,
        interpreted.iter().any(|case| !case.statement.payload.is_available()),
    )
    .limitations(interpreted.iter().any(|case| case.recompile.is_some()));
    if let Some(read) = &definition_read {
        append_definition_limitations(read, &mut limitations);
    }
    CompilationReport {
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(SourceOutcome::report_reason),
        title: REPORT_TITLE.display(),
        summary: if count == 0 {
            t!("view.compilation.summary.empty")
        } else {
            t!("view.compilation.summary.entries", n = count, count = format::digits(count.to_string()))
        },
        limitations,
        entries: interpreted.into_iter().map(render_entry).collect(),
        definition_read: definition_read.map(Box::new),
        comparison,
    }
}

fn render_entry(case: InterpretedCompilation<'_>) -> CompilationExplanation {
    let row = case.native;
    let explanation = compilation_summary(
        case.count,
        case.recompile.as_ref().map(|reason| reason.total_milliseconds),
        row.memory.is_none(),
    );
    let metrics = metrics(row, &case.first_compile_at, case.recompile)
        .into_iter()
        .map(|(key, value)| Metric::said_text(key, value.word().unwrap_or_else(|| value.raw())))
        .collect();
    CompilationExplanation {
        observation_key: case.observation_key.to_owned(),
        identity: row.identity.clone(),
        title: if let Some(recompile) = case.recompile {
            recompile_title(recompile.statement)
        } else {
            t!("view.compilation.entry.title", query = &row.identity.query_id)
        },
        explanation: explanation.into(),
        metrics,
        investigation: if case.recompile.is_some() {
            ReportText::from(message!("check.planning_time.fix.recompile_hint"))
        } else if case.count > 1 {
            ReportText::from(message!("view.compilation.investigate.multiple"))
        } else {
            ReportText::from(message!("view.compilation.investigate.retained"))
        },
        verify: if case.recompile.is_some() {
            ReportText::from(message!("view.compilation.verify.recompile"))
        } else {
            ReportText::from(message!("view.compilation.verify"))
        },
        statement: case.statement.report,
    }
}

fn compare_cases(
    context: Option<&NativeReadContext>,
    cases: &[InterpretedCompilation<'_>],
    source: Option<&SourceOutcome>,
    previous: &CompilationBaseline,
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
    let query_ids = recorded_query_ids(context, cases.iter().map(|case| case.native))?;
    let (Some(before_owner), Some(after_owner)) =
        (compilation_owner(before, &previous.query_ids), compilation_owner(after, &query_ids))
    else {
        return Ok(unavailable_comparison(report, CompilationComparisonIssue::NativeNamespaceUnavailable));
    };
    if before_owner != after_owner {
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
    for case in cases {
        let Some(before_point) = previous_points.get(case.observation_key) else {
            report.missing_before += 1;
            continue;
        };
        let before_count = before_point.compilations.get();
        let Some(delta) = case.count.checked_sub(before_count).filter(|_| before_point.reset == case.native.reset)
        else {
            add_issue(&mut report, CompilationComparisonIssue::CounterChanged);
            continue;
        };
        let before_compile = instant(&before_point.last_compile_at)?;
        let last_compile = instant(&case.native.last_compile_at)?;
        if before_compile > instant(&before.observed_until)?
            || before_compile < instant(&case.first_compile_at)?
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
        report.entries.push(render_change(case, before_point, delta, work));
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

fn interpret_statement<'a>(
    native: &'a MssqlQueryCompilation,
    binding: DefinitionBinding<'a>,
) -> InterpretedStatement<'a> {
    if native.statement.is_available() {
        return captured_statement(native);
    }
    let row = binding.definition();
    let (payload, origin) = statement_of(native, Some(&binding));
    let template = row.and_then(|row| row.definition.monitoring_template_id.clone());
    let reference = row.map(|row| row.reference.clone());
    InterpretedStatement {
        payload,
        origin,
        report: Some(Box::new(statement_report(binding.state(), payload, origin, template, reference))),
    }
}

/// The capture's own statement, or the one that was saved for the same query.
fn statement_of<'a>(
    native: &'a MssqlQueryCompilation,
    binding: Option<&DefinitionBinding<'a>>,
) -> (&'a DefinitionPayload, StatementOrigin) {
    match binding.and_then(DefinitionBinding::definition).filter(|_| !native.statement.is_available()) {
        Some(row) => (&row.definition.sql, row.definition.origin),
        None => (&native.statement, native.origin),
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
        QueryStoreStatementBinding::Captured => message!("view.compilation.statement.captured"),
        QueryStoreStatementBinding::Matched => message!("view.compilation.statement.matched"),
        QueryStoreStatementBinding::IdentityUnavailable | QueryStoreStatementBinding::NotObserved => {
            message!("view.compilation.statement.not_observed")
        }
        QueryStoreStatementBinding::SourceUnverified => message!("view.compilation.statement.unverified"),
        QueryStoreStatementBinding::SourceChanged => message!("view.compilation.statement.changed"),
    };
    let provenance = match origin {
        StatementOrigin::Application => message!("view.compilation.statement.origin.application"),
        StatementOrigin::CulpritMonitoring | StatementOrigin::Culprit => {
            message!("view.compilation.statement.origin.culprit")
        }
        StatementOrigin::EngineInternal => message!("view.compilation.statement.origin.internal"),
        StatementOrigin::Unknown => message!("view.compilation.statement.origin.unknown"),
    };
    StatementEvidence { binding, payload, origin, monitoring_template_id, definition }
        .explanation(Message::append_paragraph(binding_explanation, provenance))
}

fn instant(value: &str) -> Result<UtcInstant> {
    UtcInstant::parse(value).map_err(|_| locate_error!(invalid()))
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
    case: &InterpretedCompilation<'_>,
    previous: &CompilationCounterPoint,
    delta: u64,
    work: Option<elapsed_work::CompileWork>,
) -> CompilationChange {
    let count = format::digits(delta.to_string());
    let mut explanation = if delta == 0 {
        t!("view.compilation.comparison.entry.unchanged")
    } else {
        t!("view.compilation.comparison.entry.changed", count = count)
    };
    let policy = delta > 0 && recompile_statement(case.native, case.statement.payload, case.statement.origin).is_some();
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
pub(super) mod tests {
    use super::*;
    use crate::query_store::compilation::MssqlCompilationTimings;
    use culprit_model::Counter;
    use culprit_model::identity::NativeQueryIdentity;
    use culprit_model::{ResetMarker, SourceId};

    pub(in crate::query_store::compilation) fn sample(count: u64) -> MssqlQueryCompilation {
        MssqlQueryCompilation {
            query_ids: culprit_protocol::QueryIdGeneration::InTarget,
            identity: NativeQueryIdentity {
                query_id: "42".into(),
                qualifiers: [
                    ("context_settings_id".into(), "5".into()),
                    ("object_id".into(), "1999".into()),
                    ("query_hash".into(), "0123456789ABCDEF".into()),
                    ("initial_compile_at".into(), "2020-01-01T06:00:00Z".into()),
                ]
                .into(),
            },
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            origin: StatementOrigin::Unknown,
            last_compile_at: "2020-01-01T12:00:00Z".into(),
            compilations: Counter::new(count),
            average_duration_us: 15_000.0,
            timings: MssqlCompilationTimings::default(),
            memory: None,
            seconds_since_first_compile: 21_600,
            reset: ResetMarker::Unknown,
        }
    }

    #[test]
    fn renders_empty_and_multiple_compilation_entries() {
        let source = SourceOutcome {
            source: SourceId::parse("query-store-compilation").unwrap(),
            state: SourceState::Collected,
            reason: None,
        };
        let empty = explain_cases(vec![], Some(&source), None, None);
        assert_eq!(empty.summary, t!("view.compilation.summary.empty"));

        let native = sample(5);
        let case = BoundCompilationCase {
            observation_key: "k1",
            native: &native,
            count: 5,
            first_compile_at: native.first_compile_at().unwrap(),
            binding: None,
        };
        let report = explain_cases(vec![interpret(case)], Some(&source), None, None);
        assert_eq!(report.entries.len(), 1);
        assert!(report.entries[0].explanation.contains(&t!("view.compilation.entry.memory_unknown")));
        assert_eq!(report.entries[0].investigation, t!("view.compilation.investigate.multiple"));
    }
}
