//! Pure qualification, policy, coverage and timing presentation over SQL Server compilation observations.
use culprit_model::{
    EngineOwners, Error, SourceOutcome, SourceState, format,
    i18n::{Message, MessageValue, ReportText},
    key, message,
    plan::DefinitionPayload,
    t,
    workload::StatementOrigin,
};

use super::MssqlQueryCompilation;

const MIN_RECORDED_COMPILATIONS: u64 = 2;
const MIN_AVERAGE_COMPILE_MICROSECONDS: f64 = 500_000.0;
const MIN_TOTAL_COMPILE_MILLISECONDS: f64 = 5_000.0;

/// What the compilations of this query took together since its entry began.
fn lifetime_milliseconds(native: &MssqlQueryCompilation, count: u64) -> f64 {
    native.average_duration_us / 1_000.0 * count as f64
}

/// These compilations cost enough to be judged, and nobody can tell whether the statement itself asked for them.
pub(super) fn lacks_its_statement(native: &MssqlQueryCompilation) -> bool {
    let count = native.compilations.get();
    let known = match native.origin {
        StatementOrigin::CulpritMonitoring | StatementOrigin::Culprit | StatementOrigin::EngineInternal => true,
        StatementOrigin::Unknown => false,
        StatementOrigin::Application => {
            matches!(native.statement, DefinitionPayload::Available { recompile_on_execution: Some(_), .. })
        }
    };
    !known && has_material_compile_cost(count, native.average_duration_us, lifetime_milliseconds(native, count))
}

pub(super) fn has_material_compile_cost(count: u64, average_microseconds: f64, total_milliseconds: f64) -> bool {
    count >= MIN_RECORDED_COMPILATIONS
        && average_microseconds >= MIN_AVERAGE_COMPILE_MICROSECONDS
        && total_milliseconds.is_finite()
        && total_milliseconds >= MIN_TOTAL_COMPILE_MILLISECONDS
}

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub(crate) struct CompilationCoverage {
    source: Option<SourceState>,
    clock_regression: bool,
    statement_unavailable: bool,
}

impl CompilationCoverage {
    pub(crate) fn source_limitation(source: Option<SourceState>) -> Option<Message> {
        match source {
            None => Some(message!("view.compilation.limit.source_unknown")),
            Some(SourceState::Partial) => Some(message!("view.compilation.limit.source_partial")),
            Some(SourceState::Unavailable | SourceState::NotApplicable) => {
                Some(message!("view.compilation.limit.source_unavailable"))
            }
            Some(SourceState::Collected | SourceState::Empty) => None,
        }
    }

    pub(crate) fn limitations(self, explicit_policy: bool) -> Vec<ReportText> {
        let mut limitations = vec![
            ReportText::from(message!("view.compilation.limit.lifetime")),
            ReportText::from(message!("view.compilation.limit.population")),
            if explicit_policy {
                ReportText::from(message!("view.compilation.limit.policy"))
            } else {
                ReportText::from(message!("view.compilation.limit.causes"))
            },
            ReportText::from(message!("check.planning_time.caveat.compile_memory")),
            ReportText::from(message!("view.compilation.limit.admission")),
            ReportText::from(message!("view.compilation.limit.stage_timings")),
        ];
        if self.clock_regression {
            limitations.push(ReportText::from(message!("view.compilation.limit.clock")));
        }
        if self.statement_unavailable {
            limitations.push(ReportText::from(message!("view.compilation.limit.statement")));
        }
        limitations.extend(Self::source_limitation(self.source).map(ReportText::from));
        limitations
    }
}

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct RepeatedRecompile<'a> {
    pub total_milliseconds: f64,
    pub statement: &'a str,
}

pub fn repeated_recompile<'a>(native: &'a MssqlQueryCompilation) -> Option<RepeatedRecompile<'a>> {
    repeated_recompile_with_statement(native, native.compilations.get(), &native.statement, native.origin)
}

pub(crate) fn repeated_recompile_with_statement<'a>(
    native: &'a MssqlQueryCompilation,
    count: u64,
    statement: &'a DefinitionPayload,
    origin: StatementOrigin,
) -> Option<RepeatedRecompile<'a>> {
    let statement = recompile_statement(native, statement, origin)?;
    let total_milliseconds = lifetime_milliseconds(native, count);
    has_material_compile_cost(count, native.average_duration_us, total_milliseconds)
        .then_some(RepeatedRecompile { total_milliseconds, statement })
}

pub fn recompile_statement<'a>(
    native: &'a MssqlQueryCompilation,
    statement: &'a DefinitionPayload,
    origin: StatementOrigin,
) -> Option<&'a str> {
    if !native.is_valid() || origin != StatementOrigin::Application {
        return None;
    }
    let DefinitionPayload::Available { text, recompile_on_execution: Some(true), .. } = statement else {
        return None;
    };
    Some(text)
}

pub(crate) fn coverage<'a>(
    mut observations: impl Iterator<Item = &'a MssqlQueryCompilation>,
    source: Option<&SourceOutcome>,
    statement_unavailable: bool,
) -> CompilationCoverage {
    let clock_regression = observations.any(|native| native.seconds_since_first_compile < 0);
    CompilationCoverage { source: source.map(|source| source.state), clock_regression, statement_unavailable }
}

pub(crate) fn compilation_summary(count: u64, recompile_ms: Option<f64>, memory_unknown: bool) -> Message {
    let mut clauses = vec![match count {
        0 => message!("view.compilation.entry.zero"),
        1 => message!("view.compilation.entry.single"),
        _ => message!("view.compilation.entry.multiple", count = MessageValue::Digits(count.to_string())),
    }];
    if let Some(total) = recompile_ms {
        clauses.push(message!("view.compilation.entry.recompile", total = MessageValue::Duration(total)));
    }
    if memory_unknown {
        clauses.push(message!("view.compilation.entry.memory_unknown"));
    }
    Message::paragraph(clauses)
}

pub(crate) fn recompile_title(statement: &str) -> String {
    const TITLE_CHARACTERS: usize = 160;
    let mut characters = statement.chars();
    let mut clipped: String = characters.by_ref().take(TITLE_CHARACTERS).collect();
    if characters.next().is_some() {
        clipped.push('…');
    }
    t!("view.compilation.entry.recompile_title", statement = clipped)
}

pub(crate) enum CompilationValue {
    Clock(String),
    Count(String),
    Micros(Option<String>),
    Millis(f64),
    Kibibytes(String),
}

impl CompilationValue {
    pub(crate) fn raw(&self) -> String {
        match self {
            Self::Clock(value) | Self::Count(value) | Self::Kibibytes(value) => value.clone(),
            Self::Micros(value) => value.clone().unwrap_or_default(),
            Self::Millis(value) => value.to_string(),
        }
    }

    pub(crate) fn word(&self) -> Option<String> {
        match self {
            Self::Clock(_) => None,
            Self::Count(value) => Some(format::digits(value.clone())),
            Self::Micros(Some(value)) => Some(t!("common.duration.us", n = format::digits(value.clone()))),
            Self::Micros(None) => Some(t!("view.compilation.timing_unknown")),
            Self::Millis(value) => Some(format::duration(*value)),
            Self::Kibibytes(value) => Some(t!("common.bytes.kib", n = format::digits(value.clone()))),
        }
    }
}

/// The original phase observations are independent measurements. Only the explicit
/// recompile case warrants a lifetime total, never an inferred CPU or wait total.
pub(crate) fn metrics(
    row: &MssqlQueryCompilation,
    first_compile_at: &str,
    recompile: Option<RepeatedRecompile<'_>>,
) -> Vec<(&'static str, CompilationValue)> {
    use CompilationValue::*;
    let native = &row.timings;
    let mut metrics = vec![
        (key!("view.compilation.metric.count"), Count(row.compilations.into())),
        (key!("view.compilation.metric.first"), Clock(first_compile_at.to_owned())),
        (key!("view.compilation.metric.last"), Clock(row.last_compile_at.clone())),
        (key!("view.compilation.metric.average_duration"), Micros(Some(row.average_duration_us.to_string()))),
        (key!("view.compilation.metric.last_duration"), Micros(native.last_duration_us.map(String::from))),
        (
            key!("view.compilation.metric.average_bind_duration"),
            Micros(native.binding.average_duration_us.map(|value| value.to_string())),
        ),
        (key!("view.compilation.metric.last_bind_duration"), Micros(native.binding.last_duration_us.map(String::from))),
        (
            key!("view.compilation.metric.average_bind_cpu"),
            Micros(native.binding.average_cpu_us.map(|value| value.to_string())),
        ),
        (key!("view.compilation.metric.last_bind_cpu"), Micros(native.binding.last_cpu_us.map(String::from))),
        (
            key!("view.compilation.metric.average_optimize_duration"),
            Micros(native.optimization.average_duration_us.map(|value| value.to_string())),
        ),
        (
            key!("view.compilation.metric.last_optimize_duration"),
            Micros(native.optimization.last_duration_us.map(String::from)),
        ),
        (
            key!("view.compilation.metric.average_optimize_cpu"),
            Micros(native.optimization.average_cpu_us.map(|value| value.to_string())),
        ),
        (key!("view.compilation.metric.last_optimize_cpu"), Micros(native.optimization.last_cpu_us.map(String::from))),
    ];
    if let Some(recompile) = recompile {
        metrics.push((key!("view.compilation.metric.lifetime_duration"), Millis(recompile.total_milliseconds)));
    }
    if let Some(memory) = row.memory {
        metrics.extend(
            [
                (key!("common.metric.compile_memory_average"), memory.average_kb),
                (key!("common.metric.compile_memory_last"), memory.last_kb),
                (key!("common.metric.compile_memory_maximum"), memory.maximum_kb),
            ]
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key, Kibibytes(value.to_string())))),
        );
    }
    metrics
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.compilation.invalid"))
}
