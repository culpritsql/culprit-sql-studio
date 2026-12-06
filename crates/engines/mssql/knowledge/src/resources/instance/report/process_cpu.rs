//! Native process totals and explicit original-pair CPU comparisons retain independent populations and clocks.
use culprit_model::{
    Error, Result, SourceOutcome, SourceState, StateSourceCoverage, locate_error, native_counters::NativeCounterSet, t,
};
use culprit_protocol::{CollectionStop, NativeReadContext, ObservationReadContext};

use super::{InstanceResourceField, ProcessCpuReport};
use crate::resources::processor::{MAX_MSSQL_PROCESSOR_OBSERVATIONS, MssqlProcessCpuPoint, PROCESSOR_TOPOLOGY_SOURCE};

pub mod interval;
pub mod profile;

pub fn explain_source_samples(
    context: NativeReadContext,
    coverage: &StateSourceCoverage,
    samples: &[&NativeCounterSet],
    observed_rows: usize,
    read_complete: bool,
) -> Result<ProcessCpuReport> {
    if context.target.engine() != crate::ID
        || coverage.source != PROCESSOR_TOPOLOGY_SOURCE
        || coverage.records > MAX_MSSQL_PROCESSOR_OBSERVATIONS
        || observed_rows > coverage.records as usize
        || read_complete && observed_rows != coverage.records as usize
        || observed_rows > 0 && !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
    {
        return Err(locate_error!(invalid()));
    }
    let mut report = empty(coverage.state);
    report.context = Some(ObservationReadContext::Native { context: Box::new(context.clone()) });
    report.native_source = Some(coverage.clone());
    report.read_complete = Some(read_complete);
    if !read_complete && matches!(coverage.state, SourceState::Collected | SourceState::Partial) {
        report.source_state = SourceState::Partial;
    }
    for sample in samples {
        MssqlProcessCpuPoint::from_original(sample, &context)?;
    }
    fill(&mut report, samples)?;
    qualify(&mut report);
    Ok(report)
}

pub fn explain_snapshot_samples(
    samples: &[&NativeCounterSet],
    source: Option<&SourceOutcome>,
) -> Result<ProcessCpuReport> {
    if !samples.is_empty()
        && source.is_none_or(|source| !matches!(source.state, SourceState::Collected | SourceState::Partial))
    {
        return Err(locate_error!(invalid()));
    }
    let mut report = empty(source.map_or(SourceState::Unavailable, |source| source.state));
    fill(&mut report, samples)?;
    qualify(&mut report);
    Ok(report)
}

pub(crate) fn fill(report: &mut ProcessCpuReport, samples: &[&NativeCounterSet]) -> Result<()> {
    if samples.len() > 1 {
        return Err(locate_error!(invalid()));
    }
    let Some(sample) = samples.first() else { return Ok(()) };
    let point = MssqlProcessCpuPoint::from_sample(sample)?;
    report.observed_at = Some(point.observed_at().into());
    report.summary = if point.user_ms().is_none() && point.kernel_ms().is_none() {
        t!("view.process_cpu.summary.unavailable")
    } else {
        t!("view.process_cpu.summary.recorded")
    };
    report.fields = vec![
        field("process_id", t!("view.process_cpu.field.process_id"), Some(point.process_id())),
        field("user_time_ms", t!("view.process_cpu.field.user_ms"), point.user_ms()),
        field("kernel_time_ms", t!("view.process_cpu.field.kernel_ms"), point.kernel_ms()),
        field("started_ticks", t!("view.process_cpu.field.started_ticks"), Some(point.started_ticks())),
        field("sampled_ticks", t!("view.process_cpu.field.sampled_ticks"), Some(point.sampled_ticks())),
    ];
    Ok(())
}

pub(crate) fn field(key: &str, label: String, value: Option<&str>) -> InstanceResourceField {
    InstanceResourceField { key: key.into(), label, value: value.map(str::to_owned) }
}

pub(crate) fn empty(state: SourceState) -> ProcessCpuReport {
    ProcessCpuReport {
        capture: None,
        populations: Vec::new(),
        context: None,
        native_source: None,
        source_state: state,
        read_complete: None,
        observed_at: None,
        title: t!("view.process_cpu.title"),
        summary: t!("view.process_cpu.summary.unavailable"),
        limitations: vec![t!("view.process_cpu.limit.meaning"), t!("view.process_cpu.limit.comparison")],
        fields: vec![],
    }
}

pub fn invalid_report() -> ProcessCpuReport {
    let mut report = empty(SourceState::Unavailable);
    report.limitations.push(t!("view.process_cpu.invalid"));
    report
}

pub(crate) fn qualify(report: &mut ProcessCpuReport) {
    if report.source_state == SourceState::Partial {
        report.limitations.push(t!("view.process_cpu.limit.partial"));
    }
    if report.observed_at.is_none() || report.fields.iter().any(|field| field.value.is_none()) {
        report.limitations.push(t!("view.process_cpu.limit.unavailable"));
    }
}

pub(crate) fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> NativeCounterSet {
        serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../../fixtures/process-cpu.sample.json"
        )))
        .unwrap()
    }

    #[test]
    fn totals_are_exact_point_fields_and_native_zero_is_distinct_from_missing() {
        let sample = sample();
        let mut report = empty(SourceState::Collected);
        fill(&mut report, &[&sample]).unwrap();
        assert_eq!(report.observed_at.as_deref(), Some("2020-01-01T12:00:00.5Z"));
        assert_eq!(report.fields[1].value.as_deref(), Some("9007199254740993"));
        assert_eq!(report.fields[2].value.as_deref(), Some("0"));
        assert!(!report.fields.iter().any(|field| field.key.contains("percent")));
        let mut missing = sample.clone();
        missing.counters.clear();
        fill(&mut report, &[&missing]).unwrap();
        assert!(report.fields[1..3].iter().all(|field| field.value.is_none()));
    }

    #[test]
    fn incomplete_or_absent_point_retains_qualifications_and_never_becomes_zero_usage() {
        let mut report = empty(SourceState::Partial);
        fill(&mut report, &[]).unwrap();
        qualify(&mut report);
        assert!(report.observed_at.is_none() && report.fields.is_empty());
        assert!(report.limitations.contains(&t!("view.process_cpu.limit.partial")));
        assert!(report.limitations.contains(&t!("view.process_cpu.limit.unavailable")));
        assert_eq!(report.summary, t!("view.process_cpu.summary.unavailable"));
    }

    #[test]
    fn two_original_points_are_not_summed_or_compared_as_one_cpu_population() {
        let first = sample();
        let mut next = first.clone();
        next.properties.insert("sample_ms_ticks".into(), "501".into());
        next.properties.insert("observed_at".into(), "2020-01-01T12:00:00.6Z".into());
        assert!(fill(&mut empty(SourceState::Collected), &[&first, &next]).is_err());
    }
}
