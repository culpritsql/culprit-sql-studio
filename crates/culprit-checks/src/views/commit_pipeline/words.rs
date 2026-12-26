//! Render the typed stage, observed facts and interval evidence without reinterpreting native payloads.
use super::{CommitPipelineContextBinding, CommitPipelineReport, MAX_COMMIT_PIPELINE_FACTS};
use culprit_model::{
    coverage::SourceState,
    format, key,
    native_counters::{CounterUnit, NativeCounterSample},
    runtime_measurement::MeasurementValue,
};
use culprit_model::{
    i18n::{Message, MessageValue, ReportText},
    message,
};
use culprit_protocol::reports::commit_pipeline::{
    CommitPipelineCounter, CommitPipelineIncrease, CommitPipelineOriginal, CommitPipelineStage,
};

pub(super) fn summary(stage: Option<CommitPipelineStage>, qualified: bool) -> ReportText {
    if stage.is_some() {
        ReportText::from(message!("view.commit_pipeline.summary.observed"))
    } else if qualified {
        ReportText::from(message!("view.commit_pipeline.summary.unknown"))
    } else {
        ReportText::from(message!("view.commit_pipeline.summary.unqualified"))
    }
}
pub(super) fn investigation(stage: Option<CommitPipelineStage>) -> ReportText {
    stage
        .map(|stage| ReportText::from(Message::catalog(action_key(stage), &[])))
        .unwrap_or_else(|| ReportText::from(message!("view.commit_pipeline.action.unknown")))
}

/// Only meaningful presentation inputs cross the native fact boundary.
pub enum FactSummary<'a> {
    Counters(&'a [CommitPipelineCounter]),
    FileIo,
    Allocation,
    ConfiguredRates,
    Engine(Option<ReportText>),
    Replica(&'a ReportText),
}

/// What the request waited for.
pub(super) fn stage_words(stage: CommitPipelineStage) -> Message {
    Message::catalog(mechanism_key(stage), &[])
}

pub fn render<Fact>(
    report: &mut CommitPipelineReport<Fact>,
    describe: fn(&Fact) -> (&CommitPipelineOriginal, FactSummary<'_>),
) {
    report.mechanism = report.stage.map(|stage| ReportText::from(stage_words(stage)));
    report.limitations = vec![
        ReportText::from(message!("view.commit_pipeline.limit.point")),
        ReportText::from(message!("view.commit_pipeline.limit.cause")),
        ReportText::from(message!("view.commit_pipeline.limit.totals")),
        ReportText::from(message!("view.commit_pipeline.limit.flush_size")),
        ReportText::from(message!("view.commit_pipeline.limit.clocks")),
        ReportText::from(message!("view.commit_pipeline.limit.absence")),
        ReportText::from(message!("view.commit_pipeline.limit.maintenance")),
    ];
    if matches!(report.stage, Some(CommitPipelineStage::RateGovernance { .. })) {
        report.limitations.push(ReportText::from(message!("view.commit_pipeline.limit.small_writers")));
    }
    if report.inputs.iter().any(|input| {
        matches!(input.binding, CommitPipelineContextBinding::Unqualified | CommitPipelineContextBinding::Foreign)
    }) {
        report.limitations.push(ReportText::from(message!("view.commit_pipeline.limit.owner")));
    }
    if report.inputs.iter().any(|input| {
        !input.read_complete
            || input
                .sources
                .iter()
                .any(|source| matches!(source.state, SourceState::Partial | SourceState::Unavailable))
    }) {
        report.limitations.push(ReportText::from(message!("view.commit_pipeline.limit.partial")));
    }
    if report.facts.is_empty() {
        report.limitations.push(ReportText::from(message!("view.commit_pipeline.limit.context")));
    }
    let mut partial = false;
    let mut file_io = false;
    let mut replica = false;
    let mut configuration = false;
    let mut summaries = Vec::new();
    let mut limited = report.facts_limited;
    for fact in &report.facts {
        let (original, summary) = describe(fact);
        partial |= !original.read_complete
            || !original.complete_source_scope
            || matches!(original.source_state, SourceState::Partial | SourceState::Unavailable);
        match summary {
            FactSummary::Counters(values) => {
                append(
                    &mut summaries,
                    &mut limited,
                    ReportText::from(message!("view.commit_pipeline.context.counters")),
                );
                for counter in values {
                    append(&mut summaries, &mut limited, counter_summary(&counter.sample));
                }
            }
            FactSummary::FileIo => {
                file_io = true;
                append(&mut summaries, &mut limited, ReportText::from(message!("view.commit_pipeline.context.file_io")))
            }
            FactSummary::Allocation => append(
                &mut summaries,
                &mut limited,
                ReportText::from(message!("view.commit_pipeline.context.allocation")),
            ),
            FactSummary::ConfiguredRates => {
                configuration = true;
                append(
                    &mut summaries,
                    &mut limited,
                    ReportText::from(message!("view.commit_pipeline.context.configuration")),
                );
            }
            FactSummary::Engine(description) => {
                if let Some(summary) = description {
                    append(&mut summaries, &mut limited, summary);
                }
            }
            FactSummary::Replica(explanation) => {
                replica = true;
                append(
                    &mut summaries,
                    &mut limited,
                    ReportText::from(message!("view.commit_pipeline.context.replica")),
                );
                append(&mut summaries, &mut limited, explanation.clone());
            }
        }
    }
    if partial {
        report.limitations.push(ReportText::from(message!("view.commit_pipeline.limit.partial")));
    }
    if file_io {
        report.limitations.push(ReportText::from(message!("view.commit_pipeline.limit.io")));
    }
    if replica {
        report.limitations.push(ReportText::from(message!("view.commit_pipeline.limit.replica")));
    }
    if configuration {
        report.limitations.push(ReportText::from(message!("view.commit_pipeline.limit.configuration")));
    }
    for increase in &report.increases {
        append(
            &mut summaries,
            &mut limited,
            match increase {
                CommitPipelineIncrease::TransactionLogBytes { bytes, .. } => ReportText::from(message!(
                    "view.commit_pipeline.increase.transaction",
                    bytes = MessageValue::Digits(bytes.clone())
                )),
                CommitPipelineIncrease::CatalogLogAllocationBytes { bytes, .. } => ReportText::from(message!(
                    "view.commit_pipeline.increase.allocation",
                    bytes = MessageValue::Digits(bytes.clone())
                )),
            },
        );
    }
    report.context_summaries = summaries;
    report.facts_limited = limited;
    super::intervals::render(report);
    if report.facts_limited {
        report.limitations.push(ReportText::from(message!("view.commit_pipeline.limit.presentation")));
    }
    if report.increases.iter().any(|increase| matches!(increase, CommitPipelineIncrease::TransactionLogBytes { .. })) {
        report.investigation.append_paragraph(message!("view.commit_pipeline.action.producer"));
    }
    if report
        .increases
        .iter()
        .any(|increase| matches!(increase, CommitPipelineIncrease::CatalogLogAllocationBytes { .. }))
    {
        report.limitations.push(ReportText::from(message!("view.commit_pipeline.limit.growth")));
    }
}
fn mechanism_key(stage: CommitPipelineStage) -> &'static str {
    match stage {
        CommitPipelineStage::LogBufferSpace => key!("view.commit_pipeline.stage.buffer"),
        CommitPipelineStage::LocalLogFlush => key!("view.commit_pipeline.stage.flush"),
        CommitPipelineStage::LocalLogWrite => key!("view.commit_pipeline.stage.write"),
        CommitPipelineStage::LocalLogSync => key!("view.commit_pipeline.stage.sync"),
        CommitPipelineStage::LogSpaceReuse => key!("view.commit_pipeline.stage.reuse"),
        CommitPipelineStage::SegmentInitializationWrite | CommitPipelineStage::SegmentInitializationSync => {
            key!("view.commit_pipeline.stage.initialization")
        }
        CommitPipelineStage::SynchronousAcknowledgement => key!("view.commit_pipeline.stage.remote"),
        CommitPipelineStage::SynchronousHardeningAcknowledgement => key!("view.commit_pipeline.stage.remote_hardening"),
        CommitPipelineStage::RateGovernance { .. } => key!("view.commit_pipeline.stage.governance"),
    }
}
fn action_key(stage: CommitPipelineStage) -> &'static str {
    match stage {
        CommitPipelineStage::SynchronousAcknowledgement | CommitPipelineStage::SynchronousHardeningAcknowledgement => {
            key!("view.commit_pipeline.action.remote")
        }
        CommitPipelineStage::LogSpaceReuse => key!("view.commit_pipeline.action.reuse"),
        CommitPipelineStage::SegmentInitializationWrite | CommitPipelineStage::SegmentInitializationSync => {
            key!("view.commit_pipeline.action.initialization")
        }
        CommitPipelineStage::RateGovernance { .. } => key!("view.commit_pipeline.action.governance"),
        _ => key!("view.commit_pipeline.action.local"),
    }
}

pub(super) fn append(summaries: &mut Vec<ReportText>, limited: &mut bool, summary: ReportText) {
    if summaries.len() < MAX_COMMIT_PIPELINE_FACTS {
        summaries.push(summary);
    } else {
        *limited = true;
    }
}
fn counter_summary(counter: &NativeCounterSample) -> ReportText {
    let raw = match &counter.value {
        MeasurementValue::Integer(value) => value.to_string(),
        MeasurementValue::Real(value) => value.to_string(),
    };
    ReportText::from(message!(
        "view.commit_pipeline.context.counter",
        object = format::escaped_preview(&counter.native_object, 256).text,
        name = format::escaped_preview(&counter.native_name, 256).text,
        value = MessageValue::Digits(raw),
        unit = MessageValue::keyword(match counter.unit {
            CounterUnit::Bytes => "bytes",
            CounterUnit::Milliseconds => "milliseconds",
            CounterUnit::Count => "count",
            _ => "other",
        })
    ))
}
