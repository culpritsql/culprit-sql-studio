use crate::output::{Format, Out};
use clap::Subcommand;
use culprit_model::error::{NamedRule, Result};
use culprit_native_collector::collector::{
    fleet::settle_outbox,
    outbox::{Outbox, failed_work_sentence, is_only_copy, pool_rest_sentences, unread_sentences},
};
use culprit_protocol::{
    DiscardedQuarantine, OutboxCaptureState, OutboxEntry, OutboxLimits, OutboxRecovery, OutboxStatus, QuarantineCounts,
    QuarantinedCapture, SourceWorkState,
};
use culprit_workspace::Workspace;
use std::path::PathBuf;
#[cfg(test)]
mod tests;

#[derive(Subcommand)]
pub(crate) enum OutboxCommand {
    #[command(about=culprit_model::t!("outbox.cli.init"))]
    Init {
        directory: PathBuf,
        #[arg(long,default_value_t=OutboxLimits::default().max_bytes,help=culprit_model::t!("outbox.cli.max_bytes"))]
        max_bytes: u64,
        #[arg(long,default_value_t=OutboxLimits::default().max_captures,help=culprit_model::t!("outbox.cli.max_captures"))]
        max_captures: u32,
    },
    #[command(about=culprit_model::t!("outbox.cli.status"))]
    Status {
        directory: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        after: Option<String>,
    },
    #[command(about=culprit_model::t!("outbox.cli.recover"))]
    Recover { directory: PathBuf },
    #[command(about=culprit_model::t!("outbox.cli.verify"))]
    Verify { directory: PathBuf, observation: String },
    #[command(about=culprit_model::t!("outbox.cli.overhead"))]
    Overhead { directory: PathBuf, observation: String },
    #[command(about=culprit_model::t!("outbox.cli.replay"))]
    Replay {
        directory: PathBuf,
        observation: String,
        #[arg(long)]
        output: PathBuf,
    },
    #[command(about=culprit_model::t!("outbox.cli.discard"))]
    Discard {
        directory: PathBuf,
        observation: String,
        #[arg(long,help=culprit_model::t!("outbox.cli.discard_quarantined"))]
        quarantined: bool,
    },
}

pub(crate) async fn run(
    command: OutboxCommand,
    out: &Out,
    roster: std::sync::Arc<culprit_model::Roster>,
) -> Result<u8> {
    use culprit_model::{format, t};
    let (value, message) = match command {
        OutboxCommand::Overhead { directory, observation } => {
            let report =
                culprit_workspace::inspect_source_overhead(&directory, &observation).await?.ok_or_else(|| {
                    culprit_model::error::Error::new(
                        culprit_model::error::ErrorCode::NotFound,
                        t!("outbox.cli.overhead_pending"),
                    )
                })?;
            (encode(&report)?, culprit_workspace::presentation::native::source_overhead(&report))
        }
        OutboxCommand::Init { directory, max_bytes, max_captures } => {
            let outbox = Outbox::create(roster, &directory, OutboxLimits { max_bytes, max_captures })?;
            (
                encode(&outbox.status(50, None).await?)?,
                t!("outbox.cli.initialized", directory = directory.display().to_string()),
            )
        }
        OutboxCommand::Status { directory, limit, after } => {
            let status = Outbox::inspect(&directory, limit, after.as_deref()).await?;
            let message = t!(
                "outbox.cli.status_result",
                captures = format::count(status.captures as f64),
                ready = format::count(status.ready as f64),
                quarantined = format::count(f64::from(status.held().quarantined)),
                debts = format::count(status.source_debts as f64)
            );
            (encode(&status)?, join_lines(message, status_lines(&status, chrono::Utc::now().timestamp_millis())))
        }
        OutboxCommand::Recover { directory } => {
            let mut outbox = Outbox::open(roster.clone(), &directory)?;
            let mut report = outbox.recover().await?;
            if report.source_debts > 0 {
                // The workspace's records say which of these reads have ended since.
                settle_outbox(&Workspace::open(roster)?, &mut outbox).await?;
                report.source_debts = outbox.status(1, None).await?.source_debts;
            }
            (encode(&report)?, recovery_text(&report))
        }
        OutboxCommand::Verify { directory, observation } => {
            let manifest = Outbox::open(roster, &directory)?.verify(&observation).await?;
            (encode(&manifest)?, t!("outbox.cli.verified", observation = observation))
        }
        OutboxCommand::Replay { directory, observation, output } => {
            let replay = Outbox::replay(roster, &directory, &observation, &output).await?;
            (encode(&replay)?, t!("outbox.cli.replayed", directory = output.display().to_string()))
        }
        OutboxCommand::Discard { directory, observation, quarantined } => {
            let mut outbox = Outbox::open(roster, &directory)?;
            let entry = outbox.entry(&observation).await?;
            if entry.state == OutboxCaptureState::Quarantined {
                let given_up = DiscardedQuarantine {
                    observation_id: observation,
                    quarantine_rule: entry.quarantine_rule,
                    quarantined_at: entry.quarantined_at,
                };
                if !quarantined {
                    return Err(culprit_model::error::Error::invalid(discard_refusal(&given_up)));
                }
                outbox.discard_quarantined(&given_up.observation_id).await?;
                let mut value = encode(&given_up)?;
                value["discarded"] = true.into();
                (value, discarded_line(&given_up))
            } else {
                outbox.discard_incomplete(&observation).await?;
                let message = t!("outbox.cli.discarded", observation = &observation);
                (serde_json::json!({ "observation_id": observation, "discarded": true }), message)
            }
        }
    };
    if out.format() == Format::Json {
        out.value(&value);
    } else {
        out.done(&message);
    }
    Ok(0)
}
pub(crate) fn omitted_quarantine_line(count: u32) -> Option<String> {
    (count != 0).then(|| {
        culprit_model::t!("collector.quarantine.omitted", count = culprit_model::format::count(f64::from(count)))
    })
}

pub(crate) fn rule_text(rule: Option<&NamedRule>) -> String {
    rule.map_or_else(|| culprit_model::t!("collector.quarantine.unknown"), NamedRule::to_string)
}

pub(crate) fn capture_quarantine_line(capture: &QuarantinedCapture) -> String {
    culprit_model::t!(
        "collector.quarantine.capture",
        observation = &capture.observation_id,
        connection = &capture.connection,
        rule = rule_text(capture.rule.as_ref())
    )
}

/// What waits for somebody, one line for each.
fn status_lines<Request>(status: &OutboxStatus<Request>, now_ms: i64) -> impl Iterator<Item = String> {
    let entries = status.entries.iter().flat_map(held_lines);
    let failed = status.failed_work.iter().filter_map(failed_work_sentence);
    entries
        .chain(quarantine_counts_lines(&status.quarantine_rules))
        .chain(failed)
        .chain(unread_sentences(&status.unread, now_ms))
        .chain(pool_rest_sentences(&status.resting_pools))
}

/// Why this capture waits for an operator.
fn held_lines<Request>(entry: &OutboxEntry<Request>) -> impl Iterator<Item = String> {
    let observation = &entry.capture.observation_id;
    let quarantined = (entry.state == OutboxCaptureState::Quarantined).then(|| {
        capture_quarantine_line(&QuarantinedCapture {
            observation_id: observation.clone(),
            connection: entry.connection.clone(),
            rule: entry.quarantine_rule.clone(),
        })
    });
    let unconfirmed = (entry.source_work == SourceWorkState::Unconfirmed).then(|| {
        culprit_model::t!("outbox.cli.unconfirmed_capture", observation = observation, connection = &entry.connection)
    });
    [quarantined, unconfirmed].into_iter().flatten()
}

/// Nothing is deleted before somebody has read this.
pub(crate) fn discard_refusal(quarantined: &DiscardedQuarantine) -> String {
    let observation = &quarantined.observation_id;
    let mut text = culprit_model::t!(
        "outbox.cli.discard_refused",
        observation = observation,
        since = quarantined.quarantined_at.as_deref().unwrap_or_default(),
        rule = rule_text(quarantined.quarantine_rule.as_ref())
    );
    if is_only_copy(quarantined.quarantine_rule.as_ref()) {
        text.push(' ');
        text.push_str(&culprit_model::t!("outbox.cli.discard_only_copy", observation = observation));
    }
    text
}

pub(crate) fn discarded_line(discarded: &DiscardedQuarantine) -> String {
    culprit_model::t!(
        "outbox.cli.quarantine_discarded",
        observation = &discarded.observation_id,
        since = discarded.quarantined_at.as_deref().unwrap_or_default(),
        rule = rule_text(discarded.quarantine_rule.as_ref())
    )
}

pub(crate) fn quarantine_counts_lines(counts: &QuarantineCounts) -> impl Iterator<Item = String> + '_ {
    counts
        .by_rule
        .iter()
        .map(|(rule, count)| (rule.to_string(), *count))
        .chain([
            (rule_text(None), counts.unknown),
            (culprit_model::t!("collector.quarantine.overflow"), counts.overflow),
        ])
        .filter(|(_, count)| *count != 0)
        .map(|(rule, count)| {
            culprit_model::t!(
                "collector.quarantine.count",
                rule = rule,
                count = culprit_model::format::count(f64::from(count))
            )
        })
}

pub(crate) fn recovery_text(report: &OutboxRecovery) -> String {
    use culprit_model::{format, t};
    let message = t!(
        "outbox.cli.recovered",
        committed = format::count(f64::from(report.committed)),
        interrupted = format::count(f64::from(report.interrupted)),
        quarantined = format::count(f64::from(report.quarantined)),
        debts = format::count(f64::from(report.source_debts))
    );
    let lines = report
        .quarantine_details
        .iter()
        .map(capture_quarantine_line)
        .chain(quarantine_counts_lines(&report.quarantine_rules))
        .chain(omitted_quarantine_line(report.omitted_quarantine_details));
    join_lines(message, lines)
}

fn join_lines(mut message: String, lines: impl IntoIterator<Item = String>) -> String {
    for line in lines {
        message.push('\n');
        message.push_str(&line);
    }
    message
}

fn encode(value: &impl serde::Serialize) -> Result<serde_json::Value> {
    serde_json::to_value(value)
        .map_err(|_| culprit_model::error::Error::internal(culprit_model::t!("collection.manifest_failed")))
}
