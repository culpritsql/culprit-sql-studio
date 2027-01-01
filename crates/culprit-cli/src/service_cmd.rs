mod delivery;
use crate::outbox_cmd::{
    capture_quarantine_line, discarded_line, omitted_quarantine_line, quarantine_counts_lines, rule_text,
};
use crate::output::{Format, Out, error_fields};
use clap::Subcommand;
use culprit_evidence::delivery::sign_in::SignIn;
use culprit_model::error::{Error, ErrorDetail, Result};
use culprit_model::error_detail::DeliveryProblem;
use culprit_native_collector::collector::health::ServiceStatus;
use culprit_native_collector::collector::outbox::is_only_copy;
use culprit_native_collector::collector::service::{
    ArchiveOutage, DatabaseChange, DeliveryJournalRole, FailedWork, GroupWait, ServiceReporter, SourceNotice,
    UnreadableRecord, UnusableEvidence, WaitReason, name_text,
};
use culprit_native_collector::collector_service::SourceMode;
use culprit_native_collector::collector_service::config::CollectorConfig;
use culprit_protocol::{
    DeliveryBacklog, DeliveryEntry, DeliveryPhase, DiagnosisRefusal, DiscardedQuarantine, FleetCollectionEvent,
    FleetSummary, HeldCaptures, MonitoringEnrollmentSummary, MonitoringGap, MonitoringGapReason, QuarantineCounts,
    QuarantinedCapture,
};
use culprit_workspace::CollectorRuntime;
use delivery::DeliveryChanges;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
};
use tokio_util::sync::CancellationToken;

#[derive(Subcommand)]
pub(crate) enum ServiceCommand {
    #[command(about=culprit_model::t!("service.cli.validate"))]
    Validate {
        #[arg(long,help=culprit_model::t!("service.cli.config"))]
        config: PathBuf,
    },
    #[command(about=culprit_model::t!("service.cli.init"))]
    Init {
        #[arg(long,help=culprit_model::t!("service.cli.config"))]
        config: PathBuf,
    },
    #[command(about=culprit_model::t!("service.cli.send_again"))]
    SendAgain {
        #[arg(long,help=culprit_model::t!("service.cli.config"))]
        config: PathBuf,
    },
    #[command(about=culprit_model::t!("service.cli.run"))]
    Run {
        #[arg(long,help=culprit_model::t!("service.cli.config"))]
        config: PathBuf,
        #[arg(long,required_unless_present="delivery_only",conflicts_with="delivery_only",help=culprit_model::t!("service.cli.quiescent"))]
        source_quiescent: bool,
        #[arg(long,conflicts_with="max_work",help=culprit_model::t!("service.cli.delivery_only"))]
        delivery_only: bool,
        #[arg(long, help=culprit_model::t!("service.cli.delivery_details"))]
        delivery_details: bool,
        #[arg(long,value_parser=clap::value_parser!(u32).range(1..),help=culprit_model::t!("fleet.cli.limit"))]
        max_work: Option<u32>,
    },
}
pub(crate) async fn run(
    command: ServiceCommand,
    out: &Out,
    roster: std::sync::Arc<culprit_model::Roster>,
) -> Result<u8> {
    let runtime = CollectorRuntime::new(roster);
    match command {
        ServiceCommand::Validate { config } => {
            let preview = runtime.validate(&CollectorConfig::from_file(&config)?)?;
            let message = culprit_model::t!("service.cli.valid");
            if out.format() == Format::Json {
                out.json(&serde_json::json!({"ok": true, "message": message, "monitoring_preview": preview}));
            } else {
                out.done(&message);
                print_enrollment(&preview);
            }
            Ok(0)
        }
        ServiceCommand::Init { config } => {
            runtime.initialize(&CollectorConfig::from_file(&config)?).await?;
            out.done(&culprit_model::t!("service.cli.initialized"));
            Ok(0)
        }
        ServiceCommand::SendAgain { config } => {
            let ranges = match runtime.send_again(&CollectorConfig::from_file(&config)?).await {
                Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::Fenced)) => {
                    return Err(error.with_message(culprit_model::t!("service.cli.still_running")));
                }
                ranges => ranges?,
            };
            let count = culprit_model::format::count(f64::from(ranges));
            let message = culprit_model::t!("service.cli.sent_again", count = count);
            if out.format() == Format::Json {
                out.json(&serde_json::json!({"ok": true, "message": message, "ranges": ranges}));
            } else {
                out.done(&message);
            }
            Ok(0)
        }
        ServiceCommand::Run { config, max_work, delivery_only, delivery_details, .. } => {
            let mode = if delivery_only { SourceMode::DeliveryOnly } else { SourceMode::Collect };
            finish_service_run(run_service(&runtime, &config, mode, max_work, out, delivery_details).await)
        }
    }
}

async fn run_service(
    runtime: &CollectorRuntime,
    path: &Path,
    mode: SourceMode,
    max_work: Option<u32>,
    out: &Out,
    delivery_details: bool,
) -> Result<FleetSummary> {
    let config = CollectorConfig::from_file(path)?;
    let cancellation = CancellationToken::new();
    let reporter = Reporter::new(out).delivery_details(delivery_details);
    crate::collection_shutdown::run(&cancellation, runtime.run(&config, mode, &cancellation, max_work, &reporter)).await
}

fn finish_service_run(result: Result<FleetSummary>) -> Result<u8> {
    let summary = result.map_err(Error::without_native_detail)?;
    Ok(if summary.incomplete > 0 { 2 } else { 0 })
}
pub(crate) struct Reporter<'a> {
    out: &'a Out,
    delivery_changes: Mutex<DeliveryChanges>,
    delivery_details: bool,
}

impl<'a> Reporter<'a> {
    pub(crate) fn new(out: &'a Out) -> Self {
        Self { out, delivery_changes: Mutex::default(), delivery_details: false }
    }

    fn delivery_details(mut self, enabled: bool) -> Self {
        self.delivery_details = enabled;
        self
    }
}

fn held_text(connection: &str, held: HeldCaptures) -> String {
    let count = |captures| culprit_model::format::count(f64::from(captures));
    culprit_model::t!(
        "outbox.held",
        connection = connection,
        quarantined = count(held.quarantined),
        unconfirmed = count(held.unconfirmed)
    )
}

fn unconfirmed_text(captures: u32) -> String {
    culprit_model::t!("outbox.unconfirmed", count = culprit_model::format::count(f64::from(captures)))
}

fn dropped_context_text(connection: &str, kinds: u32) -> String {
    let count = culprit_model::format::count(f64::from(kinds));
    culprit_model::t!("outbox.context_dropped", connection = connection, count = count)
}

fn print_notice(notice: &SourceNotice, out: &Out) -> Result<()> {
    match notice {
        SourceNotice::Wait(wait) => print_wait(wait, out),
        SourceNotice::Unreadable(record) => print_unreadable(record, out),
        SourceNotice::Unusable { connection, cause } if out.format() == Format::Json => {
            out.event(serde_json::json!({"kind": "connection-unusable", "connection": connection, "cause": cause}))
        }
        SourceNotice::Unusable { connection, cause } => {
            out.warning(&culprit_model::t!(
                "collector.source.connection_unusable",
                connection = connection,
                cause = cause
            ));
            Ok(())
        }
        SourceNotice::Usable { connection } if out.format() == Format::Json => {
            out.event(serde_json::json!({"kind": "connection-usable", "connection": connection}))
        }
        SourceNotice::Usable { connection } => {
            out.done(&culprit_model::t!("collector.source.connection_usable", connection = connection));
            Ok(())
        }
        SourceNotice::Changed(change) if out.format() == Format::Json => {
            print_database("database-changed", change, out)
        }
        SourceNotice::Changed(change) => {
            out.warning(&change.text());
            Ok(())
        }
        SourceNotice::Accepted(change) if out.format() == Format::Json => {
            print_database("database-accepted", change, out)
        }
        SourceNotice::Accepted(change) => {
            let connection = &change.database.connection;
            out.done(&culprit_model::t!("collector.source.database_accepted", connection = connection));
            Ok(())
        }
    }
}

fn print_database(kind: &str, DatabaseChange { database, state }: &DatabaseChange, out: &Out) -> Result<()> {
    out.event(serde_json::json!({
        "kind": kind, "target": database.target, "connection": database.connection,
        "expected": database.expected, "found": database.found, "state": state,
    }))
}

/// Which connection is refused, and what to do about its record.
fn print_unreadable(UnreadableRecord { connection, file }: &UnreadableRecord, out: &Out) -> Result<()> {
    if out.format() == Format::Json {
        return out.event(serde_json::json!({
            "kind": "source-record-unreadable", "connection": connection, "record": file,
        }));
    }
    let file = file.display().to_string();
    out.warning(&match connection {
        Some(connection) => culprit_model::t!("collector.source.unreadable", connection = connection, file = file),
        None => culprit_model::t!("collector.source.unreadable_unknown", file = file),
    });
    Ok(())
}

/// Which group waits, why and since when, and how to end the wait by hand.
fn print_wait(wait: &GroupWait, out: &Out) -> Result<()> {
    let WaitReason::MayStillRun { observation_id, answer, unreadable } = &wait.reason else {
        return print_incomplete(wait, out);
    };
    let (group, connection) = (&wait.group, &wait.connection);
    if out.format() == Format::Json {
        return out.event(serde_json::json!({
            "kind": if wait.next.is_some() { "source-held" } else { "source-released" },
            "group": group, "connection": connection,
            "observation_id": observation_id, "held_seconds": wait.waited.as_secs(),
            "next_check_seconds": wait.next.map(|next| next.as_secs()), "answer": answer,
            "unreadable_record": unreadable, "needs_operator": wait.needs_operator(),
            "resumes_seconds": wait.next.and(wait.resumes).map(|resumes| resumes.as_secs()),
            "ended_by_time_limit": wait.next.is_none() && wait.resumes.is_some(),
        }));
    }
    let Some(next) = wait.next else {
        out.done(&match wait.resumes {
            Some(_) => culprit_model::t!("collector.source.continued", group = group, connection = connection),
            None => culprit_model::t!("collector.source.released", group = group, connection = connection),
        });
        return Ok(());
    };
    let held = culprit_model::format::duration(wait.waited.as_millis() as f64);
    let next_check = culprit_model::format::duration(next.as_secs() as f64 * 1000.0);
    let text = match unreadable {
        Some(file) => culprit_model::t!(
            "collector.source.held_unreadable",
            group = group,
            connection = connection,
            held = held,
            next_check = next_check,
            file = file.display().to_string()
        ),
        None => culprit_model::t!(
            "collector.source.held",
            group = group,
            connection = connection,
            held = held,
            next_check = next_check,
            reason = wait.reason(),
            observation = observation_id
        ),
    };
    out.warning(&wait.resumption().map_or_else(|| text.clone(), |end| format!("{text} {end}")));
    Ok(())
}

/// A group whose hold ended by time, and whose server hasn't answered completely since then.
fn print_incomplete(wait: &GroupWait, out: &Out) -> Result<()> {
    let (group, connection) = (&wait.group, &wait.connection);
    if out.format() == Format::Json {
        return out.event(serde_json::json!({
            "kind": if wait.next.is_some() { "source-paused" } else { "source-tried-again" },
            "group": group, "connection": connection,
            "resumes_seconds": wait.next.map(|next| next.as_secs()),
        }));
    }
    match wait.next {
        Some(next) => out.warning(&culprit_model::t!(
            "collector.source.paused",
            group = group,
            wait = culprit_model::format::duration(next.as_secs() as f64 * 1000.0),
            reason = wait.reason()
        )),
        None => out.done(&culprit_model::t!("collector.source.tried_again", group = group)),
    }
    Ok(())
}

impl ServiceReporter for Reporter<'_> {
    fn periodic(&self, status: &ServiceStatus) -> Result<()> {
        if self.out.format() != Format::Json {
            return Ok(());
        }
        let delivery = self.delivery_changes.lock().map_err(|_| output_failed())?.take();
        self.out.event(serde_json::json!({"kind":"service-status","delivery":delivery,"health":status}))
    }

    fn discarded_quarantines(&self, discarded: &[DiscardedQuarantine]) -> Result<()> {
        if self.out.format() == Format::Json {
            return self.out.event(serde_json::json!({"kind":"outbox-discarded","entries":discarded}));
        }
        for capture in discarded {
            self.out.warning(&discarded_line(capture));
        }
        Ok(())
    }

    fn saved_outbox_quarantines(
        &self,
        entries: &[QuarantinedCapture],
        rules: &QuarantineCounts,
        omitted: u32,
    ) -> Result<()> {
        if self.out.format() == Format::Json {
            return self.out.event(serde_json::json!({
                "kind":"outbox-quarantine-status", "entries":entries,
                "quarantine_rules":rules, "omitted":omitted, "totals_include_omitted":true,
            }));
        }
        self.out.warning(&culprit_model::t!("collector.quarantine.outbox"));
        for line in entries
            .iter()
            .map(capture_quarantine_line)
            .chain(quarantine_counts_lines(rules))
            .chain(omitted_quarantine_line(omitted))
        {
            self.out.warning(&line);
        }
        Ok(())
    }

    fn saved_quarantines(
        &self,
        journal: DeliveryJournalRole,
        entries: &[DeliveryEntry],
        backlog: &DeliveryBacklog,
    ) -> Result<()> {
        let omitted = backlog.quarantined.saturating_sub(entries.len() as u32);
        if self.out.format() == Format::Json {
            return self.out.event(serde_json::json!({
                "kind":"delivery-quarantine-status", "journal":journal, "entries":entries,
                "quarantine_rules":backlog.quarantine_rules, "omitted":omitted, "totals_include_omitted":true,
            }));
        }
        let title = match journal {
            DeliveryJournalRole::Archive => culprit_model::t!("collector.quarantine.archive"),
            DeliveryJournalRole::Delivery => culprit_model::t!("collector.quarantine.delivery"),
        };
        self.out.warning(&title);
        for line in entries
            .iter()
            .map(range_quarantine_line)
            .chain(quarantine_counts_lines(&backlog.quarantine_rules))
            .chain(omitted_quarantine_line(omitted))
        {
            self.out.warning(&line);
        }
        Ok(())
    }

    fn monitoring_gap(&self, gap: &MonitoringGap) -> Result<()> {
        if self.out.format() == Format::Json {
            self.out.event(serde_json::json!({"kind":"monitoring-gap","gap":gap}))
        } else {
            self.out.warning(&enrollment_gap(gap).render());
            Ok(())
        }
    }
    fn enrollment(&self, summary: &MonitoringEnrollmentSummary) -> Result<()> {
        if self.out.format() == Format::Json {
            self.out.event(serde_json::json!({"kind":"monitoring-enrollment","event":summary}))
        } else {
            print_enrollment(summary);
            Ok(())
        }
    }
    fn synthesis(&self, turn: &culprit_native_collector::collector::synthesis::SynthesisTurn) -> Result<()> {
        use culprit_native_collector::collector::synthesis::{RefusedCapture, RefusedIncident, SynthesisTurn};
        match turn {
            SynthesisTurn::Committed { primary, output, queue_retired, lost, refused, refused_captures }
                if self.out.format() == Format::Json =>
            {
                self.out.event(serde_json::json!({
                    "kind": "synthesis", "primary": primary, "output": output, "queue_retired": queue_retired,
                    "lost": lost, "refused": refused, "refused_captures": refused_captures,
                }))
            }
            SynthesisTurn::Committed { refused, refused_captures, .. } => {
                for RefusedCapture { capture, rule } in refused_captures {
                    self.out.warning(&culprit_model::t!(
                        "service.synthesis.capture_refused",
                        capture = capture.capture.observation_id.as_str(),
                        rule = rule.as_str()
                    ));
                }
                for RefusedIncident { incident, rule } in refused {
                    self.out.warning(&culprit_model::t!(
                        "service.synthesis.evidence_refused",
                        incident = incident.as_str(),
                        rule = rule.as_str()
                    ));
                }
                Ok(())
            }
            SynthesisTurn::Failed { primary, code, rule } => {
                if self.out.format() == Format::Json {
                    let error = serde_json::json!({
                        "kind": "synthesis-error", "primary": primary, "code": code, "rule": rule
                    });
                    self.out.event(error)
                } else {
                    self.out
                        .error(&culprit_model::error::Error::new(*code, culprit_model::t!("service.synthesis.failed")));
                    Ok(())
                }
            }
            SynthesisTurn::NothingNew { primary } if self.out.format() == Format::Json => {
                self.out.event(serde_json::json!({"kind": "synthesis-without-news", "primary": primary}))
            }
            _ => Ok(()),
        }
    }
    fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        print_notice(notice, self.out)
    }
    fn outbox_full(&self, error: &culprit_model::error::Error, held: HeldCaptures) -> Result<()> {
        if self.out.format() == Format::Json {
            self.out.event(error_fields(
                serde_json::json!({"kind":"outbox-full","code":error.code,"detail":error.detail,"unconfirmed":held.unconfirmed,"quarantined":held.quarantined}),
                error,
            ))
        } else {
            self.out.warning(&error.message);
            if held.unconfirmed > 0 {
                self.out.warning(&unconfirmed_text(held.unconfirmed));
            }
            if held.quarantined > 0 {
                let count = culprit_model::format::count(f64::from(held.quarantined));
                self.out.warning(&culprit_model::t!("outbox.quarantined", count = count));
            }
            Ok(())
        }
    }
    fn diagnosis_refused(&self, connection: &str, refusal: &DiagnosisRefusal, samples: u64) -> Result<()> {
        if self.out.format() == Format::Json {
            let mut event = serde_json::json!({
                "kind":"diagnosis-refused","connection":connection,"reason":refusal.reason(),"samples":samples
            });
            // A broken rule of the content is the reason itself.
            if let Some(rule) = refusal.rule().filter(|rule| *rule != refusal.reason()) {
                event["rule"] = rule.into();
            }
            if let DiagnosisRefusal::Incident { incident, .. }
            | DiagnosisRefusal::Unfollowed { incident, .. }
            | DiagnosisRefusal::NoRoom { incident, .. }
            | DiagnosisRefusal::Forgotten { incident, .. } = refusal
            {
                event["incident"] = incident.as_str().into();
            }
            if let Some(kind) = refusal.opened_by() {
                event["opened_by"] = kind.into();
            }
            return self.out.event(event);
        }
        // The name of the database itself, when only the archive knows this sample.
        let connection = name_text(connection);
        self.out.warning(&match refusal {
            DiagnosisRefusal::ClockWentBack => {
                culprit_model::t!("outbox.diagnosis_refused_clock", connection = connection)
            }
            DiagnosisRefusal::Content { .. } => {
                culprit_model::t!("outbox.diagnosis_refused_content", connection = connection, rule = refusal.reason())
            }
            DiagnosisRefusal::Answer { .. } => culprit_model::t!(
                "outbox.diagnosis_refused_answer",
                connection = connection,
                rule = refusal.rule().unwrap_or("unknown")
            ),
            DiagnosisRefusal::Quarantined { .. } => culprit_model::t!(
                "outbox.diagnosis_refused_quarantined",
                connection = connection,
                rule = refusal.rule().unwrap_or("unknown")
            ),
            DiagnosisRefusal::HistoryMissing => {
                culprit_model::t!("outbox.diagnosis_refused_history", connection = connection)
            }
            DiagnosisRefusal::Question { question, .. } => culprit_model::t!(
                "outbox.diagnosis_refused_question",
                connection = connection,
                question = question,
                rule = refusal.rule().unwrap_or("unknown")
            ),
            DiagnosisRefusal::Incident { incident, .. } => culprit_model::t!(
                "outbox.diagnosis_refused_incident",
                connection = connection,
                incident = incident,
                samples = culprit_model::format::count(samples as f64),
                rule = refusal.rule().unwrap_or("unknown")
            ),
            DiagnosisRefusal::Unfollowed { incident, opened_by, .. } => culprit_model::t!(
                "outbox.diagnosis_refused_unfollowed",
                connection = connection,
                kind = opened_by,
                incident = incident,
                samples = culprit_model::format::count(samples as f64),
                rule = refusal.rule().unwrap_or("unknown")
            ),
            DiagnosisRefusal::NoRoom { incident, opened_by } => culprit_model::t!(
                "outbox.diagnosis_refused_no_room",
                connection = connection,
                kind = opened_by,
                incident = incident,
                samples = culprit_model::format::count(samples as f64)
            ),
            DiagnosisRefusal::Forgotten { incident, opened_by } => culprit_model::t!(
                "outbox.diagnosis_refused_forgotten",
                connection = connection,
                kind = opened_by,
                incident = incident,
                incidents = culprit_model::format::count(samples as f64)
            ),
            DiagnosisRefusal::ServerForgotten => {
                culprit_model::t!("collector.server_forgotten", connection = connection)
            }
        });
        Ok(())
    }
    fn evidence_unusable(&self, evidence: &UnusableEvidence) -> Result<()> {
        let UnusableEvidence { connection, operation, capture, stream, problem, error } = evidence;
        if self.out.format() == Format::Json {
            let rule = error.diagnostic().and_then(culprit_model::error::ErrorDiagnostic::code_rule);
            return self.out.event(serde_json::json!({
                "kind":"evidence-unusable","connection":connection,"operation":operation,"capture":capture,
                "stream":stream,"reason":problem.reason(),"message":error.message,"rule":rule
            }));
        }
        self.out.warning(&culprit_model::t!(
            "outbox.evidence_unusable",
            connection = name_text(connection),
            observation = capture.observation_id.as_str(),
            reason = error.message.as_str()
        ));
        Ok(())
    }
    fn work_failed(&self, work: &FailedWork) -> Result<()> {
        let FailedWork { stage, piece, connection, read_at, rule, out_of_time, given_up } = work;
        if self.out.format() == Format::Json {
            return self.out.event(serde_json::json!({
                "kind":"work-failed","stage":stage,"piece":piece,"connection":connection,"read_at":read_at,"rule":rule,
                "out_of_time":out_of_time,"given_up":given_up
            }));
        }
        self.out.warning(&work.sentence());
        Ok(())
    }
    fn capture_quarantined(&self, capture: &QuarantinedCapture) -> Result<()> {
        if self.out.format() == Format::Json {
            let QuarantinedCapture { observation_id, connection, rule } = capture;
            return self.out.event(serde_json::json!({
                "kind":"capture-quarantined","connection":connection,"observation_id":observation_id,"rule":rule
            }));
        }
        self.out.warning(&quarantined_text(capture));
        Ok(())
    }
    fn archive(&self, outage: Option<ArchiveOutage>) -> Result<()> {
        if self.out.format() == Format::Json {
            return self.out.event(match outage {
                Some(ArchiveOutage { lasted, awaited, sign_in }) => {
                    let mut event = serde_json::json!({
                        "kind":"archive-unreachable","seconds":lasted.as_secs(),"collecting":awaited.is_none()
                    });
                    if let Some(archive) = awaited {
                        event["archive"] = archive.into();
                    }
                    if let Some(reason) = sign_in {
                        event["sign_in"] = reason.into();
                    }
                    event
                }
                None => serde_json::json!({"kind":"archive-reachable"}),
            });
        }
        match outage {
            Some(outage) => self.out.warning(&archive_outage(&outage)),
            None => self.out.done(&culprit_model::t!("outbox.archive_answers")),
        }
        Ok(())
    }
    fn outbox_unconfirmed(&self, captures: u32) -> Result<()> {
        if self.out.format() == Format::Json {
            self.out.event(serde_json::json!({"kind":"outbox-unconfirmed","captures":captures}))
        } else {
            self.out.warning(&unconfirmed_text(captures));
            Ok(())
        }
    }
    fn captures_held(&self, connection: &str, held: HeldCaptures) -> Result<()> {
        if self.out.format() == Format::Json {
            let HeldCaptures { unconfirmed, quarantined } = held;
            self.out.event(serde_json::json!({
                "kind":"captures-held","connection":connection,"quarantined":quarantined,"unconfirmed":unconfirmed
            }))
        } else {
            self.out.warning(&held_text(connection, held));
            Ok(())
        }
    }
    fn outbox_context_dropped(&self, kinds: &BTreeMap<String, u32>) -> Result<()> {
        if self.out.format() == Format::Json {
            return self.out.event(serde_json::json!({"kind":"outbox-context-dropped","kinds":kinds}));
        }
        for (connection, kinds) in kinds {
            self.out.warning(&dropped_context_text(connection, *kinds));
        }
        Ok(())
    }
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()> {
        if event.refused_followup.as_ref().is_some_and(|refused| refused.repeated) {
            return Ok(());
        }
        if self.out.format() == Format::Json {
            self.out.event(serde_json::json!({"kind":"collection","event":event}))
        } else {
            crate::fleet_cmd::print(event, self.out)
        }
    }
    fn delivery(&self, previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()> {
        if !self.delivery_changes.lock().map_err(|_| output_failed())?.report(previous, &result, self.delivery_details)
        {
            return Ok(());
        }
        let range_id = previous.map(|entry| entry.range_id.as_str());
        match result {
            Ok(entry) => {
                if self.out.format() == Format::Json {
                    self.out.event(serde_json::json!({"kind":"delivery","event":entry}))
                } else {
                    if entry.phase == DeliveryPhase::Quarantined {
                        self.out.warning(&range_quarantine_line(&entry));
                    }
                    Ok(())
                }
            }
            Err(error) => {
                if self.out.format() == Format::Json {
                    self.out.event(delivery_error(range_id, &error))
                } else {
                    if let Some(range) = range_id {
                        eprintln!("{}", culprit_model::t!("service.cli.failed_range", range = range));
                    }
                    self.out.error(&error);
                    Ok(())
                }
            }
        }
    }
}
fn range_quarantine_line(entry: &DeliveryEntry) -> String {
    culprit_model::t!(
        "collector.quarantine.range",
        range = entry.range_id.as_str(),
        rule = rule_text(entry.quarantine_rule.as_ref())
    )
}

const MAX_ENROLLMENT_GAPS_SHOWN: usize = 8;
fn print_enrollment(summary: &MonitoringEnrollmentSummary) {
    eprintln!(
        "{}",
        culprit_model::t!(
            "service.monitoring.summary",
            automatic = culprit_model::format::count(summary.automatic.len() as f64),
            explicit = culprit_model::format::count(summary.explicit_schedules as f64),
            gaps = culprit_model::format::count((summary.gaps.len() as u32 + summary.omitted_gaps) as f64)
        )
    );
    for gap in summary.gaps.iter().take(MAX_ENROLLMENT_GAPS_SHOWN) {
        eprintln!("{}", enrollment_gap(gap).render());
    }
    let omitted = summary.gaps.len().saturating_sub(MAX_ENROLLMENT_GAPS_SHOWN) as u32 + summary.omitted_gaps;
    if omitted > 0 {
        eprintln!(
            "{}",
            culprit_model::t!("service.monitoring.more_gaps", count = culprit_model::format::count(omitted as f64))
        );
    }
}
fn enrollment_gap(gap: &MonitoringGap) -> culprit_model::i18n::Message {
    let target = &gap.target;
    let recipe = gap.recipe_id.as_deref().unwrap_or("");
    match gap.reason {
        MonitoringGapReason::ConnectionUnusable => {
            let cause = gap.cause.as_deref().unwrap_or("");
            culprit_model::message!("service.monitoring.connection_unusable", target = target, cause = cause)
        }
        MonitoringGapReason::Refused => {
            let cause = gap.cause.as_deref().unwrap_or("");
            culprit_model::message!("service.monitoring.refused", target = target, recipe = recipe, cause = cause)
        }
        MonitoringGapReason::LogNotRead => {
            let cause = gap.cause.as_deref().unwrap_or("");
            culprit_model::message!("service.monitoring.log_not_read", target = target, cause = cause)
        }
        MonitoringGapReason::Undeclared => {
            culprit_model::message!("service.monitoring.undeclared", target = target)
        }
        MonitoringGapReason::Unqualified => {
            culprit_model::message!("service.monitoring.unqualified", target = target, recipe = recipe)
        }
        MonitoringGapReason::MissingApproval => {
            culprit_model::message!("service.monitoring.missing_approval", target = target, recipe = recipe)
        }
        MonitoringGapReason::AdmissionUnsupported => {
            culprit_model::message!("service.monitoring.admission_unsupported", target = target, recipe = recipe)
        }
        MonitoringGapReason::RequiresSelectedTarget => {
            culprit_model::message!("service.monitoring.selected_target", target = target, recipe = recipe)
        }
        MonitoringGapReason::AdditionalWorkUnqualified => {
            culprit_model::message!("service.monitoring.additional_work", target = target, recipe = recipe)
        }
        MonitoringGapReason::InfeasibleCadence => {
            culprit_model::message!("service.monitoring.cadence", target = target, recipe = recipe)
        }
        MonitoringGapReason::ScheduleCapacity => {
            culprit_model::message!("service.monitoring.schedule_capacity", target = target, recipe = recipe)
        }
        MonitoringGapReason::ConflictingSchedule => {
            culprit_model::message!("service.monitoring.conflicting_schedule", target = target, recipe = recipe)
        }
        MonitoringGapReason::SharedOwnerAlreadyScheduled => {
            culprit_model::message!("service.monitoring.shared_route", target = target, recipe = recipe)
        }
        MonitoringGapReason::SharedAdmissionConflict => {
            culprit_model::message!("service.monitoring.shared_budget", target = target, recipe = recipe)
        }
        MonitoringGapReason::Capacity => {
            culprit_model::message!("service.monitoring.capacity", target = target, recipe = recipe)
        }
    }
}

fn archive_outage(outage: &ArchiveOutage) -> String {
    if outage.awaited.is_none() && outage.sign_in.is_none() {
        return culprit_model::t!("outbox.archive_unreachable");
    }
    outage.sentence()
}

/// Of a capture that is damaged here, the archive may have a complete copy.
fn quarantined_text(capture: &QuarantinedCapture) -> String {
    let QuarantinedCapture { observation_id, connection, rule } = capture;
    let rule = rule.as_ref();
    if is_only_copy(rule) {
        culprit_model::t!(
            "outbox.only_copy",
            observation = observation_id,
            connection = connection,
            rule = rule_text(rule)
        )
    } else {
        capture_quarantine_line(capture)
    }
}
fn delivery_error(range_id: Option<&str>, error: &culprit_model::error::Error) -> serde_json::Value {
    let mut fields =
        serde_json::json!({"kind":"delivery-error","range_id":range_id,"code":error.code,"detail":error.detail});
    use DeliveryProblem::{OtherColumns, UnsupportedSchema};
    let names_columns = matches!(error.detail, Some(ErrorDetail::Delivery(UnsupportedSchema | OtherColumns)));
    if names_columns || SignIn::of(error).is_some() {
        // Only the text names the tables and columns that somebody has to add, or why nobody could sign in.
        fields["message"] = serde_json::json!(error.message);
    }
    error_fields(fields, error)
}

fn output_failed() -> culprit_model::error::Error {
    culprit_model::error::Error::internal(culprit_model::t!("activity.cli.output_failed"))
}

#[cfg(test)]
mod tests {
    fn read_events(mut output: std::fs::File) -> Vec<serde_json::Value> {
        use std::io::{BufRead, BufReader, Seek};
        output.rewind().unwrap();
        BufReader::new(output).lines().map(|line| serde_json::from_str(&line.unwrap()).unwrap()).collect()
    }

    use clap::Parser;

    #[test]
    fn service_exit_stderr_preserves_the_os_code_and_omits_the_private_path_and_sentence() {
        use super::*;
        use std::env;

        const CHILD: &str = "CULPRIT_TEST_PRIVATE_SERVICE_EXIT";
        const MARKER: &str = "private-service-exit-path-canary";
        let executable = env::current_exe().unwrap();
        let path = executable.join(MARKER);
        let native = std::fs::symlink_metadata(path.join("owner.lock")).unwrap_err();
        if env::var_os(CHILD).is_some() {
            let error = culprit_native_collector::collector::outbox::Outbox::open(
                std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
                &path,
            )
            .err()
            .unwrap();
            let local = culprit_model::error::local_operation_error_detail(&error).unwrap();
            assert!(local.contains(MARKER));
            assert!(local.contains(&native.to_string()));
            let error = finish_service_run(Err(error)).unwrap_err();
            Out::new(Format::Text).operation_error(&error);
            return;
        }

        let output = culprit_process::fixture::Fixture::test(
            "service_cmd::tests::service_exit_stderr_preserves_the_os_code_and_omits_the_private_path_and_sentence",
        )
        .env(CHILD, "1")
        .output()
        .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        assert!(stderr.contains(&format!("OS error {}", native.raw_os_error().unwrap())));
        assert!(!stderr.contains(MARKER));
        assert!(!stderr.contains(&native.to_string()));
    }

    #[test]
    fn normal_startup_requires_an_independent_source_quiescence_assertion() {
        let args = ["culprit", "collect", "service", "run", "--config", "collector.json"];
        assert!(crate::Cli::try_parse_from(args).is_err());
        assert!(crate::Cli::try_parse_from(args.into_iter().chain(["--source-quiescent"])).is_ok());
        assert!(crate::Cli::try_parse_from(args.into_iter().chain(["--delivery-only"])).is_ok());
        assert!(crate::Cli::try_parse_from(args.into_iter().chain(["--source-quiescent", "--delivery-only"])).is_err());
        assert!(crate::Cli::try_parse_from(args.into_iter().chain(["--delivery-only", "--max-work", "1"])).is_err());
        assert!(
            crate::Cli::try_parse_from(["culprit", "collect", "service", "validate", "--config", "collector.json"])
                .is_ok()
        );
        // The text of `/ready` tells people to run this one.
        assert!(
            crate::Cli::try_parse_from(["culprit", "collect", "service", "send-again", "--config", "collector.json"])
                .is_ok()
        );
    }
    #[test]
    fn status_reports_count_each_phase_once_and_include_health_even_when_idle() {
        use super::*;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let reporter = Reporter::new(&out);
        let mut entry = DeliveryEntry {
            range_id: "range".into(),
            phase: DeliveryPhase::AwaitingPublication,
            attempt: 1,
            retry_at_ms: "0".into(),
            problem: None,
            quarantine_rule: None,
            times: Default::default(),
        };
        for index in 0..1_000 {
            entry.range_id = format!("range-{index}");
            let mut published = entry.clone();
            published.phase = DeliveryPhase::Published;
            reporter.delivery(Some(&entry), Ok(published.clone())).unwrap();
            reporter.delivery(Some(&published), Ok(published.clone())).unwrap();
        }
        let health = culprit_native_collector::collector::health::tests::health();
        reporter.periodic(&health.status(Default::default(), true).unwrap()).unwrap();
        let mut archived = entry.clone();
        archived.phase = DeliveryPhase::Committed;
        reporter.delivery(Some(&entry), Ok(archived)).unwrap();
        reporter.periodic(&health.status(Default::default(), true).unwrap()).unwrap();
        reporter.periodic(&health.status(Default::default(), false).unwrap()).unwrap();
        let events = read_events(output);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["kind"], "service-status");
        assert_eq!(events[0]["delivery"]["published"], 1_000);
        assert_eq!(events[0]["delivery"]["phase_changes"], 1_000);
        assert!(events[0]["health"]["uptime_seconds"].is_number());
        assert_eq!(events[1]["delivery"]["committed"], 1);
        assert_eq!(events[1]["delivery"]["published"], 0);
        assert!(events[1]["health"]["uptime_seconds"].is_number());
        assert_eq!(events[2]["delivery"]["phase_changes"], 0);
        assert!(events[2]["health"]["resources"].is_object());
        assert!(events[2]["health"]["queues"].is_null());
        assert!(!events[0].to_string().contains("range-"));
    }

    #[test]
    fn detailed_delivery_emits_changed_successes_but_suppresses_duplicate_receipts() {
        use super::*;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let reporter = Reporter::new(&out).delivery_details(true);
        let entry = DeliveryEntry {
            range_id: "published-range".into(),
            phase: DeliveryPhase::Published,
            attempt: 1,
            retry_at_ms: "0".into(),
            problem: None,
            quarantine_rule: None,
            times: Default::default(),
        };
        reporter.delivery(None, Ok(entry.clone())).unwrap();
        reporter.delivery(Some(&entry), Ok(entry.clone())).unwrap();
        let events = read_events(output);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event"]["phase"], "published");
    }

    #[test]
    fn quarantine_and_recovery_are_visible_without_waiting_for_a_periodic_report() {
        use super::*;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let reporter = Reporter::new(&out);
        let entry = DeliveryEntry {
            range_id: "test-range".into(),
            phase: DeliveryPhase::DispatchPending,
            attempt: 1,
            retry_at_ms: "0".into(),
            problem: None,
            quarantine_rule: None,
            times: Default::default(),
        };
        let mut stopped = entry.clone();
        stopped.phase = DeliveryPhase::Quarantined;
        stopped.problem = Some(DeliveryProblem::Integrity);
        reporter.delivery(Some(&entry), Ok(stopped.clone())).unwrap();
        reporter.delivery(Some(&stopped), Ok(stopped.clone())).unwrap();
        reporter.delivery(Some(&stopped), Ok(entry)).unwrap();
        let events = read_events(output);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["event"]["phase"], "quarantined");
        assert_eq!(events[1]["event"]["phase"], "dispatch-pending");
    }

    #[test]
    fn daemon_logs_keep_phase_changes_errors_and_recovery_without_repeating_deferred_or_identical_retry_events() {
        use super::*;
        let mut changes = DeliveryChanges::default();
        let mut previous = DeliveryEntry {
            range_id: "range".into(),
            phase: DeliveryPhase::AwaitingData,
            attempt: 1,
            retry_at_ms: "0".into(),
            problem: None,
            quarantine_rule: None,
            times: Default::default(),
        };
        let mut deferred = previous.clone();
        deferred.retry_at_ms = "5000".into();
        assert!(!changes.report(Some(&previous), &Ok(deferred), false));
        assert!(changes.report(Some(&previous), &Err(DeliveryProblem::Transport.error()), false));
        previous.problem = Some(DeliveryProblem::Transport);
        assert!(!changes.report(Some(&previous), &Err(DeliveryProblem::Transport.error()), false));
        let diagnosed = culprit_model::locate_error!(DeliveryProblem::Transport.error(), "delivery.operation.deadline");
        assert!(changes.report(Some(&previous), &Err(diagnosed.clone()), false));
        assert!(!changes.report(Some(&previous), &Err(diagnosed), false));
        let changed = culprit_model::locate_error!(DeliveryProblem::Transport.error(), "delivery.operation.other");
        assert!(changes.report(Some(&previous), &Err(changed.clone()), false));
        let classified = |code| {
            use culprit_model::error::{FailureClass, IoFailure, StorageCode};
            changed.clone().with_class(FailureClass::Io { kind: IoFailure::Other, code: Some(StorageCode::Os(code)) })
        };
        assert!(changes.report(Some(&previous), &Err(classified(24)), false));
        assert!(!changes.report(Some(&previous), &Err(classified(24)), false));
        assert!(changes.report(Some(&previous), &Err(classified(23)), false));
        let throttled = |seconds| {
            DeliveryProblem::Transport.error().with_class(culprit_model::error::FailureClass::Http(
                culprit_model::error::HttpFailure::Throttled { retry_after_seconds: Some(seconds) },
            ))
        };
        assert!(changes.report(Some(&previous), &Err(throttled(23)), false));
        assert!(!changes.report(Some(&previous), &Err(throttled(22)), false));
        assert!(changes.report(Some(&previous), &Err(DeliveryProblem::Integrity.error()), false));
        let mut recovered = previous.clone();
        recovered.problem = None;
        assert!(changes.report(Some(&previous), &Ok(recovered), false));
        let mut redriven = previous.clone();
        redriven.attempt += 1;
        assert!(changes.report(Some(&previous), &Ok(redriven), false));
        assert!(changes.report(None, &Err(DeliveryProblem::Transport.error()), false));
        previous.problem = None;
        assert!(!changes.report(None, &Ok(previous), false));
        assert!(!changes.report(None, &Err(DeliveryProblem::Transport.error()), false));
    }
    #[test]
    fn delivery_error_events_add_the_quarantine_or_deadline_rule() {
        use super::*;
        for (error, rule) in [
            (
                culprit_model::locate_error!(DeliveryProblem::Integrity.error(), "delivery.receipt.matches_manifest"),
                "delivery.receipt.matches_manifest",
            ),
            (
                culprit_model::locate_error!(DeliveryProblem::Transport.error(), "delivery.operation.deadline"),
                "delivery.operation.deadline",
            ),
        ] {
            let problem = match error.detail {
                Some(culprit_model::error::ErrorDetail::Delivery(problem)) => problem,
                detail => panic!("missing delivery detail: {detail:?}"),
            };
            let mut record = delivery_error(Some("range"), &error);
            assert_eq!(record.as_object_mut().unwrap().remove("locator").unwrap(), rule);
            assert_eq!(record, delivery_error(Some("range"), &problem.error()));
            assert_eq!(
                crate::output::diagnostic_lines(error.diagnostic()).collect::<Vec<_>>(),
                [format!("Rule: {rule}")]
            );
        }
    }

    #[test]
    fn the_log_names_the_columns_that_the_warehouse_lacks() {
        use super::*;
        for problem in [DeliveryProblem::UnsupportedSchema, DeliveryProblem::OtherColumns] {
            let lacks = problem.error();
            assert_eq!(delivery_error(None, &lacks)["message"], lacks.message);
        }
        assert!(delivery_error(None, &DeliveryProblem::Transport.error()).get("message").is_none());
        let signed_out = SignIn::Warehouse.failed(Error::new(culprit_model::error::ErrorCode::AuthFailed, "no token"));
        let record = delivery_error(None, &signed_out);
        assert_eq!(
            (&record["message"], &record["locator"]),
            (&"no token".into(), &"delivery.warehouse.sign_in".into())
        );
    }

    #[tokio::test]
    async fn production_reporter_forwards_the_collectors_rejected_capture() {
        use super::*;
        let (_, event) = culprit_native_collector::collector::fleet::test_support::rejected_pool_capture().await;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let reporter = Reporter::new(&out);
        reporter.collection(&event).unwrap();
        let records = read_events(output);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["kind"], "collection");
        assert_eq!(records[0]["event"]["diagnostic"]["locator"], "telemetry.request.match_target_accepted");
    }

    #[tokio::test]
    async fn the_same_refusal_three_hours_in_a_row_gives_one_line() {
        use super::*;
        use culprit_protocol::RefusedFollowup;
        let (_, mut event) = culprit_native_collector::collector::fleet::test_support::rejected_pool_capture().await;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let reporter = Reporter::new(&out);
        for repeated in [false, true, true] {
            event.refused_followup = Some(RefusedFollowup { rest_hours: 1, missing_right: None, repeated });
            reporter.collection(&event).unwrap();
        }
        assert_eq!(read_events(output).len(), 1);
    }

    #[test]
    fn a_full_outbox_names_its_limit_and_the_captures_that_need_an_operator() {
        use super::*;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let reporter = Reporter::new(&out);
        let full = culprit_model::error_detail::OutboxProblem::CapturesFull.error();
        reporter.outbox_full(&full, HeldCaptures { unconfirmed: 2, quarantined: 3 }).unwrap();
        reporter.outbox_unconfirmed(2).unwrap();
        reporter.outbox_context_dropped(&[("shop".to_owned(), 3)].into()).unwrap();
        let lasted = std::time::Duration::from_secs(600);
        reporter.archive(Some(ArchiveOutage { lasted, awaited: None, sign_in: None })).unwrap();
        reporter.archive(None).unwrap();
        let awaited = Some("s3:archive".to_owned());
        let signed_out = ArchiveOutage { lasted, awaited, sign_in: Some("no token".into()) };
        reporter.archive(Some(signed_out.clone())).unwrap();
        let records = read_events(output);
        assert_eq!(records.len(), 6);
        assert_eq!((&records[5]["collecting"], &records[5]["sign_in"]), (&false.into(), &"no token".into()));
        assert_eq!(records[5]["archive"], "s3:archive");
        assert!(archive_outage(&signed_out).contains("can't sign in to the archive s3:archive"));
        assert!(archive_outage(&signed_out).ends_with("no token"));
        assert_eq!(records[2], serde_json::json!({"kind":"outbox-context-dropped","kinds":{"shop":3}}));
        assert_eq!(records[3], serde_json::json!({"kind":"archive-unreachable","seconds":600,"collecting":true}));
        assert_eq!(records[4], serde_json::json!({"kind":"archive-reachable"}));
        assert_eq!(records[0]["kind"], "outbox-full");
        assert_eq!((&records[0]["unconfirmed"], &records[0]["quarantined"]), (&2.into(), &3.into()));
        assert_eq!(records[0]["detail"], serde_json::json!(full.detail));
        assert_eq!(records[1], serde_json::json!({"kind":"outbox-unconfirmed","captures":2}));
        let text = dropped_context_text("shop", 3);
        assert!(text.contains("`shop`") && text.contains(": 3.") && text.contains("raise the `limits`"), "{text}");
        let text = unconfirmed_text(2);
        assert!(text.contains(": 2.") && text.contains("`culprit collect admission acknowledge OBSERVATION"), "{text}");
    }

    #[test]
    fn what_earlier_runs_left_names_the_database_both_counts_and_the_command() {
        use super::*;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let held = HeldCaptures { unconfirmed: 2, quarantined: 3 };
        Reporter::new(&out).captures_held("orders", held).unwrap();
        let event = serde_json::json!({"kind":"captures-held","connection":"orders","quarantined":3,"unconfirmed":2});
        assert_eq!(read_events(output), [event]);
        let text = held_text("orders", held);
        assert!(text.contains(" of orders ") && text.contains(": 3.") && text.contains(": 2."), "{text}");
        assert!(text.contains("`culprit collect outbox status`"), "{text}");
    }

    #[test]
    fn a_connection_that_leads_to_another_database_is_named_with_both_and_with_the_command() {
        use super::*;
        let database = |incarnation: &str| culprit_model::DatabaseIdentity {
            incarnation: Some(incarnation.into()),
            ..culprit_model::DatabaseIdentity::server(
                culprit_model::EngineId::from_static("mssql"),
                "shop",
                "db.invalid",
                1433,
                None,
            )
        };
        let change = DatabaseChange {
            database: culprit_protocol::ChangedDatabase {
                target: "one".into(),
                connection: "saved".into(),
                expected: database("old"),
                found: database("new"),
            },
            state: "/var/lib/collector state/fleet".into(),
        };
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        print_notice(&SourceNotice::Changed(change.clone()), &out).unwrap();
        print_notice(&SourceNotice::Accepted(change.clone()), &out).unwrap();
        let records = read_events(output);
        assert_eq!(records.len(), 2);
        for (record, kind) in records.iter().zip(["database-changed", "database-accepted"]) {
            assert_eq!((&record["kind"], &record["connection"]), (&kind.into(), &"saved".into()));
            assert_eq!(record["expected"]["incarnation"], "old");
            assert_eq!(record["found"]["incarnation"], "new");
            assert_eq!(record["state"], "/var/lib/collector state/fleet");
        }
        let text = change.text();
        for part in [
            "shop (db.invalid:1433, old)",
            "shop (db.invalid:1433, new)",
            "culprit collect admission accept-database saved --state \"/var/lib/collector state/fleet\"",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }

    /// A line break, an escape sequence and a mark that turns the direction of the text.
    const HOSTILE: &str = "shop\nready\u{1b}[31m\u{202e}";

    #[test]
    fn a_name_from_a_server_stays_inside_its_line_and_exact_in_json() {
        use super::*;
        let database = culprit_model::DatabaseIdentity {
            incarnation: Some(HOSTILE.into()),
            ..culprit_model::DatabaseIdentity::server(
                culprit_model::EngineId::from_static("mssql"),
                HOSTILE,
                HOSTILE,
                1433,
                Some(HOSTILE.into()),
            )
        };
        let change = DatabaseChange {
            database: culprit_protocol::ChangedDatabase {
                target: "one".into(),
                connection: "saved".into(),
                expected: database.clone(),
                found: database.clone(),
            },
            state: "/state".into(),
        };
        let shown = "shop\\nready\\u{1b}[31m\\u{202e}";
        let text = change.text();
        assert_eq!(text.matches(shown).count(), 8, "{text}");
        assert!(!text.contains(|ch: char| ch.is_control() || ch == '\u{202e}'), "{text}");
        assert_eq!(name_text("orders – année 2026"), "orders – année 2026");
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        print_notice(&SourceNotice::Changed(change), &out).unwrap();
        Reporter::new(&out).diagnosis_refused(HOSTILE, &DiagnosisRefusal::ClockWentBack, 1).unwrap();
        let records = read_events(output);
        assert_eq!(records.len(), 2, "each event is one line");
        assert_eq!(records[0]["found"]["database"], HOSTILE);
        assert_eq!(records[1]["connection"], HOSTILE);
    }

    #[test]
    fn a_sample_that_is_too_large_is_named_with_its_size_and_the_limit() {
        use super::*;
        use culprit_native_collector::collector::delivery::recovery::{EvidenceProblem, too_large};
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let revision = culprit_model::CaptureRevision {
            outbox_id: "queue".into(),
            owner_epoch: "7".into(),
            sequence: "42".into(),
        };
        let evidence = UnusableEvidence {
            connection: "orders".into(),
            operation: "read-evidence",
            capture: culprit_model::CaptureIdentity { observation_id: "sample".into(), revision: Some(revision) },
            stream: Some(culprit_protocol::TelemetryStream::QueryRuntime),
            problem: EvidenceProblem::OversizedItem,
            error: too_large(10_200_000, 4_194_304),
        };
        Reporter::new(&out).evidence_unusable(&evidence).unwrap();
        let expected = serde_json::json!({
            "kind":"evidence-unusable","connection":"orders","operation":"read-evidence","stream":"query-runtime",
            "capture":{"observation_id":"sample","revision":{"outbox_id":"queue","owner_epoch":"7","sequence":"42"}},
            "reason":"oversized-item","rule":null,
            "message":"This sample takes 10200000 bytes. At most 4194304 bytes are read back from the archive at once."
        });
        assert_eq!(read_events(output), [expected]);
    }

    #[test]
    fn a_capture_that_only_the_queue_has_is_named_with_what_to_do() {
        use super::*;
        let rule = culprit_model::locate_error!(DeliveryProblem::Integrity.error(), "delivery.archive.only_copy");
        let rule = rule.diagnostic().and_then(culprit_model::error::ErrorDiagnostic::code_rule);
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let of = |rule: &Option<culprit_model::error::NamedRule>| QuarantinedCapture {
            observation_id: "sample".into(),
            connection: "orders".into(),
            rule: rule.clone(),
        };
        Reporter::new(&out).capture_quarantined(&of(&rule)).unwrap();
        let expected = serde_json::json!({
            "kind":"capture-quarantined","connection":"orders","observation_id":"sample","rule":"delivery.archive.only_copy"
        });
        assert_eq!(read_events(output), [expected]);
        assert!(quarantined_text(&of(&rule)).contains("no usable copy of capture sample of orders"));
        let damaged = culprit_model::locate_error!(DeliveryProblem::Integrity.error(), "outbox.fixture.file_matches");
        let damaged = damaged.diagnostic().and_then(culprit_model::error::ErrorDiagnostic::code_rule);
        let text = quarantined_text(&of(&damaged));
        assert_eq!(text, "Capture sample of orders is quarantined. Rule: outbox.fixture.file_matches.");

        let mut discarded = DiscardedQuarantine {
            observation_id: "sample".into(),
            quarantine_rule: rule,
            quarantined_at: Some("2026-01-01T00:00:00Z".into()),
        };
        let refused = crate::outbox_cmd::discard_refusal(&discarded);
        assert!(refused.contains("--quarantined") && refused.contains("copy `captures/sample`"), "{refused}");
        discarded.quarantine_rule = None;
        assert!(!crate::outbox_cmd::discard_refusal(&discarded).contains("captures/sample"));
    }

    #[test]
    fn work_that_failed_is_one_event_with_its_piece_and_its_rule() {
        use super::*;
        use culprit_native_collector::collector::service::Stage;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let work = |given_up| FailedWork {
            stage: Stage::AskedQuestions,
            piece: "question".into(),
            connection: Some("orders".into()),
            read_at: Some("2026-01-01T00:00:00Z".into()),
            rule: "fixture.rule".into(),
            out_of_time: given_up,
            given_up,
        };
        for given_up in [false, true] {
            Reporter::new(&out).work_failed(&work(given_up)).unwrap();
        }
        let expected = [false, true].map(|given_up| {
            serde_json::json!({
                "kind":"work-failed","stage":"asked-questions","piece":"question","connection":"orders",
                "read_at":"2026-01-01T00:00:00Z","rule":"fixture.rule","out_of_time":given_up,"given_up":given_up
            })
        });
        assert_eq!(read_events(output), expected);
    }

    #[test]
    fn a_refused_diagnosis_names_its_database_and_the_reason() {
        use super::*;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let reasons = [
            (DiagnosisRefusal::ClockWentBack, "clock-went-back"),
            (DiagnosisRefusal::HistoryMissing, "history-missing"),
        ];
        for (refusal, _) in &reasons {
            Reporter::new(&out).diagnosis_refused("orders", refusal, 1).unwrap();
        }
        let expected = reasons.map(|(_, reason)| {
            serde_json::json!({"kind":"diagnosis-refused","connection":"orders","reason":reason,"samples":1})
        });
        assert_eq!(read_events(output), expected);
    }

    #[test]
    fn a_question_that_failed_is_named_with_the_rule_that_it_broke() {
        use super::*;
        let refusal = |rule: Option<&str>| DiagnosisRefusal::Question {
            question: "mssql.relational-input-context".into(),
            rule: rule.map(str::to_owned),
        };
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        Reporter::new(&out).diagnosis_refused("orders", &refusal(Some("source.rs:7")), 2).unwrap();
        Reporter::new(&out).diagnosis_refused("orders", &refusal(None), 1).unwrap();
        let mut expected = [2, 1].map(|samples| {
            let reason = "mssql.relational-input-context";
            serde_json::json!({"kind":"diagnosis-refused","connection":"orders","reason":reason,"samples":samples})
        });
        expected[0]["rule"] = "source.rs:7".into();
        assert_eq!(read_events(output), expected);
    }

    #[test]
    fn a_lost_answer_or_capture_is_named_with_the_rule_and_broken_content_names_it_once() {
        use super::*;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let rule = || Some("source.rs:7".to_owned());
        for refusal in [
            DiagnosisRefusal::Answer { rule: rule() },
            DiagnosisRefusal::Quarantined { rule: rule() },
            DiagnosisRefusal::Content { rule: rule() },
        ] {
            Reporter::new(&out).diagnosis_refused("orders", &refusal, 1).unwrap();
        }
        let expected = [
            serde_json::json!({
                "kind":"diagnosis-refused","connection":"orders","reason":"answer-does-not-fit","samples":1,
                "rule":"source.rs:7"
            }),
            serde_json::json!({
                "kind":"diagnosis-refused","connection":"orders","reason":"capture-quarantined","samples":1,
                "rule":"source.rs:7"
            }),
            serde_json::json!({
                "kind":"diagnosis-refused","connection":"orders","reason":"source.rs:7","samples":1
            }),
        ];
        assert_eq!(read_events(output), expected);
    }

    #[test]
    fn an_incident_that_was_not_followed_or_lost_its_next_step_is_named_with_the_rule() {
        use super::*;
        let (incident, rule) = (String::from("blocking-1"), Some(String::from("source.rs:7")));
        let opened_by = String::from("LockWait");
        for (refusal, reason, kind) in [
            (
                DiagnosisRefusal::Incident { incident: incident.clone(), rule: rule.clone() },
                "incident-not-planned",
                None,
            ),
            (DiagnosisRefusal::Unfollowed { incident, opened_by, rule }, "incident-not-followed", Some("LockWait")),
        ] {
            let output = tempfile::tempfile().unwrap();
            let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
            Reporter::new(&out).diagnosis_refused("orders", &refusal, 2).unwrap();
            let mut expected = serde_json::json!({
                "kind":"diagnosis-refused","connection":"orders","reason":reason,"samples":2,
                "rule":"source.rs:7","incident":"blocking-1"
            });
            if let Some(kind) = kind {
                expected["opened_by"] = kind.into();
            }
            assert_eq!(read_events(output), [expected]);
        }
    }

    #[test]
    fn an_incident_without_room_and_one_that_had_to_go_while_the_server_was_asked_are_named() {
        use super::*;
        let (incident, opened_by) = (String::from("page-wait-1"), String::from("PageWait"));
        let no_room = DiagnosisRefusal::NoRoom { incident: incident.clone(), opened_by: opened_by.clone() };
        let forgotten = DiagnosisRefusal::Forgotten { incident, opened_by };
        for (refusal, reason) in [(no_room, "incident-without-room"), (forgotten, "incident-forgotten")] {
            let output = tempfile::tempfile().unwrap();
            let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
            Reporter::new(&out).diagnosis_refused("orders", &refusal, 3).unwrap();
            let expected = serde_json::json!({
                "kind":"diagnosis-refused","connection":"orders","reason":reason,"samples":3,
                "incident":"page-wait-1","opened_by":"PageWait"
            });
            assert_eq!(read_events(output), [expected]);
        }
    }

    #[test]
    fn a_server_whose_last_polls_are_forgotten_is_reported_without_an_incident_or_a_rule() {
        use super::*;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        Reporter::new(&out).diagnosis_refused("orders", &DiagnosisRefusal::ServerForgotten, 3).unwrap();
        let expected = serde_json::json!({
            "kind":"diagnosis-refused","connection":"orders","reason":"server-forgotten","samples":3
        });
        assert_eq!(read_events(output), [expected]);
    }

    #[test]
    fn startup_reports_omitted_details_and_inclusive_rule_totals() {
        use super::*;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let reporter = Reporter::new(&out);
        let counts = QuarantineCounts { unknown: 130, ..Default::default() };
        let captures = (0..128)
            .map(|index| QuarantinedCapture {
                observation_id: format!("{index:032x}"),
                connection: "orders".into(),
                rule: None,
            })
            .collect::<Vec<_>>();
        let range = DeliveryEntry {
            range_id: "range".into(),
            phase: DeliveryPhase::Quarantined,
            attempt: 1,
            retry_at_ms: "0".into(),
            problem: Some(DeliveryProblem::Integrity),
            quarantine_rule: None,
            times: Default::default(),
        };
        reporter.saved_outbox_quarantines(&captures, &counts, 2).unwrap();
        reporter
            .saved_quarantines(
                DeliveryJournalRole::Delivery,
                &vec![range; 128],
                &DeliveryBacklog { quarantined: 130, quarantine_rules: counts, ..Default::default() },
            )
            .unwrap();
        let records = read_events(output);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["kind"], "outbox-quarantine-status");
        assert_eq!(records[1]["kind"], "delivery-quarantine-status");
        for record in records {
            assert_eq!(record["omitted"], 2);
            assert_eq!(record["totals_include_omitted"], true);
            assert_eq!(record["quarantine_rules"]["unknown"], 130);
            assert_eq!(record["entries"].as_array().unwrap().len(), 128);
        }
        assert_eq!(omitted_quarantine_line(2).unwrap(), "Quarantine details omitted: 2. Totals by rule include them.");
    }

    #[tokio::test]
    async fn incomplete_artifacts_keep_their_originating_rules_in_cli_events() {
        use super::*;
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        let reporter = Reporter::new(&out);
        let events = culprit_native_collector::collector::fleet::test_support::incomplete_capture_events().await;
        for (event, _) in &events {
            reporter.collection(event).unwrap();
        }
        let records = read_events(output);
        assert_eq!(records.len(), 3);
        for (record, (_, rule)) in records.iter().zip(events) {
            assert_eq!(record["kind"], "collection");
            assert_eq!(record["event"]["diagnostic"]["locator"], rule);
        }
    }

    #[test]
    fn monitoring_gaps_render_the_exact_logical_route_and_typed_reason_without_native_proof_fields() {
        use super::*;
        let gap = MonitoringGap {
            target: "configured-target".into(),
            recipe_id: Some("native.baseline".into()),
            reason: MonitoringGapReason::Unqualified,
            cause: None,
        };
        assert_eq!(
            enrollment_gap(&gap),
            culprit_model::message!(
                "service.monitoring.unqualified",
                target = "configured-target",
                recipe = "native.baseline"
            )
        );
        assert_eq!(
            serde_json::to_value(&gap).unwrap(),
            serde_json::json!({"target":"configured-target",
            "recipe_id":"native.baseline","reason":"unqualified"})
        );
        let no_catalog = MonitoringGap { recipe_id: None, reason: MonitoringGapReason::Undeclared, ..gap };
        assert_eq!(
            enrollment_gap(&no_catalog),
            culprit_model::message!("service.monitoring.undeclared", target = "configured-target")
        );
        let unusable = MonitoringGap {
            reason: MonitoringGapReason::ConnectionUnusable,
            cause: Some("No connection named 'orders'".into()),
            ..no_catalog
        };
        assert_eq!(
            enrollment_gap(&unusable).render(),
            "configured-target: nothing is read, because its saved connection can't be used. Correct it and restart the \
             collector. All other targets go on. Reason: No connection named 'orders'"
        );
        let unread = MonitoringGap {
            reason: MonitoringGapReason::LogNotRead,
            cause: Some("Only the log shows who failed.".into()),
            ..unusable.clone()
        };
        assert_eq!(
            enrollment_gap(&unread).render(),
            "configured-target: the log of this server isn't read. Only the log shows who failed."
        );
        let refused = MonitoringGap {
            recipe_id: Some("native.baseline".into()),
            reason: MonitoringGapReason::Refused,
            cause: Some("It isn't approved.".into()),
            ..unusable
        };
        assert_eq!(
            enrollment_gap(&refused).render(),
            "configured-target / native.baseline: It isn't approved. All other reads go on."
        );
    }

    #[test]
    fn a_connection_that_cannot_be_used_is_named_with_its_cause() {
        use super::*;
        let notice = SourceNotice::Unusable { connection: "orders".into(), cause: "Its password is missing.".into() };
        let output = tempfile::tempfile().unwrap();
        let out = Out::plain(Format::Json, Some(output.try_clone().unwrap()));
        print_notice(&notice, &out).unwrap();
        print_notice(&SourceNotice::Usable { connection: "orders".into() }, &out).unwrap();
        let expected = [
            serde_json::json!({
                "kind": "connection-unusable", "connection": "orders", "cause": "Its password is missing.",
            }),
            serde_json::json!({"kind": "connection-usable", "connection": "orders"}),
        ];
        assert_eq!(read_events(output), expected);
    }
    #[test]
    fn standard_monitoring_count_messages_cover_zero_one_and_many_through_the_actual_catalog() {
        let singular = culprit_model::t!("service.monitoring.summary", automatic = "1", explicit = "1", gaps = "1");
        assert_eq!(singular, "Standard monitoring: 1 enrolled source, 1 explicit schedule, 1 coverage gap.");
        let plural = culprit_model::t!("service.monitoring.summary", automatic = "0", explicit = "2", gaps = "3");
        assert_eq!(plural, "Standard monitoring: 0 enrolled sources, 2 explicit schedules, 3 coverage gaps.");
    }
}
