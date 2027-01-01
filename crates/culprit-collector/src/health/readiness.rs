//! Why the collector isn't ready, and what waits although it is. Nothing else decides about readiness.
use super::*;
use crate::{runs::EndReason, synthesis_health::SynthesisDeferral};
use culprit_model::{format, t};
use std::collections::BTreeSet;

/// A failed archive step is tried again after at most five minutes. So by then it failed more than once, or the
/// archive is slower than the reads.
const ARCHIVE_BEHIND: Duration = Duration::from_secs(10 * 60);

/// So many lists are named one by one.
const MAX_LISTS: usize = 20;

/// The longest rest after a failure. By then every database was tried again.
pub(super) const NOTHING_READ: Duration = Duration::from_secs(15 * 60);

/// Each reason once, with the word that `/ready`, `/metrics` and the docs use for it. The ones that answer 503 come
/// first.
macro_rules! reason_codes {
    ($($code:ident, $word:literal, $blocks:literal;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub(super) enum ReasonCode {
            $($code,)*
        }
        impl ReasonCode {
            #[cfg(test)]
            const ALL: &'static [Self] = &[$(Self::$code,)*];
            pub fn word(self) -> &'static str {
                match self {
                    $(Self::$code => $word,)*
                }
            }
            /// Whether the collector isn't ready because of it.
            pub fn blocks(self) -> bool {
                match self {
                    $(Self::$code => $blocks,)*
                }
            }
        }
    };
}
reason_codes! {
    Starting, "starting", true;
    ArchiveAwaited, "archive-awaited", true;
    OutboxUnread, "outbox-unread", true;
    ReadUnconfirmed, "read-unconfirmed", true;
    GroupNeedsOperator, "group-needs-operator", true;
    DatabaseChanged, "database-changed", true;
    EveryGroupHeld, "every-group-held", true;
    ReadsStopped, "reads-stopped", true;
    EveryReadFailing, "every-read-failing", true;
    AnalysisSilent, "analysis-silent", true;
    AnalysisSettings, "analysis-settings", true;
    WorkBroken, "work-broken", true;
    GroupHeld, "group-held", false;
    ReadsFailing, "reads-failing", false;
    ReadsLate, "reads-late", false;
    DatabaseUnread, "database-unread", false;
    ListTooLong, "list-too-long", false;
    OutboxFull, "outbox-full", false;
    ArchiveSilent, "archive-silent", false;
    WarehouseSignIn, "warehouse-sign-in", false;
    ColumnsMissing, "columns-missing", false;
    ColumnsUnverified, "columns-unverified", false;
    DeliveryBehind, "delivery-behind", false;
    DeliverySetAside, "delivery-set-aside", false;
    ArchiveBehind, "archive-behind", false;
    DiagnosisReturning, "diagnosis-returning", false;
    DiagnosisStale, "diagnosis-stale", false;
    IncidentNotFollowed, "incident-not-followed", false;
    IncidentWithoutRoom, "incident-without-room", false;
    IncidentForgotten, "incident-forgotten", false;
    ServerForgotten, "server-forgotten", false;
    AnalysisFailed, "analysis-failed", false;
    AnalysisWaits, "analysis-waits", false;
    WorkFailing, "work-failing", false;
    RestartsOften, "restarts-often", false;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Reason {
    pub code: ReasonCode,
    text: String,
}
impl Reason {
    pub fn new(code: ReasonCode, text: String) -> Self {
        Self { code, text }
    }
}

impl CollectorHealth {
    /// Whether the collector is ready, and one line for each reason. The ones that make it not ready come first.
    pub fn readiness(&self) -> Result<(bool, Vec<String>)> {
        let state = self.state.lock().map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?;
        let reasons = state.reasons(Instant::now());
        let lines = reasons.iter().map(|reason| format!("{}: {}\n", reason.code.word(), reason.text)).collect();
        Ok((is_ready(&reasons), lines))
    }
    pub fn ready(&self) -> Result<bool> {
        Ok(self.readiness()?.0)
    }
}
pub(super) fn is_ready(reasons: &[Reason]) -> bool {
    !reasons.iter().any(|reason| reason.code.blocks())
}

pub(super) fn write_metrics(body: &mut impl std::io::Write, reasons: &[Reason]) -> Result<()> {
    for code in reasons.iter().map(|reason| reason.code).collect::<BTreeSet<_>>() {
        let (word, blocks) = (code.word(), u8::from(code.blocks()));
        writeln!(body, "culprit_collector_readiness_reason{{reason=\"{word}\",blocking=\"{blocks}\"}} 1")
            .map_err(|_| locate_error!(metric_error()))?;
    }
    writeln!(body, "culprit_collector_ready {}", u8::from(is_ready(reasons))).map_err(|_| locate_error!(metric_error()))
}

impl State {
    pub(super) fn reasons(&self, now: Instant) -> Vec<Reason> {
        let mut reasons = Vec::new();
        match &self.archive_outage {
            Some((since, outage)) => {
                let outage = ArchiveOutage { lasted: now.saturating_duration_since(*since), ..outage.clone() };
                // Without the archive's lease another collector could be reading the same databases.
                let awaited = outage.awaited.is_some();
                let code = if awaited { ReasonCode::ArchiveAwaited } else { ReasonCode::ArchiveSilent };
                reasons.push(Reason::new(code, outage.sentence()));
            }
            None if self.initialized.is_some() => {}
            None => reasons.push(Reason::new(ReasonCode::Starting, t!("collector.ready.starting"))),
        }
        if self.returning > 0 {
            let text = t!("collector.ready.returning", count = format::count(self.returning as f64));
            reasons.push(Reason::new(ReasonCode::DiagnosisReturning, text));
        }
        reasons.extend(self.outbox_reasons(now));
        reasons.extend(self.warehouse_sign_in.clone().map(|text| Reason::new(ReasonCode::WarehouseSignIn, text)));
        reasons.extend(self.missing_columns.clone().map(|text| Reason::new(ReasonCode::ColumnsMissing, text)));
        reasons.extend(self.unverified_columns.clone().map(|text| Reason::new(ReasonCode::ColumnsUnverified, text)));
        reasons.extend(self.undelivered.as_ref().and_then(Undelivered::reason));
        reasons.extend(self.undelivered.as_ref().and_then(Undelivered::set_aside));
        reasons.extend(self.held_groups(now));
        reasons.extend(self.changed.values().map(|change| Reason::new(ReasonCode::DatabaseChanged, change.text())));
        reasons.extend(self.failing_reads(now));
        reasons.extend(self.late_reads(now));
        let unread = super::unread::sentences(&self.unread(now), crate::clock::now().timestamp_millis());
        reasons.extend(unread.into_iter().map(|text| Reason::new(ReasonCode::DatabaseUnread, text)));
        reasons.extend(self.lists_too_long());
        if self.stale_input.is_some() {
            reasons.push(Reason::new(ReasonCode::DiagnosisStale, t!("collector.ready.diagnosis_stale")));
        }
        reasons.extend(self.refused_steps.reasons(now));
        reasons.extend(self.failed_work.reasons());
        reasons.extend(self.restarts());
        reasons.extend(self.synthesis.iter().flat_map(|synthesis| synthesis.reasons(now)));
        reasons.sort_by_key(|reason| reason.code);
        reasons
    }

    /// Each list has a line of its own. A metric has the state of all of them.
    fn lists_too_long(&self) -> Vec<Reason> {
        let cut = self.schedules.values().flat_map(|schedule| {
            schedule.cut_lists.iter().map(|reason| {
                t!("collector.ready.list_too_long", connection = &schedule.connection, reason = reason.render())
            })
        });
        cut.take(MAX_LISTS).map(|text| Reason::new(ReasonCode::ListTooLong, text)).collect()
    }

    /// Each start alone looks healthy, so only their number says that something ends the collector again and again.
    fn restarts(&self) -> Option<Reason> {
        let starts = self.runs.starts_too_often(crate::clock::now().timestamp_millis())?;
        let end = self.runs.last_end()?;
        let rule = end.rule.as_deref().unwrap_or("unknown");
        let end = match end.reason {
            EndReason::Stopped => t!("collector.end.stopped"),
            EndReason::OwnerLost => t!("collector.end.owner_lost", rule = rule),
            EndReason::JournalBroken => t!("collector.end.journal_broken", rule = rule),
            EndReason::WorkUnconfirmed => t!("collector.end.work_unconfirmed", rule = rule),
            EndReason::StartUnfinished if end.rule.is_some() => t!("collector.end.start_failed", rule = rule),
            EndReason::StartUnfinished => t!("collector.end.start_unfinished"),
            EndReason::Unknown => t!("collector.end.unknown"),
        };
        let text = t!("collector.ready.restarts_often", count = format::count(starts as f64), end = end);
        Some(Reason::new(ReasonCode::RestartsOften, text))
    }

    fn outbox_reasons(&self, now: Instant) -> Vec<Reason> {
        let recent = |outbox: &&OutboxHealth| now.duration_since(outbox.updated_at) <= MAX_STATUS_AGE;
        let Some(OutboxHealth { sample, .. }) = self.outbox.as_ref().filter(recent) else {
            // Nobody reads it while the collector is starting.
            let unread = self.initialized.is_some() || self.outbox.is_some();
            return Vec::from_iter(
                unread.then(|| Reason::new(ReasonCode::OutboxUnread, t!("collector.ready.outbox_unread"))),
            );
        };
        let mut reasons = Vec::new();
        // Without source work nobody asks the server, so a capture that may still run waits for an operator.
        if !self.source_enabled && sample.unconfirmed_sources > 0 {
            let count = format::count(f64::from(sample.unconfirmed_sources));
            reasons.push(Reason::new(ReasonCode::ReadUnconfirmed, t!("outbox.unconfirmed", count = count)));
        }
        if let Some(limit) = &self.outbox_limit {
            let mut text = t!("collector.ready.outbox_full", limit = limit.clone());
            // These leave only when an operator lets them go, and a small queue can be full with a few of them.
            let quarantined = sample.quarantine_rules.total();
            if quarantined > 0 {
                text = format!("{text} {}", t!("outbox.quarantined", count = format::count(f64::from(quarantined))));
            }
            reasons.push(Reason::new(ReasonCode::OutboxFull, text));
        }
        let waited = sample.oldest_unarchived_ms.map(|ended| crate::clock::now().timestamp_millis() - ended);
        if let Some(waited) = waited.filter(|waited| *waited >= ARCHIVE_BEHIND.as_millis() as i64) {
            let text = t!("collector.ready.archive_behind", waited = format::duration(waited as f64));
            reasons.push(Reason::new(ReasonCode::ArchiveBehind, text));
        }
        reasons
    }

    /// Why a schedule has to wait although it may be due.
    pub(super) fn held_back(&self, target: &str, schedule: &Schedule) -> Option<CollectionStop> {
        if self.waits.values().any(|reported| reported.wait.group == schedule.group) {
            return Some(CollectionStop::CancellationUnconfirmed);
        }
        if self.changed.contains_key(target) {
            return Some(CollectionStop::SourceChanged);
        }
        let busy = self.busy_databases.get(target).or_else(|| self.busy.get(&schedule.group))?;
        // What found room since then doesn't have to wait.
        let found_room = !schedule.past_load && schedule.last_complete.is_some_and(|complete| complete >= busy.since);
        (!found_room).then_some(busy.stopped)
    }

    /// The schedules that nothing holds and that their server offers, each with its target.
    pub(super) fn readable(&self) -> impl Iterator<Item = (&str, &Schedule)> {
        let held = self.waits.values().map(|reported| reported.wait.group.as_str()).collect::<BTreeSet<_>>();
        self.offered().filter(move |(target, schedule)| {
            !held.contains(schedule.group.as_str()) && !self.changed.contains_key(*target)
        })
    }

    /// What a server doesn't have, or what nobody has set up there, isn't missing. Each schedule has its target.
    pub(super) fn offered(&self) -> impl Iterator<Item = (&str, &Schedule)> {
        let schedules = self.schedules.iter().map(|((target, _), schedule)| (target.as_str(), schedule));
        schedules.filter(|(_, schedule)| !schedule.nothing_missing)
    }

    fn held_groups(&self, now: Instant) -> Vec<Reason> {
        let waits = self.waits(now);
        let is_held = |schedule: &Schedule| waits.iter().any(|wait| wait.group == schedule.group);
        let nothing_left = self.schedules.values().all(is_held);
        let reason = |wait: &GroupWait| {
            let code = match nothing_left {
                _ if wait.needs_operator() => ReasonCode::GroupNeedsOperator,
                true => ReasonCode::EveryGroupHeld,
                false => ReasonCode::GroupHeld,
            };
            let (waited, next) = (wait.waited.as_secs(), wait.next.unwrap_or_default().as_secs());
            let group = crate::service::name_text(&wait.group);
            let text = format!("group {group}: held {waited}s, next check in {next}s. {}", wait.reason());
            let end = wait.resumption().or_else(|| wait.operator_step());
            Reason::new(code, end.map_or_else(|| text.clone(), |end| format!("{text} {end}")))
        };
        waits.iter().map(reason).collect()
    }

    /// The databases whose reads have only failed for longer than the most frequent schedule of each allows. As long as
    /// one of its reads is complete, a database can be read, and another one may be refused or idle.
    fn failing_reads(&self, now: Instant) -> Option<Reason> {
        if !self.source_enabled {
            return None;
        }
        let mut databases = BTreeMap::<&str, (Option<Instant>, Option<Instant>, Duration)>::new();
        for (target, schedule) in self.readable() {
            let (complete, failed, silence) = databases.entry(target).or_insert((None, None, Duration::MAX));
            *complete = schedule.last_complete.max(*complete);
            *failed = schedule.failed_at.max(*failed);
            *silence = schedule.maximum_silence.min(*silence);
        }
        let waited = databases.values().filter(|(complete, failed, _)| failed > complete).filter_map(
            |(complete, _, silence)| {
                // Reads that wait for room in the outbox don't fail.
                let since = (*complete).max(self.room_refused).unwrap_or(self.started);
                Some(now.saturating_duration_since(since)).filter(|waited| waited > silence)
            },
        );
        let waited = waited.collect::<Vec<_>>();
        let (shortest, longest) = (*waited.iter().min()?, *waited.iter().max()?);
        let text = |waited: Duration| format::duration(waited.as_millis() as f64);
        Some(if waited.len() == databases.len() && shortest >= NOTHING_READ {
            let text = t!("collector.ready.every_read_failing", waited = text(shortest));
            Reason::new(ReasonCode::EveryReadFailing, text)
        } else {
            let (count, total) = (format::count(waited.len() as f64), format::count(databases.len() as f64));
            let text = t!("collector.ready.reads_failing", count = count, total = total, waited = text(longest));
            Reason::new(ReasonCode::ReadsFailing, text)
        })
    }

    /// The fleet reads one database after the other, so any attempt shows that it goes on. So does its decision to
    /// wait, whatever the reason: the only pool can be at its limit for a quarter of an hour. Without either, the late
    /// schedule with the shortest interval is the first to tell that it has stopped.
    fn late_reads(&self, now: Instant) -> Option<Reason> {
        if !self.source_enabled {
            return None;
        }
        let is_late = |schedule: &&Schedule| schedule.late(now, self.started, self.room_refused);
        let late = self.readable().map(|(_, schedule)| schedule).filter(is_late).collect::<Vec<_>>();
        let shortest = late.iter().map(|schedule| schedule.maximum_silence).min()?;
        let last = self.last_attempt.max(self.room_refused).max(self.rests_until).unwrap_or(self.started);
        let count = format::count(late.len() as f64);
        Some(if now.saturating_duration_since(last) > shortest {
            Reason::new(ReasonCode::ReadsStopped, t!("collector.ready.reads_stopped", count = count))
        } else {
            Reason::new(ReasonCode::ReadsLate, t!("collector.ready.reads_late", count = count))
        })
    }
}

impl synthesis::SynthesisHealth {
    fn reasons(&self, now: Instant) -> Vec<Reason> {
        let mut reasons = Vec::new();
        if self.updated_at.is_none_or(|at| now.duration_since(at) > MAX_STATUS_AGE) {
            reasons.push(Reason::new(ReasonCode::AnalysisSilent, t!("collector.ready.analysis_silent")));
        }
        match self.deferred {
            Some(SynthesisDeferral::PolicyMismatch) => {
                reasons.push(Reason::new(ReasonCode::AnalysisSettings, t!("collector.ready.analysis_settings")));
            }
            Some(SynthesisDeferral::QueueBackpressure | SynthesisDeferral::LocalBudget) => {
                reasons.push(Reason::new(ReasonCode::AnalysisWaits, t!("collector.ready.analysis_waits")));
            }
            Some(SynthesisDeferral::NativeCaptureOwned) | None => {}
        }
        // The queue forgets a failure when its capture leaves, and its total also counts the ones before a restart.
        let failed = self.failure_watermark.total.max(self.failures).max(u64::from(self.failed));
        if failed > 0 {
            let text = t!("collector.ready.analysis_failed", count = format::count(failed as f64));
            reasons.push(Reason::new(ReasonCode::AnalysisFailed, text));
        }
        reasons
    }
}

#[cfg(test)]
pub(super) mod tests;
