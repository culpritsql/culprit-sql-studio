//! Analysis health stays distinct from source, archive and analytical transport health.
use super::*;
use crate::synthesis_health::{
    LostMemory, SynthesisBacklog, SynthesisDeferral, SynthesisFailureWatermark, SynthesisTurn,
};
use culprit_model::locate_error;
use std::io::Write;

#[derive(Clone, Default)]
pub(super) struct SynthesisHealth {
    pending: u32,
    pub(super) failed: u32,
    pub(super) failure_watermark: SynthesisFailureWatermark,
    oldest_queued_at: Option<chrono::DateTime<chrono::Utc>>,
    pub(super) updated_at: Option<Instant>,
    completed: u64,
    without_news: u64,
    pub(super) failures: u64,
    retirement_pending: u64,
    lost_hours: u64,
    lost_answers: u64,
    /// Incidents, not parts.
    without_a_part: u64,
    refused_captures: u64,
    pub(super) deferred: Option<SynthesisDeferral>,
}
impl CollectorHealth {
    pub fn synthesis_registered(&self) -> Result<()> {
        self.with(|state| state.synthesis = Some(SynthesisHealth::default()))
    }
    pub fn synthesis(&self, turn: &SynthesisTurn) -> Result<()> {
        self.with(|state| {
            let synthesis = state.synthesis.get_or_insert_default();
            synthesis.deferred = None;
            match turn {
                SynthesisTurn::Committed { queue_retired, lost, refused, refused_captures, .. } => {
                    synthesis.completed = synthesis.completed.saturating_add(1);
                    let incidents: BTreeSet<_> = refused.iter().map(|refused| &refused.incident).collect();
                    synthesis.without_a_part = synthesis.without_a_part.saturating_add(incidents.len() as u64);
                    let captures = refused_captures.len() as u64;
                    synthesis.refused_captures = synthesis.refused_captures.saturating_add(captures);
                    match lost {
                        Some(LostMemory::Hours) => synthesis.lost_hours = synthesis.lost_hours.saturating_add(1),
                        Some(LostMemory::IncidentAnswers) => {
                            synthesis.lost_answers = synthesis.lost_answers.saturating_add(1);
                        }
                        None => {}
                    }
                    if !queue_retired {
                        synthesis.retirement_pending = synthesis.retirement_pending.saturating_add(1);
                    }
                }
                SynthesisTurn::Failed { .. } => synthesis.failures = synthesis.failures.saturating_add(1),
                SynthesisTurn::NothingNew { .. } => synthesis.without_news = synthesis.without_news.saturating_add(1),
                SynthesisTurn::Deferred { reason } => synthesis.deferred = Some(*reason),
                SynthesisTurn::Idle => {}
            }
        })
    }
    pub fn synthesis_backlog(&self, backlog: &SynthesisBacklog) -> Result<()> {
        let oldest_queued_at = backlog
            .oldest_pending
            .as_ref()
            .map(|oldest| {
                culprit_model::parse_utc_instant(&oldest.queued_at)
                    .map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))
            })
            .transpose()?;
        if (backlog.pending > 0) != oldest_queued_at.is_some() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        if !backlog.failure_watermark.is_valid() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let mut state = self.state.lock().map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?;
        let synthesis = state.synthesis.get_or_insert_default();
        let previous = &synthesis.failure_watermark;
        if backlog.failure_watermark.total < previous.total
            || backlog.failure_watermark.total == previous.total && backlog.failure_watermark != *previous
        {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        synthesis.pending = backlog.pending;
        synthesis.failed = backlog.failed;
        synthesis.failure_watermark = backlog.failure_watermark.clone();
        synthesis.oldest_queued_at = oldest_queued_at;
        synthesis.updated_at = Some(Instant::now());
        Ok(())
    }
}
impl SynthesisHealth {
    pub(super) fn write_metrics(&self, body: &mut impl Write) -> Result<()> {
        for (name, value) in [
            ("pending_captures", u64::from(self.pending)),
            ("failed_captures", u64::from(self.failed)),
            ("completed_analyses_total", self.completed),
            ("captures_without_news_total", self.without_news),
            ("failed_analyses_total", self.failures),
            ("durable_failed_analyses_total", self.failure_watermark.total),
            ("pending_retirement_total", self.retirement_pending),
            ("lost_comparison_hours_total", self.lost_hours),
            ("lost_incident_answers_total", self.lost_answers),
            ("incidents_without_a_part_total", self.without_a_part),
            ("refused_captures_total", self.refused_captures),
        ] {
            writeln!(body, "culprit_collector_synthesis_{name} {value}").map_err(|_| locate_error!(metric_error()))?;
        }
        if let Some(oldest) = self.oldest_queued_at {
            let elapsed = (crate::clock::now() - oldest).num_seconds();
            writeln!(body, "culprit_collector_synthesis_oldest_pending_queue_clock_ahead {}", u8::from(elapsed < 0))
                .map_err(|_| locate_error!(metric_error()))?;
            writeln!(body, "culprit_collector_synthesis_oldest_pending_queue_age_seconds {}", elapsed.max(0))
                .map_err(|_| locate_error!(metric_error()))?;
        }
        if let Some(latest) = &self.failure_watermark.latest {
            let at = culprit_model::parse_utc_instant(&latest.failed_at)
                .map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
            let elapsed = (crate::clock::now() - at).num_seconds();
            writeln!(body, "culprit_collector_synthesis_last_failure_settlement_clock_ahead {}", u8::from(elapsed < 0))
                .map_err(|_| locate_error!(metric_error()))?;
            writeln!(body, "culprit_collector_synthesis_last_failure_settlement_age_seconds {}", elapsed.max(0))
                .map_err(|_| locate_error!(metric_error()))?;
            let code =
                serde_json::to_value(latest.code).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
            let code = code.as_str().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
            writeln!(body, "culprit_collector_synthesis_last_failure{{code=\"{code}\"}} 1")
                .map_err(|_| locate_error!(metric_error()))?;
        }
        if let Some(reason) = self.deferred {
            let reason = match reason {
                SynthesisDeferral::NativeCaptureOwned => "native-capture-owned",
                SynthesisDeferral::QueueBackpressure => "queue-backpressure",
                SynthesisDeferral::PolicyMismatch => "policy-mismatch",
                SynthesisDeferral::LocalBudget => "local-budget",
            };
            writeln!(body, "culprit_collector_synthesis_deferred{{reason=\"{reason}\"}} 1")
                .map_err(|_| locate_error!(metric_error()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::readiness::tests::reasons;
    use super::*;
    use crate::synthesis_health::{RefusedCapture, RefusedIncident, SynthesisQueuedCapture};

    fn initialized() -> CollectorHealth {
        let health = super::super::tests::health();
        health.source_disabled().unwrap();
        health.outbox(&super::super::tests::status(0)).unwrap();
        health.initialized().unwrap();
        health
    }
    fn empty() -> SynthesisBacklog {
        SynthesisBacklog { pending: 0, failed: 0, oldest_pending: None, failure_watermark: Default::default() }
    }

    #[test]
    fn failed_analyses_stay_visible_after_an_idle_turn_and_leave_the_collector_ready() {
        let health = initialized();
        assert!(health.ready().unwrap());
        health.synthesis_registered().unwrap();
        assert!(!health.ready().unwrap(), "a registered worker has not observed its durable queue yet");
        health.synthesis_backlog(&empty()).unwrap();
        assert!(health.ready().unwrap());
        health.synthesis_backlog(&SynthesisBacklog { failed: 1, ..empty() }).unwrap();
        health.synthesis(&SynthesisTurn::Idle).unwrap();
        assert_eq!(reasons(&health), (true, vec!["analysis-failed".into()]));
        let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(body.contains("culprit_collector_synthesis_failed_captures 1"));
    }

    #[test]
    fn pending_analysis_reports_its_queue_clock_without_exposing_original_capture_identifiers() {
        let health = initialized();
        let primary = fixture_reference();
        health.synthesis_registered().unwrap();
        health
            .synthesis_backlog(&SynthesisBacklog {
                pending: 1,
                failed: 0,
                failure_watermark: Default::default(),
                oldest_pending: Some(SynthesisQueuedCapture {
                    primary: primary.clone(),
                    queued_at: (chrono::Utc::now() + chrono::Duration::minutes(1)).to_rfc3339(),
                }),
            })
            .unwrap();
        let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(body.contains("culprit_collector_synthesis_pending_captures 1"));
        assert!(body.contains("culprit_collector_synthesis_oldest_pending_queue_clock_ahead 1"));
        assert!(!body.contains(&primary.capture.observation_id));
        assert!(!body.contains(primary.manifest_sha256.as_str()));
        assert!(health.synthesis_backlog(&SynthesisBacklog { pending: 1, ..empty() }).is_err());
        let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(body.contains("culprit_collector_synthesis_pending_captures 1"));
    }

    #[test]
    fn an_analysis_whose_hour_or_answer_could_not_be_saved_is_counted() {
        let health = initialized();
        health.synthesis_registered().unwrap();
        let committed = |lost| SynthesisTurn::Committed {
            primary: fixture_reference(),
            output: fixture_reference(),
            queue_retired: true,
            lost,
            refused: ["a rule", "another rule"]
                .map(|rule| RefusedIncident { incident: "an incident".into(), rule: rule.into() })
                .into(),
            refused_captures: vec![RefusedCapture { capture: fixture_reference(), rule: "a rule".into() }],
        };
        for lost in [None, Some(LostMemory::Hours), Some(LostMemory::IncidentAnswers), Some(LostMemory::Hours)] {
            health.synthesis(&committed(lost)).unwrap();
        }
        let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(body.contains("culprit_collector_synthesis_completed_analyses_total 4"));
        assert!(body.contains("culprit_collector_synthesis_lost_comparison_hours_total 2"));
        assert!(body.contains("culprit_collector_synthesis_lost_incident_answers_total 1"));
        assert!(body.contains("culprit_collector_synthesis_incidents_without_a_part_total 4"));
        assert!(body.contains("culprit_collector_synthesis_refused_captures_total 4"));
        assert!(body.contains("culprit_collector_synthesis_failed_analyses_total 0"));
    }

    #[test]
    fn a_capture_that_says_nothing_new_is_counted_and_is_no_analysis() {
        let health = initialized();
        health.synthesis_registered().unwrap();
        health.synthesis_backlog(&empty()).unwrap();
        for _ in 0..2 {
            health.synthesis(&SynthesisTurn::NothingNew { primary: fixture_reference() }).unwrap();
        }
        assert_eq!(reasons(&health), (true, vec![]));
        let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(body.contains("culprit_collector_synthesis_captures_without_news_total 2"));
        assert!(body.contains("culprit_collector_synthesis_completed_analyses_total 0"));
    }

    #[test]
    fn only_settings_that_do_not_match_make_a_deferred_analysis_unready() {
        let health = initialized();
        health.synthesis_registered().unwrap();
        health.synthesis_backlog(&empty()).unwrap();
        for (reason, ready, code) in [
            (SynthesisDeferral::NativeCaptureOwned, true, None),
            (SynthesisDeferral::QueueBackpressure, true, Some("analysis-waits")),
            (SynthesisDeferral::LocalBudget, true, Some("analysis-waits")),
            (SynthesisDeferral::PolicyMismatch, false, Some("analysis-settings")),
        ] {
            health.synthesis(&SynthesisTurn::Deferred { reason }).unwrap();
            assert_eq!(reasons(&health), (ready, Vec::from_iter(code.map(str::to_owned))), "{reason:?}");
        }
        health.synthesis(&SynthesisTurn::Idle).unwrap();
        assert!(health.ready().unwrap());
    }
}

#[cfg(test)]
mod failure_tests {
    use super::super::readiness::tests::reasons;
    use super::*;
    use crate::synthesis_health::{SynthesisFailure, SynthesisFailureWatermark};

    fn empty() -> SynthesisBacklog {
        SynthesisBacklog { pending: 0, failed: 0, oldest_pending: None, failure_watermark: Default::default() }
    }
    fn health() -> CollectorHealth {
        let health = super::super::tests::health();
        health.source_disabled().unwrap();
        health.outbox(&super::super::tests::status(0)).unwrap();
        health.initialized().unwrap();
        health.synthesis_registered().unwrap();
        health
    }
    fn failure() -> SynthesisFailure {
        SynthesisFailure {
            primary: fixture_reference(),
            code: culprit_model::ErrorCode::Timeout,
            failed_at: culprit_model::time::canonical_time(&chrono::Utc::now().to_rfc3339()).unwrap(),
        }
    }
    #[test]
    fn an_observed_failed_turn_stays_visible_when_its_marker_is_evicted_before_health_refresh() {
        let health = health();
        health.synthesis_backlog(&empty()).unwrap();
        assert!(health.ready().unwrap());
        let failure = failure();
        health
            .synthesis(&SynthesisTurn::Failed { primary: failure.primary, code: failure.code, rule: "a rule".into() })
            .unwrap();
        health.synthesis_backlog(&empty()).unwrap();
        health.synthesis(&SynthesisTurn::Idle).unwrap();
        assert_eq!(reasons(&health), (true, vec!["analysis-failed".into()]));
    }
    #[test]
    fn durable_failure_health_survives_fresh_process_state_and_never_prints_original_keys_or_resets() {
        let failure = failure();
        let health = health();
        let state = SynthesisBacklog {
            failure_watermark: SynthesisFailureWatermark { total: 1, latest: Some(failure.clone()) },
            ..empty()
        };
        health.synthesis_backlog(&state).unwrap();
        assert_eq!(reasons(&health), (true, vec!["analysis-failed".into()]));
        let body = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(body.contains("culprit_collector_synthesis_durable_failed_analyses_total 1"));
        assert!(body.contains("culprit_collector_synthesis_last_failure_settlement_age_seconds"));
        assert!(!body.contains(&failure.primary.capture.observation_id));
        assert!(!body.contains(failure.primary.manifest_sha256.as_str()));
        assert!(health.synthesis_backlog(&empty()).is_err());
        let mut changed = state;
        changed.failure_watermark.latest.as_mut().unwrap().code = culprit_model::ErrorCode::QueryFailed;
        assert!(health.synthesis_backlog(&changed).is_err());
        assert_eq!(reasons(&health), (true, vec!["analysis-failed".into()]));
    }
}

#[cfg(test)]
fn fixture_reference() -> culprit_protocol::DiagnosticCaptureRef {
    let catalog = culprit_evidence::analytical::catalog::PhysicalCatalog::<
        culprit_evidence::analytical::test_support::JsonProjection,
    >::new()
    .unwrap();
    let fixture = culprit_evidence::analytical::test_support::FixtureRecovery::new("file:warehouse", &catalog).unwrap();
    culprit_evidence::delivery::heads::capture_reference(&fixture.manifest).unwrap()
}
