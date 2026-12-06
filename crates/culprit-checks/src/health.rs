//! Portable pressure-signal grading and normalization over declared check metadata.

use culprit_check_kit::CheckDecl;
use culprit_model::finding::Finding;
use culprit_model::resources::{Pressure, Signal, SignalStatus};
use culprit_model::workload::RATE_MIN_HOURS;
use culprit_model::{CheckId, MeasurementScope, Profile, ServerInfo, Severity, SignalScope, message, t};

/// Queue and cleanup grades use the final findings, including their amount, scope and confidence rules.
pub fn grade_signals<'a>(
    signals: &mut [Signal],
    checks: &[&CheckDecl],
    findings: impl Fn(&CheckId) -> Vec<(Severity, &'a str)>,
) {
    for signal in signals {
        let check = graded_check(&signal.key, checks);
        let evidence = check.map(&findings).unwrap_or_default();
        apply_grade(signal, check.is_some(), evidence.into_iter());
    }
}

/// The portable dashboard phase uses the check registration, independent of presentation text.
pub fn grade_portable_findings(pressure: &mut Pressure, findings: &[Finding], checks: &[&CheckDecl]) {
    for signal in &mut pressure.signals {
        let check = graded_check(&signal.key, checks);
        let evidence = findings
            .iter()
            .filter(|finding| check == Some(&finding.check) && finding.is_actionable())
            .map(|finding| (finding.severity, finding.title.as_str()));
        apply_grade(signal, check.is_some(), evidence);
    }
}

pub fn graded_check<'a>(key: &str, checks: &[&'a CheckDecl]) -> Option<&'a CheckId> {
    checks
        .iter()
        .find(|check| check.graded_signal.as_ref().is_some_and(|grade| grade.key.as_str() == key))
        .map(|check| &check.id)
}

pub fn apply_grade<'a>(signal: &mut Signal, graded: bool, findings: impl Iterator<Item = (Severity, &'a str)>) {
    if let Some((status, healthy)) = signal_grade(&signal.key, signal.value, signal.scope, graded, findings) {
        signal.status = status;
        if let Some(healthy) = healthy {
            signal.healthy = Some(healthy);
        }
    }
}

pub fn signal_grade<'a>(
    key: &str,
    value: f64,
    scope: SignalScope,
    graded: bool,
    findings: impl Iterator<Item = (Severity, &'a str)>,
) -> Option<(SignalStatus, Option<String>)> {
    if scope == SignalScope::Cumulative {
        return Some((SignalStatus::Info, None));
    }
    if !graded {
        return None;
    }
    let cleanup = key == "oldest-transaction";
    if value == 0.0 && !cleanup {
        return Some((SignalStatus::Good, Some(t!("health.queue_empty"))));
    }
    let (severity, title) =
        findings.fold((None, None), |(max, first), (severity, title)| (max.max(Some(severity)), first.or(Some(title))));
    let status = match severity {
        Some(Severity::High) => SignalStatus::Bad,
        Some(Severity::Medium) => SignalStatus::Watch,
        _ if value == 0.0 => SignalStatus::Good,
        _ => SignalStatus::Info,
    };
    let healthy = title.map(str::to_owned).or_else(|| cleanup.then(|| t!("health.cleanup_holder")));
    Some((status, healthy))
}

/// Normalize counter explanations, measurement scopes, labels, and queue grades on pressure signals.
pub fn normalize_pressure_signals(
    signals: &mut Vec<Signal>,
    uptime_hours: Option<f64>,
    server: &ServerInfo,
    profile: &Profile,
    drop_shared_instance_keys: bool,
) {
    if drop_shared_instance_keys {
        // There is no database-scoped equivalent of the instance's batches/sec or cache page life.
        signals.retain(|s| {
            !matches!(
                s.key.as_str(),
                "batch-requests"
                    | "compiles-per-batch"
                    | "recompiles-per-batch"
                    | "page-life"
                    | "new-connections"
                    | "pooled-reuse"
            )
        });
    }
    let counted = uptime_hours.is_some_and(|h| h >= RATE_MIN_HOURS);
    for s in signals {
        let explanation = match s.key.as_str() {
            "signal-wait" => {
                let label = message!("health.label.signal_wait");
                s.label_message = if s.measurement_scope == Some(MeasurementScope::Server) {
                    message!("health.label.whole_server", label = label)
                } else {
                    label
                };
                Some(t!("health.explain.signal_wait"))
            }
            "cache-hit" => Some(t!("health.explain.cache_hit")),
            "buffer-pool-hit" => Some(t!("health.explain.buffer_pool_hit")),
            "page-life" => Some(t!("health.explain.page_life")),
            "tmp-disk-tables" => Some(t!("health.explain.tmp_disk_tables")),
            "temp-bytes" => Some(t!("health.explain.temp_bytes")),
            "deadlocks" => Some(t!("health.explain.deadlocks")),
            "rollbacks" => Some(t!("health.explain.rollbacks")),
            "row-lock-avg" => Some(t!("health.explain.row_lock_avg")),
            "max-used-connections" => Some(t!("health.explain.max_used_connections")),
            "checkpoints-requested" => Some(t!("health.explain.checkpoints_requested")),
            "new-connections" => Some(t!("health.explain.new_connections")),
            "session-length" => Some(t!("health.explain.session_length")),
            "sessions-abandoned" => Some(t!("health.explain.sessions_abandoned")),
            "pooled-reuse" => Some(t!("health.explain.pooled_reuse")),
            "thread-cache-misses" => Some(t!("health.explain.thread_cache_misses")),
            "version-store" => Some(t!("health.explain.version_store")),
            "history-length" => Some(t!("health.explain.history_length")),
            "threadpool-waits" => Some(t!("health.explain.threadpool_waits")),
            "compiles-per-batch" => Some(t!("health.explain.compiles_per_batch")),
            _ => None,
        };
        if let Some(explanation) = explanation {
            s.healthy = Some(explanation);
            s.status = SignalStatus::Info;
        }
        let measured_in =
            s.measurement_scope.unwrap_or_else(|| profile.signal_scope(profile.server_policy(server), &s.key));
        if measured_in == MeasurementScope::Server {
            if s.measurement_scope != Some(measured_in) {
                s.label_message = profile.scoped_signal_label(&s.key, s.scope).unwrap_or_else(|| {
                    let label = s.label_message.clone();
                    message!("health.label.whole_server", label = label)
                });
            }
            s.status = SignalStatus::Info;
        }
        s.measurement_scope = Some(measured_in);
        s.label = s.label_message.render();
        if s.scope == SignalScope::Cumulative || (s.scope == SignalScope::SinceStartup && !counted) {
            s.status = SignalStatus::Info;
        }
        if s.scope == SignalScope::Now
            && matches!(s.key.as_str(), "threadpool-waiting" | "memory-grants-pending")
            && s.value > 0.0
        {
            // One observed queue is worth a look, not proof of sustained starvation.
            s.status = SignalStatus::Watch;
            s.healthy = Some(t!("health.queue_now"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{apply_grade, graded_check};
    use culprit_model::resources::{Signal, SignalStatus, SignalUnit, signal_id};
    use culprit_model::{CheckId, Severity, SignalScope, t};

    #[test]
    fn declared_signal_key_governs_current_grade_and_zero_queue() {
        let decl = crate::worker_pressure::declaration(CheckId::parse("worker-pressure").unwrap());
        let declarations = [&decl];
        let mut signal = Signal::new(signal_id::THREADPOOL_WAITING, "test", 4.0, SignalUnit::Count, SignalScope::Now);
        assert_eq!(graded_check(&signal.key, &declarations), Some(&declarations[0].id));
        apply_grade(&mut signal, true, [(Severity::Medium, "observed queue")].into_iter());
        assert_eq!(signal.status, SignalStatus::Watch);
        assert_eq!(signal.healthy.as_deref(), Some("observed queue"));
        signal.value = 0.0;
        apply_grade(&mut signal, true, [(Severity::High, "earlier queue")].into_iter());
        assert_eq!(signal.status, SignalStatus::Good);
        assert_eq!(signal.healthy.as_deref(), Some(t!("health.queue_empty").as_str()));
        signal.scope = SignalScope::Cumulative;
        apply_grade(&mut signal, true, [(Severity::High, "cumulative queue")].into_iter());
        assert_eq!(signal.status, SignalStatus::Info);
    }
}
