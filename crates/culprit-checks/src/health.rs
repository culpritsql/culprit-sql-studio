//! Portable pressure-signal grading and normalization over declared check and engine metadata.

use culprit_check_kit::{CheckDecl, SignalGradeKind};
use culprit_model::finding::Finding;
use culprit_model::i18n::{self, Message};
use culprit_model::resources::{Pressure, Signal, SignalRule, SignalStatus};
use culprit_model::workload::RATE_MIN_HOURS;
use culprit_model::{CheckId, MeasurementScope, Profile, ServerInfo, Severity, SignalScope, message, t};

/// Keep available timestamps inside the requested interval. Deadlocks without a
/// recorded time still belong to their measured history.
pub fn select_measurements<M>(
    resources: &mut Vec<culprit_model::resources::ResourceSample<M>>,
    deadlocks: Option<&mut culprit_model::deadlock::DeadlockReport>,
    taken_at: &str,
    selected: Option<u32>,
) {
    fn epoch(at: &str) -> Option<i64> {
        culprit_model::format::epoch_seconds(at).map(|t| t.floor() as i64)
    }

    if let Some((minutes, end)) = selected.zip(epoch(taken_at)) {
        let start = end - i64::from(minutes) * 60;
        resources.retain(|s| epoch(&s.at).is_some_and(|t| t > start && t <= end));
        if let Some(d) = deadlocks {
            let hours = d.since_hours.min(f64::from(minutes) / 60.0);
            d.deadlocks.retain(|d| {
                d.at.as_deref().and_then(epoch).is_none_or(|t| t > end - (hours * 3600.0) as i64 && t <= end)
            });
            d.since_hours = hours;
        }
    } else {
        resources.retain(|s| epoch(&s.at).is_some());
    }
    resources.sort_by_cached_key(|s| epoch(&s.at));
    resources.dedup_by_key(|s| epoch(&s.at));
}

/// Queue and cleanup grades use the final findings, including their amount, scope and confidence rules.
pub fn grade_signals<'a>(
    signals: &mut [Signal],
    checks: &[&CheckDecl],
    findings: impl Fn(&CheckId) -> Vec<(Severity, &'a str)>,
) {
    for signal in signals {
        let graded = graded_check(&signal.key, checks);
        let evidence = graded.map(|(check, _)| findings(check)).unwrap_or_default();
        apply_grade(signal, graded.map(|(_, kind)| kind), evidence.into_iter());
    }
}

/// The portable dashboard phase uses the check registration, independent of presentation text.
pub fn grade_portable_findings(pressure: &mut Pressure, findings: &[Finding], checks: &[&CheckDecl]) {
    for signal in &mut pressure.signals {
        let graded = graded_check(&signal.key, checks);
        let check = graded.map(|(id, _)| id);
        let evidence = findings
            .iter()
            .filter(|finding| check == Some(&finding.check) && finding.is_actionable())
            .map(|finding| (finding.severity, finding.title.as_str()));
        apply_grade(signal, graded.map(|(_, kind)| kind), evidence);
    }
}

pub fn graded_check<'a>(key: &str, checks: &[&'a CheckDecl]) -> Option<(&'a CheckId, SignalGradeKind)> {
    checks
        .iter()
        .find(|check| check.graded_signal.as_ref().is_some_and(|grade| grade.key.as_str() == key))
        .map(|check| (&check.id, check.signal_grade_kind))
}

pub fn apply_grade<'a>(
    signal: &mut Signal,
    grade_kind: Option<SignalGradeKind>,
    findings: impl Iterator<Item = (Severity, &'a str)>,
) {
    if let Some((status, healthy)) = signal_grade(signal.value, signal.scope, grade_kind, findings) {
        signal.status = status;
        if let Some(healthy) = healthy {
            signal.healthy = Some(healthy);
        }
    }
}

pub fn signal_grade<'a>(
    value: f64,
    scope: SignalScope,
    grade_kind: Option<SignalGradeKind>,
    findings: impl Iterator<Item = (Severity, &'a str)>,
) -> Option<(SignalStatus, Option<String>)> {
    if scope == SignalScope::Cumulative {
        return Some((SignalStatus::Info, None));
    }
    let kind = grade_kind?;
    let cleanup = kind == SignalGradeKind::CleanupHolder;
    if value == 0.0 && !cleanup {
        return Some((SignalStatus::Good, Some(t!("health.queue_empty"))));
    }
    let (severity, title) =
        findings.fold((None, None), |(max, first), (severity, title)| (max.max(Some(severity)), first.or(Some(title))));
    let baseline = if value == 0.0 { SignalStatus::Good } else { SignalStatus::Info };
    let status = finding_status(severity, baseline);
    let healthy = title.map(str::to_owned).or_else(|| cleanup.then(|| t!("health.cleanup_holder")));
    Some((status, healthy))
}

/// Only a material finding upgrades a measured signal to a warning.
pub(crate) fn finding_status(severity: Option<Severity>, baseline: SignalStatus) -> SignalStatus {
    match severity {
        Some(Severity::High) => SignalStatus::Bad,
        Some(Severity::Medium) => SignalStatus::Watch,
        _ => baseline,
    }
}

/// Normalize counter explanations, measurement scopes, labels, and queue grades on pressure signals
/// using the engine-declared [`SignalRule`] tables supplied by the host.
pub fn normalize_pressure_signals(
    signals: &mut Vec<Signal>,
    uptime_hours: Option<f64>,
    server: &ServerInfo,
    profile: &Profile,
    drop_shared_instance_keys: bool,
    rules: &[&[SignalRule]],
) {
    let find_rule = |key: &str| rules.iter().flat_map(|list| list.iter()).find(|rule| rule.key == key);
    if drop_shared_instance_keys {
        // There is no database-scoped equivalent of instance-only server counters.
        signals.retain(|s| !find_rule(&s.key).is_some_and(|rule| rule.shared_instance_only));
    }
    let counted = uptime_hours.is_some_and(|h| h >= RATE_MIN_HOURS);
    for s in signals {
        s.render_messages();
        let rule = find_rule(&s.key);
        if let Some(label_key) = rule.and_then(|rule| rule.label) {
            let label = Message::catalog(label_key, &[]);
            s.label_message = if s.measurement_scope == Some(MeasurementScope::Server) {
                message!("health.label.whole_server", label = label)
            } else {
                label
            };
        }
        if let Some(explain_key) = rule.and_then(|rule| rule.explain) {
            s.healthy = Some(i18n::t(explain_key, &[]));
            s.status = SignalStatus::Info;
        }
        let Some(measured_in) = s
            .measurement_scope
            .or_else(|| profile.server_policy(server).ok().map(|policy| profile.signal_scope(policy, &s.key)))
        else {
            continue;
        };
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
        if s.scope == SignalScope::Now && rule.is_some_and(|rule| rule.watch_nonzero_now) && s.value > 0.0 {
            // One observed queue is worth a look, not proof of sustained starvation.
            s.status = SignalStatus::Watch;
            s.healthy = Some(t!("health.queue_now"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{apply_grade, graded_check};
    use culprit_check_kit::SignalGradeKind;
    use culprit_model::resources::{Signal, SignalStatus, SignalUnit};
    use culprit_model::{CheckId, Severity, SignalScope, t};

    #[test]
    fn declared_signal_key_governs_current_grade_and_zero_queue() {
        let decl = crate::worker_pressure::declaration(CheckId::parse("worker-pressure").unwrap());
        let key = decl.graded_signal.as_ref().expect("declared graded signal").key.as_str();
        let declarations = [&decl];
        let mut signal = Signal::new(key, "test", 4.0, SignalUnit::Count, SignalScope::Now);
        assert_eq!(graded_check(&signal.key, &declarations), Some((&declarations[0].id, SignalGradeKind::Queue)));
        apply_grade(&mut signal, Some(SignalGradeKind::Queue), [(Severity::Medium, "observed queue")].into_iter());
        assert_eq!(signal.status, SignalStatus::Watch);
        assert_eq!(signal.healthy.as_deref(), Some("observed queue"));
        signal.value = 0.0;
        apply_grade(&mut signal, Some(SignalGradeKind::Queue), [(Severity::High, "earlier queue")].into_iter());
        assert_eq!(signal.status, SignalStatus::Good);
        assert_eq!(signal.healthy.as_deref(), Some(t!("health.queue_empty").as_str()));
        signal.scope = SignalScope::Cumulative;
        apply_grade(&mut signal, Some(SignalGradeKind::Queue), [(Severity::High, "cumulative queue")].into_iter());
        assert_eq!(signal.status, SignalStatus::Info);
    }
}
