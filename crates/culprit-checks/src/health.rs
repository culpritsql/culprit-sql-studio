//! Portable pressure-signal grading and normalization over declared check and engine metadata.

use culprit_check_kit::{CheckDecl, SignalGradeKind};
use culprit_model::finding::Finding;
use culprit_model::i18n::{self, Message};
use culprit_model::resources::{Pressure, Signal, SignalStatus};
use culprit_model::workload::RATE_MIN_HOURS;
use culprit_model::{CheckId, Engine, MeasurementScope, ServerInfo, Severity, SignalScope, message, t};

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
pub fn grade_signals<'a, Facts: 'a>(
    owner: Engine,
    pressure: &mut Pressure,
    checks: &[&CheckDecl],
    findings: impl Iterator<Item = &'a Finding<Facts>> + Clone,
) {
    for rule in owner.spec().signal_rules() {
        let Some((check, kind)) = graded_check(rule.key, checks.iter().copied().filter(|check| check.applies(owner)))
        else {
            continue;
        };
        let Ok(key) = culprit_model::MetricKey::parse(rule.key) else { continue };
        let Some(signal) = pressure.signal_mut(&key) else { continue };
        let evidence = findings
            .clone()
            .filter(|finding| check == &finding.check && finding.is_actionable())
            .map(|finding| (finding.severity, finding.title.as_str()));
        apply_grade(signal, kind, evidence);
    }
}

fn graded_check<'a>(
    key: &str,
    checks: impl IntoIterator<Item = &'a CheckDecl>,
) -> Option<(&'a CheckId, SignalGradeKind)> {
    checks
        .into_iter()
        .find(|check| check.graded_signal.as_ref().is_some_and(|grade| grade.key.as_str() == key))
        .map(|check| (&check.id, check.signal_grade_kind))
}

fn apply_grade<'a>(signal: &mut Signal, kind: SignalGradeKind, findings: impl Iterator<Item = (Severity, &'a str)>) {
    if signal.scope == SignalScope::Cumulative
        || (kind == SignalGradeKind::Queue && signal.current_database_queue().is_none())
    {
        signal.status = SignalStatus::Info;
        return;
    }
    let cleanup = kind == SignalGradeKind::CleanupHolder;
    if signal.value == 0.0 && !cleanup {
        signal.status = SignalStatus::Good;
        signal.healthy = Some(t!("health.queue_empty"));
        return;
    }
    let (severity, title) =
        findings.fold((None, None), |(max, first), (severity, title)| (max.max(Some(severity)), first.or(Some(title))));
    let baseline = if signal.value == 0.0 { SignalStatus::Good } else { SignalStatus::Info };
    signal.status = finding_status(severity, baseline);
    if let Some(healthy) = title.map(str::to_owned).or_else(|| cleanup.then(|| t!("health.cleanup_holder"))) {
        signal.healthy = Some(healthy);
    }
}

/// Only a material finding upgrades a measured signal to a warning.
pub(crate) fn finding_status(severity: Option<Severity>, baseline: SignalStatus) -> SignalStatus {
    match severity {
        Some(Severity::High) => SignalStatus::Bad,
        Some(Severity::Medium) => SignalStatus::Watch,
        _ => baseline,
    }
}

/// Apply the admitted source's vocabulary and scope rules to live and restored measurements.
pub fn normalize_pressure_signals(pressure: &mut Pressure, server: &ServerInfo, owner: Engine) {
    let profile = owner.spec();
    pressure.signals.retain(|s| {
        !profile.signal_rule(&s.key).and_then(|rule| rule.unavailable_on).is_some_and(|platform| server.on(platform))
    });
    let counted = pressure.uptime_hours.is_some_and(|h| h >= RATE_MIN_HOURS);
    for s in &mut pressure.signals {
        s.render_messages();
        let rule = profile.signal_rule(&s.key);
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
        if rule.is_some_and(|rule| rule.watch_nonzero_now) {
            s.status = SignalStatus::Info;
        }
    }
    for rule in profile.signal_rules().iter().filter(|rule| rule.watch_nonzero_now) {
        if let Ok(key) = culprit_model::MetricKey::parse(rule.key)
            && let Some(signal) = pressure.signal_mut(&key)
            && signal.current_database_queue().is_some_and(|count| count > 0.0)
        {
            // One observed queue is worth a look, not proof of sustained starvation.
            signal.status = SignalStatus::Watch;
            signal.healthy = Some(t!("health.queue_now"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{apply_grade, graded_check};
    use culprit_check_kit::SignalGradeKind;
    use culprit_model::resources::{Signal, SignalStatus, SignalUnit};
    use culprit_model::{Severity, SignalScope, t};

    #[test]
    fn declared_signal_key_governs_current_grade_and_zero_queue() {
        let decl: &culprit_check_kit::CheckDecl = &crate::worker_pressure::DECLARATION;
        assert_eq!(decl.id, "worker-pressure");
        let key = decl.graded_signal.as_ref().expect("declared graded signal").key.as_str();
        let declarations = [decl];
        let mut signal = Signal::new(key, "test", 4.0, SignalUnit::Count, SignalScope::Now);
        signal.measurement_scope = Some(culprit_model::MeasurementScope::Database);
        assert_eq!(graded_check(&signal.key, declarations), Some((&declarations[0].id, SignalGradeKind::Queue)));
        apply_grade(&mut signal, SignalGradeKind::Queue, [(Severity::Medium, "observed queue")].into_iter());
        assert_eq!(signal.status, SignalStatus::Watch);
        assert_eq!(signal.healthy.as_deref(), Some("observed queue"));
        signal.value = 0.0;
        apply_grade(&mut signal, SignalGradeKind::Queue, [(Severity::High, "earlier queue")].into_iter());
        assert_eq!(signal.status, SignalStatus::Good);
        assert_eq!(signal.healthy.as_deref(), Some(t!("health.queue_empty").as_str()));
        signal.scope = SignalScope::Cumulative;
        apply_grade(&mut signal, SignalGradeKind::Queue, [(Severity::High, "cumulative queue")].into_iter());
        assert_eq!(signal.status, SignalStatus::Info);
    }
}
