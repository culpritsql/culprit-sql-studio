//! Portable pressure-signal grading and normalization over declared check and engine metadata.

use culprit_check_kit::{CheckDecl, SignalGradeKind};
use culprit_model::finding::{Finding, RecordedFindingMessages};
use culprit_model::i18n::{self, Message, MessageKeyword, MessageValue};
use culprit_model::resources::{Pressure, Signal, SignalStatus};
use culprit_model::workload::RATE_MIN_HOURS;
use culprit_model::{
    CheckId, Engine, LocalizedText, MeasurementScope, ServerInfo, Severity, SignalScope, key, message,
};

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

/// Queue and cleanup grades use the final findings, including their amount, scope and confidence rules. An owner's
/// signal rules name only signals it reads.
pub fn grade_signals<'a, Facts: RecordedFindingMessages + 'a>(
    owner: Engine,
    pressure: &mut Pressure,
    checks: &[&CheckDecl],
    findings: impl Iterator<Item = &'a Finding<Facts>> + Clone,
) {
    for rule in owner.spec().signal_rules() {
        let Some((check, kind)) = graded_check(rule.key, checks.iter().copied()) else {
            continue;
        };
        let Ok(key) = culprit_model::MetricKey::parse(rule.key) else { continue };
        let Some(signal) = pressure.signal_mut(&key) else { continue };
        let evidence = findings
            .clone()
            .filter(|finding| check == &finding.check && finding.is_actionable())
            .map(|finding| (finding.severity, finding_title(finding)));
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

fn finding_title<Facts: RecordedFindingMessages>(finding: &Finding<Facts>) -> LocalizedText {
    let recipe = finding.facts.finding_messages().and_then(|messages| messages.title.clone());
    recipe.map_or_else(|| LocalizedText::engine(&finding.title), LocalizedText::from)
}

fn apply_grade(signal: &mut Signal, kind: SignalGradeKind, findings: impl Iterator<Item = (Severity, LocalizedText)>) {
    if signal.scope == SignalScope::Cumulative
        || (kind == SignalGradeKind::Queue && signal.current_database_queue().is_none())
    {
        signal.status = SignalStatus::Info;
        return;
    }
    let cleanup = kind == SignalGradeKind::CleanupHolder;
    if signal.value == 0.0 && !cleanup {
        signal.status = SignalStatus::Good;
        signal.healthy = Some(message!("health.queue_empty").into());
        return;
    }
    let (severity, title) =
        findings.fold((None, None), |(max, first), (severity, title)| (max.max(Some(severity)), first.or(Some(title))));
    let baseline = if signal.value == 0.0 { SignalStatus::Good } else { SignalStatus::Info };
    signal.status = finding_status(severity, baseline);
    if let Some(healthy) = title.or_else(|| cleanup.then(|| message!("health.cleanup_holder").into())) {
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

/// A server-wide signal's label without the "(whole server)" it carries when it stands alone, for a list that states
/// the scope apart from the label. `None` for any other label, including one that names a whole instance.
pub fn label_within_server(signal: &Signal) -> Option<String> {
    if signal.measurement_scope != Some(MeasurementScope::Server) {
        return None;
    }
    let Message::Catalog { key: label_key, arguments } = &signal.label_message else {
        return None;
    };
    if *label_key == key!("health.label.whole_server") {
        return match arguments.get("label") {
            Some(MessageValue::Message(label)) => Some(label.render()),
            _ => None,
        };
    }
    // A label can opt in to a server suffix with a keyword or declare a `within` branch
    // for displays that already identify the server. Free text never chooses a scope.
    let choices = i18n::catalog_select_branches(label_key.as_str())?;
    let choices = choices.get("whole")?;
    let unscoped = match arguments.get("whole") {
        None if choices.contains("within") => "within",
        Some(MessageValue::Keyword(whole)) if whole.as_str() == "server" => "other",
        _ => return None,
    };
    let mut label = signal.label_message.clone();
    if let Message::Catalog { arguments, .. } = &mut label {
        arguments.insert("whole".into(), MessageValue::Keyword(MessageKeyword::new(unscoped)));
    }
    Some(label.render())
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
            s.healthy = Some(Message::catalog(explain_key, &[]).into());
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
            signal.healthy = Some(message!("health.queue_now").into());
        }
    }
}

#[cfg(test)]
mod tests;
