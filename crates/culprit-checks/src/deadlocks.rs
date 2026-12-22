//! Derive findings from database-scoped deadlock graphs or an observed counter.
use std::sync::LazyLock;

use std::collections::BTreeMap;

pub mod incident;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, ImpactEvidence, MetricEvidence, MetricValue, Scan, ScoreBasis,
    Tense, Verdict, Wording, Words,
    evidence::{RateBasis, requirements::Requirement},
};
use culprit_model::finding::{
    Actionability, Category, Confidence, DashboardSignalSlot, FindingFacts, StatementQuote, Subject, SubjectKind,
};
use culprit_model::format::friendly_date;
use culprit_model::plan::deadlock::{Deadlock, DeadlockGroup, DeadlockPattern, DeadlockProcess, DeadlockReport};
use culprit_model::workload::RATE_MIN_HOURS;
use culprit_model::{CheckId, Fix, MetricKey, Result, Severity, Unit, UtcInstant, format, t};

/// What the deadlock report establishes about this database.
pub enum DeadlockCase<'s> {
    /// Deadlocks of one pattern on the same tables, with their graphs.
    Pattern(Pattern<'s>),
    /// Deadlocks the server counted without keeping their graphs (PostgreSQL).
    Counted(Counted<'s>),
}

/// Deadlocks of one pattern on the same tables.
pub struct Pattern<'s> {
    group: DeadlockGroup,
    /// The most recent one: its story, fixes, victim and time are the finding's.
    latest: &'s Deadlock,
    /// Those dated (which count toward the report's window), and those whose time is unknown.
    dated: usize,
    undated: usize,
    /// Who deadlocked in the latest one.
    who: Participants,
    /// InnoDB keeps only its most recent deadlock: one says it happened at least once, never how many times.
    latest_only: bool,
    /// Retention is a source fact, independent of whether the source supplied an explanation.
    recent_only: bool,
    note: Option<&'s str>,
    /// The hours the report covers.
    since_hours: f64,
    severity: Severity,
    confidence: Confidence,
}

/// Who took part in a deadlock.
enum Participants {
    /// Two processes running at most two statements between them, across the pattern's deadlocks.
    TwoQueries,
    /// This many transactions (two at least).
    Transactions(usize),
}

/// PostgreSQL's deadlock counter.
pub struct Counted<'s> {
    counted: f64,
    /// When its statistics were last reset: what it counts from. `None` with no reset on record.
    since: Option<&'s str>,
    note: Option<&'s str>,
    severity: Severity,
}

/// How serious `n` dated deadlocks are over the `hours` the report covers: by how often, not how many. Ten in a day is
/// High, as is one a day for ten days or more; a few in a month is Medium, one or two Low.
fn deadlock_severity(n: usize, hours: f64) -> Severity {
    let per_day = n as f64 / (hours / 24.0).max(1.0);
    if n >= 10 && per_day >= 1.0 {
        Severity::High
    } else if n >= 3 && per_day >= 0.1 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

/// Only dated graphs support a windowed count. Use the same clock to choose the example.
fn occurrence_summary<'a>(graphs: &[&'a Deadlock]) -> (usize, &'a Deadlock) {
    let mut latest = graphs[0];
    let mut newest = None;
    let mut count = 0;
    for &graph in graphs {
        let Some(at) = graph.occurred_at() else { continue };
        count += 1;
        if Some(at) > newest {
            newest = Some(at);
            latest = graph;
        }
    }
    (count, latest)
}

fn cases<'s>(report: Option<&'s DeadlockReport>, taken_at: &str, latest_only: bool) -> Vec<DeadlockCase<'s>> {
    let Some(report) = report.filter(|report| report.has_database_scope()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut groups: BTreeMap<DeadlockGroup, Vec<&Deadlock>> = BTreeMap::new();
    for d in &report.deadlocks {
        groups.entry(d.group()).or_default().push(d);
    }
    for (group, list) in groups {
        let (n, latest) = occurrence_summary(&list);
        let statements: std::collections::BTreeSet<String> = list
            .iter()
            .flat_map(|d| d.processes.iter().filter_map(|p| p.statement.as_deref()))
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase())
            .collect();
        let who = if latest.processes.len() == 2 && statements.len() <= 2 {
            Participants::TwoQueries
        } else {
            Participants::Transactions(latest.processes.len().max(2))
        };
        out.push(DeadlockCase::Pattern(Pattern {
            group,
            latest,
            dated: n,
            undated: list.len() - n,
            who,
            // InnoDB keeps only its most recent deadlock: one in its report says the pattern happened at least once,
            // and when it last did, never how many times.
            latest_only,
            recent_only: report.recent_only,
            note: report.note.as_deref(),
            since_hours: report.since_hours,
            severity: deadlock_severity(n, report.since_hours),
            confidence: if n > 0 { Confidence::High } else { Confidence::Medium },
        }));
    }

    if report.deadlocks.is_empty()
        && let Some(counted) = report.counted.filter(|c| *c > 0.0)
    {
        // The counter runs from the statistics' last reset. With no reset on record it runs from an unknown time
        // (statistics survive a clean restart), so it is a total, not a rate.
        let per_day = report
            .counted_since
            .as_deref()
            .and_then(|s| Some((format::epoch_seconds(taken_at)? - format::epoch_seconds(s)?) / 86_400.0))
            .filter(|d| d * 24.0 >= RATE_MIN_HOURS)
            .map(|d| counted / d);
        out.push(DeadlockCase::Counted(Counted {
            counted,
            since: report.counted_since.as_deref(),
            note: report.note.as_deref(),
            // A count says how many, not when: Medium only for a real rate over a known span (ten a day).
            severity: if per_day.is_some_and(|d| d >= 10.0) { Severity::Medium } else { Severity::Low },
        }));
    }
    out
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        CheckId::parse("deadlocks").expect("declared check ID"),
        Category::Queries,
        &[Requirement::Deadlocks],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.deadlocks.info.title"),
            description: culprit_model::t!("check.deadlocks.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().deadlocks);
    declaration.dashboard_slot = Some(DashboardSignalSlot::Deadlocks);
    declaration
});

pub struct DeadlocksDiagnosis;

impl Diagnosis for DeadlocksDiagnosis {
    type Case<'s> = DeadlockCase<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        Ok(cases(
            scan.base().fields().deadlocks.as_ref(),
            scan.taken_at().as_str(),
            scan.engine().spec().deadlocks_keep_latest_only(),
        )
        .into_iter()
        .map(|case| decision(case, &scan.server().database))
        .collect())
    }

    fn verdict(&self, case: &DeadlockCase<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &DeadlockCase<'_>) -> Words {
        words(case, wording.taken_at().as_str())
    }
}

culprit_check_kit::diagnose!(DeadlocksDiagnosis);

fn verdict(case: &DeadlockCase<'_>) -> Verdict {
    let (severity, confidence) = match case {
        DeadlockCase::Pattern(pattern) => (pattern.severity, pattern.confidence),
        DeadlockCase::Counted(counter) => (counter.severity, Confidence::Medium),
    };
    Verdict { severity, confidence, category: Category::Queries, actionability: Actionability::default() }
}

fn subject(kind: SubjectKind, name: &str) -> Subject {
    Subject { kind, name: name.into() }
}

fn text(key: &str) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("declared metric key")),
        value: MetricValue::Text(String::new()),
    }
}

fn decision<'s>(case: DeadlockCase<'s>, database: &str) -> Decision<DeadlockCase<'s>> {
    let mut evidence = culprit_check_kit::Evidence::default();
    let mut facts = FindingFacts::default();
    let (key, subject) = match &case {
        DeadlockCase::Pattern(p) => {
            facts.deadlock_group = Some(p.group.clone());
            evidence.impact = ImpactEvidence {
                score: ScoreBasis::Explicit(culprit_check_kit::severity_score(p.severity) + (p.dated as f64).min(20.0)),
                ..Default::default()
            };
            evidence.last_seen = p.latest.at.as_deref().and_then(|at| UtcInstant::parse(at).ok());
            evidence.metrics.extend([
                culprit_check_kit::MetricEvidence {
                    key: None,
                    value: culprit_check_kit::MetricValue::Number {
                        value: (p.dated + p.undated) as f64,
                        unit: Unit::Count,
                    },
                },
                text(culprit_model::key!("check.deadlocks.metric.pattern")),
            ]);
            if p.latest.victim().is_some_and(|victim| {
                victim.application.is_some() || victim.login.is_some() || victim.session.is_some()
            }) {
                evidence.metrics.push(text(culprit_model::key!("check.deadlocks.metric.rolled_back")));
            }
            facts.advice.statement_quote = Some(StatementQuote::Summary);
            let subject = p
                .group
                .objects
                .first()
                .map_or_else(|| subject(SubjectKind::Database, database), |name| subject(SubjectKind::Table, name));
            (group_key(&p.group), subject)
        }
        DeadlockCase::Counted(_) => ("counter".into(), subject(SubjectKind::Database, database)),
    };
    Decision {
        case,
        subject_key: key,
        subject,
        evidence,
        facts,
        rate_basis: RateBasis::ObservedTotal,
        tense: Tense::Current,
    }
}

fn words(case: &DeadlockCase<'_>, taken_at: &str) -> Words {
    match case {
        DeadlockCase::Pattern(pattern) => pattern_words(pattern),
        DeadlockCase::Counted(counted) => counted_words(counted, taken_at),
    }
}

fn pattern_words(p: &Pattern<'_>) -> Words {
    let Pattern { ref group, latest, dated, undated, latest_only, .. } = *p;
    let DeadlockGroup { pattern, ref objects } = *group;
    let all = dated + undated;
    let who = match p.who {
        Participants::TwoQueries => t!("check.deadlocks.who.two_queries"),
        Participants::Transactions(n) => {
            t!("check.deadlocks.who.transactions", n = n, count = format::digits(n.to_string()))
        }
    };
    let tables = if objects.is_empty() { t!("check.deadlocks.tables.unknown") } else { format::list(objects) };
    let label = pattern.label();
    let title = if dated > 0 && latest_only {
        t!(
            "check.deadlocks.title.latest",
            who = who,
            when = latest.at.as_deref().map(format::when_phrase).unwrap_or_default(),
            pattern = &label,
            tables = &tables
        )
    } else if dated > 0 {
        let window = if (p.since_hours - 24.0).abs() < 0.01 {
            t!("check.deadlocks.window.last_day")
        } else {
            culprit_model::last_span(p.since_hours)
        };
        if undated > 0 {
            t!(
                "check.deadlocks.title.dated_and_undated",
                who = who,
                n = dated,
                count = format::digits(dated.to_string()),
                window = window,
                undated = format::digits(undated.to_string()),
                pattern = &label,
                tables = &tables
            )
        } else {
            t!(
                "check.deadlocks.title.dated",
                who = who,
                n = dated,
                count = format::digits(dated.to_string()),
                window = window,
                pattern = &label,
                tables = &tables
            )
        }
    } else {
        t!("check.deadlocks.title.undated", who = who, pattern = &label, tables = &tables)
    };
    let summary = [latest.headline.as_str(), latest.explanation.as_str()].join(" ");
    let mut words = Words { title, summary, ..Words::default() };
    // What InnoDB keeps is the latest one: a floor, as the title says ("at least once"), never a count.
    words.impact_label = if latest_only {
        t!("check.deadlocks.impact_at_least", n = all, count = format::digits(all.to_string()))
    } else {
        t!("check.deadlocks.impact", n = all, count = format::digits(all.to_string()))
    };
    if dated == 0 {
        words.caveats.push(t!("check.deadlocks.caveat.undated"));
    }
    words.metric_labels = vec![
        if latest_only {
            t!("check.deadlocks.metric.deadlocks_at_least")
        } else {
            t!("check.deadlocks.metric.deadlocks")
        },
        t!("check.deadlocks.metric.pattern"),
    ];
    words.metric_texts = vec![None, Some(label.clone())];
    if let Some(who) = latest.victim().and_then(victim_text) {
        words.metric_labels.push(t!("check.deadlocks.metric.rolled_back"));
        words.metric_texts.push(Some(who));
    }
    // Lead with the primary fix; when it has no SQL, offer the first alternative that does, named in its own words.
    if let Some(primary) = latest.fixes.first() {
        let alternative = latest
            .fixes
            .iter()
            .skip(1)
            .filter(|x| x.sql.is_some())
            .find_map(|x| Some((x, x.kind?.alternative_key()?)))
            .filter(|_| primary.sql.is_none());
        words.fix = Some(match alternative {
            Some((alt, named)) => Fix {
                summary: t!(
                    "check.deadlocks.fix_or",
                    title = &primary.title,
                    detail = &primary.detail,
                    alternative = culprit_model::i18n::t(named, &[]),
                    alternative_detail = &alt.detail
                ),
                sql: alt.sql.clone().map(culprit_model::SuggestedSql::advice),
                cost: None,
            },
            None => Fix {
                summary: t!("check.deadlocks.fix", title = &primary.title, detail = &primary.detail),
                sql: primary.sql.clone().map(culprit_model::SuggestedSql::advice),
                cost: None,
            },
        });
    }
    words.verify = vec![
        // A key-lookup deadlock is a deadlock already: not "key-lookup deadlock deadlocks".
        match pattern {
            DeadlockPattern::KeyLookup => t!("check.deadlocks.verify.no_new_key_lookup", tables = &tables),
            _ => t!("check.deadlocks.verify.no_new", pattern = &label, tables = &tables),
        },
        t!("check.deadlocks.verify.graph"),
    ];
    if p.recent_only {
        words.caveats.push(limited_history_note(p.note));
    }
    words
}

pub(crate) fn limited_history_note(note: Option<&str>) -> String {
    note.map(str::to_owned).unwrap_or_else(|| t!("evidence.deadlocks.limited_history"))
}

fn counted_words(c: &Counted<'_>, taken_at: &str) -> Words {
    let count = format!("{:.0}", c.counted);
    let title = match c.since {
        Some(since) => {
            t!("check.deadlocks.counter.title", n = c.counted, count = &count, since = friendly_date(since, taken_at))
        }
        None => t!("check.deadlocks.counter.title_no_reset", n = c.counted, count = &count),
    };
    let mut words = Words { title, summary: c.note.unwrap_or_default().to_string(), ..Words::default() };
    words.impact_label = t!("check.deadlocks.impact", n = c.counted, count = &count);
    let fix_summary = culprit_model::message!("check.deadlocks.counter.fix");
    let verify_step = culprit_model::message!("check.deadlocks.counter.verify");
    words.fix = Some(Fix { summary: fix_summary.render(), sql: None, cost: None });
    words.verify = vec![verify_step.render()];
    words.messages.fix_summary = Some(fix_summary);
    words.messages.verify = vec![verify_step];
    words
}

/// Whose transaction was rolled back, said as what each name is: "session 202 (login root)", "session 55
/// (orders-api)". A login or an application alone is a session of it, never a bare name a reader takes for a table or
/// a person. `None` when the report names nothing.
fn victim_text(victim: &DeadlockProcess) -> Option<String> {
    let by = victim
        .application
        .clone()
        .or_else(|| victim.login.as_deref().map(|l| t!("check.deadlocks.victim.login", login = l)));
    match (victim.session.as_deref(), by) {
        (Some(session), Some(by)) => Some(t!("check.deadlocks.victim.session_by", session = session, by = by)),
        (Some(session), None) => Some(t!("check.deadlocks.victim.session", session = session)),
        (None, Some(by)) => Some(t!("check.deadlocks.victim.by", by = by)),
        (None, None) => None,
    }
}

/// Preserve ordinary identifiers while separating a literal plus from a group delimiter.
/// The reserved unnamed group and a single object named "unknown" also need different keys.
fn group_key(group: &DeadlockGroup) -> String {
    let objects = match group.objects.as_slice() {
        [] => "unknown".to_owned(),
        [name] if name == "unknown" => r"\unknown".to_owned(),
        names => names.iter().map(|name| name.replace('\\', r"\\").replace('+', r"\+")).collect::<Vec<_>>().join("+"),
    };
    format!("{}:{objects}", serde_key(group.pattern))
}

fn serde_key(pattern: DeadlockPattern) -> &'static str {
    match pattern {
        DeadlockPattern::KeyLookup => "key-lookup",
        DeadlockPattern::LockConversion => "lock-conversion",
        DeadlockPattern::OppositeOrder => "opposite-order",
        DeadlockPattern::LockEscalation => "lock-escalation",
        DeadlockPattern::Parallelism => "parallelism",
        DeadlockPattern::Cycle => "cycle",
    }
}

#[cfg(test)]
mod tests {
    use super::{Deadlock, DeadlockReport, cases, decision};
    use culprit_model::MeasurementScope;

    #[test]
    fn latest_graph_and_dated_count_follow_known_instants_at_native_precision() {
        let graph = |at: &str| Deadlock::new("source", Some(at.into()), vec![], vec![]);
        let newest = "2026-03-25T10:00:00.000000001Z";
        let report = DeadlockReport {
            scope: Some(MeasurementScope::Database),
            deadlocks: vec![
                graph(newest),
                graph("2026-03-25T10:00:00Z"),
                graph("2026-03-25T11:59:59+02:00"),
                graph("unknown"),
                Deadlock::new("source", None, vec![], vec![]),
            ],
            ..Default::default()
        };
        let observed = cases(Some(&report), "2026-03-25T12:00:00Z", false);
        let [super::DeadlockCase::Pattern(group)] = observed.as_slice() else { panic!("expected one pattern") };
        assert_eq!(group.latest.at.as_deref(), Some(newest));
        assert_eq!((group.dated, group.undated), (3, 2));
    }

    #[test]
    fn deadlock_group_keys_distinguish_delimiters_and_the_unnamed_group() {
        let graph = |names: &[&str]| {
            let mut graph = Deadlock::new("source", None, vec![], vec![]);
            graph.objects = names.iter().map(|name| (*name).to_owned()).collect();
            graph
        };
        let report = DeadlockReport {
            scope: Some(MeasurementScope::Database),
            deadlocks: vec![
                graph(&["shop.a+shop.b"]),
                graph(&["shop.a", "shop.b"]),
                graph(&[]),
                graph(&["unknown"]),
                graph(&[r"\unknown"]),
                graph(&[r"shop.a\", "shop.b"]),
            ],
            ..Default::default()
        };
        let keys = cases(Some(&report), "2026-03-25T12:00:00Z", false)
            .into_iter()
            .map(|case| decision(case, "shop").subject_key)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(keys.len(), 6);
        assert!(keys.contains("cycle:unknown"));
        assert!(keys.contains("cycle:shop.a+shop.b"));
    }
}
