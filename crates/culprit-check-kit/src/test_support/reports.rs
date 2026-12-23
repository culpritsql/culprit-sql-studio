//! Run one check on a fixture, and find the checks of a package that no fixture makes report.

use std::{collections::BTreeSet, fs, path::Path};

use culprit_model::finding::{
    Actionability, Category, Confidence, Finding, FindingFacts, FindingMessages, Impact, Subject, SubjectKind,
    VerificationBasis,
};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::redact::redact_message_with;
use culprit_model::{CheckId, Error, FindingId, Severity};

use super::{
    FixtureScan,
    measurements::{MAY_SHOW_AS_LOW, SETTING},
};
use crate::Check;
use crate::recipes::NAMES;

/// A finding that says nothing yet, for a test to word.
pub fn unworded_finding() -> Finding {
    Finding {
        id: FindingId::parse("fixture:private").unwrap(),
        check: CheckId::parse("fixture").unwrap(),
        category: Category::Queries,
        severity: Severity::Low,
        actionability: Actionability::NeedsAttention,
        confidence: Confidence::High,
        title: String::new(),
        summary: String::new(),
        subject: Subject { kind: SubjectKind::Setting, name: "private".into() },
        impact: Impact::default(),
        metrics: Vec::new(),
        queries: Vec::new(),
        fix: None,
        verify: Vec::new(),
        verification_basis: VerificationBasis::Rescan,
        caveats: Vec::new(),
        last_seen: None,
        inactive: false,
        facts: FindingFacts::default(),
    }
}

/// What a check says about a scan that production would admit. It also gets the same scan without each thing that was
/// measured, and may not say more about that one: a rule that reads a missing value as zero fails here.
#[track_caller]
pub fn findings(fixture: &FixtureScan, check: &dyn Check) -> Vec<Finding> {
    findings_prepared(fixture, |fixture| run(fixture, check))
}

/// [`findings`] of a check that is bound to one scan's rows: `prepare` binds it again to each lesser scan.
#[track_caller]
pub fn findings_prepared(fixture: &FixtureScan, prepare: impl Fn(&FixtureScan) -> Run) -> Vec<Finding> {
    let full = prepare(fixture);
    assert!(full.refused.is_none(), "{:?}", full.refused);
    fixture.roster().admit_value(&full.found).unwrap();
    let mut problems = Vec::new();
    let mut ran = false;
    for (lost, less) in fixture.without_each_measurement() {
        let less = prepare(&less);
        ran |= less.refused.is_none();
        problems.extend(unfounded(&full, &less, &lost).map(|problem| format!("{problem} without {lost}")));
    }
    assert!(ran, "a check that is bound to one scan's rows is run by `findings_prepared`");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    for finding in &full.found {
        let messages = &finding.facts.messages;
        let unsorted = unsorted_arguments(messages, |_| false);
        assert!(unsorted.is_empty(), "{}: {unsorted:?}", finding.id);
        let lost = without_a_recipe(finding, messages);
        assert!(lost.is_empty(), "{}: a shared copy withholds these texts whole: {lost:?}", finding.id);
    }
    full.found
}

/// One run of a check.
pub struct Run {
    found: Vec<Finding>,
    /// Finding nothing would mean that nothing is wrong.
    looked: bool,
    refused: Option<Error>,
}

pub fn run(fixture: &FixtureScan, check: &dyn Check) -> Run {
    let (scan, declaration) = (fixture.scan(), check.declaration());
    assert!(scan.runs(declaration), "{} is not for this engine", declaration.id);
    match check.run(&scan) {
        Ok(found) => Run { found, looked: declaration.can_assess_absence(&scan), refused: None },
        Err(refused) => Run { found: Vec::new(), looked: false, refused: Some(refused) },
    }
}

/// What a check says with less evidence that it didn't say with more. A finding that needed the evidence may leave its
/// place to one that is no worse.
fn unfounded(more: &Run, less: &Run, lost: &str) -> impl Iterator<Item = String> {
    let find = |run: &Run, finding: &Finding| run.found.iter().find(|other| other.id == finding.id).cloned();
    let left = more.found.iter().filter(|before| find(less, before).is_none()).map(|before| before.severity).max();
    let may_show = (MAY_SHOW_AS_LOW.contains(&lost) || lost.starts_with(SETTING)).then_some(Severity::Low);
    let said_more = less.found.iter().filter_map(move |now| match find(more, now) {
        Some(before) if now.severity > before.severity => {
            Some(format!("{} goes from {:?} to {:?}", now.id, before.severity, now.severity))
        }
        None if Some(now.severity) > left.max(may_show) => Some(format!("{} appears, {:?}", now.id, now.severity)),
        _ => None,
    });
    let gone = more.found.iter().filter(move |before| less.looked && find(less, before).is_none());
    said_more.chain(gone.map(|before| format!("{} counts as fixed", before.id)))
}

/// Texts a finding shows that a shared copy withholds as a whole, because they did not all come from a catalog.
pub fn without_a_recipe<Facts>(finding: &Finding<Facts>, messages: &FindingMessages) -> Vec<String> {
    let fix = finding.fix.as_ref();
    let own = [
        ("title", Some(&finding.title), messages.title.as_ref()),
        ("summary", Some(&finding.summary), messages.summary.as_ref()),
        ("fix", fix.map(|fix| &fix.summary), messages.fix_summary.as_ref()),
        ("cost", fix.and_then(|fix| fix.cost.as_ref()), None),
        ("impact", Some(&finding.impact.label), None),
    ];
    let verify = (0..).zip(&finding.verify).map(|(at, text)| ("verify", Some(text), messages.verify.get::<usize>(at)));
    let others = (finding.caveats.iter().map(|text| ("caveat", text)))
        .chain(finding.queries.iter().filter_map(|query| Some(("note", query.note.as_ref()?))))
        .chain(finding.metrics.iter().map(|metric| ("metric", &metric.label)))
        .map(|(field, text)| (field, Some(text), None));
    let recorded = |text: &str, own: Option<&Message>| {
        own.into_iter().chain(&messages.other).any(|recipe| recipe.matches_rendering(text))
    };
    (own.into_iter().chain(verify).chain(others))
        .filter_map(|(field, text, own)| Some((field, text.filter(|text| !text.is_empty())?, own)))
        .filter(|(_, text, own)| !recorded(text, *own))
        .map(|(field, text, _)| format!("{field}: {text:?}"))
        .collect()
}

/// Text arguments that a shared copy withholds, and why. Every other argument is a name or has a type.
pub const WITHHELD_ARGUMENTS: &[(&str, &str)] = &[
    ("database", "a database's name is private"),
    ("expression", "an expression can hold a value"),
    ("label", "a file's name is private"),
    ("node", "a server's name is private"),
    ("parameters", "a statement's parameters can hold a value"),
    ("predicate", "a condition can hold a value"),
    ("request", "a request is someone's own"),
    ("sample", "a statement can hold a value"),
    ("session", "a session is someone's own"),
    ("statement", "a statement can hold a value"),
    ("subject", "a database's name is private"),
];

/// Text arguments nobody sorted into [`NAMES`] and [`WITHHELD_ARGUMENTS`], and numbers without a type. A shared copy
/// withholds them, and nobody would notice. `is_id` knows the IDs of queries and plans, which are no measurements.
pub fn unsorted_arguments(messages: &FindingMessages, is_id: impl Fn(&str) -> bool) -> Vec<String> {
    let texts = messages.metric_texts.values().filter_map(|value| match value {
        MessageValue::Message(message) => Some(&**message),
        _ => None,
    });
    let own = [&messages.title, &messages.summary, &messages.fix_summary].into_iter().flatten();
    let mut unsorted = Vec::new();
    for recipe in own.chain(&messages.verify).chain(&messages.other).chain(texts) {
        redact_message_with(&mut recipe.clone(), &mut |name, value| {
            let withheld = WITHHELD_ARGUMENTS.iter().any(|(withheld, _)| *withheld == name);
            if !withheld && !is_id(value) && value.replace(',', "").parse::<f64>().is_ok() {
                unsorted.push(format!("`format::digits` gives {name} = {value} its type in {:?}", recipe.render()));
            } else if !withheld && !value.is_empty() && !NAMES.contains(&name) {
                unsorted.push(format!("is {name} = {value} a name or private in {:?}?", recipe.render()));
            }
            value.to_owned()
        });
    }
    unsorted
}

/// The check reports this one finding and nothing else. [`checks_without_a_scan`] looks for these calls.
#[track_caller]
pub fn assert_reports(finding: &str, severity: Severity, found: Vec<Finding>) {
    let found: Vec<_> = found.iter().map(|finding| (finding.id.as_str(), finding.severity)).collect();
    assert_eq!(found, [(finding, severity)]);
}

/// How bad the one thing a check found is, or that it found nothing.
#[track_caller]
pub fn severity(found: Vec<Finding>) -> Option<Severity> {
    assert!(found.len() <= 1, "{} findings", found.len());
    found.first().map(|finding| finding.severity)
}

/// The checks a package declares and never passes to [`assert_reports`]. Reading the sources also finds a check that was
/// written but never registered.
pub fn checks_without_a_scan(package: &str) -> Vec<String> {
    let sources = sources(&Path::new(package).join("src"));
    let reported: BTreeSet<_> = sources.iter().flat_map(|source| reported(source)).collect();
    let declared: BTreeSet<_> = sources.iter().flat_map(|source| declared(source)).collect();
    assert!(!declared.is_empty(), "no check is declared in {package}");
    declared.difference(&reported).map(|check| check.to_string()).collect()
}

fn sources(directory: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(sources(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(fs::read_to_string(path).unwrap());
        }
    }
    found
}

/// A declaration parses its ID and expects it to be valid. The ID is written there or in a constant beside it. Each
/// engine judges its own settings under the one ID that Check Kit declares for them.
fn declared(source: &str) -> impl Iterator<Item = &str> {
    let settings = source.contains("culprit_check_kit::settings::CONFIGURATION").then_some("config");
    let calls = source.split("CheckId::parse(").skip(1).filter_map(|call| call.split_once(')'));
    let expected = calls.filter(|(_, then)| then.starts_with(".expect("));
    let own = expected.map(move |(id, _)| match id.strip_prefix('"') {
        Some(id) => id.strip_suffix('"').expect("a literal ID"),
        None => {
            let constant = source.split_once("const ID: &str = \"").expect("an ID is a literal or `const ID`").1;
            constant.split('"').next().unwrap()
        }
    });
    own.chain(settings)
}

fn reported(source: &str) -> impl Iterator<Item = &str> {
    let calls = source.split("assert_reports(").skip(1);
    calls.filter_map(|finding| finding.trim_start().strip_prefix('"')?.split(':').next())
}
