//! Run one check on a fixture, and find the checks of a package that no fixture makes report.

use std::{collections::BTreeSet, fs, path::Path};

use culprit_model::finding::{
    Actionability, Category, Confidence, Finding, FindingFacts, FindingMessages, Impact, Subject, SubjectKind,
    VerificationBasis,
};
use culprit_model::i18n::{Message, MessageValue};
use culprit_model::redact::{redact_message_with, shows_argument};
use culprit_model::{CheckId, FindingId, Severity};

use super::{
    FixtureScan,
    measurements::{MAY_SHOW_AS_LOW, SETTING},
};
use crate::{Check, Findings, ListedCheck, SharedCheck};

#[cfg(test)]
mod tests;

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
    assert_eq!(full.unrun, None, "the check says nothing about the whole scan");
    fixture.roster().admit_value(&full.found).unwrap();
    let (mut problems, mut unrun) = (Vec::new(), Vec::new());
    let lesser = fixture.without_each_measurement();
    for (lost, less) in &lesser {
        let less = prepare(less);
        match &less.unrun {
            Some(why) => unrun.push(format!("without {lost}: {why}")),
            None => problems.extend(unfounded(&full, &less, lost).map(|problem| format!("{problem} without {lost}"))),
        }
    }
    let (ran, all) = (lesser.len() - unrun.len(), lesser.len());
    let hint = "a check that is bound to one scan's rows is run by `findings_prepared`";
    assert!(
        ran > 0 || !fixture.unwritable_sections().is_empty(),
        "the check ran on {ran} of {all} scans with less evidence; {hint}\n{}",
        unrun.join("\n")
    );
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    for finding in &full.found {
        let messages = &finding.facts.messages;
        let unsorted = unsorted_arguments(messages);
        assert!(unsorted.is_empty(), "{}: {unsorted:?}", finding.id);
        let lost = without_a_recipe(finding, messages);
        assert!(lost.is_empty(), "{}: a shared copy withholds these texts whole: {lost:?}", finding.id);
    }
    full.found
}

/// One run of a check.
pub struct Run {
    found: Vec<Finding>,
    unlisted: Vec<FindingId>,
    /// Finding nothing would mean that nothing is wrong.
    looked: bool,
    /// Why the check said nothing at all.
    unrun: Option<String>,
}

impl Run {
    fn without(why: String) -> Self {
        Self { found: Vec::new(), unlisted: Vec::new(), looked: false, unrun: Some(why) }
    }
}

pub fn run(fixture: &FixtureScan, check: &dyn Check) -> Run {
    let (scan, declaration) = (fixture.scan(), check.declaration());
    if !scan.runs(declaration) {
        // Production doesn't run it either.
        return Run::without(format!("{} is not for this scan", declaration.id));
    }
    match check.run(&scan) {
        Ok(Findings { listed: found, unlisted, .. }) => {
            Run { found, unlisted, looked: declaration.can_assess_absence(&scan), unrun: None }
        }
        Err(refused) => Run::without(format!("{refused:?}")),
    }
}

/// How a finding claims more than the same finding did `before`. One that got less severe claims something else, so how
/// sure it is of that can't be compared.
pub fn claims_more<Facts>(before: &Finding<Facts>, now: &Finding<Facts>) -> Option<String> {
    if now.severity > before.severity {
        Some(format!("{} goes from {:?} to {:?}", now.id, before.severity, now.severity))
    } else if now.severity == before.severity && now.confidence > before.confidence {
        Some(format!("{} gets surer, from {:?} to {:?}", now.id, before.confidence, now.confidence))
    } else {
        None
    }
}

/// What a check says with less evidence that it didn't say with more. A finding that needed the evidence may leave its
/// place to one that is no worse.
fn unfounded(more: &Run, less: &Run, lost: &str) -> impl Iterator<Item = String> {
    let find = |run: &Run, finding: &Finding| run.found.iter().find(|other| other.id == finding.id).cloned();
    let left = more.found.iter().filter(|before| find(less, before).is_none()).map(|before| before.severity).max();
    let may_show = (MAY_SHOW_AS_LOW.contains(&lost) || lost.starts_with(SETTING)).then_some(Severity::Low);
    let said_more = less.found.iter().filter_map(move |now| match find(more, now) {
        Some(before) => claims_more(&before, now),
        None if Some(now.severity) > left.max(may_show) => Some(format!("{} appears, {:?}", now.id, now.severity)),
        _ => None,
    });
    let gone = more
        .found
        .iter()
        .filter(move |before| less.looked && find(less, before).is_none() && !less.unlisted.contains(&before.id));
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

/// Text arguments that a shared copy withholds, and why. Every other argument names something or has a type.
pub const WITHHELD_ARGUMENTS: &[(&str, &str)] = &[
    ("bound", "the end of a partition is a value of its key"),
    ("context", "the parameters that a plan was compiled with are values"),
    ("date", "only the day on which a partition ends is a plain text, and it's a value of its key"),
];

/// Text arguments that neither [`shows_argument`] nor [`WITHHELD_ARGUMENTS`] knows, which a number without a type also
/// is. A shared copy withholds them, and nobody would notice.
pub fn unsorted_arguments(messages: &FindingMessages) -> Vec<String> {
    let texts = messages.metric_texts.values().filter_map(|value| match value {
        MessageValue::Message(message) => Some(&**message),
        _ => None,
    });
    let own = [&messages.title, &messages.summary, &messages.fix_summary].into_iter().flatten();
    own.chain(&messages.verify).chain(&messages.other).chain(texts).flat_map(unsorted_in).collect()
}

/// As [`unsorted_arguments`], for one sentence.
pub fn unsorted_in(recipe: &Message) -> Vec<String> {
    let mut unsorted = Vec::new();
    redact_message_with(&mut recipe.clone(), &mut |name, value| {
        let withheld = WITHHELD_ARGUMENTS.iter().any(|(withheld, _)| *withheld == name);
        if !withheld && !value.is_empty() && !shows_argument(name) {
            let said = recipe.render();
            unsorted.push(format!("is {name} = {value} a name, a value or a number for `format` in {said:?}?"));
        }
        value.to_owned()
    });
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

/// The checks a package decides and never passes to [`assert_reports`]: its own, by the list that names them, and the
/// shared ones that it decides for its engine.
pub fn checks_without_a_scan(package: &str, own: &[impl ListedCheck], shared: &[SharedCheck]) -> Vec<&'static str> {
    assert!(!own.is_empty(), "{package} lists no check");
    let sources = sources(&Path::new(package).join("src"));
    let reported: BTreeSet<_> = sources.iter().flat_map(|source| reported(source)).collect();
    let decided = own.iter().map(|check| check.name()).chain(shared.iter().map(|check| check.name()));
    decided.filter(|check| !reported.contains(check)).collect()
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

fn reported(source: &str) -> impl Iterator<Item = &str> {
    let calls = source.split("assert_reports(").skip(1);
    calls.filter_map(|finding| finding.trim_start().strip_prefix('"')?.split(':').next())
}
