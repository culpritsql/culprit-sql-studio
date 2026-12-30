//! Each kind of case of each engine opens with the standard schedule, without a read that somebody adds by hand. The real
//! plan is asked here. An engine only says which read shows a kind first.
use super::*;
use culprit_protocol::recipes::Opener;
use not_scheduled::NOT_SCHEDULED;
use std::collections::BTreeMap;

mod not_scheduled;

/// Every kind that can't open, with the read that would show it first.
fn unopened(engine: &culprit_model::EngineId) -> BTreeSet<(String, &'static str)> {
    let registration = || crate::registry::registration(engine.clone()).unwrap();
    let (questions, declared) = (registration().questions(), registration());
    let recipes = declared.telemetry_recipes();
    let opening = questions.opening_reads();
    let openers = recipes.iter().filter(|recipe| opening.contains_key(recipe.id.as_str()));
    let mut missing = BTreeSet::new();
    let subjects = distinct(openers.flat_map(|recipe| recipe.subjects.iter().copied()));
    for subject in subjects.into_iter().filter(|subject| *subject != RecipeSubject::DatabaseWhenAsked) {
        let root = tempfile::tempdir().unwrap();
        let (config, workspace) = without_configured_budget(root.path(), registration(), &[subject]);
        let plan = Enrollment::resolve(&workspace, &config).unwrap();
        let is_scheduled = |id: &str| plan.summary.automatic.iter().any(|read| read.recipe_id == id);
        let of_the_subject =
            |id: &str| recipes.iter().find(|recipe| recipe.id == id && recipe.subjects.contains(&subject));
        let is_answered = |id: &str| {
            of_the_subject(id).is_some_and(|recipe| {
                recipe.purpose == RecipePurpose::Investigation && recipe.admission != RecipeAdmission::Unqualified
            })
        };
        for (opener, kind) in questions.unopened(is_scheduled, is_answered) {
            match opener {
                // Another subject has this read.
                Opener::Read(id, _) if of_the_subject(id).is_none() => {}
                Opener::Read(id, _) => drop(missing.insert((id.to_owned(), kind))),
                Opener::LogFile => drop(missing.insert(("the log file".to_owned(), kind))),
                Opener::Nothing { .. } => unreachable!("nothing can be missing for it"),
            }
        }
    }
    missing
}

#[test]
fn every_kind_of_case_opens_with_the_standard_schedule_or_its_read_is_listed_with_the_reason() {
    let mut found = BTreeSet::new();
    let mut opened = 0;
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let Ok(registration) = crate::registry::registration(owner.id()) else { continue };
        opened += registration.questions().opening_reads().len();
        found.extend(unopened(&owner.id()).into_iter().map(|(read, kind)| (owner.id().to_string(), read, kind)));
    }
    assert!(opened > 0);
    let listed: BTreeSet<_> = NOT_SCHEDULED
        .iter()
        .flat_map(|(engine, read, _, kinds)| kinds.iter().map(|kind| (engine.to_string(), (*read).to_owned(), *kind)))
        .collect();
    let new: Vec<_> = found.difference(&listed).collect();
    assert!(new.is_empty(), "no scheduled read opens these. Schedule the read, or list it with the reason: {new:#?}");
    let solved: Vec<_> = listed.difference(&found).collect();
    assert!(solved.is_empty(), "these open by themselves now, or are gone. Take them off the list: {solved:#?}");
}

/// The reads whose cut lists can still lose the rows in trouble, and what repairs them. The other reads of the same engine
/// have no excuse.
const LOSES_TROUBLE: &[(&str, &str, &str)] =
    &[("clickhouse", "clickhouse.operational", "ClickHouse's cut lists have a pull request of their own.")];

/// Whichever rows a list has to leave out when it is cut, they aren't those that would open a case.
#[test]
fn a_cut_list_still_has_the_rows_that_open_a_case() {
    let mut mistakes = BTreeMap::new();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let Ok(registration) = crate::registry::registration(owner.id()) else { continue };
        let found = registration.questions().lists_that_lose_trouble().unwrap();
        if !found.is_empty() {
            mistakes.insert(owner.id().to_string(), found);
        }
    }
    for (engine, read, reason) in LOSES_TROUBLE {
        let of_the_engine = mistakes.remove(*engine).unwrap_or_default();
        let (excused, others): (Vec<_>, Vec<_>) =
            of_the_engine.into_iter().partition(|mistake| mistake.starts_with(&format!("{read}: ")));
        assert!(!excused.is_empty(), "{read} is repaired. Take it off the list: {reason}");
        if !others.is_empty() {
            mistakes.insert((*engine).to_owned(), others);
        }
    }
    assert!(
        mistakes.is_empty(),
        "say at each opener which rows come first, and let its statements do so: {mistakes:#?}"
    );
}
