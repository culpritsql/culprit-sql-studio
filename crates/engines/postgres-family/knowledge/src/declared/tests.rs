use super::{
    test_support::{measured, mistaken_costs, sends, too_slow},
    *,
};
use culprit_model::error::SourceRefusal;
use serde_json::json;

const OLD: Release = Release { name: "1", numbers: &[1] };
const NEW: Release = Release { name: "2", numbers: &[2] };
const PRODUCT: Product<u32> = Product { name: "Example", releases: &[OLD, NEW], example: |release| release.numbers[0] };
const LIMIT: CollectionBudget = CollectionBudget { max_queries: 3, ..CollectionBudget::upper_limits() };

struct Read;

const fn recipe(id: &'static str, purpose: RecipePurpose, approval: Approval<Releases>) -> Recipe<Read> {
    Recipe {
        id: ReadId::new(id),
        version: 1,
        purpose,
        subjects: &[RecipeSubject::Database],
        repeats: if purpose.serves(RecipePurpose::Baseline) { Repeats::EverySeconds(60) } else { Repeats::WhenAsked },
        approval,
        on_standby: OnStandby::Answers,
        sources: &["examples"],
        limit: LIMIT,
        rights: &[],
    }
}

/// The second statement is another one on each release, and the old one doesn't have the read at all if it asks for more.
fn statements(limit: &CollectionBudget, server: &u32) -> Result<Vec<String>> {
    Ok(vec!["SELECT 1".into(), format!("SELECT {server} LIMIT {}", limit.max_queries), "SELECT 1".into()])
}

fn since_new(_: &CollectionBudget, server: &u32) -> Result<Vec<String>> {
    if *server < 2 { Err(CollectionStop::InvalidPage.error()) } else { Ok(vec!["SELECT new".into()]) }
}

use RecipePurpose::{Baseline, Investigation};
const READS: &[Declared<u32>] = &[
    Declared::of(recipe("measured", Baseline, Approval::Measured(Releases::Every)), true, statements),
    Declared::of(
        recipe("asked", Investigation, Approval::WithoutNumbers(Releases::Since(NEW), "why")),
        true,
        since_new,
    ),
    Declared::of(recipe("slow", Investigation, Approval::NotYet("Nobody has measured it.")), true, statements),
    Declared::of(recipe("scheduled", Baseline, Approval::NotYet("An operator schedules it.")), true, statements),
    Declared::of(recipe("schema", Investigation, Approval::NotYet("Only a scan has it.")), true, statements),
];

#[test]
fn an_investigation_that_nobody_has_approved_is_one_that_no_case_asks_for() {
    const UNASKED: &[(&str, &[&str])] = &unasked::<_, { count_unasked(READS) }>(READS);
    let expected: [(&str, &[&str]); 2] = [("Nobody has measured it.", &["slow"]), ("Only a scan has it.", &["schema"])];
    assert_eq!(UNASKED, expected);
}

#[test]
fn the_policy_signs_each_statement_once_and_only_for_the_releases_that_it_covers() {
    let signed = |at: usize| PRODUCT.guarded_templates(&READS[at]).ok();
    assert_eq!(signed(0).unwrap(), ["SELECT 1", "SELECT 1 LIMIT 3", "SELECT 2 LIMIT 3"]);
    assert_eq!(signed(1).unwrap(), ["SELECT new"]);
    assert_eq!([2, 3, 4].map(signed), [const { None }; 3]);
    assert_eq!(READS.iter().map(Declared::is_guarded).collect::<Vec<_>>(), [true, true, false, false, false]);
    assert_eq!(approved(READS, "asked"), Releases::Since(NEW));
    assert_eq!([approved(READS, "slow"), approved(READS, "unknown")], [Releases::NONE; 2]);
    let sent = PRODUCT.sent(READS);
    assert_eq!((sent[0].statements.len(), &sent[1].statements), (6, &vec!["SELECT new".to_owned()]));
}

#[test]
fn a_server_outside_the_approval_is_refused_and_a_person_may_read_every_one() {
    let refused = PRODUCT.admit(Some(Releases::Since(NEW)), &[1, 7]).unwrap_err();
    let expected = SourceRefusal::unapproved_release("Example 1.7", &["Example 2"]);
    assert_eq!(refused.diagnostic().unwrap().refusal, Some(expected));
    assert!(PRODUCT.admit(Some(Releases::Since(NEW)), &[3]).is_ok() && PRODUCT.admit(None, &[1]).is_ok());
}

#[test]
fn a_cost_is_about_todays_statements_and_an_approval_without_one_says_why() {
    let number = json!({"answered": true, "server": "s", "measured_on": "2026-12-27", "emulated_cpu": false});
    let entry =
        |at: usize, release| json!({"statements": sends(&PRODUCT, &READS[at], release), "sizes": {"small": number}});
    let mistakes = |reads: serde_json::Value| {
        let file = json!({"reads": reads}).to_string();
        mistaken_costs(&PRODUCT, READS, &measured(&PRODUCT, &[("2", &file)]))
    };
    assert_eq!(mistakes(json!({"measured": entry(0, &NEW)})), [""; 0]);
    let of_old = mistakes(json!({"measured": entry(0, &OLD)}));
    assert!(of_old.len() == 2 && of_old.iter().all(|mistake| mistake.contains("sends other statements")), "{of_old:?}");
    let without = mistakes(json!({}));
    assert_eq!(without, ["measured was measured on no release"; 2]);
    let needless = mistakes(json!({"measured": entry(0, &NEW), "asked": entry(1, &NEW)}));
    assert!(needless.len() == 1 && needless[0].starts_with("asked has its numbers now"), "{needless:?}");
    let taking = |mut entry: serde_json::Value, ms: u64| {
        entry["sizes"]["small"]["slowest_ms"] = json!(ms);
        entry
    };
    let asked = |ms| mistakes(json!({"measured": entry(0, &NEW), "asked": taking(entry(1, &NEW), ms)}));
    assert_eq!((asked(500).len(), asked(501)), (1, vec![]), "a slow statement is a reason");
    let slow = |ms| mistakes(json!({"measured": taking(entry(0, &NEW), ms)}));
    let unexplained = ["measured has a statement of 501 ms at small on 2, and its approval doesn't say why"];
    assert_eq!((slow(500), slow(501)), (vec![], unexplained.map(str::to_owned).to_vec()));
    let file = json!({"reads": {"asked": taking(entry(1, &NEW), 501), "measured": taking(entry(0, &NEW), 500)}});
    assert_eq!(too_slow(&[(NEW, file)]), [("asked", "a statement of 501 ms at small on 2".to_owned())]);
    let unknown = mistakes(json!({"measured": entry(0, &NEW), "gone": entry(0, &NEW)}));
    assert_eq!(unknown, ["gone has numbers on 2, and nobody declares it"]);
    let mut homeless = entry(0, &NEW);
    homeless["sizes"]["small"]["server"] = json!("");
    assert_eq!(mistakes(json!({"measured": homeless})), ["measured doesn't say where its numbers on 2 are from"]);
}
