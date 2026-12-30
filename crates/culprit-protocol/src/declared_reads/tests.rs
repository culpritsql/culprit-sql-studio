use super::{
    test_support::{CUSTOMER_VALUE, Promises},
    *,
};
use crate::{DefinitionContentKind, DefinitionFields};
use culprit_model::{
    MeasurementScope, Result, Source,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use serde::{Deserialize, Serialize};

/// A row whose read makes one mistake. `MISTAKE` says which.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Rule<const MISTAKE: u8> {
    name: String,
    text: DefinitionPayload,
}

const NONE: u8 = 0;
const MASKS_NOTHING: u8 = 1;
const FORGETS_THE_TEXT: u8 = 2;
const SAME_KEY: u8 = 3;
const NEVER_VALID: u8 = 4;
const OTHER_PLACE: u8 = 5;

impl<const MISTAKE: u8> ReadRow for Rule<MISTAKE> {
    const TEXTS: Texts<Self> = if MISTAKE == FORGETS_THE_TEXT {
        Texts::None
    } else {
        Texts::Masked(&[MaskedText {
            kind: DefinitionContentKind::Expression,
            at: if MISTAKE == OTHER_PLACE { "name" } else { "text" },
            text: |rule| Some(&rule.text),
            mask: |rule, grammar| rule.text.redact_for_grammar(grammar),
        }])
    };
    const SHARED: Shared = Shared::Never;
    const SCOPE: MeasurementScope = MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        Ok(if MISTAKE == SAME_KEY { "rule".into() } else { self.name.clone() })
    }

    fn is_valid(&self) -> bool {
        MISTAKE != NEVER_VALID && !self.name.is_empty()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
enum Fact<const MISTAKE: u8> {
    OfAScan,
    Rule(Box<Rule<MISTAKE>>),
}

struct Rules;
impl Rules {
    const SOURCES: &'static [&'static str] = &["rules"];
}

crate::rows_of_reads! { impl[const MISTAKE: u8] Fact<MISTAKE> { Rule of Rules } }

fn rule<const MISTAKE: u8>(name: &str) -> Fact<MISTAKE> {
    Fact::Rule(Box::new(Rule { name: name.into(), text: masked() }))
}

fn masked() -> DefinitionPayload {
    DefinitionPayload::from_redacted_text("tenant = '…'".into())
}

fn recorded(fact: &impl RowsOfReads) -> DefinitionFields<'_, 'static> {
    let mut fields = DefinitionFields::new("");
    fact.read_row().unwrap().record_texts(&mut fields);
    fields
}

/// What the test of every engine says about a read with this mistake.
fn played<const MISTAKE: u8>() -> Vec<String> {
    let (mut promises, row) = (Promises::default(), rule::<MISTAKE>("visible"));
    promises.keeps(
        "a server",
        "visible",
        &row,
        recorded(&row),
        // A row masks with the grammar of its engine, and no engine is here.
        |fact| {
            let Fact::Rule(rule) = fact else { unreachable!() };
            assert!(serde_json::to_string(&rule.text).unwrap().contains(CUSTOMER_VALUE), "it gets a text to mask");
            if MISTAKE != MASKS_NOTHING {
                rule.text = masked();
            }
        },
    );
    promises.finish("rules")
}

#[test]
fn the_test_of_every_engine_finds_each_mistake_in_a_read_without_tests_of_its_own() {
    assert_eq!(played::<NONE>(), [""; 0]);
    for (found, says) in [
        (played::<MASKS_NOTHING>(), "a masked row still shows a customer's value"),
        (played::<FORGETS_THE_TEXT>(), "its read declares none there"),
        (played::<SAME_KEY>(), "the row says that its key is"),
        (played::<NEVER_VALID>(), "its own row is invalid"),
        (played::<OTHER_PLACE>(), "its read declares none there"),
    ] {
        assert!(found.iter().any(|found| found.contains(says)), "{says}: {found:?}");
    }
}

#[test]
fn a_recording_without_the_text_that_a_read_masks_proves_nothing() {
    let Fact::Rule(mut row) = rule::<NONE>("visible") else { unreachable!() };
    row.text = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    let mut promises = Promises::default();
    let fact = Fact::Rule(row);
    promises.keeps("a server", "visible", &fact, recorded(&fact), |_| {});
    assert_eq!(promises.finish("rules"), ["rules masks text, and no recording has a text there"]);
}

#[test]
fn only_a_row_of_the_table_is_read_from_its_source_and_under_its_key() {
    let row = rule::<NONE>("visible");
    assert!(row.is_read_from("rules") && !row.is_read_from("other") && !Fact::<NONE>::OfAScan.is_read_from("rules"));
    assert!(row.is_read_as("visible") && !row.is_read_as("other") && !Fact::<NONE>::OfAScan.is_read_as("visible"));
    assert!(!rule::<NEVER_VALID>("visible").is_read_from("rules"));
}

const fn listed(id: &'static str, purpose: RecipePurpose, sources: &'static [&'static str]) -> ListedRead {
    ListedRead { id, purpose, on_standby: OnStandby::Answers, subjects: &[RecipeSubject::Database], sources }
}

const READS: [ListedRead; 3] = [
    listed("rules", RecipePurpose::Baseline, &["rules", "waits"]),
    listed("one-rule", RecipePurpose::Investigation, &["rules"]),
    listed("locks", RecipePurpose::Investigation, &["locks"]),
];

#[test]
fn the_lists_that_nobody_writes_by_hand_come_from_the_table() {
    const ASKED: [&str; count_when_asked(&READS)] = when_asked(&READS);
    assert_eq!(ASKED, ["one-rule", "locks"]);
    const WAITS: Source = Source { name: "waits", ..Source::QUERY_LOG };
    const ARCHIVE: ArchiveSources = ArchiveSources { scan: &[WAITS], independent: &[], additional: &[] };
    const OUTSIDE: [&str; count_outside_archive(&READS, &ARCHIVE)] = outside_archive(&READS, &ARCHIVE);
    assert_eq!(OUTSIDE, ["rules", "locks"]);
}

#[test]
fn a_read_can_only_repeat_as_its_purpose_and_its_dataset_allow() {
    use RecipePurpose::{Baseline, Investigation};
    let fits = |repeats: Repeats, purpose, own| std::panic::catch_unwind(|| repeats.assert_fits(purpose, own)).is_ok();
    for (repeats, purpose, own, expected) in [
        (Repeats::EverySeconds(300), Baseline, true, true),
        (Repeats::AsForEveryEngine, Baseline, false, true),
        (Repeats::WhenAsked, Investigation, true, true),
        (Repeats::WhenAsked, Baseline, true, false),
        (Repeats::EverySeconds(300), Investigation, true, false),
        (Repeats::EverySeconds(300), Baseline, false, false),
        (Repeats::EverySeconds(0), Baseline, true, false),
        (Repeats::AsForEveryEngine, Baseline, true, false),
    ] {
        assert_eq!(fits(repeats, purpose, own), expected, "{repeats:?} {purpose:?} {own}");
    }
    assert_eq!((Repeats::EverySeconds(300).seconds(), Repeats::WhenAsked.seconds()), (Some(300), None));
}

#[test]
fn an_approval_names_its_servers_and_a_read_without_one_says_why() {
    assert_eq!(Approval::Measured([14, 18]).servers(), Some([14, 18]));
    assert_eq!(Approval::WithoutNumbers([14], "approved before").servers(), Some([14]));
    assert_eq!(Approval::<[u32; 1]>::NotYet("not measured yet").servers(), None);
}
