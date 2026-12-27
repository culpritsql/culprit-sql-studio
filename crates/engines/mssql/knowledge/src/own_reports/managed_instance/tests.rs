use super::super::tests::{granted_policy, redacted_policy};
use super::*;
use crate::test_support::{
    managed_instance::{history, measurement},
    memory_failures,
};
use culprit_model::i18n::ReportText;

/// Who answered, and the receipts of what they said. A reader of the history needs none of it.
const PRIVATE: [&str; 7] = [
    "current_reader",
    "private-current-machine",
    "private-current-instance",
    "private-current-process",
    "manifest_sha256",
    "payload_sha256",
    "positions",
];

type Fact = MssqlFact<(), (), ()>;

fn read(
    scope: &Fact,
    rows: &[MssqlManagedInstanceResourceSample],
    complete: bool,
) -> Result<ManagedInstanceResourceReport> {
    let rows = rows.iter().collect();
    match saved(&SavedHistory { source: "of-the-test", scope, rows, complete })? {
        MssqlReport::ManagedInstanceResources(report) => Ok(*report),
        other => panic!("{other:?}"),
    }
}

fn scope() -> Fact {
    MssqlFact::MssqlManagedInstanceResourcesScope(Box::new(history()))
}

fn report() -> ManagedInstanceResourceReport {
    read(&scope(), &[measurement()], true).unwrap()
}

fn json(report: &ManagedInstanceResourceReport) -> Value {
    shown(report, granted_policy())
}

#[test]
fn a_saved_history_is_explained_only_with_all_its_intervals_or_as_a_part_of_them() {
    assert_eq!(report().observed_rows, 1);
    let part = read(&scope(), &[], false).unwrap();
    assert_eq!((part.recorded_rows, part.observed_rows, part.read_complete), (Some(1), 0, false));
    assert_eq!(part.source_state, SourceState::Partial);
    assert!(read(&scope(), &[], true).is_err(), "it recorded one interval");
    assert!(read(&scope(), &[measurement(), measurement()], true).is_err());
    let of_something_else = MssqlFact::MssqlOutOfMemory(Box::new(memory_failures::observation()));
    assert!(read(&of_something_else, &[measurement()], true).is_err());
}

#[test]
fn text_and_json_keep_wide_totals_exact_and_name_nobody_who_answered() {
    let report = report();
    let (text, value) = (text(&report), json(&report));
    for exact in ["9007199254740993", "9007199254740992.25", &report.investigation, &report.verify, &report.title] {
        assert!(text.contains(exact), "{exact}");
    }
    assert_eq!(value["scope"], "shared-instance-history");
    assert_eq!(value["from"], "2020-01-01T06:00:00Z");
    assert_eq!(value["observed_at"], "2020-01-01T06:10:00Z");
    assert_eq!(value["intervals"][0]["fields"][4]["native_value"], "9007199254740993");
    assert_eq!(value["intervals"][0]["fields"][5]["native_value"], "9223372036854775807");
    for private in PRIVATE {
        assert!(!text.contains(private) && !value.to_string().contains(private), "{private}");
    }
}

#[test]
fn a_history_that_nobody_could_read_has_no_interval_and_no_number() {
    let mut withdrawn = report();
    withdrawn.source_state = SourceState::Unavailable;
    assert!(json(&withdrawn)["intervals"].as_array().unwrap().is_empty());
    assert!(!text(&withdrawn).contains("9007199254740993"));
    let value = json(&unavailable(&message!("view.mi_resources.invalid")));
    for unknown in ["native_rows", "recorded_rows", "observed_at", "from"] {
        assert!(value[unknown].is_null(), "{unknown}");
    }
}

#[test]
fn both_show_only_the_first_intervals_and_escape_what_the_server_calls_itself() {
    let mut report = report();
    report.intervals[0].fields[8].value = Some("line\n\u{1b}[31m\u{1f33f}<script>".repeat(300));
    report.intervals = vec![report.intervals[0].clone(); 4];
    let (text, value) = (text(&report), json(&report));
    assert_eq!(value["intervals"].as_array().unwrap().len(), INTERVAL_LIMIT);
    assert_eq!(value["intervals_limited"], true);
    let name = value["intervals"][0]["fields"][8]["value"].as_str().unwrap();
    assert_eq!(name.chars().count(), TEXT_LIMIT);
    assert!(text.contains("\\n") && !text.contains('\u{1b}') && !text.contains("line\n"));
    for shown in [text, value.to_string()] {
        assert!(!shown.contains('\u{fffd}'));
    }
}

#[test]
fn an_agent_sees_the_name_of_the_instance_and_not_a_reason_that_nobody_worded() {
    let mut report = report();
    let fields = &mut report.intervals[0].fields;
    fields[7].missing_reason = Some(message!("view.mi_resources.field_permission").into());
    fields[8].value = Some("shop-instance".into());
    fields[8].missing_reason = Some(ReportText::display_only("CANARY_MI_MISSING_REASON"));
    let value = shown(&report, redacted_policy());
    let fields = &value["intervals"][0]["fields"];
    assert_eq!(fields[4]["native_value"], "9007199254740993");
    assert_eq!(fields[7]["missing_reason"], t!("view.mi_resources.field_permission"));
    assert_eq!(fields[8]["value"], "shop-instance");
    assert!(!value.to_string().contains("CANARY_MI_MISSING_REASON"));
    // The machine with the capture has an operator, who sees everything.
    let own = local(&MssqlReport::ManagedInstanceResources(Box::new(report)), None).unwrap();
    assert_eq!(own["intervals"][0]["fields"][8]["missing_reason"], "CANARY_MI_MISSING_REASON");
}
