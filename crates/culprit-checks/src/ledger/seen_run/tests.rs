use super::{
    super::{HoursBefore, Ledger, is_history_of, tests::Saved, usual_run},
    *,
};
use culprit_model::{
    ActivityKey, NativeActivityIdentity, NativeIdentity, request_code::CodeIdentity, workload::family::WorkExtent,
};

fn procedure(name: &str) -> RunKey {
    RunKey::Code { id: CodeIdentity::new(NativeIdentity::new(name)) }
}

fn run(seen_at: &str, minutes: u64, keys: &[RunKey]) -> LongRequest {
    let id = |id: &str| NativeActivityIdentity { id: id.into(), generation: seen_at.into() };
    LongRequest {
        request: ActivityKey { session: id("60"), request: Some(id("1")), transaction: None },
        keys: keys.to_vec(),
        longest_ms: Counter::new(minutes * 60_000),
        locked_ms: Counter::new(0),
        seen_at: UtcInstant::parse(seen_at).unwrap(),
        usual: None,
        always_in: None,
    }
}

fn first(run: &LongRequest) -> HourPage {
    with_run(None, &scope_of_polls("shop"), run).unwrap().unwrap()
}

#[test]
fn a_run_belongs_to_the_hour_in_which_it_began() {
    let page = first(&run("2030-05-06T02:10:00Z", 40, &[procedure("load")]));
    assert_eq!(page.hour, UtcHour::containing(&UtcInstant::parse("2030-05-06T01:30:00Z").unwrap()));
    assert_eq!(page.covered.parts(), [(1_800, 3_600)]);
    let page = first(&run("2030-05-06T01:40:00Z", 10, &[procedure("load")]));
    assert_eq!(page.covered.parts(), [(1_800, 2_401)]);
}

#[test]
fn an_hour_keeps_the_longest_run_and_the_same_run_again_changes_nothing() {
    let scope = scope_of_polls("shop");
    let long = run("2030-05-06T01:40:00Z", 10, &[procedure("load")]);
    let page = first(&long);
    assert_eq!(with_run(Some(page.clone()), &scope, &long).unwrap(), None);
    let short = run("2030-05-06T01:50:00Z", 5, &[procedure("load")]);
    assert_eq!(with_run(Some(page.clone()), &scope, &short).unwrap(), None);
    let longer = run("2030-05-06T01:55:00Z", 20, &[procedure("load"), procedure("clean")]);
    let page = with_run(Some(page), &scope, &longer).unwrap().unwrap();
    let sizes: Vec<_> = page.entries.values().map(|value| value.size()).collect();
    assert_eq!(sizes, [1_200_000.0; 2]);
}

#[test]
fn a_page_of_other_rules_is_replaced() {
    let old = HourPage { epoch: "seen-runs-0".into(), ..first(&run("2030-05-06T01:40:00Z", 10, &[procedure("load")])) };
    let page = with_run(Some(old), &scope_of_polls("shop"), &run("2030-05-06T01:50:00Z", 5, &[procedure("clean")]));
    assert_eq!(page.unwrap().unwrap().entries.len(), 1);
}

#[test]
fn a_procedure_is_known_from_the_polls_and_its_runs_are_no_part_of_a_history() {
    let page = first(&run("2030-05-06T01:40:00Z", 40, &[procedure("load")]));
    let scope = scope_of_polls("shop");
    assert!(!is_history_of("shop", &scope));
    let window = HoursBefore { before: UtcHour(page.hour.0 + 24), hours: 48 };
    let ledger = [Ledger::open(&Saved(vec![page], vec![]), &scope, window).unwrap()];
    let known = usual_run(&ledger, &procedure("load"), UtcHour(0)).unwrap();
    assert_eq!((known.longest_ms.get(), known.extent, known.limit_ms), (2_400_000, WorkExtent::AtLeast, 4_800_000));
    assert_eq!(usual_run(&ledger, &procedure("clean"), UtcHour(0)), None);
}
