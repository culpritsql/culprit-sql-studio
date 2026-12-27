use super::*;
use crate::{StateSourceCoverage, coverage::read_outcome, error_detail::CollectionStop};

fn queue(id: &str) -> NativeIdentity {
    NativeIdentity::new(id)
}

fn unlisted(id: &str, amounts: &[u64]) -> Option<UnlistedReservations> {
    UnlistedReservations::of(&queue(id), amounts.iter().copied().map(Counter::new))
}

fn hidden(counted: Vec<UnlistedReservations>, others_are_hidden: bool) -> UnlistedQueryMemory {
    UnlistedQueryMemory { counted, at_least: false, others_are_hidden, unread_queues: None }
}

#[test]
fn a_sum_of_nobody_is_no_gap() {
    assert_eq!(unlisted("2", &[]), None);
    let one = unlisted("2", &[5_000_000, 300_000_000]).unwrap();
    assert_eq!((one.requests, one.reserved_bytes.get(), one.most_each.get()), (2, 305_000_000, 300_000_000));
    assert_eq!(hidden(Vec::new(), false).gap(), None);
    assert!(hidden(Vec::new(), true).gap().is_some());
}

#[test]
fn only_those_of_the_same_queue_are_told() {
    let counted = vec![unlisted("2", &[1 << 20, 1 << 20]).unwrap(), unlisted("3", &[1 << 30]).unwrap()];
    let gap = hidden(counted, false).gap().unwrap();
    assert_eq!(gap.unlisted_in(&queue("3")).unwrap().requests, 1);
    assert_eq!(gap.unlisted_in(&queue("4")), None);
    let said = |of: Option<&str>| gap.message(of.map(queue).as_ref()).map(|said| said.render());
    let of_two = said(Some("2")).unwrap();
    assert!(of_two.starts_with("2 requests that aren't listed had 2.0 MB of the memory for queries"), "{of_two}");
    assert!(!of_two.contains("1.0 GB") && said(None).unwrap().contains("1.0 GB"));
    assert_eq!(said(Some("4")), None);
}

/// The list of the server has a limit of its own.
#[test]
fn a_list_that_ended_early_gives_only_the_least_numbers() {
    let counted = vec![unlisted("2", &[1 << 20, 1 << 20]).unwrap()];
    let gap = UnlistedQueryMemory { at_least: true, ..hidden(counted, false) }.gap().unwrap();
    assert!(gap.is_least());
    let said = gap.message(None).unwrap().render();
    assert!(said.starts_with("At least 2 requests that aren't listed had 2.0 MB or more"), "{said}");
}

#[test]
fn sessions_stay_complete_and_say_what_is_missing_about_their_memory() {
    let poll = StateSourceCoverage::collected("sessions".into(), 3);
    assert!(serde_json::to_value(&poll).unwrap().get("query_memory").is_none());
    let late = QueryMemoryGap::Unread(UnreadAnswer::Stopped(CollectionStop::TimedOut));
    let unread = poll.with_query_memory(Some(late.clone()));
    assert!(unread.is_valid() && unread.fully_observed());
    let outcome = read_outcome(&unread, 3, true).unwrap();
    let said = outcome.reason_text().unwrap();
    assert!(said.starts_with("The server didn't show in which queue each request had memory"), "{said}");
    let hidden = unread.with_query_memory(hidden(Vec::new(), true).gap());
    let said = hidden.missing_rows_message().unwrap().render();
    assert!(said.contains("only the requests of its own database"), "{said}");
    let mut part = hidden.clone();
    part.costliest = Some(crate::coverage::CostliestPart { read: 200, of: 400 });
    let said = part.missing_rows_message().unwrap().render();
    assert!(!said.contains("only the requests of its own database"), "it already says how many are missing: {said}");
    let nobody = StateSourceCoverage::collected("sessions".into(), 0);
    assert!(!nobody.with_query_memory(Some(late)).is_valid(), "nobody was there to wait");
}

#[test]
fn a_part_can_not_be_larger_than_the_whole() {
    let mut one = unlisted("2", &[4, 6]).unwrap();
    let valid = |one: &UnlistedReservations| QueryMemoryGap::Unlisted(hidden(vec![one.clone()], false)).is_valid();
    assert!(valid(&one));
    one.most_each = Counter::new(11);
    assert!(!valid(&one));
    one = UnlistedReservations { requests: 0, ..unlisted("2", &[4]).unwrap() };
    assert!(!valid(&one));
}
