use super::*;
use crate::blocking::made_up_engine::{Point, focus_on, index, receipt, request, waits_on};
use culprit_check_kit::test_support::unsorted_in;
use culprit_model::{
    NativeIdentity,
    plan::{DefinitionPayload, PayloadUnavailable},
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::activity::{ChainAnswer, ChainMember, CodeIdentity, CodePhase, RequestCode};

const AT: &str = "2026-11-13T11:00:00.1Z";

fn page(id: &str) -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new(id) }
}

/// A session that waits for the page. The poll says what its code is, and hasn't read its name.
fn waits_for_page(id: u32, code: &str) -> Point {
    let mut row: Point = request(&id.to_string());
    waits_on(&mut row, vec![]);
    row.wait.as_mut().unwrap().identified_resources = vec![page("2:1:122")];
    row.code = Some(module(code, None));
    row.statement_identity = Some(statement_of(code));
    row
}

/// The handle of the procedure, and where in it the statement is.
fn statement_of(code: &str) -> NativeIdentity {
    NativeIdentity { qualifiers: [("offset".into(), "12".into())].into(), ..NativeIdentity::new(code) }
}

fn module(object: &str, name: Option<&str>) -> RequestCode {
    RequestCode {
        identity: CodeIdentity::new(NativeIdentity::new(object)),
        content: CodeContent::module(NativeIdentity::new(object), name.map(Into::into), None),
        phase: CodePhase::Running,
    }
}

/// What the case says after a follow-up has read these names. Each one is `(code, name)`.
fn said(rows: &[Point], names: &[(&str, &str)], sees_every_waiter: bool) -> Option<String> {
    let index = index(rows);
    let receipts: Vec<_> = rows.iter().map(receipt).collect();
    let receipts = rows.iter().zip(&receipts).map(|(row, one)| (row.key.clone(), one)).collect();
    let mut result = focus_on(&rows[0]);
    result.chain.answers = names
        .iter()
        .map(|(code, name)| {
            let named = |row: &&Point| row.code.as_ref() == Some(&module(code, None));
            let asked = ChainMember::of(rows.iter().find(named).unwrap());
            ChainAnswer { code: Some(module(code, Some(name))), ..ChainAnswer::about(&asked) }
        })
        .collect();
    let capture = receipt(&rows[0]).capture_ref();
    let reads = [result.read(Vec::new(), AT, &capture)];
    let seen = SeenAt::new(&index, &receipts, AT, sees_every_waiter).with_answers(&reads);
    let said = hit_most_often(&seen, &Contended::Resource(page("2:1:122")))?;
    assert_eq!(unsorted_in(&said), Vec::<String>::new(), "a masked case names the procedures");
    Some(said.render())
}

/// So many sessions for each of these codes.
fn sessions(codes: &[(&str, u32)]) -> Vec<Point> {
    let codes = codes.iter().flat_map(|(code, count)| std::iter::repeat_n(*code, *count as usize));
    (60..).zip(codes).map(|(id, code)| waits_for_page(id, code)).collect()
}

#[test]
fn the_three_procedures_that_waited_most_are_named_with_their_share_of_the_poll() {
    let rows = sessions(&[("1", 1), ("2", 5), ("3", 3), ("4", 2)]);
    let names = [("1", "shop.a"), ("2", "shop.b"), ("3", "shop.c"), ("4", "shop.d")];
    let expected =
        "When the incident started, the wait hit shop.b, shop.c and shop.d most often: 10 of 11 recorded requests.";
    assert_eq!(said(&rows, &names, true).as_deref(), Some(expected));
}

#[test]
fn a_share_is_a_lower_limit_if_somebody_is_not_known() {
    let mut rows = sessions(&[("1", 3), ("2", 1)]);
    let both = [("1", "shop.a"), ("2", "shop.b")];
    let is_lower_limit = |said: Option<String>| said.unwrap().contains(": at least ");
    assert!(!is_lower_limit(said(&rows, &both, true)));
    assert!(is_lower_limit(said(&rows, &both, false)), "the poll can have missed some of them");
    assert!(is_lower_limit(said(&rows, &both[..1], true)), "the question had no room for the other procedure");
    let mut batch = module("2", None);
    batch.content = CodeContent::Batch { text: DefinitionPayload::from_redacted_text("SELECT 1".into()) };
    rows[3].code = Some(RequestCode { phase: CodePhase::Ended, ..batch });
    rows[3].statement_identity = None;
    rows[3].statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    assert!(!is_lower_limit(said(&rows, &both[..1], true)), "a batch isn't a procedure without a name");
    rows[3].code = None;
    assert!(is_lower_limit(said(&rows, &both[..1], true)), "that statement can stand in one of them");
}

#[test]
fn nobody_is_named_for_one_request_or_without_a_name() {
    let named = [("1", "shop.a")];
    assert!(said(&sessions(&[("1", 1)]), &named, true).is_none());
    assert!(said(&sessions(&[("1", 2)]), &named, true).is_some());
    assert!(said(&sessions(&[("1", 2)]), &[], true).is_none());
    let mut elsewhere = sessions(&[("1", 2)]);
    elsewhere[1].wait.as_mut().unwrap().identified_resources = vec![page("2:1:4145")];
    assert!(said(&elsewhere, &named, true).is_none(), "the other one waits for another page");
}
