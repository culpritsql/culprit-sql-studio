use super::*;
use crate::activity::focused_requests::{Point, named_request};
use culprit_model::NativeIdentity;

/// Otherwise the answer shows what the same session did afterwards or somewhere else, as if it still waited.
#[test]
fn the_row_of_the_asked_request_shows_the_same_work_in_the_same_database() {
    let focus = named_request(true);
    let asked = focus.original.clone();
    let result = ActivityBlockingFocusResult {
        focus,
        chain: ChainAnswers::default(),
        binding: FocusedRequestBinding::Matched,
        membership: FocusedRequestMembership::Observed,
        request_end: BlockingRequestState::SameStatement,
        closure: BlockingClosureDescription {
            status: BlockingClosureStatus::Observed,
            max_lookups: 1,
            max_depth: 1,
            max_participants: 1,
            missing: None,
        },
    };
    assert!(result.accepts_row(&asked));
    assert!(!result.accepts_row(&Point { database: Some("archive".into()), ..asked.clone() }), "another database");
    let next = Some(NativeIdentity::new("write orders"));
    assert!(!result.accepts_row(&Point { statement_identity: next, ..asked }), "the next statement");
}
