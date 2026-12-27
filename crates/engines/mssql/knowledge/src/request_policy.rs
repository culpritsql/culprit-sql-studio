//! Where SQL Server shows what a request waits for, and what a login needs to see it.
use crate::activity::session_context::MssqlRequestExecution;
use culprit_check_kit::request_policy::{LockWords, LongRequest, RequestPolicy};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

pub const REQUEST_POLICY: RequestPolicy = RequestPolicy {
    waits_between_statements: true,
    long_request: |request| {
        if request.is_compiling {
            // It has no plan yet, so there is nothing to compare.
            return message!("incident.unanswered.mssql.action.compilation");
        }
        Message::paragraph(plan_not_recorded(&request).into_iter().chain([compare_plans()]).collect())
    },
    names_every_wait: true,
    locks: Some(LockWords {
        holders: |_| message!("incident.unanswered.mssql.holders"),
        all_sessions: || message!("incident.unanswered.mssql.all_sessions"),
        end_session: || message!("incident.unanswered.mssql.end_session"),
    }),
};

/// What to do about a long request whose plan alone doesn't say why it takes so long.
pub(crate) fn compare_plans() -> Message {
    message!("incident.unanswered.mssql.long_request")
}

/// Why nobody can ask the server for the plan of this request any more. `None` if the reason is another one.
fn plan_not_recorded(request: &LongRequest<'_>) -> Option<Message> {
    let limit = u64::from(MssqlRequestExecution::KEEPS_PLAN_HANDLE_AFTER_MS);
    let ran = request.ran_for_ms.filter(|ran| request.closer_look_found_it_gone && ran.get() < limit)?;
    let time = |ms: u64| MessageValue::Duration(ms as f64);
    Some(message!("incident.unanswered.mssql.long_request.short", time = time(ran.get()), limit = time(limit)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::Counter;

    #[test]
    fn a_request_that_was_too_short_for_its_plan_to_be_recorded_says_so() {
        let said = |ran: Option<u64>, gone: bool| {
            let long = LongRequest {
                session: "42",
                is_compiling: false,
                ran_for_ms: ran.map(Counter::new),
                closer_look_found_it_gone: gone,
            };
            (REQUEST_POLICY.long_request)(long).render()
        };
        let compare = compare_plans().render();
        let short = "This request had run for 6.0 s when the poll saw it. Culprit records which plan a request uses only \
                     after 10.0 s, so nobody can look at the plan of this one.";
        assert_eq!(said(Some(6_000), true), format!("{short} {compare}"));
        for (ran, gone) in [(Some(6_000), false), (Some(10_000), true), (None, true)] {
            assert_eq!(said(ran, gone), compare, "{ran:?} {gone}");
        }
    }
}
