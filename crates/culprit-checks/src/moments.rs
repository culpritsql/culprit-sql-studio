//! What an incident says about a trouble that was over at once: when it happened, and how often.
use culprit_model::{
    UtcInstant,
    i18n::{Message, MessageKeyword, MessageValue},
    message,
};
use culprit_protocol::diagnostic_revision::{MomentTime, Moments};

/// Whoever reads of it has to see that it isn't still going on.
pub fn happened(moments: &Moments) -> Vec<Message> {
    let times = moments.times;
    let (first, last) = (moments.first.at.as_ref(), moments.last.at.as_ref());
    let sentence = match (first, last) {
        (_, Some(MomentTime::Between { after, until })) if times == 1 => {
            message!("incident.moment.counted_once", after = timestamp(after), until = timestamp(until))
        }
        (Some(MomentTime::Between { after: first, .. }), Some(MomentTime::Between { until: last, .. })) => {
            message!("incident.moment.counted_again", times = times, first = timestamp(first), last = timestamp(last))
        }
        (_, None) => message!("incident.moment.undated", times = times),
        (_, Some(at)) if times == 1 => message!("incident.moment.once", clock = clock(at), at = time(at)),
        (Some(first), Some(last)) if moments.read_back_to.is_some() => {
            message!(
                "incident.moment.again_at_least",
                clock = clock(last),
                times = times,
                first = time(first),
                last = time(last)
            )
        }
        (Some(first), Some(last)) => {
            message!(
                "incident.moment.again",
                clock = clock(last),
                times = times,
                first = time(first),
                last = time(last)
            )
        }
        (None, Some(last)) => {
            message!("incident.moment.again_undated", clock = clock(last), times = times, last = time(last))
        }
    };
    let earlier = moments.before.as_ref().map(|before| match &before.last.at {
        Some(MomentTime::Between { after, until }) => {
            message!("incident.moment.counted_before", after = timestamp(after), until = timestamp(until))
        }
        Some(at) => message!("incident.moment.before", clock = clock(at), at = time(at)),
        None => message!("incident.moment.before_undated"),
    });
    let since = moments.read_back_to.as_ref();
    let more = since.map(|since| message!("incident.moment.read_back_to", clock = clock(since), since = time(since)));
    let gap = moments.has_gap.then(|| message!("incident.moment.gap"));
    [sentence].into_iter().chain(more).chain(gap).chain(earlier).collect()
}

/// The same in one line, for a list. It shows the last time, as whoever reads it looks for what is new.
pub fn listed(moments: &Moments) -> Message {
    match &moments.last.at {
        Some(MomentTime::Between { after, until }) => {
            message!(
                "incident.moment.counted_listed",
                times = moments.times,
                after = timestamp(after),
                until = timestamp(until)
            )
        }
        Some(at) if moments.times > 1 && moments.read_back_to.is_some() => {
            message!("incident.moment.listed_at_least", clock = clock(at), times = moments.times, at = time(at))
        }
        Some(at) => message!("incident.moment.listed", clock = clock(at), times = moments.times, at = time(at)),
        None => message!("incident.moment.listed_undated", times = moments.times),
    }
}

/// A server that doesn't say in which time zone it is can only tell its own time.
fn clock(at: &MomentTime) -> MessageValue {
    let clock = match at {
        MomentTime::Utc(_) | MomentTime::Between { .. } => "utc",
        MomentTime::OfServer(_) => "server",
    };
    MessageValue::Keyword(MessageKeyword::new(clock))
}

fn time(at: &MomentTime) -> MessageValue {
    match at {
        MomentTime::Utc(at) | MomentTime::Between { until: at, .. } => timestamp(at),
        MomentTime::OfServer(at) => MessageValue::Timestamp(at.clone()),
    }
}

fn timestamp(at: &UtcInstant) -> MessageValue {
    MessageValue::Timestamp(at.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::diagnostic_revision::{EarlierMoments, Moment};

    fn at(time: &str) -> Moment {
        Moment::at(&UtcInstant::parse(time).unwrap())
    }

    fn said(times: u32, first: Moment, last: Moment, before: Option<Moment>) -> Vec<String> {
        let before = before.map(|last| EarlierMoments { id: "a".repeat(64), last });
        happened(&Moments { times, first, last, has_gap: false, read_back_to: None, before })
            .iter()
            .map(Message::render)
            .collect()
    }

    #[test]
    fn an_incident_about_a_moment_says_when_it_was() {
        let once = at("2026-10-01T03:12:00Z");
        assert_eq!(
            said(1, once.clone(), once.clone(), None),
            ["This happened at 2026-10-01T03:12:00Z. It was over at once."]
        );
        let run = Moment::numbered(7, Some("2026-10-01T03:12:00".into()));
        assert_eq!(
            said(1, run.clone(), run, None),
            ["This happened at 2026-10-01T03:12:00 on the server's clock. It was over at once."]
        );
        let again = said(3, once, at("2026-10-01T05:40:00Z"), None);
        assert_eq!(
            again,
            [
                "This happened 3 times: first at 2026-10-01T03:12:00Z and last at 2026-10-01T05:40:00Z. It was over at once each time."
            ]
        );
    }

    #[test]
    fn a_list_shows_when_it_happened_the_last_time() {
        let listed = |times: u32, last: Moment| {
            let first = at("2026-10-01T03:12:00Z");
            super::listed(&Moments { times, first, last, has_gap: false, read_back_to: None, before: None }).render()
        };
        assert_eq!(listed(1, at("2026-10-01T03:12:00Z")), "Happened 2026-10-01T03:12:00Z.");
        assert_eq!(listed(3, at("2026-10-01T05:40:00Z")), "Happened 3 times, the last one 2026-10-01T05:40:00Z.");
        let run = || Moment::numbered(7, Some("2026-10-01T03:12:00".into()));
        assert_eq!(listed(1, run()), "Happened 2026-10-01T03:12:00 on the server's clock.");
        assert_eq!(listed(2, run()), "Happened 2 times, the last one 2026-10-01T03:12:00 on the server's clock.");
        let lost = || Moment::numbered(7, None);
        assert_eq!(listed(1, lost()), "Happened once. The server has no time for it.");
        assert_eq!(listed(2, lost()), "Happened 2 times. The server has no time for the last one.");
    }

    /// The server has one number for all of them, and Culprit reads it from time to time.
    #[test]
    fn what_the_server_only_counts_has_the_two_reads_around_it_and_no_exact_time() {
        let between = |after: &str, until: &str| {
            Moment::between(&format!("2026-10-01T{after}:00Z"), &format!("2026-10-01T{until}:00Z")).unwrap()
        };
        let (first, last) = (between("03:10", "03:15"), between("05:40", "05:45"));
        assert_eq!(
            said(1, first.clone(), first.clone(), None),
            [
                "This happened between 2026-10-01T03:10:00Z and 2026-10-01T03:15:00Z, once or several times. The server only counts it, so nobody knows the exact time."
            ]
        );
        let again = said(3, first.clone(), last.clone(), Some(between("01:00", "01:05")));
        assert_eq!(
            again,
            [
                "This was above its limit in 3 periods between two reads: in the first one after 2026-10-01T03:10:00Z, and in the last one before 2026-10-01T05:45:00Z. The server only counts it, so nobody knows the exact times.",
                "The same thing had happened before, the last time between 2026-10-01T01:00:00Z and 2026-10-01T01:05:00Z. It has an incident of its own."
            ]
        );
        let listed = |times| {
            let (first, last) = (first.clone(), last.clone());
            super::listed(&Moments { times, first, last, has_gap: false, read_back_to: None, before: None }).render()
        };
        assert_eq!(listed(1), "Happened between 2026-10-01T05:40:00Z and 2026-10-01T05:45:00Z.");
        assert_eq!(
            listed(3),
            "Above its limit in 3 periods, the last one between 2026-10-01T05:40:00Z and 2026-10-01T05:45:00Z."
        );
    }

    #[test]
    fn a_time_that_the_server_lost_is_not_made_up() {
        let lost = || Moment::numbered(7, None);
        assert_eq!(
            said(1, lost(), lost(), None),
            ["This happened once and was over at once. The server has no time for it."]
        );
        let undated = said(4, lost(), lost(), None);
        assert_eq!(
            undated,
            ["This happened 4 times and was over at once each time. The server has no time for the last one."]
        );
        let last = said(2, lost(), at("2026-10-01T05:40:00Z"), None);
        assert_eq!(last, ["This happened 2 times, the last at 2026-10-01T05:40:00Z. It was over at once each time."]);
    }

    #[test]
    fn it_says_when_nobody_knows_whether_a_job_went_well_in_between() {
        let (first, last) = (at("2026-10-01T02:00:00Z"), at("2026-10-02T02:00:00Z"));
        let said = |has_gap| {
            let moments = Moments {
                times: 2,
                first: first.clone(),
                last: last.clone(),
                has_gap,
                read_back_to: None,
                before: None,
            };
            happened(&moments).iter().skip(1).map(Message::render).collect::<Vec<_>>()
        };
        assert_eq!(
            said(true),
            [
                "It may have gone well in between. The server's list of the runs doesn't tell, so this is still the same incident."
            ]
        );
        assert!(said(false).is_empty());
    }

    #[test]
    fn a_count_from_a_part_of_the_log_never_looks_complete() {
        let (first, last) = (at("2026-10-01T11:03:00Z"), at("2026-10-01T11:09:00Z"));
        let since = UtcInstant::parse("2026-10-01T11:03:00Z").ok().map(MomentTime::Utc);
        let part = Moments { times: 128, first, last: last.clone(), has_gap: false, read_back_to: since, before: None };
        assert_eq!(
            happened(&part).iter().map(Message::render).collect::<Vec<_>>(),
            [
                "This happened at least 128 times between 2026-10-01T11:03:00Z and 2026-10-01T11:09:00Z. It was over at once each time.",
                "The log was read back only to 2026-10-01T11:03:00Z, so it may have happened more often before that."
            ]
        );
        assert_eq!(listed(&part).render(), "Happened at least 128 times, the last one 2026-10-01T11:09:00Z.");
        let once = Moments { times: 1, first: last, ..part.clone() };
        assert_eq!(
            happened(&once).iter().map(Message::render).collect::<Vec<_>>(),
            [
                "This happened at 2026-10-01T11:09:00Z. It was over at once.",
                "The log was read back only to 2026-10-01T11:03:00Z, so it may have happened more often before that."
            ]
        );
        assert_eq!(listed(&once).render(), "Happened 2026-10-01T11:09:00Z.");
        // This server doesn't say in which time zone it is.
        let of_server = |time| Moment::on_the_servers_clock(Some(time));
        let (first, last) = (of_server("2026-10-01T11:03:00.003"), of_server("2026-10-01T11:09:00.007"));
        let part = Moments { read_back_to: first.at.clone(), times: 128, first, last, ..part };
        assert_eq!(
            happened(&part).iter().map(Message::render).collect::<Vec<_>>(),
            [
                "This happened at least 128 times between 2026-10-01T11:03:00.003 and 2026-10-01T11:09:00.007 on the server's clock. It was over at once each time.",
                "The log was read back only to 2026-10-01T11:03:00.003 on the server's clock, so it may have happened more often before that."
            ]
        );
        assert_eq!(
            listed(&part).render(),
            "Happened at least 128 times, the last one 2026-10-01T11:09:00.007 on the server's clock."
        );
    }

    #[test]
    fn a_new_incident_says_that_it_had_happened_before() {
        let once = || at("2026-10-05T03:12:00Z");
        let dated = said(1, once(), once(), Some(at("2026-10-01T03:12:00Z")));
        assert_eq!(
            dated[1],
            "The same thing had happened before, the last time at 2026-10-01T03:12:00Z. It has an incident of its own."
        );
        let undated = said(1, once(), once(), Some(Moment::numbered(7, None)));
        assert_eq!(undated[1], "The same thing had happened before. It has an incident of its own.");
    }
}
