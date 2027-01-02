use super::*;

fn hour() -> SampledHour {
    SampledHour {
        statement: StatementId::HashOnly { hash: "F1".into(), schema: None },
        from: UtcInstant::parse("2030-05-06T04:00:00Z").unwrap(),
        watched_seconds: 3_600,
        own: SampledTime { estimated_ms: 900_000.0, samples: 90 },
        whole: SampledTime { estimated_ms: 1_200_000.0, samples: 120 },
        earlier: EarlierHours {
            compared: HourCompared::Unusual,
            hours: 24,
            read: 20,
            in_incident: 0,
            so_far: None,
            highest: 60_000.0,
            last: None,
        },
    }
}

/// The sentence is "75% of the time that sessions were active in this hour, and far more than before".
#[test]
fn a_sampled_hour_says_which_part_of_all_activity_one_statement_had() {
    assert_eq!((hour().ratio(), hour().is_whole()), (0.75, true));
    assert!(!SampledHour { watched_seconds: 3_599, ..hour() }.is_whole());
    let valid = |change: Change| {
        let mut hour = hour();
        change(&mut hour);
        hour.is_valid()
    };
    assert!(valid(|_| ()) && valid(|hour| hour.own = hour.whole) && valid(|hour| hour.watched_seconds = 1));
    type Change = fn(&mut SampledHour);
    let changes: [(Change, &str); 10] = [
        (|hour| hour.own.estimated_ms = 0.0, "it wasn't active at all"),
        (|hour| hour.own.estimated_ms = f64::NAN, "no number that can be shown"),
        (|hour| hour.own.estimated_ms = 1_200_001.0, "more than all together"),
        (|hour| hour.own.samples = 121, "more samples than all together"),
        (|hour| hour.whole.estimated_ms = f64::INFINITY, "everything would be 0% of it"),
        (|hour| hour.whole.estimated_ms = -1.0, "less than no time"),
        (|hour| hour.watched_seconds = 0, "nobody watched"),
        (|hour| hour.watched_seconds = 3_601, "longer than an hour"),
        (|hour| hour.earlier.read = 25, "more hours read than compared"),
        (|hour| hour.earlier.compared = HourCompared::Usual, "then there is nothing to tell"),
    ];
    for (change, why) in changes {
        assert!(!valid(change), "{why}");
    }
}
