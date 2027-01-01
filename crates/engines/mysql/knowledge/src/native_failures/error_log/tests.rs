use crate::{native_failures::error_log::MysqlErrorLogObservation, reads::ReadRow};
use culprit_check_kit::incident_limit::{FailureWeight, RepeatedFailure};

fn row(position: u32) -> MysqlErrorLogObservation {
    MysqlErrorLogObservation {
        position,
        logged_at: "2026-11-13T12:00:00.123456Z".into(),
        thread_id: Some(u64::MAX.to_string()),
        priority: "Error".into(),
        error_code: Some("MY-010935".into()),
        subsystem: Some("Server".into()),
        message: Some("private-application-value-canary".into()),
    }
}

#[test]
fn exact_unsigned_native_connection_ids_are_strings_and_not_recycled_thread_joins() {
    let original = row(0);
    assert!(original.is_valid());
    let json = serde_json::to_value(&original).unwrap();
    assert_eq!(json["thread_id"], u64::MAX.to_string());
    let restored: MysqlErrorLogObservation = serde_json::from_value(json).unwrap();
    assert_eq!(restored, original);
    for value in ["0", "9007199254740993", "18446744073709551615"] {
        assert!(MysqlErrorLogObservation { thread_id: Some(value.into()), ..original.clone() }.is_valid());
    }
    for value in ["-1", "01", "+1", "1.0", "18446744073709551616", ""] {
        assert!(!MysqlErrorLogObservation { thread_id: Some(value.into()), ..original.clone() }.is_valid());
    }
    assert!(MysqlErrorLogObservation { thread_id: None, ..original }.is_valid());
}

#[test]
fn an_entry_counts_once_only_if_it_names_damage_a_crash_or_a_lack_of_space_or_memory() {
    let weight = |priority: &str, code: Option<&str>| {
        MysqlErrorLogObservation { priority: priority.into(), error_code: code.map(str::to_owned), ..row(0) }
            .incident_weight()
    };
    for code in ["MY-011906", "MY-013183", "MY-013132", "MY-010934"] {
        assert!(matches!(weight("Error", Some(code)), Some(FailureWeight::Once(_))), "{code}");
        assert_eq!(weight("Warning", Some(code)), None, "{code}");
    }
    assert_ne!(weight("Error", Some("MY-011906")), weight("Error", Some("MY-010934")), "each code is its own trouble");
    let repeated = RepeatedFailure { error: "MY-010584".into(), statement: None };
    assert_eq!(weight("Error", Some("MY-010584")), Some(FailureWeight::Repeated(repeated)));
    assert_eq!(weight("Error", None), None, "entries without a code can't be told apart");
}

#[test]
fn native_timestamp_bounds_microseconds_and_explicit_utc_share_one_conversion() {
    let minimum = 1_000_000;
    let maximum = (i32::MAX as u64) * 1_000_000 + 999_999;
    assert_eq!(MysqlErrorLogObservation::logged_at_from_microseconds(minimum).unwrap(), "1970-01-01T00:00:01.000000Z");
    assert_eq!(MysqlErrorLogObservation::logged_at_from_microseconds(maximum).unwrap(), "2038-01-19T03:14:07.999999Z");
    for micros in [minimum, minimum + 1, maximum - 1, maximum] {
        let value = MysqlErrorLogObservation::logged_at_from_microseconds(micros).unwrap();
        assert!(MysqlErrorLogObservation { logged_at: value, ..row(0) }.is_valid());
    }
    for micros in [0, minimum - 1, maximum + 1, u64::MAX] {
        assert!(MysqlErrorLogObservation::logged_at_from_microseconds(micros).is_err());
    }
    for value in [
        "1970-01-01T00:00:00Z",
        "2099-01-01T00:00:00Z",
        "2026-11-13T12:00:00",
        "2026-11-13T13:00:00+01:00",
        "2026-11-13T12:00:00.1234567Z",
        "2016-12-31T23:59:60.000000Z",
    ] {
        assert!(!MysqlErrorLogObservation { logged_at: value.into(), ..row(0) }.is_valid(), "{value}");
    }
}
