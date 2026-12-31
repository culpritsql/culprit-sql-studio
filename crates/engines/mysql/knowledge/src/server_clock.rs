//! Moments that the server writes down by a clock that isn't in UTC, without saying which it was. Culprit's sessions run
//! in UTC, so such a moment is converted before anything is compared with it.

/// A moment by the server's own clock in UTC, as an SQL expression. In the hour that a clock set back shows twice nobody
/// can tell which of the two it was, so the moment is NULL there.
pub(crate) fn utc(moment: &str) -> String {
    let once = format!("CONVERT_TZ({moment},'SYSTEM','+00:00')");
    let shown = |hour_away: &str| format!("CONVERT_TZ({once}{hour_away} INTERVAL 1 HOUR,'+00:00','SYSTEM')");
    format!("IF({moment} IN ({},{}),NULL,{once})", shown("-"), shown("+"))
}

/// How long ago the moment was, in whole units. NULL if that isn't known, and also if it lies ahead: then one of the two
/// clocks was set, and neither 0 nor the difference would be true.
pub(crate) fn age(unit: &str, moment: &str) -> String {
    format!("NULLIF(GREATEST(TIMESTAMPDIFF({unit},{},UTC_TIMESTAMP(6)),-1),-1)", utc(moment))
}

/// `mysql.slow_log` has each run by the clock of the session that ran it. The row doesn't say which zone that was, but a
/// session starts with the server's setting. A run of a session that chose another zone stays off by the difference.
pub(crate) fn logged_utc(moment: &str) -> String {
    format!("CONVERT_TZ({moment},@@GLOBAL.time_zone,'+00:00')")
}

/// The other way round: a moment in UTC as the slow log would have it.
pub(crate) fn as_logged(moment: &str) -> String {
    format!("CONVERT_TZ({moment},'+00:00',@@GLOBAL.time_zone)")
}

#[cfg(test)]
mod tests {
    use crate::{innodb_transactions::lists::InnodbLists, reads::Flavor};

    #[test]
    fn a_logged_run_and_its_period_are_compared_by_the_same_clock() {
        let sql = crate::workload::slow_log_query(Flavor::Mysql, true, 5);
        let utc = "CONVERT_TZ(start_time,@@GLOBAL.time_zone,'+00:00')";
        assert!(sql.contains(&format!("DATE_FORMAT({utc}, '%Y-%m-%dT%H:%i:%sZ') AS at")), "{sql}");
        assert!(sql.contains(&format!("UNIX_TIMESTAMP({utc}) AS epoch")), "{sql}");
        for bound in [">=", "<"] {
            assert!(sql.contains(&format!("start_time {bound} CONVERT_TZ(?,'+00:00',@@GLOBAL.time_zone)")), "{sql}");
        }
        assert_eq!(sql.matches('?').count(), 3);
        assert_eq!(crate::workload::slow_log_query(Flavor::Mysql, false, 5).matches('?').count(), 2);
    }

    /// Both show it to a session in UTC, but only MySQL shows it in UTC.
    #[test]
    fn the_peak_of_the_connections_is_converted_where_the_server_shows_it_by_its_own_clock() {
        let sql = crate::scan::pressure::peak_age_sql(Flavor::Mysql);
        assert_eq!(
            sql,
            "SELECT TIMESTAMPDIFF(SECOND,p.at,UTC_TIMESTAMP()) AS ago FROM (SELECT CAST(? AS DATETIME) AS at) p"
        );
        let sql = crate::scan::pressure::peak_age_sql(Flavor::Mariadb);
        assert!(sql.contains("CONVERT_TZ(p.at,'SYSTEM','+00:00')") && sql.contains("UTC_TIMESTAMP(6)"), "{sql}");
        assert_eq!(sql.matches('?').count(), 1);
    }

    /// The meaning is measured on servers ahead of UTC and behind it, by the provider's live test.
    #[test]
    fn no_read_compares_a_time_of_innodb_with_a_clock_in_another_zone() {
        let statements = ["8.4.6", "11.8.2-MariaDB"].into_iter().flat_map(|version| {
            let flavor = Flavor::of_version(version);
            let lists = InnodbLists::of(flavor, version);
            let live = [true, false].map(|actions| crate::activity::live_query(flavor, version, actions));
            let scan = [true, false].map(|with_program| crate::scan::pressure::oldest_sql(lists, with_program));
            live.into_iter().chain(scan).chain([crate::operations::transactions_query(flavor, version, 5)])
        });
        for sql in statements {
            assert!(!sql.contains(" NOW(") && !sql.contains(",NOW("), "{sql}");
            assert!(sql.contains("trx_started,'SYSTEM','+00:00')") && sql.contains("UTC_TIMESTAMP(6)"), "{sql}");
        }
        for flavor in [Flavor::Mysql, Flavor::Mariadb] {
            let sql = crate::operations::innodb_query(flavor, "11.8.2", 5);
            for time in ["TIME_ENABLED", "TIME_RESET"] {
                assert!(sql.contains(&format!("CONVERT_TZ({time},'SYSTEM','+00:00')")), "{sql}");
                assert!(!sql.contains(&format!("DATE_FORMAT({time}")), "{sql}");
            }
        }
        assert!(crate::lock_capture::printed_time_sql().contains("CONVERT_TZ(d.printed,'SYSTEM','+00:00')"));
    }
}
