//! Moments that InnoDB writes down in the server's own zone, without saying which. Culprit's sessions run in UTC, so such
//! a moment is converted before anything is compared with it.

/// The moment in UTC, as an SQL expression. In the hour that a clock set back shows twice nobody can tell which of the
/// two it was, so the moment is NULL there.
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

#[cfg(test)]
mod tests {
    use crate::reads::Flavor;

    /// The meaning is measured on servers ahead of UTC and behind it, by the provider's live test.
    #[test]
    fn no_read_compares_a_time_of_innodb_with_a_clock_in_another_zone() {
        let live = [Flavor::Mysql, Flavor::Mariadb]
            .into_iter()
            .flat_map(|flavor| [true, false].map(|actions| crate::activity::live_query(flavor, actions)));
        let scan = [true, false].map(crate::scan::pressure::oldest_sql);
        for sql in live.chain(scan).chain([crate::operations::transactions_query(5)]) {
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
