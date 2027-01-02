//! How much clients ran prepared on a server that keeps no digest for it: MariaDB, and MySQL before 9.7.
//!
//! The server counts each statement by the way it came. A prepared run is `statement/com/Execute`, a statement that came as
//! text is `statement/sql/…`, and what a procedure ran is `statement/sp/…`, inside the time of its call. All of them are rows
//! of one table, so nobody can empty only one of the two counts. The digests have the second kind and nothing else. They are
//! another table, which somebody can empty by itself. Then the numbers of both no longer cover the same time.
//!
//! Culprit prepares its own reads, so the runs of its login don't count. What that took the server with all the logins that
//! it knew, on one of GitHub's machines:
//!
//! | logins | MySQL 8.4 | MariaDB 12.3 |
//! |---|---|---|
//! | 100 | 0.4 ms | 41 ms |
//! | 300 | 0.3 ms | 202 ms |
//! | 1,000 | 0.3 ms | 1,538 ms |
use crate::{
    digest_text, invalid,
    reads::{
        Flavor, native,
        session::{QueryRead, Rec},
    },
    workload::SUMMARY,
};
use culprit_model::{Result, UtcInstant, coverage::PreparedRuns};

const EVENTS: &str = "performance_schema.events_statements_summary_global_by_event_name";
const BY_LOGIN: &str = "performance_schema.events_statements_summary_by_user_by_event_name";
/// How the server calls a run of what a client prepared before.
pub(crate) const PREPARED_RUN: &str = "statement/com/Execute";
/// Of a statement that can't be read, the server makes no digest.
const WITH_A_DIGEST: &str = "EVENT_NAME LIKE 'statement/sql/%' AND EVENT_NAME<>'statement/sql/error'";
/// MariaDB adds up each kind of statement of each login before it looks for the one. With more logins than this, the runs
/// of Culprit stay among the others, which then have runs of their own.
const MOST_LOGINS: u32 = 200;

/// The counters at one moment, and when that was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedLook {
    at: UtcInstant,
    counted: PreparedRuns,
    /// The runs that should have a digest.
    with_digest: u64,
}

impl PreparedLook {
    /// None on a server that has a digest for each of these runs.
    pub(crate) async fn read(reader: &mut impl QueryRead, flavor: Flavor, version: &str) -> Result<Option<Self>> {
        if digest_text::has_what_clients_prepared(flavor, version) {
            return Ok(None);
        }
        Self::decode(&native::one(reader, &Self::sql(flavor), Vec::new()).await?).map(Some)
    }

    pub(crate) fn sql(flavor: Flavor) -> String {
        let few_logins = match flavor {
            Flavor::Mysql => String::new(),
            Flavor::Mariadb => format!(" AND (SELECT COUNT(*) FROM performance_schema.users)<={MOST_LOGINS}"),
        };
        format!(
            "/* culprit */ SELECT DATE_FORMAT(UTC_TIMESTAMP(6),'%Y-%m-%dT%H:%i:%s.%fZ') AS observed_at,\
             CAST(GREATEST(counted.runs-own.runs,0) AS UNSIGNED) AS runs,\
             CAST(GREATEST(counted.ps-own.ps,0) DIV 1000000 AS UNSIGNED) AS time_us,\
             CAST(counted.other_ps DIV 1000000 AS UNSIGNED) AS other_time_us,CAST(counted.texts AS UNSIGNED) AS with_digest \
             FROM (SELECT COALESCE(SUM(IF(is_prepared,COUNT_STAR,0)),0) AS runs,\
             COALESCE(SUM(IF(is_prepared,SUM_TIMER_WAIT,0)),0) AS ps,\
             COALESCE(SUM(IF(is_prepared,0,SUM_TIMER_WAIT)),0) AS other_ps,\
             COALESCE(SUM(IF(is_prepared,0,COUNT_STAR)),0) AS texts \
             FROM (SELECT EVENT_NAME='{PREPARED_RUN}' AS is_prepared,COUNT_STAR,SUM_TIMER_WAIT FROM {EVENTS} \
             WHERE EVENT_NAME='{PREPARED_RUN}' OR {WITH_A_DIGEST}) kinds) counted \
             CROSS JOIN (SELECT COALESCE(SUM(COUNT_STAR),0) AS runs,COALESCE(SUM(SUM_TIMER_WAIT),0) AS ps FROM {BY_LOGIN} \
             WHERE USER=(SELECT PROCESSLIST_USER FROM performance_schema.threads WHERE PROCESSLIST_ID=CONNECTION_ID()) \
             AND EVENT_NAME='{PREPARED_RUN}'{few_logins}) own"
        )
    }

    fn decode(row: &Rec) -> Result<Self> {
        let number = |column| row.unsigned(column)?.ok_or_else(invalid);
        Ok(Self {
            at: UtcInstant::parse(&row.text("observed_at").ok_or_else(invalid)?)?,
            counted: PreparedRuns {
                runs: number("runs")?,
                time_us: number("time_us")?,
                other_time_us: number("other_time_us")?,
                since: None,
            },
            with_digest: number("with_digest")?,
        })
    }

    /// What came since an earlier look, or else all that the server has counted. None if that was nothing.
    pub(crate) fn runs(&self, earlier: Option<&Self>) -> Option<PreparedRuns> {
        let later = earlier.and_then(|earlier| self.counted.since_then(&earlier.counted, earlier.at.clone()));
        Some(later.unwrap_or_else(|| self.counted.clone())).filter(|runs| runs.runs > 0)
    }

    /// The time of all runs that no digest has, in milliseconds, if the digests were counted for as long. Then both tables
    /// have almost the same number of statements that came as text. What ran between the two questions is the rest.
    pub(crate) async fn time_beside_the_digests(&self, reader: &mut impl QueryRead) -> Result<Option<f64>> {
        let digests = native::one(reader, DIGESTS_SQL.as_str(), Vec::new()).await?;
        let digests = digests.unsigned("runs")?.ok_or_else(invalid)?;
        let apart = digests.abs_diff(self.with_digest);
        Ok((apart <= (digests / 100).max(50)).then_some(self.counted.time_us as f64 / 1000.0))
    }
}

/// The runs of all schemas, also those that the server counted without a digest because its table was full.
static DIGESTS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!("/* culprit */ SELECT CAST(COALESCE(SUM(COUNT_STAR),0) AS UNSIGNED) AS runs FROM {SUMMARY}")
});

/// The answer of a server at one moment.
#[cfg(any(test, feature = "native-test-support"))]
pub(crate) fn row(at: &str, [runs, time_us, other_time_us, with_digest]: [u64; 4]) -> Rec {
    Rec::from_values(vec![
        ("observed_at", at.into()),
        ("runs", runs.into()),
        ("time_us", time_us.into()),
        ("other_time_us", other_time_us.into()),
        ("with_digest", with_digest.into()),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::testing::{Read, complete};

    fn look(at: &str, numbers: [u64; 4]) -> PreparedLook {
        PreparedLook::decode(&row(at, numbers)).unwrap()
    }

    #[test]
    fn a_server_that_has_a_digest_for_prepared_runs_is_not_asked() {
        for (flavor, version, is_asked) in [
            (Flavor::Mysql, "9.7.1", false),
            (Flavor::Mysql, "8.4.13", true),
            (Flavor::Mariadb, "12.3.4-MariaDB", true),
        ] {
            let mut server = Read::with(vec![Ok(vec![row("2026-12-01T10:00:00Z", [5, 700, 300, 9])])]);
            let look = complete(PreparedLook::read(&mut server, flavor, version)).unwrap();
            assert_eq!((look.is_some(), server.queries.len()), (is_asked, usize::from(is_asked)), "{version}");
        }
    }

    #[test]
    fn only_mariadb_keeps_culprits_runs_among_the_others_if_the_server_has_many_logins() {
        let guard = "(SELECT COUNT(*) FROM performance_schema.users)<=200";
        assert!(!PreparedLook::sql(Flavor::Mysql).contains(guard));
        assert!(PreparedLook::sql(Flavor::Mariadb).contains(guard));
    }

    #[test]
    fn a_later_look_says_what_came_since_the_earlier_one() {
        let earlier = look("2026-12-01T10:00:00Z", [10, 4_000, 6_000, 20]);
        let later = look("2026-12-01T10:05:00Z", [14, 5_000, 9_000, 30]);
        let all = |runs, time_us, other_time_us| PreparedRuns { runs, time_us, other_time_us, since: None };
        assert_eq!(later.runs(None), Some(all(14, 5_000, 9_000)));
        let since = Some(UtcInstant::parse("2026-12-01T10:00:00Z").unwrap());
        assert_eq!(later.runs(Some(&earlier)), Some(PreparedRuns { since, ..all(4, 1_000, 3_000) }));
        let quiet = look("2026-12-01T10:05:00Z", [10, 4_000, 9_000, 30]);
        assert_eq!(quiet.runs(Some(&earlier)), None);
        let again = look("2026-12-01T10:05:00Z", [2, 50, 70, 3]);
        assert_eq!(again.runs(Some(&earlier)), Some(all(2, 50, 70)), "somebody has emptied the counters");
        assert_eq!(look("2026-12-01T10:00:00Z", [0, 0, 70, 3]).runs(None), None);
    }

    /// Each table can be emptied by itself.
    #[test]
    fn the_time_stands_beside_the_digests_only_if_both_were_counted_for_as_long() {
        let beside = |with_digest, digests: u64| {
            let look = look("2026-12-01T10:00:00Z", [5, 2_500, 9, with_digest]);
            let mut server = Read::with(vec![Ok(vec![Rec::from_values(vec![("runs", digests.into())])])]);
            complete(look.time_beside_the_digests(&mut server)).unwrap()
        };
        for (with_digest, digests, time) in [
            (2_011, 2_011, Some(2.5)),
            (100_000, 101_000, Some(2.5)),
            (100_000, 101_100, None),
            (3, 53, Some(2.5)),
            (3, 54, None),
            (54, 3, None),
        ] {
            assert_eq!(beside(with_digest, digests), time, "{with_digest} and {digests}");
        }
    }
}
