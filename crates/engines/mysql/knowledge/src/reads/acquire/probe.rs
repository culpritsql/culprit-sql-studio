//! Server identity, flavor, capabilities and source availability before collection.
use crate::probe as declared;
use crate::reads::session::Value;
use crate::{
    reads::session::query_one,
    reads::variables as vars,
    reads::{Flavor, session::Target, sources},
};
use culprit_model::{Error, ErrorCode, Result, Source, error::DatabaseCode};

pub use declared::{Probe, resolved_database};

pub async fn probe(conn: &mut impl crate::reads::session::QueryRead, target: Target<'_>) -> Result<Probe> {
    let requested = target.requested_database()?;
    let row = conn
        .read(&declared::probe_sql(), vec![Value::from(requested)], 1)
        .await?
        .pop()
        .ok_or_else(declared::no_server_information_error)?;
    let database = resolved_database(&row, requested)?;
    let version = row.string("version");
    let flavor = Flavor::of_version(&version);
    let size = |held| declared::database_size_query(flavor, &version, held);
    let size = match super::catalog::numbers_of_tables(conn, &database, (flavor, &version), size).await {
        // The list of the tables says why, and which ones a change holds.
        Err(error) if error.code == ErrorCode::Timeout => None,
        rows => rows?.into_iter().next(),
    };
    let mut unread = Vec::new();
    let started = started_at(conn).await;
    let started_at = or_gap(&mut unread, sources::SERVER_START, started);
    let comment = row.string("comment");
    let aurora = is_aurora(conn, target.host, flavor).await;
    let platform =
        declared::detect_platform(target.host, &row.string("basedir"), &comment, aurora.as_ref().ok().copied());
    or_gap(&mut unread, sources::PLATFORM, aurora.map(Some));
    // Only a server without performance_schema counts index reads with it.
    let userstat = if flavor == Flavor::Mariadb && !row.flag("ps") {
        let row = if_offered(query_one(conn, declared::USERSTAT_SQL).await);
        or_gap(&mut unread, sources::USERSTAT, row)
    } else {
        None
    };
    let userstat = userstat.map(|row| row.flag("userstat"));
    // innodb_read_only (Aurora's readers) is read on its own: a server without it must not fail the probe.
    let innodb_read_only = if crate::instance::refuses_writes(&row, "read_only").unwrap_or(false) {
        Ok(true)
    } else {
        if_offered(query_one(conn, declared::INNODB_READ_ONLY_SQL).await)
            .map(|row| row.is_some_and(|row| row.flag("v")))
    };
    let probe = declared::decode_probe(
        &row,
        database,
        size.and_then(|r| r.number("size")),
        started_at,
        platform,
        userstat,
        innodb_read_only,
    );
    Ok(Probe { unread, ..probe })
}

fn or_gap<T>(unread: &mut Vec<(Source, Error)>, source: Source, read: Result<Option<T>>) -> Option<T> {
    match read {
        Ok(value) => value,
        Err(error) => {
            unread.push((source, error));
            None
        }
    }
}

async fn started_at(conn: &mut impl crate::reads::session::QueryRead) -> Result<Option<String>> {
    let Some(uptime) = vars::status(conn, &["Uptime"]).await?.get("Uptime").copied() else { return Ok(None) };
    let rows = conn.read(declared::STARTED_AT_SQL, vec![Value::UInt(uptime as u64)], 1).await?;
    Ok(rows.first().map(|row| row.string("started")))
}

async fn is_aurora(conn: &mut impl crate::reads::session::QueryRead, host: &str, flavor: Flavor) -> Result<bool> {
    if flavor != Flavor::Mysql || declared::platform_from_host(host).is_some() {
        return Ok(false);
    }
    Ok(if_offered(query_one(conn, declared::AURORA_VERSION_SQL).await)?.is_some())
}

/// A variable or function that this server doesn't have isn't a failed read. MySQL also refuses to run a function that
/// it doesn't have to a login that may not run any (1370). Aurora's own function needs no privilege.
fn if_offered<T>(read: Result<Option<T>>) -> Result<Option<T>> {
    const UNKNOWN_TO_THE_SERVER: [DatabaseCode; 4] = [
        DatabaseCode::Number(1046),
        DatabaseCode::Number(1193),
        DatabaseCode::Number(1305),
        DatabaseCode::Number(1370),
    ];
    match read {
        Err(error)
            if error
                .diagnostic()
                .and_then(|diagnostic| diagnostic.native_code())
                .is_some_and(|code| UNKNOWN_TO_THE_SERVER.contains(&code)) =>
        {
            Ok(None)
        }
        read => read,
    }
}

#[cfg(any(test, feature = "native-test-support"))]
pub fn fixture(flavor: Flavor, performance_schema: bool) -> Probe {
    Probe {
        version: "10.11.6-MariaDB".into(),
        comment: String::new(),
        database: "shop".into(),
        spelling: crate::names::Spelling::Stored,
        size_bytes: None,
        started_at: None,
        now: "2026-10-11T12:00:00Z".into(),
        user: "app@%".into(),
        platform: None,
        performance_schema,
        flavor,
        log_output: "FILE".into(),
        slow_query_log: false,
        long_query_time: Some(10.0),
        userstat: (flavor == Flavor::Mariadb).then_some(false),
        read_only: Ok(false),
        unread: Vec::new(),
        grants: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::{
        session::Rec,
        testing::{Read, complete},
    };
    use culprit_model::{ErrorCode, Platform, error::DatabaseFailure};
    use culprit_protocol::CollectionStop;

    fn server(version: &str, flags: &[(&'static str, u64)]) -> Result<Vec<Rec>> {
        let mut values = vec![
            ("database_name", Value::from("shop")),
            ("names_case", Value::from(0u64)),
            ("version", Value::from(version)),
            ("now", Value::from("2026-03-04T12:00:00Z")),
            ("basedir", Value::from("/rdsdbbin/mysql/")),
        ];
        values.extend(flags.iter().map(|(name, on)| (*name, Value::UInt(*on))));
        Ok(vec![Rec::from_values(values)])
    }

    /// The server's own row, its size, and then `replies`: uptime, start, Aurora, userstat, innodb_read_only.
    fn probed(host: &str, server: Result<Vec<Rec>>, replies: Vec<Result<Vec<Rec>>>) -> Probe {
        let mut script = vec![server, Ok(vec![])];
        script.extend(replies);
        let mut read = Read::with(script);
        let probe = complete(probe(&mut read, Target { host, port: 3306, database: Some("shop") })).unwrap();
        assert!(read.replies.is_empty(), "every scripted read was asked for");
        probe
    }

    fn unread(probe: &Probe) -> Vec<&'static str> {
        probe.unread.iter().map(|(source, _)| source.name).collect()
    }

    fn uptime() -> Result<Vec<Rec>> {
        Ok(vec![Rec::from_values(vec![("Variable_name", "Uptime".into()), ("Value", "3600".into())])])
    }

    fn started() -> Result<Vec<Rec>> {
        Ok(vec![Rec::from_values(vec![("started", "2026-03-04T11:00:00Z".into())])])
    }

    fn flag(name: &'static str, on: u64) -> Result<Vec<Rec>> {
        Ok(vec![Rec::from_values(vec![(name, Value::UInt(on))])])
    }

    fn refused() -> Result<Vec<Rec>> {
        Err(CollectionStop::TimedOut.error())
    }

    fn native(code: u32) -> Result<Vec<Rec>> {
        Err(Error::database(ErrorCode::QueryFailed, DatabaseFailure::Other, Some(DatabaseCode::Number(code))))
    }

    const HOST: &str = "db.example.com";
    const MYSQL: &str = "8.0.36";
    const MARIADB: &str = "10.11.8-MariaDB";

    #[test]
    fn what_the_probe_could_not_read_is_unknown_and_named() {
        let read = probed(HOST, server(MYSQL, &[]), vec![uptime(), started(), flag("v", 1), flag("v", 1)]);
        assert!(unread(&read).is_empty());
        assert_eq!(read.started_at.as_deref(), Some("2026-03-04T11:00:00Z"));
        assert_eq!(read.platform, Some(Platform::AmazonAurora));
        assert!(read.read_only.unwrap());

        let failed = probed(HOST, server(MYSQL, &[]), vec![refused(), refused(), refused()]);
        assert_eq!(unread(&failed), [sources::SERVER_START.name, sources::PLATFORM.name]);
        assert_eq!(failed.started_at, None);
        assert_eq!(failed.platform, None, "a server at Amazon may be Aurora or RDS");
        assert!(failed.read_only.is_err());

        let no_clock = probed(HOST, server(MYSQL, &[]), vec![uptime(), refused(), native(1305), flag("v", 0)]);
        assert_eq!(unread(&no_clock), [sources::SERVER_START.name]);
        assert!(!no_clock.read_only.unwrap());
    }

    /// Many tables, or one that somebody holds, cost the report the size of the database. Anything else says that the server
    /// can't be read.
    #[test]
    fn a_database_whose_size_took_too_long_is_read_without_it() {
        let after_the_size = |size: Result<Vec<Rec>>| {
            let rest = [uptime(), started(), native(1305), flag("v", 0)];
            let mut read = Read::with([server(MYSQL, &[]), size].into_iter().chain(rest).collect());
            complete(probe(&mut read, Target { host: HOST, port: 3306, database: Some("shop") }))
        };
        assert_eq!(after_the_size(flag("size", 4_096)).unwrap().size_bytes, Some(4_096.0));
        let slow = after_the_size(Err(Error::new(ErrorCode::Timeout, "too long"))).unwrap();
        assert_eq!((slow.size_bytes, slow.database.as_str()), (None, "shop"));
        let lost = after_the_size(Err(Error::new(ErrorCode::ConnectionFailed, "lost")));
        assert_eq!(lost.err().map(|error| error.code), Some(ErrorCode::ConnectionFailed));
    }

    #[test]
    fn what_a_server_does_not_have_is_an_answer() {
        for code in [1046, 1305, 1370] {
            let probe = probed(HOST, server(MYSQL, &[]), vec![uptime(), started(), native(code), native(1193)]);
            assert_eq!(probe.platform, Some(Platform::AmazonRds), "{code}");
            assert!(!probe.read_only.unwrap());
            assert!(probe.unread.is_empty());
        }
        let denied = probed(HOST, server(MYSQL, &[]), vec![uptime(), started(), native(1142), native(1142)]);
        assert_eq!(unread(&denied), [sources::PLATFORM.name]);
        assert!(denied.read_only.is_err());
    }

    #[test]
    fn the_probe_asks_only_what_it_needs() {
        let azure = "shop.mysql.database.azure.com";
        let probe = probed(azure, server(MYSQL, &[("read_only", 1)]), vec![uptime(), started()]);
        assert_eq!(probe.platform, Some(Platform::AzureDatabase));
        assert!(probe.read_only.unwrap());
        let says_a_word = server(MARIADB, &[("ps", 1)]).unwrap()[0].with_fields(&[("read_only", "NO_LOCK".into())]);
        let probe = probed(HOST, Ok(vec![says_a_word]), vec![uptime(), started()]);
        assert!(probe.read_only.unwrap(), "MariaDB 12");
        let instrumented = probed(HOST, server(MARIADB, &[("ps", 1)]), vec![uptime(), started(), flag("v", 0)]);
        assert_eq!(instrumented.userstat, None);
        assert!(instrumented.unread.is_empty());
        for (reply, userstat, gaps) in [
            (flag("userstat", 1), Some(true), &[][..]),
            (flag("userstat", 0), Some(false), &[]),
            (native(1193), None, &[]),
            (refused(), None, &[sources::USERSTAT.name]),
        ] {
            let probe = probed(HOST, server(MARIADB, &[]), vec![uptime(), started(), reply, flag("v", 0)]);
            assert_eq!(probe.userstat, userstat);
            assert_eq!(unread(&probe), gaps);
        }
    }

    #[test]
    fn connector_without_database_reports_missing_database_error() {
        let target = Target { host: "db.example.com", port: 3306, database: None };
        let e = target.requested_database().unwrap_err();
        assert_eq!(
            (e.message.as_str(), e.hint.as_deref()),
            (
                "A MySQL or MariaDB connection needs a database (schema) to analyze",
                Some("Add it to the connection string, e.g. mysql://user@host:3306/shop")
            )
        );
    }
}
