//! Server identity, flavor, capabilities and source availability before collection.
use crate::{
    connect::{Connector, Flavor},
    rows::{query_one, query_with},
    vars,
};
use culprit_model::Result;
use culprit_mysql_knowledge::probe as declared;
use mysql_async::Value;

pub use declared::{Probe, resolved_database};

pub(crate) fn database_of(connector: &Connector) -> Result<String> {
    connector.database.clone().ok_or_else(declared::needs_database_error)
}

pub async fn probe(conn: &mut impl crate::read::QueryRead, connector: &Connector) -> Result<Probe> {
    let requested = database_of(connector)?;
    let row = conn
        .read(&declared::probe_sql(), vec![Value::from(requested.as_str())], 1)
        .await?
        .pop()
        .ok_or_else(declared::no_server_information_error)?;
    let database = resolved_database(&row, &requested)?;
    let size =
        query_with(conn, declared::DATABASE_SIZE_SQL, vec![Value::from(database.as_str())]).await?.into_iter().next();
    let uptime = vars::status(conn, &["Uptime"]).await.ok().and_then(|s| s.get("Uptime").copied());
    let started_at = match uptime {
        Some(seconds) => conn
            .read(declared::STARTED_AT_SQL, vec![Value::UInt(seconds as u64)], 1)
            .await?
            .pop()
            .map(|r| r.string("started")),
        None => None,
    };
    let version = row.string("version");
    let comment = row.string("comment");
    let flavor = Flavor::of_version(&version);
    let platform = detect_platform(conn, &connector.host, &row.string("basedir"), &comment, flavor).await;
    let userstat = match flavor {
        Flavor::Mariadb => query_one(conn, declared::USERSTAT_SQL).await.ok().flatten().map(|r| r.flag("userstat")),
        Flavor::Mysql => None,
    };
    // innodb_read_only (Aurora's readers) is read on its own: a server without it must not fail the probe.
    let innodb_read_only = !row.flag("read_only")
        && query_one(conn, declared::INNODB_READ_ONLY_SQL).await.ok().flatten().is_some_and(|r| r.flag("v"));
    Ok(declared::decode_probe(
        &row,
        database,
        size.and_then(|r| r.number("size")),
        started_at,
        platform,
        userstat,
        innodb_read_only,
    ))
}

async fn detect_platform(
    conn: &mut impl crate::read::QueryRead,
    host: &str,
    basedir: &str,
    comment: &str,
    flavor: Flavor,
) -> Option<culprit_model::Platform> {
    if let Some(platform) = declared::platform_from_host(host) {
        return Some(platform);
    }
    let aurora =
        flavor == Flavor::Mysql && query_one(conn, declared::AURORA_VERSION_SQL).await.ok().flatten().is_some();
    declared::detect_platform(host, basedir, comment, aurora)
}

#[cfg(test)]
pub(crate) fn fixture(flavor: Flavor, performance_schema: bool) -> Probe {
    Probe {
        version: "10.11.6-MariaDB".into(),
        comment: String::new(),
        database: "shop".into(),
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
        read_only: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_without_database_reports_missing_database_error() {
        let connector = Connector::new(&culprit_protocol::connection::ConnectionSpec {
            engine: Some(culprit_mysql_knowledge::ID),
            host: "db.example.com".into(),
            user: Some("reader".into()),
            ..Default::default()
        })
        .unwrap();
        let e = database_of(&connector).unwrap_err();
        assert_eq!(
            (e.message.as_str(), e.hint.as_deref()),
            (
                "A MySQL or MariaDB connection needs a database (schema) to analyze",
                Some("Add it to the connection string, e.g. mysql://user@host:3306/shop")
            )
        );
    }
}
