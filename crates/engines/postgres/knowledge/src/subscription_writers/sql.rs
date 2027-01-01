//! The one statement of the question. It reads catalog and statistics views only, and never how a subscription connects,
//! because that can hold a password.
use super::{MAX_SUBSCRIPTION_WRITERS, NAMED_TABLES};
use crate::family::{iso_micros, session_text::TextColumns};

pub(super) const STATEMENT: TextColumns =
    TextColumns { text: "statement", bytes: "statement_bytes", cut: "statement_cut" };
/// Four times what a server keeps of a statement if nobody has changed that.
pub(super) const MAX_STATEMENT_BYTES: usize = 4096;
/// One row is about the subscription itself, and one more than fit says that there are others.
pub const ROWS: usize = MAX_SUBSCRIPTION_WRITERS + 2;

/// Its values are the ID of the subscription and when the conflicts were counted. `INSERT`, `UPDATE`, `DELETE`, `MERGE` and
/// `COPY FROM` keep this lock on their table until the transaction ends. Reading a table never takes it. So this shows who
/// writes there, and not who wrote the row that is in the way: that transaction has ended.
/// https://www.postgresql.org/docs/current/explicit-locking.html
///
/// Another subscription that fills such a table does so again and again, so it comes before the sessions. One that is
/// disabled writes nothing now, so it comes after them: a server can have many of those.
pub fn query() -> String {
    let statement = STATEMENT.select("a.query<>''", MAX_STATEMENT_BYTES);
    let started = iso_micros("a.backend_start");
    let began = iso_micros("a.xact_start");
    let observed = iso_micros("pg_catalog.statement_timestamp()");
    format!(
        "WITH tables AS MATERIALIZED (
            SELECT r.srrelid AS oid FROM pg_catalog.pg_subscription_rel r WHERE r.srsubid=($1::text[])[1]::oid
        ), workers AS MATERIALIZED (
            SELECT w.pid,w.subid FROM pg_catalog.pg_stat_subscription w WHERE w.pid IS NOT NULL
        ), found AS (
            SELECT 'asked' AS kind,NULL::int4 AS pid,($1::text[])[1]::oid AS subid,
                (SELECT pg_catalog.array_agg(t.oid) FROM tables t) AS tables
            UNION ALL
            SELECT 'session',l.pid,w.subid,pg_catalog.array_agg(DISTINCT l.relation)
            FROM pg_catalog.pg_locks l LEFT JOIN workers w ON w.pid=l.pid
            WHERE l.locktype='relation' AND l.mode='RowExclusiveLock' AND l.granted AND l.pid IS NOT NULL
                AND l.relation IN (SELECT t.oid FROM tables t)
                AND l.database=(SELECT d.oid FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database())
                AND w.subid IS DISTINCT FROM ($1::text[])[1]::oid
            GROUP BY l.pid,w.subid
            UNION ALL
            SELECT 'subscription',NULL,r.srsubid,pg_catalog.array_agg(r.srrelid) FROM pg_catalog.pg_subscription_rel r
            WHERE r.srsubid<>($1::text[])[1]::oid AND r.srrelid IN (SELECT t.oid FROM tables t) GROUP BY r.srsubid
        )
        SELECT f.kind,f.pid::text AS pid,s.subname::text AS subscription,s.subenabled::text AS enabled,{observed} AS observed,
            pg_catalog.cardinality(f.tables)::text AS tables,
            (SELECT COALESCE(pg_catalog.json_agg(n.nspname||'.'||c.relname ORDER BY n.nspname,c.relname),'[]')::text
                FROM (SELECT u.oid FROM pg_catalog.unnest(f.tables) AS u(oid) ORDER BY u.oid LIMIT {NAMED_TABLES}) o
                JOIN pg_catalog.pg_class c ON c.oid=o.oid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace) AS names,
            a.usename::text AS login,a.application_name AS application,
            COALESCE(a.client_hostname,pg_catalog.host(a.client_addr)) AS host,{started} AS started,{began} AS began,
            {statement}
        FROM found f LEFT JOIN pg_catalog.pg_stat_activity a ON a.pid=f.pid
            LEFT JOIN pg_catalog.pg_subscription s ON s.oid=f.subid
        WHERE f.kind<>'session' OR (a.backend_start IS NOT NULL AND a.xact_start<=($1::text[])[2]::timestamptz)
        ORDER BY f.kind='asked' DESC,f.kind='subscription' AND s.subenabled DESC,f.kind='session' DESC,
            a.xact_start,f.subid,f.pid LIMIT {ROWS}"
    )
}
