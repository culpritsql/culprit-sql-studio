//! The statement that says who worked on a node. It binds `$1::text[]` as [`super::NodeWorkRequest::parameters`] gives it.
use super::{MAX_NODE_WORK, NodeTrouble};
use crate::{
    docdb::{ALL_SAMPLES, LOCAL_SAMPLES},
    family::{iso_micros, session_text::TextColumns},
    long_waits::{HELD_ROW, LONG_CALL_SECONDS},
};

pub(super) const STATEMENT: TextColumns =
    TextColumns { text: "statement", bytes: "statement_bytes", cut: "statement_cut" };
/// Of a longer one, nobody needs the text to find it: its query ID is always there.
pub(super) const MAX_STATEMENT_BYTES: usize = 4 * 1024;

/// Which node answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskedAt {
    /// The one in trouble, about its own samples and its own sessions.
    TheNode,
    /// Another one, which gets the samples of that node alone. The names of the sessions come from the nodes in `$1[5]`.
    AnotherNode,
}

/// So many nodes name their sessions beside the one in trouble. Each costs up to 90 ms, and those with the most calls matter.
pub const OTHERS_WITH_NAMES: usize = 3;

/// The query IDs of what the server does for itself, and of samples that don't say for whom.
/// <https://github.com/yugabyte/yugabyte-db/blob/2026.1/src/yb/ash/wait_state.h>
const OWN_WORK: &str = "0 AND 13";

/// What a call shows that has nothing to do at the moment, or that waits for a row of another transaction.
const NO_WORK: [&str; 5] = ["Idle", "Rpc_Done", "OnCpu_Passive", HELD_ROW, "LockedBatchEntry_Lock"];

/// A parallel process of a query names neither its login nor its client. If everybody else who ran the query on that node
/// is one client, the process worked for it.
const LEADERS: &str = "leaders AS (
            SELECT query,dbid,session_on,min(userid) AS userid,min(pid) AS pid,min(address) AS address FROM seen
            WHERE userid<>0 GROUP BY query,dbid,session_on HAVING count(DISTINCT userid)=1
                AND count(DISTINCT pg_catalog.regexp_replace(address,':[0-9]+$',''))<=1
        )";
const LEADER: &str =
    "LEFT JOIN leaders l ON s.userid=0 AND l.query=s.query AND l.dbid=s.dbid AND l.session_on=s.session_on";
const LED: &str = "s.query,s.dbid,COALESCE(l.userid,s.userid) AS userid,s.session_on,COALESCE(l.pid,s.pid) AS pid,
                COALESCE(l.address,s.address) AS address";

/// Everybody whose calls the storage of the node had. A sample stands for `sample_weight` calls.
///
/// A call that was sampled for as long as a slow one waited for the storage like the request of the incident. Its time
/// says nothing about its work, so calls are counted, and those that waited aren't.
fn storage(samples: &str) -> String {
    let idle = NO_WORK.join("','");
    format!(
        "WITH seen AS MATERIALIZED (
            SELECT {SAMPLE},rpc_request_id,root_request_id,wait_event_aux AS tablet,sample_weight,
                wait_event_component='TServer' AND wait_event NOT IN ('{idle}') AS works FROM {samples}
            AND query_id NOT BETWEEN {OWN_WORK}
        ), {LEADERS}, samples AS MATERIALIZED (
            SELECT {LED},s.at,s.rpc_request_id,s.root_request_id,s.tablet,s.sample_weight FROM seen s {LEADER} WHERE s.works
        ), calls AS (
            SELECT {SESSION},min(at) AS at,max(sample_weight)::float8 AS amount,
                bool_or(tablet=ANY((SELECT array_agg(DISTINCT tablet) FROM samples
                    WHERE root_request_id=NULLIF(($1::text[])[4],'')::uuid)::text[])) AS same_tablets
            FROM samples GROUP BY {SESSION},root_request_id,rpc_request_id
            HAVING max(at)-min(at)<interval '{LONG_CALL_SECONDS} seconds'
        ), sessions AS (
            SELECT {SESSION},min(at) AS at,sum(amount) AS amount,bool_or(same_tablets) AS same_tablets,false AS ended
            FROM calls GROUP BY {SESSION}
        )"
    )
}

/// The memory of every process at its last sample. The killed one is the largest that ran the ended query.
fn memory(samples: &str) -> String {
    format!(
        "WITH seen AS MATERIALIZED (
            SELECT {SAMPLE},pss_mem_bytes::float8 AS amount FROM {samples}
            AND wait_event_component='YSQL' AND query_id NOT BETWEEN {OWN_WORK} AND pss_mem_bytes>0
        ), {LEADERS}, latest AS (
            SELECT DISTINCT ON (pid) * FROM seen ORDER BY pid,at DESC
        ), sessions AS (
            SELECT {LED},s.at,s.amount,NULL::boolean AS same_tablets,s.query::text=($1::text[])[4]
                AND row_number() OVER (PARTITION BY s.query ORDER BY s.amount DESC,s.pid)=1 AS ended
            FROM latest s {LEADER}
        )"
    )
}

const SAMPLE: &str = "sample_time AS at,query_id AS query,ysql_dbid AS dbid,ysql_userid AS userid,
    top_level_node_id AS session_on,pid,client_node_ip AS address";
const SESSION: &str = "query,dbid,userid,session_on,pid,address";
const CLIENT: &str = "login,database,application,host,query,dbid,userid,ended";

const TIME: &str =
    "sample_time>=to_timestamp((($1::text[])[1])::float8) AND sample_time<=to_timestamp((($1::text[])[2])::float8)";
/// The server asks only the nodes that such a condition names. Without one it asks all of them, one after the other.
const SAMPLES_OF_THE_NODE: &str = "server_uuid=(($1::text[])[3])::uuid";

/// The other nodes whose sessions had the most calls on the one in trouble.
pub fn busiest_others() -> String {
    format!(
        "SELECT top_level_node_id::text AS node FROM {ALL_SAMPLES} WHERE {SAMPLES_OF_THE_NODE} AND {TIME}
            AND wait_event_component='TServer' AND query_id NOT BETWEEN {OWN_WORK} AND top_level_node_id<>server_uuid
        GROUP BY top_level_node_id ORDER BY sum(sample_weight) DESC,top_level_node_id LIMIT {OTHERS_WITH_NAMES}"
    )
}

pub fn query(trouble: &NodeTrouble, at: AskedAt) -> String {
    let (samples, activity, same_node) = match at {
        AskedAt::TheNode => (
            format!("{LOCAL_SAMPLES} WHERE {TIME}"),
            "pg_catalog.pg_stat_activity",
            "s.session_on=(($1::text[])[3])::uuid",
        ),
        AskedAt::AnotherNode => (
            format!("{ALL_SAMPLES} WHERE {SAMPLES_OF_THE_NODE} AND {TIME}"),
            "(SELECT * FROM pg_catalog.\"gv$pg_stat_activity\"
                WHERE server_uuid=ANY(pg_catalog.string_to_array((($1::text[])[5])::text,',')::uuid[]))",
            "s.session_on=a.server_uuid",
        ),
    };
    let sessions = match trouble {
        NodeTrouble::SlowStorage { .. } => storage(&samples),
        NodeTrouble::KilledProcess { .. } => memory(&samples),
    };
    let statement = STATEMENT.select("a.query_id=s.query", MAX_STATEMENT_BYTES);
    let TextColumns { text, bytes, cut } = STATEMENT;
    let started = iso_micros("a.backend_start");
    let rows = MAX_NODE_WORK + 1;
    // A number of a process is given again after its session has ended, so the login and the start have to fit, too.
    // Between two statements a session has the query ID 0, and then it runs another one. So the text comes from the busiest
    // session of the client that shows the query at this moment.
    format!(
        "{sessions}, named AS (
            SELECT s.*,r.rolname AS login,d.datname AS database,a.application_name AS application,
                COALESCE(pg_catalog.host(a.client_addr),pg_catalog.regexp_replace(s.address,':[0-9]+$','')) AS host,
                {started} AS started,{statement}
            FROM sessions s
            LEFT JOIN {activity} a ON {same_node} AND a.pid=s.pid AND a.usesysid=s.userid AND a.backend_start<=s.at
            LEFT JOIN pg_catalog.pg_roles r ON r.oid=s.userid
            LEFT JOIN pg_catalog.pg_database d ON d.oid=s.dbid
        ), ranked AS (
            SELECT *,sum(amount) OVER client AS whole,count(*) OVER client AS of_sessions,
                bool_or(same_tablets) OVER client AS on_same,sum(amount) OVER () AS total,
                row_number() OVER (client ORDER BY amount DESC,session_on,pid) AS place,
                first_value({text}) OVER showing AS shown,first_value({bytes}) OVER showing AS shown_bytes,
                first_value({cut}) OVER showing AS shown_cut
            FROM named WINDOW client AS (PARTITION BY {CLIENT}),
                showing AS (client ORDER BY {bytes} IS NULL,amount DESC,session_on,pid)
        )
        SELECT login,database,application,host,session_on::text AS session_on,pid::text AS process,started,
            query::text AS query,dbid::text AS database_oid,userid::text AS userid,
            pg_catalog.trunc(whole)::int8::text AS amount,of_sessions::text AS sessions,on_same::text AS same_tablets,
            ended::text AS ended,pg_catalog.ceil(total)::int8::text AS total,
            shown AS {text},shown_bytes AS {bytes},shown_cut AS {cut}
        FROM ranked WHERE place=1 ORDER BY whole DESC,ranked.query,process LIMIT {rows}"
    )
}
