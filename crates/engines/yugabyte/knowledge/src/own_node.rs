//! Which node of the cluster answers. Every read and every statement that has to reach one node asks here.
use culprit_model::{UnplacedAnswer, error::SourceRefusal};

/// What a node answers that doesn't know its own ID yet. Culprit writes the same for one that doesn't show it.
pub const UNNAMED: &str = "00000000000000000000000000000000";

/// How a release says which node it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnNode {
    /// With a function, since 2026.1.
    Function,
    /// Older releases have none. They only show it beside other things.
    LookedUp,
}

/// Each sample of a YSQL session carries the ID of the node that it ran on, and the list has only the sessions of this
/// node. The server goes through the samples of the whole period, and it takes no new one until it's done.
/// https://github.com/yugabyte/yugabyte-db/blob/v2025.2.9.1/src/postgres/src/backend/utils/misc/yb_ash.c
fn sampled(period: &str) -> String {
    format!(
        "CASE WHEN pg_catalog.texteq(pg_catalog.current_setting('yb_enable_ash',true),'on') THEN \
         (SELECT CASE WHEN pg_catalog.texteq(pg_catalog.min(h.node),pg_catalog.max(h.node)) THEN pg_catalog.min(h.node) END \
         FROM (SELECT pg_catalog.replace(CAST(s.top_level_node_id AS pg_catalog.text),'-','') AS node \
         FROM pg_catalog.yb_active_session_history(pg_catalog.timestamptz_mi_interval(\
         pg_catalog.clock_timestamp(),'{period}'),NULL) AS s \
         WHERE pg_catalog.texteq(s.wait_event_component,'YSQL')) AS h WHERE pg_catalog.textne(h.node,'{UNNAMED}')) END"
    )
}

/// Lasts until the node has taken a sample of this very session, and the sample names the node. It takes one a second of the
/// sessions that work then. The statement only waits, and it returns at once if the node takes none.
pub const BE_SAMPLED: &str =
    "SELECT pg_catalog.pg_sleep(1.5) WHERE pg_catalog.texteq(pg_catalog.current_setting('yb_enable_ash',true),'on')";

/// The entry of the cluster's list with the address and the port that this very server listens on. No other server can
/// listen there. The list comes from the master and can lack this node. Behind the connection manager it has the port of
/// that one, and in Kubernetes it has a name that the server doesn't know. Then no entry fits.
/// https://github.com/yugabyte/yugabyte-db/blob/v2025.2.9.1/src/yb/master/master_cluster_service.cc
const LISTED: &str = "(SELECT CASE WHEN pg_catalog.int8eq(pg_catalog.count(*),1) THEN pg_catalog.min(s.uuid) END \
     FROM pg_catalog.yb_servers() AS s \
     WHERE pg_catalog.int8eq(s.port,CAST(pg_catalog.current_setting('port') AS pg_catalog.int8)) \
     AND (pg_catalog.texteq(s.host,pg_catalog.host(pg_catalog.inet_server_addr())) OR EXISTS(SELECT 1 \
     FROM pg_catalog.unnest(pg_catalog.string_to_array(pg_catalog.replace(\
     pg_catalog.current_setting('listen_addresses'),' ',''),',')) AS l(name) WHERE pg_catalog.texteq(l.name,s.host))))";

/// Every way, each NULL if it doesn't know. First what costs least. A node without work for some time still has its older
/// samples.
pub fn looked_up() -> [String; 3] {
    [sampled("10 seconds"), LISTED.to_owned(), sampled("1 hour")]
}

impl OwnNode {
    /// `release` as `version()` names it, "2025.2.9.1-b0" for example. A name that nobody knows is a newer one.
    pub fn of(release: &str) -> Self {
        let mut numbers = release.split('.').map(|number| number.parse::<u32>().ok());
        match (numbers.next().flatten(), numbers.next().flatten()) {
            (Some(year), Some(half)) if (year, half) < (2026, 1) => Self::LookedUp,
            _ => Self::Function,
        }
    }

    /// The same for what the server says to a login, "15.12-YB-2025.2.9.1-b0" for example.
    pub fn of_login(server_version: Option<&str>) -> Self {
        server_version
            .and_then(|version| version.split_once("-YB-"))
            .map_or(Self::Function, |(_, release)| Self::of(release))
    }

    /// The expression for its ID, a `uuid`. It's NULL if the server doesn't show it, and it never is the ID of another node.
    ///
    /// An interactive session runs it with the search path of its database, so it has no operator that another schema could
    /// replace.
    pub fn uuid(self) -> String {
        match self {
            Self::Function => "pg_catalog.yb_get_local_tserver_uuid()".into(),
            Self::LookedUp => format!("CAST(COALESCE({}) AS pg_catalog.uuid)", looked_up().join(",")),
        }
    }

    /// The same in the reads whose cost was measured with these words. Other words would need a new measurement.
    pub(crate) fn measured(self) -> String {
        match self {
            Self::Function => "yb_get_local_tserver_uuid()".into(),
            Self::LookedUp => self.uuid(),
        }
    }

    /// The ID as text without dashes, as the views show it that Culprit compares it with.
    pub fn text(self) -> String {
        format!("pg_catalog.replace(CAST({} AS pg_catalog.text),'-','')", self.uuid())
    }

    /// One row with the ID.
    pub fn sql(self) -> String {
        format!("SELECT {}::text AS node", self.measured())
    }

    /// Names this node over a restart, for a lost read. A node keeps its ID, and it runs one YSQL server at a time.
    pub fn same_server(self) -> String {
        format!("CAST({} AS pg_catalog.text)", self.uuid())
    }
}

/// Where to read this view: on the node that answers, or on every node of the cluster at once.
pub(crate) fn view(name: &str, every_node: bool) -> String {
    if every_node { format!("pg_catalog.\"gv${name}\"") } else { format!("pg_catalog.{name}") }
}

/// Whether these are the names of two nodes. One without a name can be any of them.
pub fn are_two(one: &str, other: &str) -> bool {
    one != other && one != UNNAMED && other != UNNAMED
}

/// For a read that counts what one node did. Without the ID nobody could tell its next answer from another node's.
pub fn hidden() -> SourceRefusal {
    SourceRefusal::hidden_server(&UnplacedAnswer::new("tserver_uuid", None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_release_without_the_function_is_looked_up() {
        for (release, way) in [
            ("2025.2.9.1-b0", OwnNode::LookedUp),
            ("2.20.1.0-b0", OwnNode::LookedUp),
            ("2026.1.0.0-b1", OwnNode::Function),
            ("2026.1", OwnNode::Function),
            ("2027.1.0.0-b1", OwnNode::Function),
            ("", OwnNode::Function),
        ] {
            assert_eq!(OwnNode::of(release), way, "{release}");
            assert_eq!(OwnNode::of_login(Some(&format!("15.12-YB-{release}"))), way, "{release}");
        }
        assert_eq!(OwnNode::of_login(None), OwnNode::Function);
        assert_eq!(OwnNode::of_login(Some("17.2")), OwnNode::Function);
    }

    /// An interactive session has the search path of its database.
    #[test]
    fn nothing_in_the_expression_can_be_replaced_by_another_schema() {
        for way in [OwnNode::Function, OwnNode::LookedUp] {
            let sql = way.same_server();
            let sql = sql.replace("'-'", "").replace(&format!("'{UNNAMED}'"), "");
            assert!(!sql.contains(['=', '<', '>', '+', '-', '|', ';']), "{sql}");
            let words = |at: usize| sql[..at].rsplit(|c: char| !c.is_ascii_alphanumeric() && !"_.".contains(c)).next();
            for (at, _) in sql.match_indices('(') {
                let called = words(at).unwrap();
                let is_syntax = ["", "CAST", "COALESCE", "EXISTS", "l"].contains(&called);
                assert!(is_syntax || called.starts_with("pg_catalog."), "{called} in {sql}");
            }
        }
    }

    /// The server holds a lock on the history until the function has returned its last row, so nothing may end it early.
    #[test]
    fn the_history_is_always_read_to_its_end() {
        let sql = OwnNode::LookedUp.uuid();
        let calls = sql.matches("yb_active_session_history(").count();
        assert_eq!(calls, 2);
        assert_eq!(sql.matches("FROM pg_catalog.yb_active_session_history(").count(), calls);
        assert!(!sql.contains("LIMIT"));
    }
}
