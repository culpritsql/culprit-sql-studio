//! What a server answers to the questions that come around each read: who it is, and what its login may see.
use super::scripted::{AT, member};
use crate::{
    family::{
        catalog::withheld_sql,
        scripted::{Answers, row},
    },
    instance::{MetadataCatalogs, instance_sql, metadata_sql},
    memory,
    statements::shipped_catalog,
};

/// A server of this version whose login has every right, and that has the statement counters.
pub fn server(version: u32, standby: bool) -> Answers {
    let flag = |set| Some(if set { "t" } else { "f" });
    let counters = shipped_catalog(version);
    let columns = serde_json::to_string(&counters.columns).unwrap();
    let (build, number) = (format!("PostgreSQL {}.0", version / 10_000), version.to_string());
    let about_it = |catalogs| {
        let has_counters = !matches!(catalogs, MetadataCatalogs::Activity);
        row(&[
            ("build", Some(&build)),
            ("database_oid", Some("16384")),
            ("database", Some("shop")),
            ("version", Some(&number)),
            ("block_bytes", Some("8192")),
            ("standby", flag(standby)),
            ("started_at", Some("2026-11-14T00:00:00Z")),
            ("observed_at", Some(AT)),
            ("full_visibility", flag(true)),
            ("counter_member_access", flag(matches!(catalogs, MetadataCatalogs::Operational))),
            ("replay_pause_requested_access", flag(true)),
            ("replay_pause_state_access", flag(true)),
            ("pgss_schema", has_counters.then_some("public")),
            ("pgss_columns", has_counters.then_some(&columns)),
            ("pgss_info", flag(has_counters && counters.info)),
            ("pgss_version", counters.extension_version.as_deref().filter(|_| has_counters)),
            ("pgss_max_entries", has_counters.then_some("5001")),
        ])
    };
    let catalogs = [MetadataCatalogs::Activity, MetadataCatalogs::Statements, MetadataCatalogs::Operational];
    // Behind a pooler, another process answers than the one of the login. So nobody can name this session.
    let session = serde_json::json!({
        "backend": {"pid": 910_001, "started": AT, "server_started": "2026-11-14T00:00:00Z"}, "recorded_at": AT, "server": null,
    });
    let session = row(&[
        ("session", Some(&session.to_string())),
        ("statement_timeout", Some("0")),
        ("sending_timeout", Some("0")),
    ]);
    let hidden = ["tables", "filtered", "sequences"].map(|kind| (kind, Some("f")));
    catalogs
        .into_iter()
        .fold(Answers::default(), |answers, catalogs| answers.to([metadata_sql(catalogs)], [about_it(catalogs)]))
        .to([instance_sql(version).unwrap()], [member("127.0.0.1")])
        .to([memory::access_sql()], [row(&[("can_read", Some("t"))])])
        .to([withheld_sql()], [row(&hidden)])
        .to(["pg_catalog.pg_stat_get_activity(pg_catalog.pg_backend_pid())"], [session])
}
