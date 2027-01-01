//! Who follows this server and how far behind they are, the slots, and how far a standby itself is.
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::scripted::Answers,
    fixtures::{
        replication_rows::{native_row, sender, slot},
        scripted::AT,
    },
};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    instance::{Metadata, MetadataCatalogs},
    own_scans::DatabaseAnalysis,
    paged_capture::PageRow,
    reads::{
        PostgresDataset,
        declaration::{DeclaredRecipe, PagedRead, SHORT_LIST},
        native::{memory::Access, replication as native},
        page::{Form, NamesItsServer, Once, Page},
    },
    replication::{DECLARED, ReplayPauseAccess, SOURCE, sources},
};
use culprit_model::{catalog_key, releases::Releases};
use culprit_protocol::{
    DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

pub struct Replication;

impl DeclaredRecipe for Replication {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.replication"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Releases::Every),
        // It says how far it is itself, and not who copies from it.
        on_standby: OnStandby::WithoutAPart(catalog_key!("view.replication.limit.topology")),
        sources: &DECLARED,
        limit: SHORT_LIST,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Read(DatabaseAnalysis::Copies);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, standby: bool) -> Answers {
        use serde_json::{Value, json};
        let on_this_server = |mut values: Value| {
            let own = json!({
                "server_version_num": version.to_string(), "read_database_oid": "16384", "read_standby": standby,
                "observed_at": AT, "full_visibility": true,
            });
            values.as_object_mut().unwrap().extend(own.as_object().unwrap().clone());
            values
        };
        let first = if standby {
            let recovery = json!({
                "kind": "standby", "name": "this server", "receive_lsn": "0/2000", "replay_lsn": "0/1000",
                "behind": "4096", "receiver": "streaming", "streaming_configured": true, "delay_s": "0",
            });
            native_row("pg_recovery", "local", on_this_server(recovery))
        } else {
            native_row("pg_stat_replication", "42", on_this_server(sender()))
        };
        let slot = native_row("pg_replication_slots", "consumer", on_this_server(slot()));
        Answers::default().to([") native_replication "], [first, slot])
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "properties": { "kind": "slot", "name": "consumer" } })
    }
}

impl PagedRead for Replication {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Replication;
    const PAGE: Page = Page {
        capture: SOURCE,
        catalogs: MetadataCatalogs::Activity,
        names_its_server: NamesItsServer::Always,
        measured_like: None,
        is_of_its_server: true,
        needs_full_visibility: true,
        sources: |server| sources(server.standby),
        source_of: |row| if let PageRow::Replication(point) = row { Some(&point.source) } else { None },
        is_whole: |_, _| true,
        same_server: Metadata::same_replication_source,
        servers: |server| {
            let standby = |replay_pause_access| Metadata { standby: true, replay_pause_access, ..server.clone() };
            let all = ReplayPauseAccess::ALL.into_iter().map(standby).chain([server.clone()]);
            all.map(|server| (server, Access::Unsupported)).collect()
        },
        form: Form::Once(Once {
            sql: |asked| {
                let Metadata { version, standby, replay_pause_access, .. } = asked.server;
                let database = asked.server.database_oid_string();
                native::query(*version, *standby, &database, *replay_pause_access, asked.limit)
            },
            parameter: None,
            decode: |row, _| Ok(PageRow::Replication(Box::new(native::decode(row)?))),
        }),
    };
}
