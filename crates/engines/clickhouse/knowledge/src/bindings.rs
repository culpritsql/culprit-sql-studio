//! Export this engine's public declarations without recursively taking ownership of their dependencies.

#[ts_rs::writer]
#[test]
fn export_engine_declarations() {
    use culprit_protocol::declared_reads::test_support::contracts::Export;
    use ts_rs::{Config, TS, TypeVisitor};

    let Some(directory) = std::env::var_os("CULPRIT_CLICKHOUSE_KNOWLEDGE_EXPORT_DIR") else { return };
    let mut sources = serde_json::Map::new();
    for (kind, source) in crate::evidence::OBSERVATION_SOURCES {
        let kind = serde_json::to_value(kind).unwrap();
        sources.insert(kind.as_str().unwrap().to_owned(), (*source).into());
    }
    let contents = serde_json::to_string_pretty(&sources).unwrap() + "\n";
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(std::path::Path::new(&directory).join("clickhouse-observation-sources.json"), contents).unwrap();

    let config = Config::from_env().with_out_dir(&directory);
    crate::evidence::CurrentRequestWork::export(&config).unwrap();
    crate::evidence::ClickHouseIncident::export(&config).unwrap();
    crate::evidence::ClickHouseObservation::export(&config).unwrap();
    crate::evidence::ClickHouseProcessInterval::export(&config).unwrap();
    crate::evidence::ClickhouseFact::export(&config).unwrap();
    crate::health::original::ClickHouseOriginalCondition::export(&config).unwrap();
    crate::own_conditions::ClickhouseCondition::export(&config).unwrap();
    crate::own_conditions::ClickhouseConditionFamily::export(&config).unwrap();

    let mut rows = Export::of(env!("CARGO_CRATE_NAME"), &config);
    macro_rules! visit_rows {
        (
            scan { $($scan:tt)* }
            poll { $($poll:tt)* }
            saved { $($read:ty => $variant:ident($($row:ident)::+);)* }
            computed { $($computed:ident($($computed_row:ident)::+) from $of:ty;)* }
        ) => {
            $(rows.visit::<$($row)::+>();)*
            $(rows.visit::<$($computed_row)::+>();)*
        };
    }
    crate::reads::every_read! { visit_rows }
    rows.visit::<crate::evidence::ClickHouseInvestigation>();
    rows.finish(directory.as_ref());
}
