use crate::{builtin_roster, engine_ids, engine_suite::granted_advice};
use culprit_model::authentication_endpoint::entra_host_allowed_for_suffixes;
use culprit_model::dialect::{
    CatalogIdentifier, NewIndex, catalog_identifier_parts_for_grammar, grammar::Online,
    statement_identifier_prefix_for_grammar,
};
use culprit_model::{AdviceIndexKeys, AdviceRelation, NewIndexSpec, Profile, ServerInfo};
use engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, SQLITE, YUGABYTE};

/// The interruption suite holds what every engine promises about a statement that is cancelled, times out or loses its
/// connection. This reads the sources because the roster can't depend on a provider.
#[test]
fn every_engine_runs_the_interruption_suite() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &std::path::Path| std::fs::read_to_string(path).unwrap_or_default().replace("\r\n", "\n");
    let roster = read(&root.join("crates/culprit-portable-roster/engines.toml"));
    let portable: Vec<_> =
        roster.lines().filter_map(|line| line.strip_prefix("path = \"")?.strip_suffix("/portable\"")).collect();
    assert_eq!(portable.len(), builtin_roster().engines().count());
    for engine in portable {
        let source = root.join(engine).join("provider/src");
        let tests = read(&source.join("interactive_tests.rs"));
        // Engines that speak one protocol share their side of the suite.
        let shared = tests.lines().filter_map(|line| line.strip_prefix("#[path = \"")?.strip_suffix("\"]"));
        let runs = shared.map(|path| read(&source.join(path))).chain([tests.clone()]);
        assert!(
            read(&source.join("lib.rs")).contains("\n#[cfg(test)]\nmod interactive_tests;\n")
                && runs.into_iter().any(|text| text.lines().any(|line| line.starts_with("interruptions!("))),
            "{engine} doesn't run tests/support/interruptions.rs"
        );
    }
}

#[test]
fn entra_tokens_only_go_to_azure_database_hosts() {
    let roster = builtin_roster();
    let allowed = |engine, host| {
        let suffixes = roster.require(&engine).unwrap().spec().entra_allowed_host_suffixes();
        entra_host_allowed_for_suffixes(host, suffixes)
    };
    assert!(allowed(engine_ids::MSSQL, "shop.database.windows.net"));
    assert!(allowed(engine_ids::MSSQL, "tr5.westeurope1-a.worker.database.windows.net."));
    assert!(!allowed(engine_ids::MSSQL, "database.windows.net"));
    assert!(!allowed(engine_ids::MSSQL, "shop.database.windows.net.attacker.example"));
    assert!(!allowed(engine_ids::MSSQL, "evil-database.windows.net.example.com"));
    assert!(!allowed(engine_ids::MSSQL, "127.0.0.1"));
    assert!(allowed(engine_ids::POSTGRES, "shop.postgres.database.azure.com"));
    assert!(!allowed(engine_ids::POSTGRES, "shop.database.windows.net"));
    assert!(allowed(engine_ids::MYSQL, "shop.mysql.database.azure.com"));
    assert!(!allowed(engine_ids::MYSQL, "shop.postgres.database.azure.com"));
}

#[test]
fn core_review_platform_refuses_a_foreign_owner_without_mutation() {
    let wire: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
    let mut server: ServerInfo = serde_json::from_value(wire["server"].clone()).unwrap();
    let roster = builtin_roster();
    let foreign = roster.require(&engine_ids::MYSQL).unwrap();
    let before = serde_json::to_vec(&server).unwrap();
    let expected = culprit_model::ResolvedServer::open(&server, foreign).err().unwrap();
    let error = server.set_platform_in(Some(culprit_model::platform::Platform::AzureDatabase), foreign).unwrap_err();
    assert_eq!(serde_json::to_vec(&error).unwrap(), serde_json::to_vec(&expected).unwrap());
    assert_eq!(serde_json::to_vec(&server).unwrap(), before);
}

#[test]
fn scoped_platform_label_matches_saved_for_each_engine() {
    let mut expected = [
        "5800351063aeb5ae41eb4f2a5d7f1264f5abf0cbabd45a269ee32ee8f1395d24",
        "2f79533e89435fb3a5be1d851e85bf9600eb741ebccef3ac9e08f059f5512140",
        "2b7a9b466a85747987995b2060cfe4054182a2a025289aeee4fd9a328e2478a8",
        "78c806fe61004fe19c75dfe313344f6976d9bc2903f677dea4a4d2c9bf990c80",
        "c5426951af059dda97698889bb9d969903a463c1e27b23381802b490beb30a11",
        "f371e062de1ba28853665a809e1c394c41233a1f85f321bd397939a08ae09c89",
        "5de9a794c0403a327be4fb796c6a682ca28822008b8280b225c47921a6e1bc95",
        "7861a57369da2cf95c938748d24ede471355d0a5bced45ca36dc6204c1db9f66",
        "c7a7573fa4a0beda2f66a7669757e6d1f779c6a8a2a91f386a2acbf43e725bc7",
        "d42f58d15e040c45b14f3bd9e887eaf648812bc98b594f31b205677822540ad2",
        "1273039f8d8cda3a6de715332fc24cd944d19529154b4f0fdf082674619597c1",
        "cced0b996ccdc53aee8dd384029fc3763b72ba43d6b1df986623776938a0f992",
        "643356a6eef21f1c0c414e60121afc4e819c428206f52de867a67068a4402a82",
        "ba9cb5f8c96e5d13d8dab941788451f67f9cf3ddf4aa4b6074ae422666ed6888",
        "6b9521a358b06230e345edad5c8507e4b2d5ca6ec429f4be61fd58a7eca36466",
        "efaafa996b1f9de71117e96507893f828d0c7906f4e8c83f0fc63dfe9972e808",
        "9d8641c2b5f1fccf77943464e5f13a7feaf08fd2d7d7346cfa6a90c9caaf63fe",
        "16152f43f55800a4f3c4adc5554d557bafa0fb58082fe9daf75fcb6eb067cebd",
    ]
    .into_iter();
    let wire: serde_json::Value = serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.json")).unwrap();
    let server: ServerInfo = serde_json::from_value(wire["server"].clone()).unwrap();
    for owner in builtin_roster().engines() {
        let mut scoped = server.clone();
        scoped.engine = owner.id();
        for platform in [
            Some(culprit_model::platform::Platform::AzureDatabase),
            Some(culprit_model::platform::Platform::AmazonRds),
            None,
        ] {
            scoped.set_platform_in(platform, owner).unwrap();
            assert_eq!(
                culprit_model::plan::digest(&serde_json::to_vec(&serde_json::to_value(&scoped).unwrap()).unwrap()),
                expected.next().unwrap()
            );
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn statement_prefixes_respect_the_registered_grammar() {
    for owner in builtin_roster().engines() {
        let engine = owner.id();
        let check = |sql: &str, expected: Option<&str>| {
            assert_eq!(statement_identifier_prefix_for_grammar(owner.grammar(), sql), expected, "{engine:?}: {sql:?}");
        };
        check("orders#batch,", [POSTGRES, YUGABYTE, MYSQL].contains(&engine).then_some("orders"));
        check("orders@batch,", [POSTGRES, YUGABYTE].contains(&engine).then_some("orders"));
        check("orders# note", [POSTGRES, YUGABYTE, MYSQL, CLICKHOUSE].contains(&engine).then_some("orders"));
        check("“sample”", (engine != CLICKHOUSE).then_some("“sample”"));
        check(r#""a\"b""#, [POSTGRES, YUGABYTE, SQLITE].contains(&engine).then_some(r#""a\""#));
        check("Store.Orders", Some("Store"));
        check("[order]]items]", [MSSQL, SQLITE].contains(&engine).then_some("[order]]items]"));
        check("select", Some("select"));
    }
}

#[test]
fn catalog_identifiers_preserve_spelling_and_case_uncertainty_for_each_grammar() {
    for owner in builtin_roster().engines() {
        let engine = owner.id();
        let case_can_be_ambiguous = [MSSQL, MYSQL, SQLITE].contains(&engine);
        let check = |sql: &str, names: Option<&[&str]>| {
            let actual = catalog_identifier_parts_for_grammar(owner.grammar(), sql)
                .map(|parts| parts.into_iter().map(CatalogIdentifier::into_parts).collect::<Vec<_>>());
            let expected = names
                .map(|names| names.iter().map(|name| (name.to_string(), case_can_be_ambiguous)).collect::<Vec<_>>());
            assert_eq!(actual, expected, "{engine:?}: {sql:?}");
        };
        let bare = if [POSTGRES, YUGABYTE].contains(&engine) { ["store", "orders"] } else { ["Store", "Orders"] };
        check("Store.Orders", Some(&bare));
        check("Ärenden", Some(&["Ärenden"]));
        check(
            r#"shop."a.b""c""#,
            [POSTGRES, YUGABYTE, SQLITE, CLICKHOUSE].contains(&engine).then_some(&["shop", "a.b\"c"]),
        );
        check("shop.`a.b``c`", [MYSQL, SQLITE, CLICKHOUSE].contains(&engine).then_some(&["shop", "a.b`c"]));
        check("shop.[a.b]]c]", [MSSQL, SQLITE].contains(&engine).then_some(&["shop", "a.b]c"]));
        check("select", (![POSTGRES, YUGABYTE].contains(&engine)).then_some(&["select"]));
        check(r#"public."orders"#, None);
        check(r#"public."orders"tail"#, None);
        check("shop.“sample”", (engine != CLICKHOUSE).then_some(&["shop", "“sample”"]));
        check("shop.orders.", None);
    }
}

#[test]
fn a_name_can_never_end_its_quoting() {
    let roster = builtin_roster();
    let postgres_profile = roster.require(&engine_ids::POSTGRES).unwrap().spec();
    assert_eq!(roster.require(&engine_ids::MSSQL).unwrap().spec().dialect().quote("a]b").unwrap(), "[a]]b]");
    assert_eq!(roster.require(&engine_ids::MYSQL).unwrap().spec().dialect().quote("a`b").unwrap(), "`a``b`");
    assert_eq!(postgres_profile.dialect().quote("Orders").unwrap(), "\"Orders\"");
    assert_eq!(postgres_profile.dialect().quote("orders").unwrap(), "orders");
    assert_eq!(postgres_profile.dialect().quote("1st").unwrap(), "\"1st\"");
}

#[test]
fn indexes_are_built_without_blocking_where_the_engine_can_and_refused_when_unsupported() {
    let roster = builtin_roster();
    let postgres_profile = roster.require(&engine_ids::POSTGRES).unwrap().spec();
    let mysql_profile = roster.require(&engine_ids::MYSQL).unwrap().spec();
    let clickhouse_profile = roster.require(&engine_ids::CLICKHOUSE).unwrap().spec();
    let keys = vec!["customer_id".to_string()];
    let include = vec!["total".to_string(), "customer_id".to_string()];
    let index = |online| NewIndexSpec {
        target: AdviceRelation::Table("x"),
        unique: false,
        name: "ix_t_customer_id",
        keys: AdviceIndexKeys::Catalog(&keys),
        include: &include,
        filter: None,
        online,
    };
    let create =
        |spec: &Profile, index: &NewIndexSpec| granted_advice(spec, spec.dialect().create_index_advice(index).as_ref());
    let analyze = |spec: &Profile, schema, table| {
        let target = AdviceRelation::Qualified { schema, table };
        granted_advice(spec, spec.dialect().refresh_statistics_advice(target).as_ref())
    };
    let ms = roster.require(&engine_ids::MSSQL).unwrap().spec();
    assert!(create(ms, &index(Online::Yes)).unwrap().ends_with("INCLUDE ([total])\n    WITH (ONLINE = ON);"));
    assert!(create(ms, &index(Online::Unknown)).unwrap().contains("-- Add WITH (ONLINE = ON)"));
    assert!(create(postgres_profile, &index(Online::No)).unwrap().starts_with("CREATE INDEX CONCURRENTLY"));
    assert!(create(mysql_profile, &index(Online::No)).unwrap().ends_with("ALGORITHM=INPLACE LOCK=NONE;"));
    let filtered = NewIndexSpec { filter: Some("([is_deleted]=(0))"), ..index(Online::Yes) };
    assert_eq!(analyze(mysql_profile, "shop", "orders").as_deref(), Some("ANALYZE TABLE `shop`.`orders`;"));
    assert!(create(ms, &filtered).unwrap().contains("\n    WHERE ([is_deleted]=(0))\n    WITH (ONLINE = ON);"));

    // Unsupported operations return None rather than SQL comments masquerading as executable DDL.
    assert!(create(clickhouse_profile, &index(Online::No)).is_none());
    assert!(analyze(clickhouse_profile, "analytics", "events").is_none());
    assert!(roster.require(&engine_ids::SQLITE).unwrap().spec().dialect().end_session_advice("1").is_none());
}

/// A rewrite keeps the statement's own tokens for the table and the keys. Only the index name is quoted.
#[test]
fn a_statement_gets_the_index_its_engine_can_build() {
    let roster = builtin_roster();
    let create = |engine: &culprit_model::EngineId, kind, online| {
        let index = NewIndex { target: "Sales", table_schema: "main", name: "ix_new", keys: &["A", "b"], online };
        roster.require(engine).unwrap().spec().table_dialect(kind).create_index_with_keys(&index)
    };
    for (engine, kind, online, expected) in [
        (POSTGRES, None, Online::No, "CREATE INDEX CONCURRENTLY ix_new\n    ON Sales (A, b);"),
        (
            POSTGRES,
            Some("hypertable"),
            Online::No,
            "CREATE INDEX ix_new\n    ON Sales (A, b)\n    WITH (timescaledb.transaction_per_chunk);",
        ),
        (YUGABYTE, None, Online::No, "CREATE INDEX ix_new\n    ON Sales (A ASC, b ASC);"),
        (MYSQL, None, Online::No, "CREATE INDEX `ix_new`\n    ON Sales (A, b)\n    ALGORITHM=INPLACE LOCK=NONE;"),
        (MSSQL, None, Online::No, "CREATE NONCLUSTERED INDEX [ix_new]\n    ON Sales (A, b);"),
        (MSSQL, None, Online::Yes, "CREATE NONCLUSTERED INDEX [ix_new]\n    ON Sales (A, b)\n    WITH (ONLINE = ON);"),
        (
            SQLITE,
            None,
            Online::No,
            "CREATE INDEX IF NOT EXISTS \"ix_new\"\n    ON Sales (A, b);\n-- SQLite builds an index under the database's write lock: writers wait until it finishes.",
        ),
    ] {
        assert_eq!(create(&engine, kind, online).as_deref(), Some(expected));
    }
    assert_eq!(create(&CLICKHOUSE, None, Online::No), None);
}

#[test]
fn scoped_statement_payload_matches_saved_for_each_engine() {
    use culprit_model::plan::DefinitionPayload;

    let quoted = (
        r#"SELECT '?', "quoted" FROM orders WHERE id = ?"#,
        "1b835cc442d37993e2a16199673d0a497d7c600d52ccca025a83a26362fe5f86",
    );
    let ambiguous = (
        r#"SELECT '?', "?" FROM orders WHERE id = ?"#,
        "cb7cabee5416796af52bdafe0cc35657baad97a0b53da4979dc337c738538033",
    );
    let mut expected = [
        (ambiguous, Some(false)),
        (quoted, None),
        (quoted, None),
        (ambiguous, None),
        (ambiguous, None),
        (quoted, None),
    ]
    .into_iter();
    for owner in crate::builtin_roster().engines() {
        let text = "SELECT 'sample', \"quoted\" FROM orders WHERE id = 42";
        let ((redacted, digest), recompile_on_execution) = expected.next().unwrap();
        assert_eq!(
            DefinitionPayload::sql_with_grammar(text, owner.grammar()),
            DefinitionPayload::Available {
                text: redacted.to_owned(),
                sha256: culprit_model::Digest::parse(digest).unwrap(),
                redaction_version: culprit_model::plan::REDACTION_VERSION,
                recompile_on_execution,
            },
            "{owner:?}"
        );
    }
    assert!(expected.next().is_none());
}
