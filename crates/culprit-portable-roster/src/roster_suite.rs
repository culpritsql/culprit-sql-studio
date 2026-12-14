use crate::{builtin_roster, engine_ids};
use culprit_model::ServerInfo;
use culprit_model::authentication_endpoint::entra_host_allowed_for_suffixes;
use culprit_model::dialect::{
    CatalogIdentifier, catalog_identifier_parts_for_grammar,
    grammar::{NewIndex, Online},
    statement_identifier_prefix_for_grammar,
};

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
fn statement_identifier_prefix_matches_legacy_entry() {
    let answers = [
        "None",
        r#"Some("“sample”")"#,
        r#"Some("Store")"#,
        r#"Some("[order]]items]")"#,
        r#"Some("select")"#,
        r#"Some("orders")"#,
        r#"Some("\"a\\\"")"#,
    ];
    let mut expected = [
        0, 0, 0, 1, 0, 2, 3, 4, 5, 5, 5, 1, 6, 2, 0, 4, 5, 5, 5, 1, 6, 2, 0, 4, 5, 0, 5, 1, 0, 2, 0, 4, 0, 0, 0, 1, 6,
        2, 3, 4, 0, 0, 5, 0, 0, 2, 0, 4,
    ]
    .into_iter()
    .map(|index| answers[index]);
    for owner in builtin_roster().engines() {
        let engine = owner.id();
        for sql in [
            "orders#batch,",
            "orders@batch,",
            "orders# note",
            "“sample”",
            r#""a\"b""#,
            "Store.Orders",
            "[order]]items]",
            "select",
        ] {
            assert_eq!(
                format!("{:?}", statement_identifier_prefix_for_grammar(owner.grammar(), sql)),
                expected.next().unwrap(),
                "{engine:?}: {sql:?}"
            );
        }
    }
    assert!(expected.next().is_none());
}

#[test]
fn catalog_identifier_parts_matches_legacy_entry() {
    let answers = [
        r#"Some([("Store", true), ("Orders", true)])"#,
        r#"Some([("Ärenden", true)])"#,
        "None",
        r#"Some([("shop", true), ("a.b]c", true)])"#,
        r#"Some([("select", true)])"#,
        r#"Some([("shop", true), ("“sample”", true)])"#,
        r#"Some([("store", false), ("orders", false)])"#,
        r#"Some([("Ärenden", false)])"#,
        r#"Some([("shop", false), ("a.b\"c", false)])"#,
        r#"Some([("shop", false), ("“sample”", false)])"#,
        r#"Some([("shop", true), ("a.b`c", true)])"#,
        r#"Some([("shop", true), ("a.b\"c", true)])"#,
        r#"Some([("Store", false), ("Orders", false)])"#,
        r#"Some([("shop", false), ("a.b`c", false)])"#,
        r#"Some([("select", false)])"#,
    ];
    let mut expected = [
        0, 1, 2, 2, 3, 4, 2, 2, 5, 2, 6, 7, 8, 2, 2, 2, 2, 2, 9, 2, 6, 7, 8, 2, 2, 2, 2, 2, 9, 2, 0, 1, 2, 10, 2, 4, 2,
        2, 5, 2, 0, 1, 11, 10, 3, 4, 2, 2, 5, 2, 12, 7, 8, 13, 2, 14, 2, 2, 2, 2,
    ]
    .into_iter()
    .map(|index| answers[index]);
    let spelling = |parts: Option<Vec<CatalogIdentifier>>| {
        parts.map(|parts| parts.into_iter().map(|p| p.into_parts()).collect::<Vec<_>>())
    };
    for owner in builtin_roster().engines() {
        let engine = owner.id();
        for sql in [
            "Store.Orders",
            "Ärenden",
            r#"shop."a.b""c""#,
            "shop.`a.b``c`",
            "shop.[a.b]]c]",
            "select",
            r#"public."orders"#,
            r#"public."orders"tail"#,
            "shop.“sample”",
            "shop.orders.",
        ] {
            assert_eq!(
                format!("{:?}", spelling(catalog_identifier_parts_for_grammar(owner.grammar(), sql))),
                expected.next().unwrap(),
                "{engine:?}: {sql:?}"
            );
        }
    }
    assert!(expected.next().is_none());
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
    let index = |online| NewIndex {
        target: "x",
        unique: false,
        name: "ix_t_customer_id",
        keys: &keys,
        include: &include,
        filter: None,
        online,
    };
    let ms = roster.require(&engine_ids::MSSQL).unwrap().spec().dialect();
    assert!(ms.create_index(&index(Online::Yes)).unwrap().ends_with("INCLUDE ([total])\n    WITH (ONLINE = ON);"));
    assert!(ms.create_index(&index(Online::Unknown)).unwrap().contains("-- Add WITH (ONLINE = ON)"));
    assert!(
        postgres_profile.dialect().create_index(&index(Online::No)).unwrap().starts_with("CREATE INDEX CONCURRENTLY")
    );
    assert!(
        mysql_profile.dialect().create_index(&index(Online::No)).unwrap().ends_with("ALGORITHM=INPLACE LOCK=NONE;")
    );
    let filtered = NewIndex { filter: Some("([is_deleted]=(0))"), ..index(Online::Yes) };
    assert_eq!(postgres_profile.dialect().end_session("42").as_deref(), Some("SELECT pg_terminate_backend(42);"));
    assert_eq!(
        mysql_profile.dialect().refresh_statistics("`shop`.`orders`").as_deref(),
        Some("ANALYZE TABLE `shop`.`orders`;")
    );
    assert!(ms.create_index(&filtered).unwrap().contains("\n    WHERE ([is_deleted]=(0))\n    WITH (ONLINE = ON);"));

    // Unsupported operations return None rather than SQL comments masquerading as executable DDL.
    assert!(clickhouse_profile.dialect().create_index(&index(Online::No)).is_none());
    assert!(clickhouse_profile.dialect().refresh_statistics("`analytics`.`events`").is_none());
    assert!(roster.require(&engine_ids::SQLITE).unwrap().spec().dialect().end_session("1").is_none());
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
