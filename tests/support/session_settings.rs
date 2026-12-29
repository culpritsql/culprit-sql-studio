//! Culprit sets some settings for its own session, and pg_settings answers for the session that asks. Each provider
//! checks here, offline and against its own real server, that a settings read still names what the server had.
use super::SettingsRead;
use culprit_pgwire::rows::tagged;
use culprit_pgwire_host::{
    Connector, INTERACTIVE, NativeRead as _, QueryRead as _, ReadSession, read::telemetry_setup,
};
use culprit_protocol::{
    CollectionBudget, SourceShutdown,
    text_query::{ArrayParameter, Row},
};
use std::{collections::BTreeMap, time::Duration};

/// The names come from the setup that a session is sent, so one that is added there is checked here too.
fn names_of_our_setup() -> Vec<&'static str> {
    let setup = telemetry_setup(&CollectionBudget::default()).replace("/* culprit */", "");
    let names = setup.split(';').map(|statement| {
        let set = statement.trim().strip_prefix("SET ").and_then(|rest| rest.split_once(" = "));
        let (name, _) = set.unwrap_or_else(|| panic!("the server names only a plain SET as ours, not {statement}"));
        assert!(name.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_'), "{statement}");
        &*name.to_owned().leak()
    });
    names.collect()
}

pub(crate) fn a_value_that_our_connection_sets_is_read_as_the_server_had_it() {
    let ours: &'static [&'static str] = names_of_our_setup().leak();
    assert!(ours.contains(&"statement_timeout") && ours.contains(&"work_mem"), "{ours:?}");
    let read = SettingsRead::new(Box::leak(Box::new([ours])));
    for name in ours {
        let row = |reset_source: Option<&str>| {
            let fields = [
                ("name", Some(*name)),
                ("setting", Some("ours")),
                ("unit", None),
                ("boot_value", Some("built-in")),
                ("reset_value", Some("before our SET")),
                ("source", Some("session")),
                ("reset_source", reset_source),
                ("context", Some("user")),
                ("pending_restart", Some("f")),
            ];
            Row::from_fields(fields.map(|(field, value)| (field.into(), value.map(str::to_owned))))
        };
        for source in [None, Some("user"), Some("database")] {
            let setting = read.decode(&row(source)).unwrap();
            assert_eq!(setting.setting.as_deref(), Some("before our SET"), "{name}");
            assert_eq!(setting.source.as_deref(), source, "{name}");
        }
    }
}

/// Gives new sessions of this role a time limit of the server's own for a client that doesn't take anything, or takes it
/// away again.
pub(crate) async fn limit_the_sending(admin: Connector, role: &str, limit: Option<Duration>) {
    let admin = admin.connect_unsettled_for_test(INTERACTIVE).await.unwrap();
    admin.batch_execute(&tagged("SET default_transaction_read_only = off")).await.unwrap();
    let change = match limit {
        Some(limit) => format!("SET tcp_user_timeout = {}", limit.as_millis()),
        None => "RESET tcp_user_timeout".into(),
    };
    admin.batch_execute(&tagged(&format!("ALTER ROLE {role} {change}"))).await.unwrap();
}

/// `login` has no extra rights. It may be given values of its own, in this database and everywhere.
pub(crate) async fn our_own_values_never_stand_for_those_of_the_server(
    admin: Connector,
    login: impl Fn() -> Connector,
    role: &str,
    database: &str,
) {
    let ours = names_of_our_setup();
    let names: &'static [&'static str] =
        ours.iter().copied().chain(["application_name", "max_connections"]).collect::<Vec<_>>().leak();
    let read = SettingsRead::new(Box::leak(Box::new([names])));
    let admin = admin.connect_unsettled_for_test(INTERACTIVE).await.unwrap();
    // The stronger one of two wins. Every value is long enough to end nothing that another test does.
    let own = [
        (format!("ROLE {role} IN DATABASE {database}"), "statement_timeout", "3h"),
        (format!("ROLE {role}"), "statement_timeout", "4h"),
        (format!("ROLE {role}"), "lock_timeout", "5h"),
        (format!("DATABASE {database}"), "lock_timeout", "6h"),
        (format!("DATABASE {database}"), "idle_in_transaction_session_timeout", "7h"),
    ];
    admin.batch_execute(&tagged("SET default_transaction_read_only = off")).await.unwrap();
    for (whose, name, value) in &own {
        admin.batch_execute(&tagged(&format!("ALTER {whose} SET {name} = '{value}'"))).await.unwrap();
    }
    let untouched = login().connect_unconfigured().await.unwrap().into_fixture_client();
    let sql = tagged("SELECT name,setting,source FROM pg_catalog.pg_settings WHERE name=ANY($1)");
    let server = untouched.query(&sql, &[&names]).await;
    let mut session = ReadSession::new(login(), CollectionBudget::default());
    let rows = read
        .acquire(names.len(), |sql, names, limit| {
            let session = &mut session;
            let names = ArrayParameter::Text(names.into_iter().map(str::to_owned).collect());
            async move { session.query_array_rows(&sql, names, limit).await }
        })
        .await;
    assert_eq!(session.close().await, SourceShutdown::Quiescent);
    for (whose, name, _) in &own {
        admin.batch_execute(&tagged(&format!("ALTER {whose} RESET {name}"))).await.unwrap();
    }
    let server: BTreeMap<String, (Option<String>, String)> =
        server.unwrap().iter().map(|row| (row.get(0), (row.get(1), row.get(2)))).collect();
    let rows = rows.unwrap();
    assert_eq!((server.len(), rows.len()), (names.len(), names.len()));
    for (name, value, source) in [
        ("statement_timeout", "10800000", "database user"),
        ("lock_timeout", "18000000", "user"),
        ("idle_in_transaction_session_timeout", "25200000", "database"),
    ] {
        assert_eq!(server[name], (Some(value.into()), source.into()), "what an untouched session has");
    }
    for row in rows {
        let (value, source) = &server[&row.name];
        // Sent at the login, so even an untouched session has only our own name for it.
        if source == "client" {
            assert_eq!((row.name.as_str(), row.setting), ("application_name", None));
            continue;
        }
        assert_eq!(&row.setting, value, "{}", row.name);
        let told =
            !ours.contains(&row.name.as_str()) || ["database user", "user", "database"].contains(&source.as_str());
        assert_eq!(row.source.as_ref(), told.then_some(source), "{}", row.name);
    }
}
