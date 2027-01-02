//! The question about the database, which every read asks first, used to be one statement. Two small ones have to answer the
//! same, on every release and for every login.
use super::*;
use culprit_mssql::{
    activity::reads::{IdentityDetail, sql},
    database_identity::catalog,
    local_source::{self, Detail},
    row::Val,
};
use culprit_mssql_provider::native_test_support::{LoginChange, on_one_connection};

const DETAILS: [(Detail, &str); 4] = [
    (Detail::Authority, sql::LOOP_JOINS_ONLY),
    (Detail::Activity, sql::LOOP_JOINS_ONLY),
    (Detail::PageLookup, sql::NO_SPOOLS),
    (Detail::TaskSpace, sql::NO_SPOOLS),
];
/// The time, and what the connection has used. No two statements agree about those.
const MOVES: [&str; 7] = [
    "observed_at",
    "native_observed_at",
    "collector_cpu_ms",
    "collector_reads",
    "collector_logical_reads",
    "collector_dirty_marks",
    "collector_memory_pages",
];

/// The one statement that it was.
fn as_one_statement(now: &str, hints: &str) -> String {
    let by_name = "name=@culprit_catalog_current_name";
    let level = format!("(SELECT compatibility_level FROM sys.databases WHERE {by_name}) AS compatibility_level");
    let changes = [
        (catalog::read_row(hints), String::new()),
        (format!("{} AS compatibility_level", catalog::ROW_COMPATIBILITY_LEVEL), level),
        (format!("FROM {} sd", catalog::ROW), "FROM sys.databases sd".to_owned()),
        (format!(") a\n {hints}"), format!(" WHERE sd.{by_name}) a\n {hints}")),
    ];
    let before = changes.iter().fold(now.to_owned(), |sql, (now, before)| {
        assert_eq!(sql.matches(now).count(), 1, "{now}");
        sql.replace(now, before)
    });
    assert!(!before.contains("@culprit_catalog_row"), "{before}");
    before
}

/// Each difference between the answers of both forms to this login in this database.
pub(super) async fn differences(who: &str, provider: &MssqlProvider) -> Vec<String> {
    let mut found = Vec::new();
    for (detail, hints) in DETAILS {
        let now = local_source::query(IdentityDetail::Endpoint, detail);
        let rows = match on_one_connection(provider, &[as_one_statement(&now, hints), now]).await {
            Ok(rows) => rows,
            Err(error) => {
                found.push(format!("{who}, {detail:?}: {:?}", error.code));
                continue;
            }
        };
        let [before, after]: [Vec<_>; 2] = [0, 1].map(|form| rows[form].columns().collect());
        if before.len() != after.len() || before.len() < 30 {
            found.push(format!("{who}, {detail:?}: {} columns, and {} before", after.len(), before.len()));
        }
        for ((name, before), (renamed, after)) in before.into_iter().zip(after) {
            let agree = if MOVES.contains(&name) {
                matches!(before, Val::Null) == matches!(after, Val::Null)
            } else {
                before == after
            };
            if name != renamed || !agree {
                found.push(format!("{who}, {detail:?}: {renamed} is {after:?}, and {name} was {before:?}"));
            }
            if name == "catalog_database_id" && matches!(before, Val::Null) {
                found.push(format!("{who}, {detail:?}: nobody saw the database, so the two agree about nothing"));
            }
        }
    }
    found
}

/// The guide's rights for a server and those for one database, and a login that sees no names of other databases.
#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs and its restricted login"]
async fn two_small_statements_say_the_same_about_a_database_as_the_one_before() {
    let fixture = OwnedSourceFixture::open("culprit-same-row").await.expect("the owned SQL Server");
    let login = fixture.limited_login().expect("the restricted login of the fixture");
    let mut found = differences("the administrator", &fixture.provider()).await;
    found.extend(differences("the administrator in master", &fixture.master_provider()).await);
    for (who, allow, take_back) in [
        ("a login that monitors", LoginChange::LetMonitor, LoginChange::TakeBack),
        ("a login that sees no other names", LoginChange::HideDatabaseNames, LoginChange::TakeBack),
        ("a login of this database", LoginChange::LetReadItsDatabase, LoginChange::TakeBackItsDatabase),
    ] {
        login.change(allow).await.unwrap();
        let of_this_login = differences(who, &login.provider()).await;
        login.change(take_back).await.unwrap();
        found.extend(of_this_login);
    }
    assert!(found.is_empty(), "{}", found.join("\n"));
}
