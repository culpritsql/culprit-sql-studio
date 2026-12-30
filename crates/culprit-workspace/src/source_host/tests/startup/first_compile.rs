//! A batch that waits to be compiled for the first time. SQL Server names its text, but no statement of it yet.

use super::investigation_case::{Case, GENERAL, GENERAL_ANSWER, NEIGHBOR, Told};
use super::scripted_server::{
    AZURE, COMPILE_QUEUE, ENTERPRISE, Owner, Reply, SOON_SLOW_MS, Script, Server, Wait, text,
};
use chrono::{DateTime, Utc};
use culprit_mssql::activity::reads::held::fixture::details;
use culprit_mssql::request_work::compiler::reads::fixture as gateway;
use culprit_mssql::resources::reads::history::fixture::instance_pressure_row;
use culprit_mssql::row::NativeRow;
use culprit_mssql::session::CLOCK;
use culprit_mssql::sql_parameter::SqlParameter;
use culprit_mssql_provider::native_test_support::scripted::{catalog, compilation};

const BATCH: i64 = 42;
const ADMISSION: &str = "mssql.focused-compiler-admission";
const COMPILATIONS: &str = "mssql.query-compilation";

/// The request as SQL Server shows it, its text, and the gateway that it waits for.
fn admission(server: &Server, _: &[SqlParameter], now: DateTime<Utc>) -> Vec<Reply> {
    let request = server.found(BATCH, now).unwrap();
    let batch = details(0, "SELECT total FROM dbo.orders WHERE card='4111-1111'; DELETE FROM dbo.basket");
    vec![Ok(vec![request]), Ok(vec![batch]), Ok(vec![gateway::row()])]
}

/// The time, the load before the read and before its statement, the queries that compiled longest, whether Query Store
/// records, and the time again.
fn compilations(server: &Server, _: &[SqlParameter], _: DateTime<Utc>) -> Vec<Reply> {
    let clock = || Ok(vec![catalog::clock(compilation::FIRST)]);
    let load = || Ok(vec![if server.edition == AZURE { catalog::pressure() } else { instance_pressure_row() }]);
    let recording = NativeRow::of(&[("actual_state_desc", text("READ_WRITE"))]);
    vec![clock(), load(), load(), Ok(vec![compilation::row()]), Ok(vec![recording]), clock()]
}

fn case(edition: i64, asked: Vec<&'static str>, statements: usize) -> Case {
    Case {
        edition,
        trigger: Wait {
            session: BATCH,
            kind: COMPILE_QUEUE,
            page: "",
            ms: SOON_SLOW_MS,
            has_statement: false,
            owner: Owner::Nobody,
        },
        ends_after: None,
        scripts: vec![
            Script {
                recipe: ADMISSION,
                asks: |_, sql| sql.contains("r.session_id=@P2 AND r.request_id=@P3"),
                answers: admission,
            },
            Script { recipe: COMPILATIONS, asks: |_, sql| sql == CLOCK, answers: compilations },
        ],
        plan: None,
        lacks: None,
        names_right: None,
        stops_after: None,
        asked,
        statements,
        told: vec![
            Told { title: "Long-running request", session: NEIGHBOR, says: vec![GENERAL_ANSWER], said: vec![] },
            Told {
                title: "Compilation-admission",
                session: BATCH,
                says: vec![
                    "The server was still compiling the code of this request, so it named no statement of it.",
                    "Any SQL shown for the request is its whole batch.",
                    "DELETE FROM dbo.basket",
                ],
                said: vec![],
            },
            Told {
                title: "Long-running request",
                session: BATCH,
                says: vec!["The server was still compiling the code of this request, so it named no statement of it."],
                said: vec![],
            },
        ],
    }
}

async fn answers_a_first_compile(edition: i64, statements: usize) {
    let mut case = case(edition, vec![ADMISSION, COMPILATIONS, GENERAL], statements);
    case.told[1].says.push("Query Store recorded this query as compiled in the hour before the read");
    case.holds().await;
}

#[tokio::test(start_paused = true)]
pub(super) async fn a_batch_that_was_never_compiled_before_gets_the_answers_of_a_compile_wait() {
    answers_a_first_compile(AZURE, 22).await;
}

/// The database of such a server has no identity that outlives the server. The run of the server is enough for this.
/// Both ends of each of the three questions ask for that run, with two statements more than on Azure SQL Database.
#[tokio::test(start_paused = true)]
async fn a_server_of_its_own_answers_the_same_about_a_first_compile() {
    answers_a_first_compile(ENTERPRISE, 22 + 3 * 4).await;
}
