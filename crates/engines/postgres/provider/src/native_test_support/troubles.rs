//! The kinds of incidents that only PostgreSQL has, each with a server that has its trouble. Those that every engine can
//! have are here too, as PostgreSQL shows them. A test of the whole collector causes them all.
use crate::reads::{PageRead, Read};
use culprit_pgwire::scripted_server::{Reply, Server};
use culprit_pgwire_host::scripted_rows::reply;
use culprit_postgres_knowledge::{family::scripted::Answers, probe::VERSION_SQL};
use culprit_protocol::CollectionSubject;
use culprit_read::scripted_trouble::{Dialled, Has, Moment, Running, ServerTime, Stage, Trouble, UnknownStatements};
use database::{ADDRESS, Database, PORT, in_its_zone, some, system_of};
use jobs::Jobs;
use serde_json::json;
use std::time::{Duration, SystemTime};

mod catalog;
mod database;
mod jobs;
#[cfg(test)]
mod tests;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3_600);
/// What a statement did in an hour is compared with the three hours before, and three quiet ones end it. The first and the
/// last of them have to be read in full.
const ONE_OF_SEVEN_HOURS: [Duration; 3] =
    [Duration::from_secs(3 * 3_600 + 600), HOUR, Duration::from_secs(3 * 3_600 + 600)];
/// The scripted server has no certificate.
const WITHOUT_TLS: (&str, &str) = ("sslmode", "disable");
const SYNTAX_ERROR: &str = "42601";
const ACCESS_DENIED: &str = "42501";
/// What the driver sends first. Nothing else has it.
const SETS_UP_A_SESSION: &str = "SET default_transaction_read_only = on";
/// The two that happen to a whole server.
const ARCHIVE_FAILURE: &str = "ArchiveFailure";
const LOGGED_FAILURE: &str = "LoggedFailure";

pub fn troubles() -> Vec<Trouble> {
    vec![
        Trouble {
            title: "Transaction metadata wait",
            who: &["Session 4700: The load or the problem came at least partly from it."],
            asks: &["postgres.transaction-metadata"],
            // Nobody may have seen it for a quarter of an hour.
            stages: [6 * MINUTE, 6 * MINUTE, 21 * MINUTE],
            ..trouble("TransactionMetadataWait", "postgres.activity", |shop| {
                // The view doesn't say how long somebody has waited. Then five at once are a crowd.
                let waiting = match shop.at.stage() {
                    Stage::BelowTheLimit => 4,
                    Stage::Lasts => 5,
                    Stage::Over => 0,
                };
                (0..waiting).for_each(|more| shop.waits(4_711 + more, "LWLock", "SubtransSLRU"));
                if waiting > 0 {
                    shop.has_many_subtransactions(4_700);
                }
            })
        },
        Trouble {
            title: "Long-running request observation",
            who: &["SELECT o.id FROM orders o WHERE o.customer_id", "application orders; user shop_app"],
            asks: &["postgres.blocking"],
            // It can come back within an hour.
            stages: [6 * MINUTE, 6 * MINUTE, 66 * MINUTE],
            ..trouble("LongRequest", "postgres.activity", |shop| {
                // Nobody knows how long its statement usually takes. Then five minutes are too long.
                let runs_for = (5 * MINUTE + shop.has_lasted()).checked_sub(shop.until_it_lasts());
                if let Some(runs_for) = runs_for.filter(|_| shop.at.stage() != Stage::Over) {
                    shop.sessions.push(shop.active(4_720, runs_for));
                }
            })
        },
        Trouble {
            title: "One statement had ",
            who: &[
                "This statement is responsible for this work, which the server measured.",
                "SQL excerpt: SELECT o.id FROM orders o WHERE o.customer_id = ? FOR UPDATE",
            ],
            stages: ONE_OF_SEVEN_HOURS,
            ..trouble("HeavyStatement", "postgres.statement-counters", |shop| {
                shop.release = &database::RELEASE_16;
                // It runs more than twice as often for an hour. Then it needs 480 seconds of it, and else 215.
                let more = (shop.at.now.min(shop.at.over_from) - shop.at.lasts_from).num_seconds().max(0);
                shop.counts_calls_for(215, (shop.at.now - shop.at.lasts_from).num_seconds() + 30 * 86_400);
                shop.counts_calls_for(265, more);
                // A poll meets one of its runs, and each of them is short.
                shop.sessions.push(shop.active(4_720, Duration::from_millis(1)));
            })
        },
        Trouble {
            title: "A request waited for its client to take the rows",
            who: &[
                "1 request with the application name orders waited because its client didn't take the rows.",
                "SELECT o.id FROM orders o WHERE o.customer_id",
                "The server doesn't say whether the client took any rows between two polls.",
            ],
            asks: &["postgres.blocking"],
            // Nobody may have seen it for a quarter of an hour.
            stages: [6 * MINUTE, 6 * MINUTE, 21 * MINUTE],
            ..trouble("ClientWait", "postgres.activity", |shop| {
                // Every large result waits for its client. It counts once the request takes too long.
                let runs_for = (5 * MINUTE + shop.has_lasted()).checked_sub(shop.until_it_lasts());
                if let Some(runs_for) = runs_for.filter(|_| shop.at.stage() != Stage::Over) {
                    shop.sends_rows(4_730, runs_for);
                }
            })
        },
        Trouble {
            title: "Replication slot orders_feed is unusable. PostgreSQL reported wal_removed.",
            who: &["Setting max_slot_wal_keep_size is responsible."],
            ..trouble("SlotLost", "postgres.replication", |shop| {
                let changes = match shop.at.stage() {
                    Stage::BelowTheLimit => json!({"wal_status": "unreserved", "safe_wal_size": "-16777216"}),
                    Stage::Lasts => json!({
                        "wal_status": "lost", "invalidation_reason": "wal_removed", "restart_lsn": null, "kept": null,
                    }),
                    // Somebody dropped it and created it again.
                    Stage::Over => {
                        json!({"active": true, "active_pid": "20115", "inactive_since": null, "inactive_s": null})
                    }
                };
                shop.has_a_slot("orders_feed", changes);
            })
        },
        Trouble {
            title: "Backend 4711 held the data cleanup horizon at XID 88112",
            who: &["Session 4711 keeps the server from cleaning up.", "application nightly-report; user report"],
            ..trouble("PostgresCleanupHorizon", "postgres.cleanup", |shop| {
                if shop.at.stage() != Stage::Over {
                    // The limit is half an hour.
                    let open_for = 30 * MINUTE - shop.until_it_lasts() + shop.has_lasted();
                    shop.keeps_old_rows(4_711, 88_112, open_for);
                }
            })
        },
        Trouble {
            title: "Subscription orders_sub recorded 10 new apply errors",
            who: &[
                "Together with the errors, the server counted rows that were there already when the subscription wanted to write them.",
                "Such a row comes from a transaction that has ended, and PostgreSQL doesn't keep whose it was.",
                "nightly-import, batch@10.0.0.9 (process 4740) writes to public.orders of this subscription too, in a transaction that has been open since ",
                "An earlier transaction of the same application can have written the row.",
                "One session likely contributed.",
            ],
            asks: &["postgres.subscription-writers"],
            // Two reads that follow each other have to be in the same part of it.
            stages: [11 * MINUTE; 3],
            ..trouble("PostgresReplicationErrors", "postgres.operational", |shop| {
                // Its worker starts again and again and fails each time. Ten new errors from one read to the next are too many.
                let reads = |time: Duration| time.as_secs() / (5 * MINUTE).as_secs();
                let errors = 9 * (HOUR.as_secs() - reads(shop.until_it_lasts()))
                    + 10 * reads(shop.has_lasted().min((shop.at.over_from - shop.at.lasts_from).to_std().unwrap()));
                shop.counts(
                    "pg_stat_subscription_stats",
                    json!({
                        "subid": "16500", "subname": "orders_sub", "apply_error_count": errors, "sync_error_count": 0,
                        // Each time it was the same row, which somebody else had written.
                        "confl_insert_exists": errors, "confl_update_origin_differs": 0, "confl_update_exists": 0,
                        "confl_update_missing": 0, "confl_delete_origin_differs": 0, "confl_delete_missing": 0,
                        "confl_multiple_unique_conflicts": 0,
                        // Nobody has ever reset them, as on most servers.
                        "stats_reset": null,
                    }),
                );
                shop.writes_to_a_table_of_the_subscription(4_740);
            })
        },
        Trouble {
            title: "From the allocation high-water mark for public.orders_id_seq, only 10000 steps remain",
            who: &["public.orders_id_seq", "Confidence: high."],
            // The collector reads the sequences once an hour.
            stages: [65 * MINUTE; 3],
            ..trouble("SequenceBoundary", "postgres.sequences", |shop| {
                // What is over must be over, also if the answer has a gap.
                shop.hides_a_sequence = true;
                let left = if shop.at.stage() == Stage::BelowTheLimit { 10_001 } else { 10_000 };
                shop.told = i32::MAX - left;
                if shop.at.stage() == Stage::Over {
                    // Its column is a bigint now.
                    set(&mut shop.sequence, "max_value", i64::MAX);
                }
            })
        },
        Trouble {
            title: "PostgreSQL recorded a page checksum failure at",
            who: &["Damaged data comes from the storage, the memory or the operating system."],
            ..trouble("ChecksumFailure", "postgres.operational", |shop| {
                if shop.at.stage() != Stage::BelowTheLimit {
                    let failed = in_its_zone(shop.at.lasts_from);
                    shop.counts("pg_stat_database", json!({"checksum_failures": 1, "checksum_last_failure": failed}));
                }
            })
        },
        Trouble {
            subject: whole_server(LOGGED_FAILURE),
            title: "Failure in the server’s log",
            who: &[
                "SELECT o.id FROM orders o WHERE o.customer_id",
                "application orders; user shop_app; host 10.4.0.7",
                "It happened in database shop.",
            ],
            ..trouble(LOGGED_FAILURE, "postgres.native-failures", |shop| shop.log = logged_until_now(shop.at))
        },
        Trouble {
            subject: whole_server(ARCHIVE_FAILURE),
            title: "PostgreSQL could not archive WAL file 000000010000001700000043 at",
            who: &["Maintenance is responsible: archiver."],
            ..trouble(ARCHIVE_FAILURE, "postgres.instance-operational", |shop| {
                // An earlier one failed too, but that file got there later.
                let (failed, archived) = match shop.at.stage() {
                    Stage::BelowTheLimit => (shop.at.lasts_from - HOUR, shop.at.now),
                    Stage::Lasts => (shop.at.now, shop.at.lasts_from - MINUTE),
                    Stage::Over => (shop.at.over_from - MINUTE, shop.at.over_from),
                };
                shop.counts(
                    "pg_stat_archiver",
                    json!({
                        "failed_count": 3, "last_failed_wal": "000000010000001700000043",
                        "last_failed_time": in_its_zone(failed), "last_archived_time": in_its_zone(archived),
                    }),
                );
            })
        },
        Trouble {
            options: options(&[(
                culprit_postgres_portable::TIMESCALE_FRESHNESS_OPTION,
                r#"[{"schema":"public","view":"orders_by_hour","max_lag_minutes":60}]"#,
            )]),
            title: "public.orders_by_hour missed its 60-minute materialization deadline.",
            who: &["Job 1001 (_timescaledb_functions.policy_refresh_continuous_aggregate) is responsible."],
            ..trouble("TimescaleMaterializationLate", "postgres.timescale-jobs", |shop| {
                let refreshed = match shop.at.stage() {
                    Stage::BelowTheLimit | Stage::Lasts => shop.at.lasts_from - HOUR,
                    Stage::Over => shop.at.over_from,
                };
                shop.jobs = Some(Jobs { runs: vec![(refreshed, true)], materialized_until: refreshed });
            })
        },
        Trouble {
            title: "TimescaleDB job 1001 failed at",
            who: &["Job 1001 (_timescaledb_functions.policy_refresh_continuous_aggregate) is responsible."],
            ..trouble("TimescaleJobFailed", "postgres.timescale-jobs", |shop| {
                let mut runs = vec![(shop.at.lasts_from - HOUR, true)];
                if shop.at.stage() != Stage::BelowTheLimit {
                    runs.push((shop.at.lasts_from, false));
                }
                if shop.at.stage() == Stage::Over {
                    runs.push((shop.at.over_from, true));
                }
                shop.jobs = Some(Jobs { runs, materialized_until: shop.at.lasts_from - HOUR });
            })
        },
    ]
}

/// The same failures, and nobody has created the function that gives out the log.
pub fn logged_failure_without_the_function() -> Trouble {
    Trouble {
        subject: whole_server(LOGGED_FAILURE),
        ..trouble(LOGGED_FAILURE, "postgres.native-failures", |shop| {
            shop.log = logged_until_now(shop.at);
            shop.gives_out_its_log = false;
        })
    }
}

fn whole_server(kind: &str) -> CollectionSubject {
    let resource = culprit_postgres_knowledge::instance::endpoint(ADDRESS, PORT, &system_of(kind)).unwrap();
    CollectionSubject::Shared { resource }
}

/// A shop refuses a duplicate every minute, and that's no trouble of the server. While the trouble lasts, a statement
/// doesn't get the memory that it needs.
fn logged(at: Moment) -> String {
    let duplicate = (
        "23505",
        "INSERT INTO customers (email) VALUES ('jo@example.test')",
        "Key (email)=(jo@example.test) already exists.",
    );
    let no_memory =
        ("53200", "SELECT o.id FROM orders o WHERE o.customer_id = 4711", "Failed on request of size 1048576.");
    let failed = [Some(duplicate), (at.stage() == Stage::Lasts).then_some(no_memory)];
    let entry = |(code, statement, detail)| {
        let rest = json!({
            "user": "shop_app", "dbname": "shop", "pid": 4_720, "remote_host": "10.4.0.7", "remote_port": 51_710,
            "session_id": "6870c1a2.1270", "line_num": 1, "ps": "SELECT", "session_start": in_its_zone(at.now - HOUR),
            "error_severity": "ERROR", "state_code": code, "message": detail, "detail": detail, "statement": statement,
            "application_name": "orders", "backend_type": "client backend", "query_id": 0,
        });
        // The server writes the time first.
        let time = at.now.format("%Y-%m-%d %H:%M:%S%.3f");
        format!("{{\"timestamp\":\"{time} UTC\",{}\n", &rest.to_string()[1..])
    };
    failed.into_iter().flatten().map(entry).collect()
}

/// The server's own file of it, which only gets longer.
fn logged_until_now(at: Moment) -> String {
    let begin = at.lasts_from - 6 * MINUTE;
    let minutes = (at.now - begin).num_minutes().max(0) as u32;
    (0..=minutes).map(|minute| logged(Moment { now: begin + minute * MINUTE, ..at })).collect()
}

fn set(row: &mut database::Fields, column: &str, value: impl ToString) {
    row.iter_mut().find(|(name, _)| *name == column).unwrap().1 = some(value);
}

fn options(of_its_own: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    [WITHOUT_TLS].iter().chain(of_its_own).map(|(name, value)| (*name, (*value).to_owned())).collect()
}

/// A server that gives recorded answers, and what nobody has recorded.
pub async fn server_that_answers(recorded: Answers) -> (Server, UnknownStatements) {
    let unknown = UnknownStatements::default();
    let refused = unknown.clone();
    let server = Server::start(move |sql| match recorded.rows(sql) {
        _ if sql.contains(SETS_UP_A_SESSION) => Reply::Empty,
        Some(rows) => reply(rows),
        None => {
            refused.note(sql);
            Reply::Refuse(SYNTAX_ERROR)
        }
    });
    (server.await, unknown)
}

/// A healthy server with an empty catalog, for a scan too. `has` says what it has for this read.
pub async fn without_trouble(read: PageRead, has: Has) -> Running {
    let now = ServerTime::from(SystemTime::now());
    let server = Server::start_with_lists(move |sql, asked_about| {
        let healthy = Database::healthy(Moment { now, lasts_from: now, over_from: now + HOUR }, "");
        match (Read::Page(read).recorded(healthy.version(), false).rows(sql), has) {
            (Some(rows), Has::ItsExample) => reply(rows),
            (Some(_), Has::NoRow) => Reply::Empty,
            (Some(_), Has::NoRight) => Reply::Refuse(ACCESS_DENIED),
            (None, _) if sql.contains(VERSION_SQL) => Reply::Row("build", "PostgreSQL 18.0".into()),
            (None, _) if sql.contains("AS version_num") => Reply::Row("now", in_its_zone(now)),
            (None, _) => answers(&healthy, sql, asked_about).unwrap_or(Reply::Empty),
        }
    });
    running(server.await, UnknownStatements::default())
}

fn running(server: Server, unknown: UnknownStatements) -> Running {
    Running { port: server.port, dialled: Dialled::ByTheTest, unknown, server: Box::new(server) }
}

/// A read whose rows no trouble changes has those of its recording. So a new one needs no answer here.
fn answers(database: &Database, sql: &str, asked_about: &[String]) -> Option<Reply> {
    let recorded = || Read::ALL.iter().find_map(|read| read.recorded(database.version(), false).rows(sql).map(reply));
    database.answers(sql, asked_about).or_else(recorded)
}

/// `changes` makes a healthy server into the one with the trouble, at each look at it.
fn trouble(kind: &'static str, shown_by: &'static str, changes: fn(&mut Database)) -> Trouble {
    Trouble {
        product: culprit_postgres_portable::PRIMARY_PRODUCT.id,
        kind,
        shown_by,
        subject: CollectionSubject::Database,
        options: options(&[]),
        title: "",
        who: &[],
        left_out: None,
        asks: &[],
        log: None,
        // Each read runs once in five minutes.
        stages: [6 * MINUTE; 3],
        start: Box::new(move |clock| {
            Box::pin(async move {
                let unknown = UnknownStatements::default();
                let refused = unknown.clone();
                let server = Server::start_with_lists(move |sql, asked_about| {
                    let mut database = Database::healthy(clock(), kind);
                    changes(&mut database);
                    answers(&database, sql, asked_about).unwrap_or_else(|| {
                        refused.note(sql);
                        Reply::Refuse(SYNTAX_ERROR)
                    })
                });
                running(server.await, unknown)
            })
        }),
    }
}
