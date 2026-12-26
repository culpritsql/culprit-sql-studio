//! Compact views for the `blocking` and `deadlocks` tools. Database text (statements, names) is returned as data.

use std::borrow::Cow;

use culprit_core::LiveState;
use culprit_model::{deadlock::DeadlockReport, disclosure::SqlDisclosure, i18n::Message};
use culprit_workspace::presentation::records;
use serde_json::{Value, json};

use crate::tools::cases::Case;

const SQL_CLIP: usize = 300;

fn clip(sql: &str, policy: SqlDisclosure) -> String {
    let bounded = culprit_workspace::presentation::statement::bounded_template(sql, policy, SQL_CLIP);
    bounded.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn blocking(live: &LiveState, policy: SqlDisclosure) -> culprit_model::error::Result<Value> {
    let mut answer = records::blocking_listed(live)?;
    // Those who wait for a lock stand in the tree of their chain. Of a shortage only the case names anybody.
    for (shown, shortage) in answer["shortages"].as_array_mut().into_iter().flatten().zip(&live.finished.shortages) {
        shown["case"] = json!(Case::new(&shortage.case));
    }
    records::shorten(&mut answer, policy, SQL_CLIP);
    Ok(answer)
}

/// A record that keeps the recipe of a sentence beside its text. An engine's own words have none.
pub(crate) fn sentence<'a>(text: &'a str, recipe: Option<&Message>, policy: SqlDisclosure) -> Cow<'a, str> {
    if policy.allows_original() {
        return text.into();
    }
    recipe
        .and_then(|recipe| recipe.shared(policy.grammar()))
        .map_or_else(|| policy.opaque(text).into(), |shown| shown.render().into())
}

/// How many deadlocks an answer holds. It counts them all.
const LISTED: usize = 20;

pub fn deadlocks(report: &DeadlockReport, policy: SqlDisclosure) -> culprit_model::error::Result<Value> {
    let mut listed = report.clone();
    listed.deadlocks.truncate(LISTED);
    let record = records::deadlocks(&listed, policy)?;
    let clip = |sql: &Value| sql.as_str().map(|sql| clip(sql, policy));
    let mut answer = deadlocks_listed(&record, report, clip);
    if report.deadlocks.len() > LISTED {
        // Set before the answer is made to fit, which would count the rows that are left here.
        answer["deadlocks_total"] = json!(report.deadlocks.len());
    }
    Ok(answer)
}

/// The fields of `record`, which its reader may see, that an agent needs. `report` only says how many there are.
fn deadlocks_listed(record: &Value, report: &DeadlockReport, clip: impl Fn(&Value) -> Option<String>) -> Value {
    let database_scope = report.has_database_scope();
    let graphs = rows(&record["deadlocks"], |graph| {
        json!({
            "id": graph["id"],
            "at": graph["at"],
            "pattern": graph["pattern"],
            "objects": graph["objects"],
            "headline": graph["headline"],
            "explanation": graph["explanation"],
            "processes": rows(&graph["processes"], |process| json!({
                "session": process["session"],
                "victim": process["victim"],
                "application": process["application"],
                "login": process["login"],
                "isolation": process["isolation"],
                "statement": clip(&process["statement"]),
            })),
            "resources": rows(&graph["resources"], |resource| json!({
                "kind": resource["kind"],
                "object": resource["object"],
                "index": resource["index"],
                "holders": resource["holders"],
                "waiters": resource["waiters"],
            })),
            "fixes": rows(&graph["fixes"], |fix| json!({
                "title": fix["title"],
                "detail": fix["detail"],
                "sql": fix["sql"],
                "finding": fix["finding"],
                "kind": fix["kind"],
            })),
        })
    });
    let of_database = |value: &Value| if database_scope { value.clone() } else { Value::Null };
    json!({
        "source": record["source"],
        "scope": record["scope"],
        "since_hours": record["since_hours"],
        "count": database_scope.then_some(report.deadlocks.len()),
        "counted": of_database(&record["counted"]),
        "counted_since": of_database(&record["counted_since"]),
        "history": {
            "graph_count": report.deadlocks.len(),
            "counted": record["counted"],
            "counted_since": record["counted_since"],
        },
        "database_scope_note": (!database_scope).then(|| culprit_model::t!("evidence.deadlocks.database_scope")),
        "note": record["note"]["text"],
        "deadlocks": graphs,
    })
}

fn rows(list: &Value, row: impl Fn(&Value) -> Value) -> Vec<Value> {
    list.as_array().into_iter().flatten().map(row).collect()
}

#[cfg(test)]
mod tests {
    use culprit_model::{Engine, LocalizedText, REDACTED_PLACEHOLDER, deadlock::DeadlockReport, i18n::Message};

    use super::*;

    fn test_engine() -> Engine {
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap()
    }

    fn test_policy() -> SqlDisclosure {
        SqlDisclosure::redacted(test_engine())
    }

    fn granted_policy() -> SqlDisclosure {
        struct Granted;
        impl culprit_model::disclosure::QueryAccess for Granted {
            fn allows_original_sql(&self, _: &culprit_model::EngineId) -> bool {
                true
            }
        }
        SqlDisclosure::at_publication(test_engine(), &Granted)
    }

    #[test]
    fn clipped_statements_keep_whole_tokens_in_both_disclosures() {
        let sql = format!("SELECT {}\"SPLIT_IDENTIFIER_{}\" FROM reports", "a, ".repeat(94), "z".repeat(90));
        for policy in [granted_policy(), test_policy()] {
            let preview = clip(&sql, policy);
            assert!(preview.starts_with("SELECT a, "));
            assert!(preview.ends_with('…'));
            assert!(!preview.contains("SPLIT"));
            assert!(preview.chars().count() <= SQL_CLIP);
        }
    }

    #[test]
    fn invalid_or_misowned_advice_refuses_the_whole_deadlock_response() {
        use culprit_model::deadlock::{Deadlock, DeadlockFix, classify_in};
        use culprit_model::{AdviceIdentifierQuote, AdviceSql};

        let engine = test_engine();
        let other =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let graph = |owner: Option<Engine>, name: &str| {
            let mut d = Deadlock::new("pasted", None, vec![], vec![]);
            if let Some(owner) = owner {
                classify_in(owner.spec(), &mut d);
            }
            let mut builder = AdviceSql::builder();
            builder.identifier(name, AdviceIdentifierQuote::Engine);
            d.fixes.push(DeadlockFix {
                title: "title".into(),
                detail: "detail".into(),
                sql: Some(builder.build()),
                finding: None,
                kind: None,
                messages: Default::default(),
            });
            d
        };
        for policy in [granted_policy(), test_policy()] {
            let mut report = DeadlockReport { deadlocks: vec![graph(Some(engine), "orders")], ..Default::default() };
            let presented = deadlocks(&report, policy).unwrap();
            assert!(
                presented["deadlocks"][0]["fixes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|fix| { fix["sql"].as_str().is_some_and(|sql| sql.contains("orders")) })
            );
            assert!(deadlocks(&report, policy.for_owner(other)).is_err());
            for refused in [graph(Some(engine), ""), graph(Some(other), "orders"), graph(None, "orders")] {
                report.deadlocks.push(refused);
                assert!(deadlocks(&report, policy).is_err());
                assert!(culprit_model::present_json_value(&report, policy.advice_presentation()).is_err());
                report.deadlocks.pop();
            }
        }
    }

    #[test]
    fn deadlocks_are_told_in_the_names_of_their_record() {
        let mut sample: Value = serde_json::from_str(include_str!("../../../fixtures/deadlocks.sample.json")).unwrap();
        // The sample has the SQL of a fix as it's printed, and a record has the recipe for it.
        for deadlock in sample["mssql"]["deadlocks"].as_array_mut().unwrap() {
            deadlock["fixes"].as_array_mut().unwrap().iter_mut().for_each(|fix| fix["sql"] = Value::Null);
        }
        let report: DeadlockReport = serde_json::from_value(sample["mssql"].take()).unwrap();
        assert!(!report.deadlocks.is_empty());
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let policy = SqlDisclosure::redacted(engine);
        let answer = deadlocks(&report, policy).unwrap();
        let record = culprit_model::present_json_value(&report, policy.advice_presentation()).unwrap();
        let own = ["count", "history", "graph_count", "database_scope_note"];
        crate::record_names::assert_from_record(&answer, &record, &own);
    }

    #[test]
    fn a_list_of_twenty_deadlocks_says_how_many_there_were() {
        let engine = test_engine();
        let graph = |n: usize| {
            let mut graph = culprit_model::deadlock::Deadlock::new(&format!("deadlock {n}"), None, vec![], vec![]);
            culprit_model::deadlock::classify_in(engine.spec(), &mut graph);
            graph
        };
        for (seen, total) in [(LISTED, Value::Null), (LISTED + 5, json!(LISTED + 5))] {
            let report = DeadlockReport { deadlocks: (0..seen).map(graph).collect(), ..Default::default() };
            let answer = deadlocks(&report, test_policy()).unwrap();
            assert_eq!(answer["deadlocks"].as_array().unwrap().len(), LISTED);
            assert_eq!(answer["deadlocks_total"], total);
        }
    }

    #[test]
    fn shared_and_unresolved_deadlock_history_never_becomes_a_database_count() {
        use culprit_model::{MeasurementScope, deadlock::Deadlock};

        for scope in [
            None,
            Some(MeasurementScope::Server),
            Some(MeasurementScope::Pool),
            Some(MeasurementScope::Node),
            Some(MeasurementScope::Cluster),
            Some(MeasurementScope::Session),
            Some(MeasurementScope::File),
            Some(MeasurementScope::Unknown),
        ] {
            for graphs in [vec![], vec![Deadlock::new("original event", None, vec![], vec![])]] {
                let report = DeadlockReport {
                    scope,
                    source: "pg_stat_database".into(),
                    deadlocks: graphs,
                    counted: Some(72.0),
                    counted_since: Some("2026-11-01T00:00:00Z".into()),
                    note: Some(LocalizedText::engine("Original source limitation")),
                    ..Default::default()
                };
                for (policy, expected_note) in [(granted_policy(), "Original source limitation"), (test_policy(), "…")]
                {
                    let response = deadlocks(&report, policy).unwrap();
                    assert_eq!(response["scope"], json!(scope));
                    for field in ["count", "counted", "counted_since"] {
                        assert!(response[field].is_null(), "unqualified database {field}");
                    }
                    assert_eq!(response["history"]["graph_count"], report.deadlocks.len());
                    assert_eq!(response["history"]["counted"], 72.0);
                    assert_eq!(response["history"]["counted_since"], "2026-11-01T00:00:00Z");
                    assert_eq!(response["deadlocks"].as_array().unwrap().len(), report.deadlocks.len());
                    assert_eq!(response["note"], expected_note);
                    assert!(response["database_scope_note"].as_str().is_some_and(|note| !note.is_empty()));
                }
            }
        }
    }

    #[test]
    fn a_note_keeps_our_sentence_and_loses_what_a_parser_quoted() {
        let sentence = culprit_model::message!("provider.mssql.deadlocks.configured_file_unavailable");
        let quoted = Message::from("<marker-plan>");
        let report = DeadlockReport {
            note: Some(Message::sequence(vec![sentence.clone(), quoted], "\n").into()),
            source: "system_health event files".into(),
            ..Default::default()
        };
        let response = deadlocks(&report, test_policy()).unwrap();
        assert_eq!(response["note"], format!("{}\n{REDACTED_PLACEHOLDER}", sentence.render()));
        assert!(!response.to_string().contains("marker-plan"));
    }

    #[test]
    fn database_deadlock_counter_keeps_its_native_total_without_inventing_graphs() {
        let report = DeadlockReport {
            scope: Some(culprit_model::MeasurementScope::Database),
            counted: Some(72.0),
            counted_since: Some("2026-11-01T00:00:00Z".into()),
            ..Default::default()
        };
        let response = deadlocks(&report, test_policy()).unwrap();
        assert_eq!(response["scope"], "database");
        assert_eq!(response["count"], 0);
        assert_eq!(response["counted"], 72.0);
        assert_eq!(response["counted_since"], "2026-11-01T00:00:00Z");
        assert!(response["deadlocks"].as_array().unwrap().is_empty());
        assert!(response["database_scope_note"].is_null());
    }

    fn live() -> LiveState {
        LiveState {
            finished: Default::default(),
            activity_census: None,
            session_census: None,
            session_action_route: None,
            taken_at: "2026-11-12T00:00:00Z".into(),
            notes: vec![],
            sessions: vec![],
            waits: vec![],
            session_actions: vec![],
            session_actions_note: None,
            blocking: None,
        }
    }
    fn session(id: &str, blocked_by: Option<&str>) -> culprit_protocol::Session {
        serde_json::from_value(json!({"id":id,"state":"waiting","blocked_by":blocked_by,"waiting_on_lock":true}))
            .unwrap()
    }
    #[test]
    fn complete_empty_observation_is_distinct_from_missing_permissions() {
        culprit_model::i18n::scope("en", || {
            let mut live = live();
            let known = blocking(&live, granted_policy()).unwrap();
            assert_eq!(known["incomplete"], false);
            assert_eq!(known["notes"], json!([]));
            assert_eq!((&known["waiting"], &known["chains"]), (&json!(0), &json!([])));
            live.notes.push("Lock permissions are missing.".into());
            let incomplete = blocking(&live, granted_policy()).unwrap();
            assert_eq!(incomplete["incomplete"], true);
            assert_eq!(incomplete["notes"], json!(live.notes));
            assert_eq!(incomplete["waiting"], 0);
        });
    }
    /// The tree of a chain has the sessions. A shortage has no tree, so its case names them as that of an incident does.
    #[test]
    fn a_shortage_names_who_has_what_the_others_wait_for() {
        use culprit_core::model::live_fixture::{HAS_MEMORY, waits_for_query_memory};
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let mut live = LiveState {
            activity_census: Some(Box::new(waits_for_query_memory("SELECT name FROM people ORDER BY name"))),
            ..live()
        };
        live.finish_read(engine.spec());
        let answer = blocking(&live, SqlDisclosure::redacted(engine)).unwrap();
        let [shortage] = &answer["shortages"].as_array().unwrap()[..] else { panic!("{answer}") };
        assert_eq!((&shortage["waited_for"], &shortage["waiters"]), (&json!("execution-grant"), &json!(1)));
        let case = &shortage["case"];
        assert!(case["headline"].as_str().unwrap().contains(HAS_MEMORY), "{case}");
        let named = case["participants"].to_string();
        assert!(named.contains(HAS_MEMORY) && named.contains("FROM people"), "{named}");
        assert_eq!(answer["chains"], json!([]), "the server names nobody whom it waits for");
    }

    #[test]
    fn an_unresolved_wait_does_not_report_a_healthy_empty_graph() {
        let mut live = live();
        live.sessions.push(session("51", None));
        let response = blocking(&live, granted_policy()).unwrap();
        assert_eq!(response["incomplete"], true);
    }
    #[test]
    fn established_chains_keep_partial_coverage_and_notes() {
        let mut live = live();
        live.sessions = vec![session("51", Some("52")), session("52", None)];
        live.notes.push("Other lock owners are not visible.".into());
        live.blocking = culprit_core::blocking::analyze_in(
            culprit_portable_roster::builtin_roster()
                .require(&culprit_portable_roster::engine_ids::MSSQL)
                .unwrap()
                .spec(),
            &live.sessions,
            &[],
            &[],
        );
        let response = blocking(&live, granted_policy()).unwrap();
        assert_eq!(response["waiting"], 1);
        assert_eq!(response["chains"].as_array().unwrap().len(), 1);
        assert_eq!(response["incomplete"], true);
        assert_eq!(response["notes"], json!(live.notes));
    }

    #[test]
    fn blocking_nodes_use_only_projected_context_after_an_independent_session_changes() {
        let mut live = live();
        let mut owner = session("20", None);
        owner.sql = Some("SELECT original_owner".into());
        owner.application = Some("original-program".into());
        live.sessions = vec![owner, session("10", Some("20"))];
        live.blocking = culprit_core::blocking::analyze_in(
            culprit_portable_roster::builtin_roster()
                .require(&culprit_portable_roster::engine_ids::POSTGRES)
                .unwrap()
                .spec(),
            &live.sessions,
            &[],
            &[],
        );
        live.sessions[0].sql = Some("DELETE FROM replacement_request".into());
        live.sessions[0].application = Some("replacement-program".into());
        let response = blocking(&live, granted_policy()).unwrap();
        let tree = &response["chains"][0]["tree"];
        assert_eq!(tree["context"]["sql"], "SELECT original_owner");
        assert_eq!(tree["context"]["application"], "original-program");
        assert!(!response.to_string().contains("replacement"));
    }

    #[test]
    fn a_blocker_shows_what_its_text_is_when_it_runs_no_statement() {
        use culprit_model::{NativeIdentity, plan::DefinitionPayload};
        use culprit_protocol::{
            SessionStatementContext,
            activity::{CodeContent, CodeIdentity, CodePhase, RequestCode},
        };
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::POSTGRES).unwrap();
        let shown = |head: culprit_protocol::Session| {
            let mut live = live();
            live.sessions = vec![head, session("10", Some("20"))];
            live.blocking = culprit_core::blocking::analyze_in(engine.spec(), &live.sessions, &[], &[]);
            let listed = crate::view::live(&live, test_policy()).unwrap()["sessions"].clone();
            let head = listed.as_array().unwrap().iter().find(|session| session["id"] == "20").unwrap().clone();
            let blocker = blocking(&live, test_policy()).unwrap()["chains"][0]["tree"]["context"].clone();
            for field in ["sql_context", "code/phase", "code/content/kind"].map(|field| format!("/{field}")) {
                assert_eq!(blocker.pointer(&field), head.pointer(&field), "{field}");
            }
            blocker
        };
        let mut idle = session("20", None);
        idle.sql = Some("UPDATE orders SET total = 1".into());
        idle.sql_context = Some(SessionStatementContext::PreviousStatement);
        assert_eq!(shown(idle)["sql_context"], "previous-statement");

        let mut compiling = session("20", None);
        compiling.sql = None;
        compiling.sql_context = None;
        let text = format!("{};{}", "SELECT 1", " SELECT customer FROM orders;".repeat(40));
        compiling.code = Some(RequestCode {
            identity: CodeIdentity::new(NativeIdentity::new("02AB")),
            content: CodeContent::Batch { text: DefinitionPayload::from_redacted_text(text) },
            phase: CodePhase::Compiling,
        });
        let compiling = shown(compiling);
        assert!(compiling["sql"].is_null());
        assert_eq!(
            (&compiling["code"]["phase"], &compiling["code"]["content"]["kind"]),
            (&json!("compiling"), &json!("batch"))
        );
        let batch = compiling["code"]["content"]["text"]["text"].as_str().unwrap();
        assert!(batch.starts_with("SELECT") && batch.chars().count() <= SQL_CLIP, "{batch}");
        assert!(compiling["code"].get("identity").is_none(), "nobody can follow the handle");
    }

    #[test]
    fn an_unqualified_intermediate_owner_cannot_recover_client_sql_or_timing_by_id() {
        let mut live = live();
        let mut middle = session("20", Some("30"));
        middle.sql = Some("DELETE FROM stale_owner_request".into());
        middle.application = Some("stale-program".into());
        middle.user = Some("stale-login".into());
        middle.host = Some("stale-host".into());
        middle.transaction_ms = Some(900_000.0);
        let mut waiter = session("10", Some("20"));
        waiter.sql = Some("SELECT qualified_waiter".into());
        live.sessions = vec![session("30", None), middle, waiter];
        live.blocking = culprit_core::blocking::analyze_in(
            culprit_portable_roster::builtin_roster()
                .require(&culprit_portable_roster::engine_ids::POSTGRES)
                .unwrap()
                .spec(),
            &live.sessions,
            &[],
            &[culprit_protocol::ActivityWaitOwner::Session { id: "20".into(), generation: None }],
        );
        let response = blocking(&live, granted_policy()).unwrap();
        let middle = &response["chains"][0]["tree"]["children"][0];
        assert_eq!(response["waiting"], 2);
        assert_eq!(middle["session"], "20");
        assert!(middle["context"].is_null(), "an unqualified owner must not attach a session to the relation");
        assert_eq!(middle["children"][0]["session"], "10");
        assert_eq!(middle["children"][0]["context"]["sql"], "SELECT qualified_waiter");
        assert!(!response.to_string().contains("stale-"));
        assert!(!response.to_string().contains("stale_owner_request"));
        assert_eq!(live.sessions[1].sql.as_deref(), Some("DELETE FROM stale_owner_request"));
    }

    #[test]
    fn a_shared_deadlock_names_its_index_whole_and_withholds_an_unknown_isolation_kind_and_mode() {
        use culprit_model::{
            MeasurementScope,
            deadlock::{Deadlock, DeadlockProcess, DeadlockResource, LockHolder},
        };

        let roster = culprit_portable_roster::builtin_roster();
        struct Granted;
        impl culprit_model::disclosure::QueryAccess for Granted {
            fn allows_original_sql(&self, _: &culprit_model::EngineId) -> bool {
                true
            }
        }

        // 1. The name of an index keeps its database and its schema.
        for (engine_id, raw_index) in [
            (culprit_portable_roster::engine_ids::MSSQL, "shop.dbo.ix_orders"),
            (culprit_portable_roster::engine_ids::POSTGRES, "shop.public.ix_orders"),
            (culprit_portable_roster::engine_ids::MYSQL, "shop.ix_orders"),
        ] {
            let engine = roster.require(&engine_id).unwrap();
            let policy = SqlDisclosure::redacted(engine);
            let mut d = Deadlock::new(
                "system_health",
                Some("2026-10-11T12:00:00Z".into()),
                vec![DeadlockProcess { id: "p1".into(), session: Some("55".into()), ..Default::default() }],
                vec![DeadlockResource {
                    id: "r1".into(),
                    kind: "keylock".into(),
                    object: Some("shop.dbo.orders".into()),
                    index: Some(raw_index.into()),
                    holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                    waiters: vec![],
                }],
            );
            d.objects = vec!["shop.dbo.orders".into()];
            let report = DeadlockReport {
                scope: Some(MeasurementScope::Database),
                source: "system_health".into(),
                since_hours: 24.0,
                deadlocks: vec![d],
                ..Default::default()
            };
            let redacted = deadlocks(&report, policy).unwrap();
            assert_eq!(redacted["deadlocks"][0]["resources"][0]["index"], raw_index, "{engine_id}");
        }

        // 2. R44b-M2: unknown isolation/kind/mode are withheld on Stats while closed known engine tokens survive.
        let engine = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let redacted_policy = SqlDisclosure::redacted(engine);
        let granted = SqlDisclosure::at_publication(engine, &Granted);
        let hostile = DeadlockReport {
            scope: Some(MeasurementScope::Database),
            source: "the event file".into(),
            since_hours: 24.0,
            deadlocks: vec![Deadlock::new(
                "the event file",
                Some("2026-10-11T12:00:00Z".into()),
                vec![DeadlockProcess {
                    id: "p1".into(),
                    session: Some("55".into()),
                    isolation: Some("CANARY_ISO".into()),
                    ..Default::default()
                }],
                vec![DeadlockResource {
                    id: "r1".into(),
                    kind: "CANARY_KIND".into(),
                    object: Some("dbo.orders".into()),
                    index: Some("ix_orders".into()),
                    holders: vec![LockHolder { process: "p1".into(), mode: Some("CANARY_MODE".into()) }],
                    waiters: vec![LockHolder { process: "p2".into(), mode: Some("CANARY_WAIT_MODE".into()) }],
                }],
            )],
            ..Default::default()
        };
        let on_granted = deadlocks(&hostile, granted).unwrap();
        assert_eq!(on_granted["source"], "the event file");
        assert_eq!(on_granted["deadlocks"][0]["processes"][0]["isolation"], "CANARY_ISO");
        assert_eq!(on_granted["deadlocks"][0]["resources"][0]["kind"], "CANARY_KIND");
        assert_eq!(on_granted["deadlocks"][0]["resources"][0]["holders"][0]["mode"], "CANARY_MODE");

        let on_stats = deadlocks(&hostile, redacted_policy).unwrap();
        let serialized = on_stats.to_string();
        for canary in ["CANARY_ISO", "CANARY_KIND", "CANARY_MODE", "CANARY_WAIT_MODE"] {
            assert!(!serialized.contains(canary), "deadlocks on Stats leaked `{canary}`: {serialized}");
        }
        let withheld = culprit_model::REDACTED_PLACEHOLDER;
        assert_eq!(on_stats["source"], "the event file");
        assert_eq!(on_stats["deadlocks"][0]["processes"][0]["isolation"], withheld);
        assert_eq!(on_stats["deadlocks"][0]["resources"][0]["kind"], withheld);
        assert_eq!(on_stats["deadlocks"][0]["resources"][0]["holders"][0]["mode"], withheld);
        assert_eq!(on_stats["deadlocks"][0]["resources"][0]["waiters"][0]["mode"], withheld);

        // Positive control: known engine tokens survive on Stats.
        let known = DeadlockReport {
            scope: Some(MeasurementScope::Database),
            source: "system_health".into(),
            since_hours: 24.0,
            deadlocks: vec![Deadlock::new(
                "system_health",
                Some("2026-10-11T12:00:00Z".into()),
                vec![DeadlockProcess {
                    id: "p1".into(),
                    session: Some("55".into()),
                    isolation: Some("read committed".into()),
                    ..Default::default()
                }],
                vec![
                    DeadlockResource {
                        id: "r1".into(),
                        kind: "keylock".into(),
                        object: Some("dbo.orders".into()),
                        index: Some("ix_orders".into()),
                        holders: vec![LockHolder { process: "p1".into(), mode: Some("X".into()) }],
                        waiters: vec![LockHolder { process: "p2".into(), mode: Some("AccessExclusiveLock".into()) }],
                    },
                    DeadlockResource {
                        id: "r2".into(),
                        kind: "RECORD".into(),
                        object: Some("orders".into()),
                        index: Some("PRIMARY".into()),
                        holders: vec![LockHolder { process: "p1".into(), mode: Some("X (row)".into()) }],
                        waiters: vec![],
                    },
                ],
            )],
            ..Default::default()
        };
        let known_stats = deadlocks(&known, redacted_policy).unwrap();
        assert_eq!(known_stats["source"], "system_health");
        assert_eq!(known_stats["deadlocks"][0]["processes"][0]["isolation"], "read committed");
        assert_eq!(known_stats["deadlocks"][0]["resources"][0]["kind"], "keylock");
        assert_eq!(known_stats["deadlocks"][0]["resources"][0]["holders"][0]["mode"], "X");
        assert_eq!(known_stats["deadlocks"][0]["resources"][0]["waiters"][0]["mode"], "AccessExclusiveLock");
        assert_eq!(known_stats["deadlocks"][0]["resources"][1]["kind"], "RECORD");
        assert_eq!(known_stats["deadlocks"][0]["resources"][1]["holders"][0]["mode"], "X (row)");
    }

    #[test]
    fn deadlocks_sanitizers_return_canonical_static_tokens_without_raw_whitespace_or_separators() {
        use culprit_model::{
            MeasurementScope,
            deadlock::{Deadlock, DeadlockProcess, DeadlockResource, LockHolder},
        };

        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let redacted = SqlDisclosure::redacted(engine);

        let padded = DeadlockReport {
            scope: Some(MeasurementScope::Database),
            source: "system_health".into(),
            since_hours: 24.0,
            deadlocks: vec![Deadlock::new(
                "system_health",
                Some("2026-10-11T12:00:00Z".into()),
                vec![DeadlockProcess {
                    id: "p1".into(),
                    session: Some("55".into()),
                    isolation: Some("  READ COMMITTED\r\n".into()),
                    ..Default::default()
                }],
                vec![
                    DeadlockResource {
                        id: "r1".into(),
                        kind: "\u{2028}KEYLOCK\n".into(),
                        object: Some("dbo.orders".into()),
                        index: Some("ix_orders".into()),
                        holders: vec![LockHolder { process: "p1".into(), mode: Some("  x (row)\r\n".into()) }],
                        waiters: vec![LockHolder {
                            process: "p2".into(),
                            mode: Some("\u{2029}accessexclusivelock\t".into()),
                        }],
                    },
                    DeadlockResource {
                        id: "r2".into(),
                        kind: "\trecord\r\n".into(),
                        object: Some("orders".into()),
                        index: Some("PRIMARY".into()),
                        holders: vec![LockHolder { process: "p1".into(), mode: Some(" s ".into()) }],
                        waiters: vec![],
                    },
                ],
            )],
            ..Default::default()
        };

        let out = deadlocks(&padded, redacted).unwrap();
        assert_eq!(out["deadlocks"][0]["processes"][0]["isolation"], "read committed");
        assert_eq!(out["deadlocks"][0]["resources"][0]["kind"], "keylock");
        assert_eq!(out["deadlocks"][0]["resources"][0]["holders"][0]["mode"], "X (row)");
        assert_eq!(out["deadlocks"][0]["resources"][0]["waiters"][0]["mode"], "AccessExclusiveLock");
        assert_eq!(out["deadlocks"][0]["resources"][1]["kind"], "RECORD");
        assert_eq!(out["deadlocks"][0]["resources"][1]["holders"][0]["mode"], "S");
        let serialized = out.to_string();
        for forbidden in ["\\r", "\\n", "\\t", "\u{2028}", "\u{2029}"] {
            assert!(!serialized.contains(forbidden), "sanitized deadlock retained `{forbidden}`: {serialized}");
        }
    }
}
