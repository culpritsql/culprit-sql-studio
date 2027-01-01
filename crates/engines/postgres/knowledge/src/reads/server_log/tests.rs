use super::*;
use crate::{
    fixtures::{scripted::member, server::server},
    instance::instance_sql,
};
use culprit_model::error::SourceRefusal;
use culprit_protocol::text_query::Row;

/// A server with two errors in its log. After so many looks at its identity, a pooler leads to another one.
struct Pooled {
    answers: Answers,
    same_until: u32,
    looks: u32,
}

#[async_trait::async_trait]
impl QueryRead for Pooled {
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        if sql == instance_sql(180_000)? {
            self.looks += 1;
            if self.looks > self.same_until {
                return Ok(vec![member("127.0.0.2")]);
            }
        }
        Ok(self.answers.rows(sql).unwrap_or_else(|| panic!("nobody asks this: {sql}")).to_vec())
    }
}

#[tokio::test]
async fn a_read_counts_only_if_the_same_server_answers_at_its_end() {
    for (same_until, counts) in [(2, true), (1, false)] {
        let answers = NativeFailures::recorded(180_000, false).or(server(180_000, false));
        let mut pooled = Pooled { answers, same_until, looks: 0 };
        let read = capture(&mut pooled, ("127.0.0.1", 5432), &LIMIT, None, None).await;
        assert_eq!(pooled.looks, 2);
        match read {
            Ok(read) => assert!(counts && read.log.rows.len() == 2),
            Err(error) => assert!(!counts && error.code == CollectionStop::SourceChanged.error().code, "{error:?}"),
        }
    }
}

/// Its release stays the same, so that's no fault and nobody asks it again and again. Its files have the same entries. Whoever
/// starts the read by hand gets it there too.
#[tokio::test]
async fn a_server_before_15_is_told_to_give_the_files_of_its_log() {
    let read = async |approved| {
        let answers = NativeFailures::recorded(140_000, false).or(server(140_000, false));
        let mut pooled = Pooled { answers, same_until: 2, looks: 0 };
        capture(&mut pooled, ("127.0.0.1", 5432), &LIMIT, approved, None).await
    };
    let Err(error) = read(Some(crate::reads::approved("postgres.native-failures"))).await else {
        panic!("nobody has measured it there")
    };
    let refusal = error.diagnostic().unwrap().refusal.as_ref().unwrap();
    assert!(matches!(refusal, SourceRefusal::NotOffered { elsewhere: Some(_) }), "{refusal:?}");
    let says = refusal.message().render();
    assert!(says.contains("from PostgreSQL 15 on") && says.contains("file_feeds"), "{says}");
    assert!(read(None).await.is_ok());
}

/// Somebody reads it who wonders why Culprit shows no such incidents. So it begins with what the step is good for.
#[test]
fn each_missing_step_says_what_it_is_good_for_and_where_the_guide_has_it() {
    const GUIDE: &str = include_str!("../../../../../../../docs/collector.md");
    const TITLE: &str = "The log through the connection";
    assert!(GUIDE.contains(&format!("#### {TITLE}\n")));
    for (needs, step, number, tells) in [
        (
            "log_destination",
            STEPS.writes_log,
            1,
            "logging_collector = on, log_destination = 'jsonlog', log_timezone = 'UTC'",
        ),
        (LISTS_LOG[0].right, STEPS.lists_log, 2, "the right pg_monitor"),
        ("culprit.read_log", STEPS.has_function, 3, "the function culprit.read_log"),
        (READS_LOG[0].right, STEPS.reads_log, 3, "EXECUTE ON FUNCTION culprit.read_log"),
    ] {
        let refusal = SourceRefusal::not_set_up(needs, step);
        assert!(refusal.is_worded());
        let said = refusal.message().render();
        assert!(
            said.starts_with("Some incidents stand only in this server's log, for example failed statements."),
            "{said}"
        );
        for part in [tells, &format!("This is step {number} of “{TITLE}” in docs/collector.md")] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
    // This one comes without anybody.
    let refusal = SourceRefusal::not_set_up("csvlog", STEPS.first_entry);
    assert!(refusal.is_worded());
    let said = refusal.message().render();
    assert!(said.contains("the log of this server (csvlog)") && said.contains("there is nothing to do"), "{said}");
}
