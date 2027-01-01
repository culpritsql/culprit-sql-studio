use super::*;
use crate::{
    fixtures::{scripted::member, server::server},
    instance::instance_sql,
};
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

#[test]
fn each_gap_names_another_step_of_the_guide() {
    const STEPS: &str = include_str!("../../../../../../../docs/collector.md");
    let said = |refusal: SourceRefusal| refusal.message().render();
    let gaps = [(GAPS.switched_off)(), (GAPS.without_function)()];
    assert!(gaps.iter().all(SourceRefusal::is_worded));
    let [switched_off, without_function] = gaps.map(said);
    for part in ["step 1", "logging_collector = on", "log_destination = 'jsonlog'", "log_timezone = 'UTC'", GUIDE] {
        assert!(switched_off.contains(part), "{part}: {switched_off}");
    }
    for part in ["step 3", "culprit.read_log", GUIDE] {
        assert!(without_function.contains(part), "{part}: {without_function}");
    }
    let title = "The log through the connection";
    assert!(STEPS.contains(&format!("#### {title}\n")));
    assert!([&switched_off, &without_function].iter().all(|said| said.contains(title)));
    // The other two gaps name the right as the guide grants it.
    assert!(said(SourceRefusal::missing_right(LISTS_LOG)).contains("pg_monitor"));
    assert!(said(SourceRefusal::missing_right(READS_LOG)).contains("EXECUTE ON FUNCTION culprit.read_log"));
}
