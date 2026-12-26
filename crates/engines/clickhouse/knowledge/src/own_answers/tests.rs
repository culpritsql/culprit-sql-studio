use super::*;
use crate::evidence::request_work;
use culprit_model::plan::DefinitionPayload;
use culprit_protocol::own_rows::test_support::NoRows;

#[test]
fn the_statement_of_a_running_request_loses_its_values_before_it_is_saved() {
    let mut work = request_work();
    work.statement =
        DefinitionPayload::for_native_display("SELECT * FROM orders WHERE email = 'ada@example.test'".into());
    let mut fact = ClickhouseFact::CurrentRequestWork(Box::new(work));
    let mut fields = DefinitionFields::new("fact");
    RequiredAnswers::<NoRows>::record_definitions(&fact, &mut fields);
    assert_eq!(fields.into_references().len(), 1, "somebody has to look for its text");
    RequiredAnswers::<NoRows>::redact_sample(&mut fact, culprit_clickhouse_portable::PROFILE.grammar);
    let saved = serde_json::to_string(&fact).unwrap();
    assert!(saved.contains("orders") && !saved.contains("ada@"), "{saved}");
}
