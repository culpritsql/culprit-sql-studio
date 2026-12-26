use super::*;
use culprit_model::workload::StatementOrigin;

#[test]
fn buffered_and_streaming_monitoring_descriptors_keep_real_tags_and_original_template_identity() {
    let original = "SELECT N'/* culprit */' AS literal_value; SELECT 2 AS second_value";
    let (streaming, _receiver) = Output::streaming(1, 1024);
    let native = Rec::of(&[("engine_internal", Val::Int(0)), ("cloud_internal", Val::Int(0))]);
    for (output, limit, begins) in [(Output::buffered(), 10_000, ""), (streaming, 1_000, "SET LOCK_TIMEOUT 750;\n")] {
        let wait = lock_wait_ms(limit);
        let query = ReadQuery::new(
            original,
            vec![],
            AnswerLimits::of_statement(2, 1024),
            output,
            QueryDispatch::Monitoring,
            wait,
        );
        assert_eq!(query.sql.strip_prefix(begins).unwrap(), crate::statement_origin::monitoring_batch(original));
        let provenance = culprit_mssql_knowledge::statement_origin::fixture::read(&native, Some(&query.sql));
        assert_eq!(provenance.origin, StatementOrigin::CulpritMonitoring);
        assert_eq!(provenance.template_id, Some(crate::statement_origin::template_id(original)));
        assert_eq!(query.sql.matches(crate::statement_origin::MONITORING_QUERY_MARKER).count(), 2);
        assert!(query.sql.contains("N'/* culprit */'"), "literal text remains literal, not an ownership marker");
    }
}
