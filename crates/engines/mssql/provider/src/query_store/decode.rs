pub(crate) use crate::read::{integer, invalid_data as malformed, text};
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::query_store::identity::prefixed_query_identity;
pub(crate) use culprit_mssql_knowledge::query_store::identity::{
    plan_identity, plan_identity_for_query, query_identity,
};
pub(crate) const SQL_SERVER_PAGE_BYTES: u32 =
    culprit_mssql_knowledge::query_store::page_server_reads::PageServerReadStatistics::BYTES_PER_PAGE;

#[cfg(test)]
use crate::value::Rec;
#[cfg(test)]
use culprit_model::{
    Result,
    runtime_measurement::{MeasurementValue, StatementReferences, WaitMeasurement},
};
#[cfg(test)]
use culprit_mssql_knowledge::query_store::fragment::QueryStoreFragment;
#[cfg(test)]
use culprit_mssql_knowledge::row::required_nonnegative_number as number;
#[cfg(test)]
use culprit_protocol::TelemetryStream;

#[cfg(test)]
pub(crate) fn record(
    row: &Rec,
    stream: TelemetryStream,
    references: StatementReferences,
) -> Result<QueryStoreFragment> {
    culprit_mssql_knowledge::query_store::fragment::decode(row, stream, references)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Val;
    #[test]
    fn integer_decode_never_rounds_or_fabricates_missing_counters() {
        let exact = Rec::of(&[("counter", Val::Int(9_007_199_254_740_993))]);
        assert_eq!(integer(&exact, "counter").unwrap().to_string(), "9007199254740993");
        assert!(integer(&Rec::default(), "counter").is_err());
        assert!(integer(&Rec::of(&[("counter", Val::Float(1.0))]), "counter").is_err());
        assert!(number(&Rec::of(&[("counter", Val::Float(f64::NAN))]), "counter").is_err());
    }

    #[test]
    fn runtime_and_wait_rows_declare_the_same_population_without_rewriting_raw_keys() {
        let QueryStoreFragment::QueryRuntime(runtime) = record(
            &super::super::tests::runtime_row(1000),
            TelemetryStream::QueryRuntime,
            StatementReferences::default(),
        )
        .unwrap() else {
            panic!("runtime")
        };
        let row = Rec::of(&[
            ("row_id", Val::Int(19)),
            ("plan_id", Val::Int(4)),
            ("replica_group_id", Val::Int(7)),
            ("execution_type", Val::Int(3)),
            ("wait_category", Val::Int(3)),
            ("total_query_wait_time_ms", Val::Int(100)),
            ("avg_query_wait_time_ms", Val::Float(25.0)),
            ("min_query_wait_time_ms", Val::Int(10)),
            ("max_query_wait_time_ms", Val::Int(50)),
            ("last_query_wait_time_ms", Val::Null),
            ("stdev_query_wait_time_ms", Val::Null),
            ("wait_category_desc", Val::Null),
            ("execution_type_desc", Val::Null),
        ]);
        let QueryStoreFragment::QueryWaits(wait) =
            record(&row, TelemetryStream::QueryWaits, StatementReferences::default()).unwrap()
        else {
            panic!("wait")
        };
        assert_eq!(runtime.key.cohort, wait.key.cohort);
        assert_ne!(runtime.key.native.id, wait.key.native.id);
        assert_eq!(runtime.key.native.qualifiers, wait.key.native.qualifiers);
        assert_eq!(runtime.key.native.qualifiers["plan_id"], "4");
        assert!(!runtime.key.cohort.unwrap().qualifiers.contains_key("plan_id"));
    }
}

#[cfg(test)]
mod wait_fragments;
