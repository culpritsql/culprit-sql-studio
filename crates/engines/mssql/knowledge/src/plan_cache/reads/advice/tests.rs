use super::*;

/// What `body_sql`'s PATINDEX finds: the first `)` followed by neither `,` nor `)`.
fn body(text: &str) -> &str {
    if !text.starts_with("(@") {
        return text;
    }
    let bytes = text.as_bytes();
    (0..bytes.len().saturating_sub(1))
        .find(|&i| bytes[i] == b')' && !matches!(bytes[i + 1], b',' | b')'))
        .map(|i| &text[i + 1..])
        .unwrap_or(text)
}

#[test]
fn families_count_texts_that_differ_past_their_parameter_declarations() {
    // ADO.NET sizes each nvarchar parameter to its value: one statement, many declarations, no literal.
    assert_eq!(body("(@p0 nvarchar(7))SELECT * FROM t WHERE a = @p0"), "SELECT * FROM t WHERE a = @p0");
    assert_eq!(body("(@p0 nvarchar(9))SELECT * FROM t WHERE a = @p0"), "SELECT * FROM t WHERE a = @p0");
    assert_eq!(
        body("(@p0 nvarchar(7),@p1 int)UPDATE t SET b = @p1 WHERE a = @p0"),
        "UPDATE t SET b = @p1 WHERE a = @p0"
    );
    assert_eq!(body("(@p0 decimal(10,2))SELECT @p0"), "SELECT @p0");
    assert_eq!(body("SELECT * FROM t WHERE a = 'x'"), "SELECT * FROM t WHERE a = 'x'");

    let sql = crate::query_store::reads::families::sql();
    assert!(sql.contains("COUNT(DISTINCT body_hash) AS variants"), "{sql}");
    assert!(sql.contains("PATINDEX(N'%)[^,)]%', qt.query_sql_text)"));
    assert!(sql.contains(&crate::statement_origin::application_candidates_sql("qt.query_sql_text")));
    let cache = cache_families_sql(0);
    assert!(cache.contains(crate::plan_cache::reads::cached_statements::DATABASE_PREDICATE), "{cache}");
    assert!(!cache.contains("st.dbid IS NULL"), "another database's ad-hoc statements aren't this one's");
    assert!(cache.contains(&crate::statement_origin::application_candidates_sql("st.text")));
    assert!(
        culprit_mssql_portable::PLAN_POLICY
            .is_monitoring_text("SELECT session_id FROM sys.dm_exec_requests WHERE x = 1")
    );
    assert!(!culprit_mssql_portable::PLAN_POLICY.is_monitoring_text("SELECT * FROM shop.orders WHERE id = 1"));
}
fn stored_family() -> NativeRow {
    use crate::row::Val;
    NativeRow::of(&[
        ("query_hash", Val::Text("0x0123456789ABCDEF".into())),
        ("query_id", Val::Text("3".into())),
        ("sample", Val::Text("SELECT 1 FROM dbo.orders".into())),
        ("variants", Val::Int(12)),
        ("executions", Val::Int(20)),
        ("total_ms", Val::Float(100.0)),
    ])
}
#[tokio::test]
async fn empty_and_monitoring_only_query_store_families_skip_the_cache() {
    use crate::row::{Val, replace};
    use crate::session::scripted::FakeRead;
    for rows in [vec![], vec![replace(&stored_family(), &[("sample", Val::Text("SELECT * FROM sys.indexes".into()))])]]
    {
        let mut cache = FakeRead::new(vec![]);
        let mut stored = crate::query_store::reads::reader::Reader::new(FakeRead::new(vec![Ok(rows)]));
        let read = query_families(&mut cache, 60, Some(&mut stored)).await.unwrap();
        assert!(read.families.is_empty() && read.cache_failure.is_none());
        assert!(cache.calls.is_empty());
    }
}
#[tokio::test]
async fn unreadable_cache_preserves_stored_families_with_explicit_partial_evidence() {
    use crate::session::ReadError;
    use crate::session::scripted::FakeRead;
    use culprit_model::{Error, ErrorCode};
    let error = Error::new(ErrorCode::PermissionDenied, "fixture refusal");
    let mut cache = FakeRead::new(vec![Err(ReadError::Source(error.clone()))]);
    let mut stored = crate::query_store::reads::reader::Reader::new(FakeRead::new(vec![Ok(vec![stored_family()])]));
    let read = query_families(&mut cache, 60, Some(&mut stored)).await.unwrap();
    assert_eq!(read.families.len(), 1);
    assert_eq!(read.families[0].query_ids, ["3"]);
    assert_eq!(read.families[0].cached_bytes, None);
    assert_eq!(read.cache_failure.unwrap().code, error.code);
    let [call] = cache.calls.as_slice() else { panic!("one cache read") };
    let [crate::sql_parameter::SqlParameter::Binary8(hash)] = call.parameters.as_slice() else { panic!("one family") };
    assert_eq!(*hash, 0x0123456789ABCDEFu64.to_be_bytes());
    assert!(call.sql.contains("hits.query_hash IN (CONVERT(binary(8),@P1))"));
    let mut cache = FakeRead::new(vec![Err(ReadError::Source(error))]);
    assert!(
        query_families(&mut cache, 60, None::<&mut crate::query_store::reads::reader::Reader<FakeRead>>).await.is_err()
    );
}
#[tokio::test]
async fn terminal_cache_failures_are_never_a_successful_partial_read() {
    use crate::session::ReadError;
    use crate::session::scripted::FakeRead;
    use culprit_model::{Error, ErrorCode};
    use culprit_protocol::CollectionStop;
    let failures = [
        CollectionStop::CancellationUnconfirmed,
        CollectionStop::Cancelled,
        CollectionStop::TimedOut,
        CollectionStop::QueryLimit,
        CollectionStop::ByteLimit,
        CollectionStop::Pressure,
    ]
    .into_iter()
    .map(CollectionStop::error)
    .chain(
        [ErrorCode::AuthFailed, ErrorCode::ConnectionFailed]
            .into_iter()
            .map(|code| Error::new(code, "fixture native failure")),
    );
    for failure in failures {
        let mut cache = FakeRead::new(vec![Err(ReadError::Source(failure.clone()))]);
        let mut stored = crate::query_store::reads::reader::Reader::new(FakeRead::new(vec![Ok(vec![stored_family()])]));
        let error = query_families(&mut cache, 60, Some(&mut stored)).await.err().unwrap();
        assert_eq!(error.code, failure.code);
        assert_eq!(error.detail, failure.detail);
        assert_eq!(cache.calls.len(), 1);
    }
}

#[tokio::test]
async fn unknown_shared_batch_bytes_survive_cache_projection_without_becoming_zero_or_a_source_failure() {
    use crate::row::Val;
    use crate::session::scripted::FakeRead;
    for bytes in [Val::Null, Val::Int(0), Val::Int(32_768)] {
        let mut columns =
            stored_family().columns().map(|(name, value)| (name.to_owned(), value.clone())).collect::<Vec<_>>();
        columns.push(("cached_bytes".into(), bytes.clone()));
        let row =
            NativeRow::of(&columns.iter().map(|(name, value)| (name.as_str(), value.clone())).collect::<Vec<_>>());
        let mut cache = FakeRead::new(vec![Ok(vec![row])]);
        let read = query_families(&mut cache, 60, None::<&mut crate::query_store::reads::reader::Reader<FakeRead>>)
            .await
            .unwrap();
        assert!(read.cache_failure.is_none());
        assert_eq!(read.families.len(), 1);
        assert_eq!(read.families[0].variants, 12.0);
        assert_eq!(
            read.families[0].cached_bytes,
            match bytes {
                Val::Int(value) => Some(value as f64),
                _ => None,
            }
        );
        assert_eq!(cache.calls.len(), 1);
    }
}
#[test]
fn missing_or_invalid_family_statistics_never_become_zero_cost_advice() {
    use crate::row::{Val, replace};
    let row = stored_family();
    assert!(decode_family(&row, FamilySource::QueryStore).is_ok());
    for (column, value) in [
        ("executions", Val::Null),
        ("variants", Val::Int(-1)),
        ("total_ms", Val::Float(f64::NAN)),
        ("query_id", Val::Text("bad".into())),
    ] {
        assert!(decode_family(&replace(&row, &[(column, value)]), FamilySource::QueryStore).is_err());
    }
}

#[tokio::test]
async fn query_families_refuses_zero_and_above_ceiling_windows_without_clamping() {
    use crate::session::scripted::FakeRead;
    for invalid_minutes in [0, culprit_model::window::MAX_WINDOW_MINUTES + 1] {
        let mut cache = FakeRead::new(vec![]);
        let err = query_families(
            &mut cache,
            invalid_minutes,
            None::<&mut crate::query_store::reads::reader::Reader<FakeRead>>,
        )
        .await
        .err()
        .expect("out-of-range advice window must be refused without clamping");
        assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "minutes={invalid_minutes}");
        assert!(cache.calls.is_empty(), "invalid window must fail before querying");
    }
}

/// The reads return one family more than a report lists. A full read says that there can be others, also when some of
/// its families are left out because a monitoring tool sent them.
#[tokio::test]
async fn a_full_read_says_that_there_can_be_other_families() {
    use crate::row::Val;
    use crate::session::scripted::FakeRead;
    let rows = |families: usize, fewest_copies: i64, sample: &str| {
        let family = |n: usize| {
            NativeRow::of(&[
                ("query_hash", Val::Text(format!("0x{n:016X}"))),
                ("query_id", Val::Text(n.to_string())),
                ("sample", Val::Text(if n == 1 { sample.into() } else { "SELECT 1 FROM dbo.orders".into() })),
                ("variants", Val::Int(if n == families { fewest_copies } else { 500 })),
                ("executions", Val::Int(900)),
                ("total_ms", Val::Float(100.0)),
                ("cached_bytes", Val::Null),
            ])
        };
        (1..=families).map(family).collect::<Vec<_>>()
    };
    const OWN: &str = "SELECT 2 FROM dbo.orders";
    const MONITORING: &str = "SELECT * FROM sys.indexes";
    for (families, fewest_copies, sample, listed, others) in
        [(16, 20, OWN, 16, true), (16, 20, MONITORING, 15, true), (16, 19, OWN, 16, false), (15, 20, OWN, 15, false)]
    {
        let read_rows = || Ok(rows(families, fewest_copies, sample));
        let mut cache = FakeRead::new(vec![read_rows()]);
        let read = query_families(&mut cache, 60, None::<&mut crate::query_store::reads::reader::Reader<FakeRead>>);
        let read = read.await.unwrap();
        assert_eq!((read.families.len(), read.left_out.is_some()), (listed, others), "{families} {fewest_copies}");

        let mut cache = FakeRead::new(vec![Ok(vec![])]);
        let mut stored = crate::query_store::reads::reader::Reader::new(FakeRead::new(vec![read_rows()]));
        let read = query_families(&mut cache, 60, Some(&mut stored)).await.unwrap();
        assert_eq!((read.families.len(), read.left_out.is_some()), (listed, others), "{families} {fewest_copies}");
    }
    // The finding links to a family's five heaviest queries, and the read has room for all of them.
    let stored = crate::query_store::reads::families::sql();
    assert!(stored.contains("SELECT TOP (16) query_hash") && stored.contains("AND r.rn <= 5\n"), "{stored}");
    assert_eq!(crate::query_store::reads::families::MOST_ROWS, 16 * 5);
    assert!(cache_families_sql(0).contains("SELECT TOP (16) "));
}
