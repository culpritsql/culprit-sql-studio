use super::fixture::row;
use super::*;
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::ErrorCode;

#[tokio::test]
async fn one_native_aggregate_preserves_all_retained_rows_without_promoting_repaired_statuses() {
    let mut io = FakeRead::new(vec![Ok(vec![row(0, 3)])]);
    let crate::operations::reads::Facts::SuspectPages(point) =
        crate::operations::reads::read(&mut io, crate::operations::reads::Kind::SuspectPages, 1).await.unwrap()
    else {
        panic!()
    };
    assert_eq!((point.row.active_rows.get(), point.row.retained_rows.get()), (0, 3));
    assert!(point.row.last_reported_time_without_offset.is_none());
    assert_eq!(io.calls.len(), 1);
    let sql = &io.calls[0].sql;
    assert_eq!(
        sql.matches("FROM msdb.dbo.suspect_pages").count(),
        3,
        "the counts, the size of the table, and the pages that were seen last"
    );
    assert!(sql.contains(&format!("SELECT TOP({}) p.file_id", crate::suspect_pages::MAX_PAGES)));
    assert!(sql.contains("WHERE p.database_id=DB_ID() AND p.event_type IN(1,2,3)"));
    assert!(sql.contains("COUNT_BIG(*) AS retained_rows"));
    assert_eq!(
        sql.matches("CASE WHEN event_type IN(1,2,3)").count(),
        3,
        "how many are damaged, how many of them are older than the database, and when the last one was met"
    );
    assert!(sql.contains("WHERE database_id=DB_ID()"));
    assert!(!sql.contains("GROUP BY"));
    assert_eq!(
        sql,
        &crate::operations::reads::Kind::SuspectPages.sql(),
        "the reader must dispatch the complete builder batch unchanged"
    );
    assert!(sql.ends_with("END CATCH;"), "the batch must not acquire a trailing SELECT hint");
    assert_eq!(sql.matches("OPTION(MAXDOP 1)").count(), 3, "every SELECT owns its serial hint");
    assert!(
        sql.contains("WHERE database_id=DB_ID() OPTION(MAXDOP 1)'"),
        "the aggregate hint belongs inside the dynamic SELECT"
    );
    assert!(sql.contains("AS pages OPTION(MAXDOP 1); END CATCH;"), "the refusal SELECT owns its hint inside CATCH");
}
#[test]
fn active_maximum_stays_native_local_and_does_not_become_acquisition_utc() {
    let point = decode(&[row(2, 4)]).unwrap();
    assert!(point.observed_at.as_str().ends_with('Z'));
    assert_eq!(point.row.last_reported_time_without_offset.as_deref(), Some("2019-12-30T15:00:00.123"));
    let mut null = row(2, 4);
    null = replace(&null, &[("last_native_at", Val::Null)]);
    assert!(decode(&[null]).unwrap().row.last_reported_time_without_offset.is_none());
}
/// SQL Server adds no page to a full table, so an empty list says little then.
#[test]
fn a_full_table_says_so() {
    let says = |value| decode(&[replace(&row(0, 3), &[("table_is_full", Val::Int(value))])]).unwrap().row.table_is_full;
    assert_eq!([0, 1].map(says), [false, true]);
}
/// A newer release can have a way to check pages for which this one has no name.
#[test]
fn a_way_to_check_pages_is_known_by_its_code_or_by_its_name() {
    let verify = |code: Option<i64>, name: Option<&str>| {
        let code = ("page_verify_option", code.map_or(Val::Null, Val::Int));
        let name = ("page_verify_option_desc", name.map_or(Val::Null, |name| Val::Text(name.into())));
        page_verify(&replace(&row(0, 3), &[code, name])).unwrap().map(|known| (known.code, known.description))
    };
    assert_eq!(verify(Some(2), Some("CHECKSUM")), Some((Some(2), Some("CHECKSUM".into()))));
    assert_eq!(verify(Some(3), None), Some((Some(3), None)));
    assert_eq!(verify(None, Some("CHECKSUM")), Some((None, Some("CHECKSUM".into()))));
    assert_eq!(verify(None, None), None);
}
#[test]
fn damaged_pages_are_named_in_the_order_of_the_server() {
    use crate::suspect_pages::{MAX_PAGES, PageDamage, SuspectPage};
    let point = decode(&[row(2, 4)]).unwrap();
    let page = |page_id, damage| SuspectPage {
        file_id: 1,
        page_id,
        damage,
        last_reported_time_without_offset: "2019-12-30T15:00:00.123".into(),
        minutes_ago: Some(2_340),
    };
    assert_eq!(point.row.pages, [page(1, PageDamage::ReadFailed), page(2, PageDamage::BadChecksum)]);
    assert!(decode(&[row(0, 3)]).unwrap().row.pages.is_empty());
    assert_eq!(decode(&[row(25, 25)]).unwrap().row.pages.len(), MAX_PAGES);

    let listed = |text: &str| decode(&[replace(&row(1, 1), &[("pages", Val::Text(text.into()))])]);
    let restored =
        r#"[{"file_id":1,"page_id":9,"event_type":4,"minutes_ago":1,"last_reported":"2019-12-30T15:00:00"}]"#;
    let elsewhen = r#"[{"file_id":1,"page_id":9,"event_type":2,"minutes_ago":1,"last_reported":"yesterday"}]"#;
    for wrong in [restored, elsewhen, r#"[{"file_id":1}]"#, "[", "{}"] {
        assert!(listed(wrong).is_err(), "{wrong}");
    }
}
#[test]
fn denied_unsupported_null_and_malformed_native_results_never_become_known_zeroes() {
    for (code, expected) in [
        (229, ErrorCode::PermissionDenied),
        (297, ErrorCode::PermissionDenied),
        (300, ErrorCode::PermissionDenied),
        (371, ErrorCode::PermissionDenied),
        (916, ErrorCode::PermissionDenied),
        (207, ErrorCode::Unsupported),
        (208, ErrorCode::Unsupported),
    ] {
        let value = replace(&row(0, 0), &[("native_error", Val::Int(code))]);
        assert_eq!(decode(&[value]).unwrap_err().code, expected);
    }
    for (name, value) in [
        ("count", Val::Null),
        ("count", Val::Int(5)),
        ("retained_rows", Val::Int(-1)),
        ("native_database_id", Val::Int(0)),
        ("observed_at", Val::Text("unknown".into())),
        ("last_native_at", Val::Text("2019-12-30T15:00:00.1234".into())),
        ("last_native_at", Val::Text("2019-12-30T15:00:60".into())),
        ("native_error", Val::Int(999)),
    ] {
        assert!(decode(&[replace(&row(2, 4), &[(name, value)])]).is_err(), "{name}");
    }
    assert!(decode(&[replace(&row(0, 3), &[("last_native_at", Val::Text("2020-01-01T00:00:00".into()))])]).is_err());
    assert!(decode(&[]).is_err());
    assert!(decode(&[row(0, 0), row(0, 0)]).is_err());
}
