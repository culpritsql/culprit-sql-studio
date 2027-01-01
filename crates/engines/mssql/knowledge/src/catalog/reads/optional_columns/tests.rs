use super::*;
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use MssqlCatalogAvailability::{Available, PermissionDenied, Unknown, Unsupported};

const DELAY: OptionalColumn = OptionalColumn::new("sys.indexes", "compression_delay", "int", 13);
const NAMED: OptionalColumn = OptionalColumn::new("sys.tables", "temporal_type_desc", "nvarchar(60)", 16);
const CLUSTERING: OptionalColumn =
    OptionalColumn::new("sys.index_columns", "data_clustering_ordinal", "tinyint", 17).only_by_version();
const ALL: [OptionalColumn; 3] = [DELAY, NAMED, CLUSTERING];

fn answer(major: i64, edition: i64, changes: &[(&str, Val)]) -> OptionalColumns {
    let rows: Vec<_> = fixture::rows(&ALL, major, edition).iter().map(|row| replace(row, changes)).collect();
    OptionalColumns::decode(&rows).unwrap()
}

fn availability(major: i64, edition: i64, changes: &[(&str, Val)]) -> [MssqlCatalogAvailability; 3] {
    ALL.map(|column| answer(major, edition, changes).availability(column))
}

#[test]
fn a_column_counts_from_its_first_version_on_and_in_azure_by_its_edition() {
    assert_eq!(availability(17, 3, &[]), [Available; 3]);
    assert_eq!(availability(16, 3, &[]), [Available, Available, Unsupported]);
    assert_eq!(availability(14, 2, &[]), [Available, Unsupported, Unsupported]);
    for azure in [5, 8] {
        assert_eq!(availability(12, azure, &[]), [Available, Available, Unsupported], "{azure}");
    }
}

#[test]
fn a_right_a_type_and_a_silent_server_each_have_an_answer_of_their_own() {
    for (change, expected) in [
        (("native_type", Val::Null), Unsupported),
        (("native_type", Val::Text("bigint".into())), Unknown),
        (("may_read_column", Val::Int(0)), PermissionDenied),
        (("may_read_column", Val::Null), Unknown),
        (("may_read_view", Val::Int(0)), PermissionDenied),
        (("may_read_view", Val::Null), Unknown),
        (("metadata_visibility", Val::Int(0)), PermissionDenied),
        (("metadata_visibility", Val::Null), Unknown),
        (("product_major", Val::Null), Unknown),
        (("engine_edition", Val::Null), Unknown),
    ] {
        assert_eq!(availability(17, 3, std::slice::from_ref(&change)), [expected; 3], "{change:?}");
    }
}

#[test]
fn a_statement_names_only_an_available_column_and_puts_a_null_of_its_type_in_the_place_of_another() {
    let on_2017 = answer(14, 3, &[]);
    assert_eq!(on_2017.value(DELAY, "i"), "i.compression_delay");
    assert_eq!(on_2017.value(NAMED, "t"), "CAST(NULL AS nvarchar(60))");
    assert_eq!(on_2017.availability_of_all(&[DELAY]), Available);
    assert_eq!(on_2017.availability_of_all(&ALL), Unsupported);
}

#[tokio::test]
async fn one_question_covers_all_columns_and_each_has_to_be_answered() {
    let mut reader = FakeRead::new(vec![Ok(fixture::rows(&ALL, 17, 3))]);
    let read = OptionalColumns::read(&mut reader, &ALL).await.unwrap();
    assert_eq!(read.availability_of_all(&ALL), Available);
    assert_eq!(reader.calls.len(), 1);
    for column in ALL {
        assert!(reader.calls[0].sql.contains(&format!("(N'{}',N'{}',OBJECT_ID(", column.view, column.name)));
    }
    for rows in [vec![], fixture::rows(&ALL[1..], 17, 3), fixture::rows(&[DELAY, DELAY, DELAY], 17, 3)] {
        assert!(OptionalColumns::read(&mut FakeRead::new(vec![Ok(rows)]), &ALL).await.is_err());
    }
}

/// The tests and the cost measurement ask each of these for its statement.
#[test]
fn the_oldest_release_and_each_one_with_a_new_column_have_their_own_answers() {
    let majors = |columns: &[OptionalColumn]| {
        OptionalColumns::of_releases(columns).iter().map(|release| release.major.unwrap()).collect::<Vec<_>>()
    };
    assert_eq!(majors(&ALL), [14, 16, 17]);
    assert_eq!(majors(&[CLUSTERING]), [14, 17]);
    assert_eq!(majors(&[DELAY]), [14], "every supported release has it");
}
