use super::*;
use crate::error_detail::CollectionStop;

#[test]
fn an_unapproved_release_names_the_one_found_and_the_ones_approved() {
    let refusal = SourceRefusal::unapproved_release("SQL Server 2019", &["SQL Server 2022", "Azure SQL Database"]);
    let error = refusal.clone().into_error();
    assert_eq!(
        refusal.message().render(),
        "Culprit doesn't make this read by itself on SQL Server 2019. It is approved for SQL Server 2022 or Azure SQL \
         Database."
    );
    assert_eq!(error.diagnostic().unwrap().refusal, Some(refusal));
    // The server is the same one as before, and it is healthy.
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
    assert_eq!(error.code, ErrorCode::Unsupported);
}

#[test]
fn a_release_from_the_server_stays_one_short_line() {
    let refusal = SourceRefusal::unapproved_release(&format!("MySQL 9\n{}", "x".repeat(500)), &["MySQL 8.4"]);
    let SourceRefusal::UnapprovedRelease { found, .. } = refusal else { panic!("{refusal:?}") };
    assert_eq!(found, format!("MySQL 9{}", "x".repeat(73)));
}

#[test]
fn a_missing_right_a_setting_and_a_read_only_server_rest_one_read_and_not_its_server() {
    for (refusal, code, sentence) in [
        (
            SourceRefusal::missing_right(&[DeclaredRight::everywhere("PROCESS")]),
            ErrorCode::PermissionDenied,
            "The login doesn't have the right PROCESS, which this read needs.",
        ),
        (
            SourceRefusal::switched_off("performance_schema"),
            ErrorCode::Unsupported,
            "This read needs performance_schema to be switched on, and that isn't so on this server.",
        ),
        (
            SourceRefusal::ReadOnly,
            ErrorCode::Unsupported,
            "Culprit doesn't make this read by itself on a read-only server. It is approved for writable ones.",
        ),
    ] {
        let error = refusal.clone().into_error();
        assert_eq!((error.code, error.message.as_str()), (code, sentence));
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceUnavailable);
        assert_eq!(error.diagnostic().unwrap().refusal, Some(refusal));
    }
}

#[test]
fn a_right_with_another_name_on_each_platform_is_told_with_these_platforms() {
    let rights = [
        DeclaredRight { right: "VIEW SERVER STATE", on: &["SQL Server", "Azure SQL Managed Instance"] },
        DeclaredRight { right: "VIEW DATABASE STATE", on: &["Azure SQL Database"] },
    ];
    assert_eq!(
        SourceRefusal::missing_right(&rights).message().render(),
        "The login doesn't have the right VIEW SERVER STATE (SQL Server, Azure SQL Managed Instance) or VIEW DATABASE \
         STATE (Azure SQL Database), which this read needs."
    );
}
