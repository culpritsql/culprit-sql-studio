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
    let SourceRefusal::UnapprovedRelease { found, .. } = refusal;
    assert_eq!(found, format!("MySQL 9{}", "x".repeat(73)));
}
