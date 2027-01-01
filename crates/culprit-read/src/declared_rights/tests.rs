use super::*;
use culprit_model::{
    ErrorCode,
    error::{DatabaseFailure, FailureClass},
};

const STATE: &[DeclaredRight] = &[
    DeclaredRight::on_platforms("VIEW SERVER STATE", &["SQL Server", "Azure SQL Managed Instance"]),
    DeclaredRight::on_platforms("VIEW DATABASE STATE", &["Azure SQL Database"]),
];

#[test]
fn a_refused_read_names_the_right_that_it_declares_for_each_platform() {
    let server_says = Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, None);
    let unworded = Error::new(ErrorCode::PermissionDenied, culprit_model::t!("collection.invalid_source"));
    for refused in [server_says, unworded] {
        let named = name_missing_right(refused.clone().with_hint("GRANT EVERYTHING"), STATE);
        assert_eq!(named.hint, Some(SourceRefusal::missing_right(STATE).message().render()));
        assert_eq!((named.code, &named.message), (refused.code, &refused.message));
        let diagnostic = named.diagnostic().unwrap();
        assert_eq!(diagnostic.refusal, Some(SourceRefusal::missing_right(STATE)));
        assert_eq!(diagnostic.class, refused.diagnostic().and_then(|diagnostic| diagnostic.class));
    }
}

#[test]
fn a_declared_right_explains_only_a_refusal_that_nobody_has_explained() {
    let known = SourceRefusal::missing_right(&[DeclaredRight::everywhere("SHOWPLAN")]);
    let other = FailureClass::Database { kind: DatabaseFailure::Other, code: None };
    for error in [
        known.into_error(),
        SourceRefusal::NOT_OFFERED.into_error(),
        Error::database(ErrorCode::Timeout, DatabaseFailure::Timeout, None),
        Error::new(ErrorCode::PermissionDenied, "a setting forbids it").with_class(other),
        Error::new(ErrorCode::PermissionDenied, "stopped").with_detail(culprit_model::ErrorDetail::ConnectionSecurity),
    ] {
        let kept = name_missing_right(error.clone(), STATE);
        assert_eq!(kept.diagnostic(), error.diagnostic());
        assert_eq!((kept.hint, kept.message), (error.hint.clone(), error.message.clone()));
    }
    let refused = Error::database(ErrorCode::PermissionDenied, DatabaseFailure::Permission, None);
    assert!(name_missing_right(refused, &[]).diagnostic().unwrap().refusal.is_none());
}
