//! Build-string discrimination and compatibility product labels for members of the PostgreSQL wire family.
use culprit_model::{Error, Result, t};

/// Member of the PostgreSQL wire family identified by `version()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FamilyMember {
    Postgres,
    Yugabyte,
}

/// Classify a PostgreSQL-family `version()` string into its family member and optional YugabyteDB build version.
pub fn classify_build(build: &str) -> (FamilyMember, Option<&str>) {
    match build.split_once("-YB-") {
        Some((_, version)) => (FamilyMember::Yugabyte, Some(version.split_whitespace().next().unwrap_or(version))),
        None => (FamilyMember::Postgres, None),
    }
}

/// Require `build` to identify `expected`, refusing another family member with the existing localized error and hint.
pub fn require_member<'a>(expected: FamilyMember, build: &'a str) -> Result<Option<&'a str>> {
    match (expected, classify_build(build)) {
        (FamilyMember::Postgres, (FamilyMember::Postgres, _)) => Ok(None),
        (FamilyMember::Postgres, (FamilyMember::Yugabyte, _)) => {
            Err(Error::invalid(t!("provider.postgres.error.yugabyte"))
                .with_hint(t!("provider.postgres.error.yugabyte_hint")))
        }
        (FamilyMember::Yugabyte, (FamilyMember::Yugabyte, Some(version))) => Ok(Some(version)),
        (FamilyMember::Yugabyte, _) => Err(Error::invalid(t!("provider.yugabyte.error.not_yugabyte"))
            .with_hint(t!("provider.yugabyte.error.not_yugabyte_hint"))),
    }
}

/// Format the YugabyteDB compatibility product label for a probed YSQL version and `server_version_num`.
pub fn yugabyte_product_label(version: &str, compatibility: u32) -> String {
    format!("YugabyteDB {version} (YSQL PostgreSQL {}.{})", compatibility / 10000, compatibility % 10000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_and_refuses_other_family_members_with_existing_wording() {
        let yb = "PostgreSQL 15.2-YB-2.20.1.0-b0 on x86_64-pc-linux-gnu";
        let pg = "PostgreSQL 16.4 on aarch64-unknown-linux-gnu";

        assert_eq!(classify_build(pg), (FamilyMember::Postgres, None));
        assert_eq!(classify_build(yb), (FamilyMember::Yugabyte, Some("2.20.1.0-b0")));

        assert_eq!(require_member(FamilyMember::Postgres, pg).unwrap(), None);
        let err = require_member(FamilyMember::Postgres, yb).unwrap_err();
        assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput);
        assert_eq!(err.message, t!("provider.postgres.error.yugabyte"));
        assert_eq!(err.hint.as_deref(), Some(t!("provider.postgres.error.yugabyte_hint").as_str()));

        assert_eq!(require_member(FamilyMember::Yugabyte, yb).unwrap(), Some("2.20.1.0-b0"));
        let err = require_member(FamilyMember::Yugabyte, pg).unwrap_err();
        assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput);
        assert_eq!(err.message, t!("provider.yugabyte.error.not_yugabyte"));
        assert_eq!(err.hint.as_deref(), Some(t!("provider.yugabyte.error.not_yugabyte_hint").as_str()));
    }

    #[test]
    fn formats_yugabyte_compatibility_label_byte_identically() {
        assert_eq!(yugabyte_product_label("2025.2.0.0-b0", 150002), "YugabyteDB 2025.2.0.0-b0 (YSQL PostgreSQL 15.2)");
    }

    #[test]
    fn yugabyte_blocking_classifier_uses_postgres_family_lock_spellings() {
        use culprit_protocol::activity::LockWait;
        use culprit_protocol::blocking::lock_phrase_in;

        let profile = &culprit_yugabyte_portable::PROFILE;
        let row: LockWait<()> = LockWait {
            session: "9".into(),
            mode: Some("ShareLock".into()),
            resource: Some("transactionid".into()),
            object: Some("public.orders".into()),
            index: None,
            native: None,
        };
        assert_eq!(
            lock_phrase_in(profile, Some("Lock: transactionid"), Some(&row)).unwrap(),
            "a row lock on public.orders"
        );
    }
}
