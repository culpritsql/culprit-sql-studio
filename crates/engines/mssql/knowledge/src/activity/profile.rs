//! A measured approval binds the observed source. Built-in approvals also require the tested native platform.
use crate::{SqlServerVersion, platform::APPROVED_RELEASES};
use culprit_model::{Result, error::SourceRefusal};

pub type ActivityBinding = ActivityReadApproval<std::sync::Arc<dyn culprit_protocol::text_query::ReadBinding>>;

#[derive(Clone)]
pub enum ActivityReadApproval<G> {
    Measured(G),
    Builtin(G),
}

impl<G> ActivityReadApproval<G> {
    pub fn guard(&self) -> &G {
        match self {
            Self::Measured(guard) | Self::Builtin(guard) => guard,
        }
    }

    /// A built-in approval holds for the releases that it was tested on.
    pub fn check_release(&self, edition: i64, major: u32) -> Result<()> {
        if matches!(self, Self::Measured(_)) {
            return Ok(());
        }
        let release = SqlServerVersion::from_native(edition, major)?;
        if release.supports_builtin_census() {
            return Ok(());
        }
        Err(SourceRefusal::unapproved_release(&release.product(), APPROVED_RELEASES).into_error())
    }
}

pub fn supports_builtin_census(edition: i64, major: u32) -> bool {
    SqlServerVersion::from_native(edition, major).is_ok_and(SqlServerVersion::supports_builtin_census)
}

impl<G: culprit_protocol::text_query::ReadBinding + Clone + 'static> ActivityReadApproval<G> {
    /// Preserve the original approval while sharing only its binding operations with a pending frame.
    pub fn binding(&self) -> ActivityBinding {
        match self {
            Self::Measured(guard) => ActivityReadApproval::Measured(std::sync::Arc::new(guard.clone())),
            Self::Builtin(guard) => ActivityReadApproval::Builtin(std::sync::Arc::new(guard.clone())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_built_in_approval_names_the_release_it_does_not_cover_and_a_measured_one_covers_it() {
        assert!(ActivityReadApproval::Builtin(()).check_release(3, 16).is_ok());
        assert!(ActivityReadApproval::Measured(()).check_release(3, 15).is_ok());
        let refused = ActivityReadApproval::Builtin(()).check_release(3, 15).unwrap_err();
        let expected = SourceRefusal::unapproved_release("SQL Server 2019", APPROVED_RELEASES);
        assert_eq!(refused.diagnostic().unwrap().refusal, Some(expected));
    }
}
