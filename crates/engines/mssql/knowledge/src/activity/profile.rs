//! A measured approval binds the observed source. A built-in one also requires a release that Microsoft maintains.
use crate::{SqlServerVersion, capture_recipes::releases};
use culprit_model::Result;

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

    /// A built-in approval covers the maintained releases. Whoever measured their own server has approved it there.
    pub fn check_release(&self, edition: i64, major: u32) -> Result<()> {
        match self {
            Self::Measured(_) => Ok(()),
            Self::Builtin(_) => releases::require_approved(SqlServerVersion::from_native(edition, major)?),
        }
    }

    /// The question about who blocks whom is approved for fewer releases.
    pub fn check_release_to_ask_who_blocks(&self, edition: i64, major: u32) -> Result<()> {
        match self {
            Self::Measured(_) => Ok(()),
            Self::Builtin(_) => {
                releases::require_approved_to_ask_who_blocks(SqlServerVersion::from_native(edition, major)?)
            }
        }
    }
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
        assert!(ActivityReadApproval::Measured(()).check_release(3, 13).is_ok());
        let refusal = |answer: Result<()>| answer.unwrap_err().diagnostic().unwrap().refusal.clone();
        let refused = refusal(ActivityReadApproval::Builtin(()).check_release(3, 13));
        assert!(refused.is_some());
        assert_eq!(refused, refusal(releases::require_approved(SqlServerVersion::from_native(3, 13).unwrap())));
    }
}
