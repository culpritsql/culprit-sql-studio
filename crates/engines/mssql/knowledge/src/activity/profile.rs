//! A measured approval binds the observed source. Built-in approvals also require the tested native platform.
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
}

pub fn supports_builtin_census(edition: i64, major: u32) -> bool {
    crate::SqlServerVersion::from_native(edition, major).is_ok_and(crate::SqlServerVersion::supports_builtin_census)
}

pub fn supports_builtin_blocking(
    edition: i64,
    major: u32,
    writable: Option<bool>,
    standalone: bool,
    qualified_database: bool,
) -> bool {
    crate::platform::qualified_enterprise_2022(edition, major)
        && writable == Some(true)
        && standalone
        && qualified_database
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
