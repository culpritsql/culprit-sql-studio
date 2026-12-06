//! Investigation wording for a qualified secondary recovery episode.

pub fn summary() -> String {
    culprit_model::t!("view.secondary_recovery.mssql.summary")
}

pub fn investigation() -> String {
    culprit_model::t!("view.secondary_recovery.mssql.action")
}

/// Bounded recovery-episode guidance applies only when both endpoints were observed.
pub fn episode_guidance(has_before: bool, has_after: bool) -> Option<(String, String)> {
    (has_before && has_after).then(|| (summary(), investigation()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn episode_guidance_requires_both_before_and_after_endpoints() {
        assert_eq!(episode_guidance(true, true), Some((summary(), investigation())));
        assert_eq!(episode_guidance(true, false), None);
        assert_eq!(episode_guidance(false, true), None);
        assert_eq!(episode_guidance(false, false), None);
    }
}
