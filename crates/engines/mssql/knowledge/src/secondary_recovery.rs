//! Investigation wording for a qualified secondary recovery episode.

pub fn summary() -> String {
    culprit_model::t!("view.secondary_recovery.mssql.summary")
}

pub fn investigation() -> String {
    culprit_model::t!("view.secondary_recovery.mssql.action")
}
