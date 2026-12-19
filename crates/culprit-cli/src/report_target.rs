//! Keep follow-up commands on the report source selected by the user.

use std::path::Path;

use crate::ReportSource;

#[derive(Clone, Copy)]
pub(crate) enum ReportTarget<'a> {
    Saved(&'a str),
    File(&'a Path),
}

impl<'a> ReportSource<'a> {
    pub(crate) fn target(&self, alias: &'a str) -> ReportTarget<'a> {
        match self {
            Self::File(path) => ReportTarget::File(path),
            Self::Alias | Self::Saved(_) => ReportTarget::Saved(alias),
        }
    }
}

impl ReportTarget<'_> {
    pub(crate) fn arguments(self) -> Option<String> {
        let Self::File(path) = self else { return self.saved_word() };
        let file = path.to_str()?;
        // A bare filename might resolve to a newly saved alias by the next invocation.
        let argument = if file.starts_with('-') || path.components().count() == 1 {
            shell_word(&format!("./{file}"))
        } else {
            shell_word(file)
        };
        // Explicit --report and analyze accept other extensions. Use a placeholder for the
        // required connection argument since --report owns the choice of source.
        Some(if positional_file(file) { argument } else { format!("- --report {argument}") })
    }

    pub(crate) fn saved_word(self) -> Option<String> {
        match self {
            Self::Saved(alias) => Some(shell_word(alias)),
            Self::File(_) => None,
        }
    }

    pub(crate) fn show(self, finding: &str) -> Option<String> {
        Some(format!("culprit show {} {}", self.arguments()?, quoted(finding)))
    }
}

pub(crate) fn positional_file(text: &str) -> bool {
    text.to_ascii_lowercase().ends_with(".json")
}

pub(crate) fn shell_word(text: &str) -> String {
    if !text.is_empty() && text.chars().all(|ch| ch.is_ascii_alphanumeric() || "-_.:/@".contains(ch)) {
        text.to_string()
    } else {
        quoted(text)
    }
}

fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_and_finding_ids_remain_single_arguments() {
        let file = ReportTarget::File(Path::new("manager's copy.JSON"));
        assert_eq!(
            file.show("id:it's here").as_deref(),
            Some(r"culprit show './manager'\''s copy.JSON' 'id:it'\''s here'")
        );
        assert_eq!(file.saved_word(), None);
        assert_eq!(ReportTarget::File(Path::new("-a/b.json")).arguments().as_deref(), Some("./-a/b.json"));
        assert_eq!(
            ReportTarget::File(Path::new("snapshot")).show("id").as_deref(),
            Some("culprit show - --report ./snapshot 'id'")
        );
        let alias = ReportTarget::Saved("saved copy.json");
        assert_eq!(alias.saved_word().as_deref(), Some("'saved copy.json'"));
        assert_eq!(alias.show("id").as_deref(), Some("culprit show 'saved copy.json' 'id'"));
    }
}
