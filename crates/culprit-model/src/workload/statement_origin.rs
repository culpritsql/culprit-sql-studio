use crate::Digest;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native provenance is a fact, independent of redacted text and analytical workload selection.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum StatementOrigin {
    Application,
    CulpritMonitoring,
    Culprit,
    EngineInternal,
    Unknown,
}
impl StatementOrigin {
    pub fn is_culprit(self) -> bool {
        matches!(self, Self::CulpritMonitoring | Self::Culprit)
    }

    /// Unknown origin retains its measured cost in the denominator. Only a proven
    /// non-application origin can remove a statement from that population.
    pub fn excludes_application_work(self) -> bool {
        self.is_culprit() || self == Self::EngineInternal
    }

    pub fn from_sql_for_grammar(text: &str, grammar: &crate::dialect::GrammarProfile) -> (Self, Option<Digest>) {
        let Ok(Some(comments)) = crate::sql::lexer::block_comments_for_grammar(text, grammar) else {
            return (Self::Unknown, None);
        };
        let origin = if comments.contains(&"/* culprit:monitor */") {
            Self::CulpritMonitoring
        } else if comments.contains(&"/* culprit */") {
            Self::Culprit
        } else {
            Self::Application
        };
        let template = (origin == Self::CulpritMonitoring)
            .then(|| {
                comments.iter().find_map(|comment| {
                    comment
                        .strip_prefix("/* culprit:template:")
                        .and_then(|value| value.strip_suffix(" */"))
                        .and_then(|value| Digest::parse(value).ok())
                })
            })
            .flatten();
        (origin, template)
    }
}
