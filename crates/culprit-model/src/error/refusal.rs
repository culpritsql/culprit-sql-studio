use super::{DatabaseFailure, FailureClass, UnplacedAnswer};
use crate::{
    Error, ErrorCode, UtcInstant,
    i18n::{CatalogKey, Message, MessageValue, StoredCatalogKey, borrow_catalog_key, store_catalog_key},
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use ts_rs::TS;

/// A version comes from the server, so its length is the server's choice.
const MAX_RELEASE_CHARS: usize = 80;

/// After what time a server is asked again for something that its login may not see. The same login gets the same answer
/// until somebody grants the right, and that needs no restart. Whoever did it because Culprit asked for it waits for this.
pub const ASKED_AGAIN_AFTER: Duration = Duration::from_secs(60 * 60);

/// A right that a read needs, as the server calls it, and the platforms where it is this one. No platform means all of
/// them. Two rights of which a read needs both are one text: "VIEW DEFINITION + VIEW DATABASE STATE".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeclaredRight {
    pub right: &'static str,
    pub on: &'static [&'static str],
    /// The part of it without which the server doesn't refuse the read. It leaves out the rows that the login may not see
    /// and says nothing, so a short or an empty answer proves nothing. `None` if the server refuses.
    pub every_row: Option<&'static str>,
}

impl DeclaredRight {
    pub const fn everywhere(right: &'static str) -> Self {
        Self::on_platforms(right, &[])
    }

    pub const fn on_platforms(right: &'static str, platforms: &'static [&'static str]) -> Self {
        Self { right, on: platforms, every_row: None }
    }

    /// The one of a server with these names, the most exact name first. `None` if nobody said which server it is, or if the
    /// declaration has none for this one.
    pub(crate) fn here<'a>(rights: &'a [Self], platforms: &[&str]) -> Option<&'a Self> {
        platforms.iter().find_map(|platform| rights.iter().find(|declared| declared.on.contains(platform)))
    }

    /// Without `part` of this right the server leaves rows out, see [`DeclaredRight::every_row`].
    pub const fn shows_every_row_with(self, part: &'static str) -> Self {
        Self { every_row: Some(part), ..self }
    }

    /// A right without which the server leaves rows out.
    pub const fn to_every_row(right: &'static str) -> Self {
        Self::everywhere(right).shows_every_row_with(right)
    }
}

/// What a server says about whether its login has a right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    Yes,
    No,
    /// It has this one. The rows stay away because it lacks another.
    Lacks(&'static str),
    /// The server doesn't say it, or its answer didn't come or can't be read.
    NotKnown,
}

impl std::fmt::Display for DeclaredRight {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.on {
            [] => out.write_str(self.right),
            platforms => write!(out, "{} ({})", self.right, platforms.join(", ")),
        }
    }
}

/// Why a server doesn't get or answer one read, although it is healthy. Only that read rests. An answer that came
/// and can't be used is a `RefusedAnswer`.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum SourceRefusal {
    /// The collector starts a read by itself only on the releases that it was approved on.
    UnapprovedRelease {
        /// Like the approved ones, with the name of the product.
        found: String,
        approved: Vec<String>,
    },
    /// The login lacks a right that the read needs.
    MissingRight {
        /// One for each kind of platform on which it has another name, with these platforms.
        rights: Vec<String>,
        /// What the login may not read, if every read of this server asks it first. Then nothing can be collected without
        /// the right.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        every_read_asks: Option<String>,
    },
    /// The server doesn't keep what the read asks for, because a setting of it is off.
    SwitchedOff {
        /// As the server calls it.
        setting: String,
        /// `None` if the name of the setting is enough to go on.
        switch_on: Option<SwitchOn>,
    },
    /// This product or edition doesn't have what the read asks for, as the read declares. That's no problem of the server or
    /// of its login, and only another server can change it.
    NotOffered {
        /// The key of the text that says where the answer is on such a server. It belongs to the engine that declares the
        /// read. `None` if no such server has it.
        #[ts(as = "Option<String>")]
        elsewhere: Option<StoredCatalogKey>,
    },
    /// The read has to know which run of which server answers, and the server doesn't say it. No right would change that.
    HiddenServer { answer: UnplacedAnswer },
    /// The server answered, but it hides when it was started. So nobody knows whether this is still the run in which the
    /// trouble was seen, and the answer doesn't count for that trouble. The next one can, once the trouble is seen again.
    UnprovenRun {
        /// The right that shows the start. `None` if the server names none.
        right: Option<String>,
        /// When the trouble was last seen before the question.
        seen_at: UtcInstant,
        /// So many answers to this question didn't count, with this one.
        answers: u32,
        /// Whether Culprit asks once more after the trouble is seen again.
        asks_again: bool,
    },
    /// Only the writable primary of the database has what the read asks for. Another copy of it never does, until it becomes
    /// the primary itself.
    OnlyOnPrimary {
        /// The key of the text, which belongs to the engine that has the read. It says what the copy lacks.
        #[ts(as = "String")]
        words: StoredCatalogKey,
    },
    /// The server refuses a whole list, because it can't show what one of its sessions does right now. That ends by itself.
    UnshownSession {
        /// The key of the text, which belongs to the engine that has the list. It also says what stays unknown.
        #[ts(as = "String")]
        words: StoredCatalogKey,
        /// Which session it is, as the server calls it. `None` if nobody knows.
        session: Option<String>,
    },
}

/// What stays unknown while a setting is off, and how an administrator switches it on. Culprit never does that by itself.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub struct SwitchOn {
    /// The key of the text, which belongs to the engine that has the setting. It names the setting and both of these.
    #[ts(as = "String")]
    words: StoredCatalogKey,
    /// The statement that does it until the next start, with its semicolon. `None` if only a start can.
    at_once: Option<String>,
    /// What the server's configuration has to say, so that every start does it.
    configuration: String,
}

impl SwitchOn {
    /// All of it in the words of the engine, never of an application or a server: a shared copy shows it whole.
    pub fn new(words: CatalogKey<'static>, at_once: Option<&'static str>, configuration: &'static str) -> Self {
        let at_once = at_once.map(str::to_owned);
        Self { words: store_catalog_key(words), at_once, configuration: configuration.to_owned() }
    }

    pub fn at_once(&self) -> Option<&str> {
        self.at_once.as_deref()
    }

    fn message(&self, setting: &str) -> Option<Message> {
        let mut said = vec![("setting", setting.into()), ("configuration", self.configuration.as_str().into())];
        said.extend(self.at_once().map(|statement| ("at_once", statement.into())));
        engine_sentence(&self.words, &said)
    }
}

/// `None` if this build doesn't have the engine's text, or if a saved one asks for something else.
fn engine_sentence(words: &StoredCatalogKey, said: &[(&str, MessageValue)]) -> Option<Message> {
    Some(Message::catalog(borrow_catalog_key(words), said)).filter(Message::is_our_sentence)
}

/// What every text about an unshown session says.
fn whose_session(session: Option<&str>) -> [(&'static str, MessageValue); 2] {
    let is_known = if session.is_some() { "yes" } else { "no" };
    [("is_known", is_known.into()), ("session", session.unwrap_or_default().into())]
}

impl SourceRefusal {
    pub fn unapproved_release(found: &str, approved: &[&str]) -> Self {
        let found = found.chars().filter(|letter| !letter.is_control()).take(MAX_RELEASE_CHARS).collect();
        let approved = approved.iter().map(|release| (*release).to_owned()).collect();
        Self::UnapprovedRelease { found, approved }
    }

    pub fn missing_right(rights: &[DeclaredRight]) -> Self {
        Self::MissingRight { rights: rights.iter().map(DeclaredRight::to_string).collect(), every_read_asks: None }
    }

    /// The same for what every read of the server asks first, by its name there.
    pub fn missing_for_every_read(asked: &str, rights: &[DeclaredRight]) -> Self {
        let rights = rights.iter().map(DeclaredRight::to_string).collect();
        Self::MissingRight { rights, every_read_asks: Some(asked.to_owned()) }
    }

    /// For a read that can't do without the part of its server that this answer names.
    pub fn hidden_server(answer: &UnplacedAnswer) -> Self {
        match &answer.right {
            Some(right) => Self::MissingRight { rights: vec![right.clone()], every_read_asks: None },
            None => Self::HiddenServer { answer: answer.clone() },
        }
    }

    /// So many answers to one question may turn out not to count. By then a connection that stays open has been there since
    /// before the newest report. If none stays open, the next answers wouldn't count either, and each costs the server a read.
    const MAX_UNPROVEN_ANSWERS: u32 = 3;

    /// For an answer of a server that hides its start, to a question about what was last seen at this time. `before` answers
    /// to it didn't count either.
    pub fn unproven_run(hidden: &UnplacedAnswer, seen_at: &UtcInstant, before: u32) -> Self {
        let answers = before.saturating_add(1);
        let asks_again = answers < Self::MAX_UNPROVEN_ANSWERS;
        Self::UnprovenRun { right: hidden.right.clone(), seen_at: seen_at.clone(), answers, asks_again }
    }

    /// How many answers to the question didn't count so far.
    pub fn unproven_answers(&self) -> u32 {
        match self {
            Self::UnprovenRun { answers, .. } => *answers,
            _ => 0,
        }
    }

    /// Whether Culprit has stopped asking, whatever happens next in this incident.
    pub fn is_final(&self) -> bool {
        matches!(self, Self::UnprovenRun { asks_again: false, .. })
    }

    /// Whether both say the same to a reader.
    pub fn repeats(&self, earlier: &Self) -> bool {
        match (self, earlier) {
            (
                Self::UnprovenRun { right, seen_at: _, answers: _, asks_again },
                Self::UnprovenRun { right: before, asks_again: did, .. },
            ) => (right, asks_again) == (before, did),
            (now, before) => now == before,
        }
    }

    /// For a machine: the kind of the refusal, and what would end it in the words of the server.
    pub fn labels(&self) -> (&'static str, String) {
        match self {
            Self::UnapprovedRelease { approved, .. } => ("unapproved-release", approved.join(", ")),
            Self::MissingRight { rights, .. } => ("missing-right", rights.join(", ")),
            Self::SwitchedOff { setting, .. } => ("switched-off", setting.clone()),
            Self::NotOffered { .. } => ("not-offered", String::new()),
            Self::HiddenServer { answer } => ("hidden-server", answer.missing.clone()),
            Self::UnprovenRun { right, .. } => ("unproven-run", right.clone().unwrap_or_default()),
            Self::OnlyOnPrimary { .. } => ("only-on-primary", String::new()),
            Self::UnshownSession { session, .. } => ("unshown-session", session.clone().unwrap_or_default()),
        }
    }

    /// Such a server doesn't have what the read asks for.
    pub const NOT_OFFERED: Self = Self::NotOffered { elsewhere: None };

    /// The server has it, but this read doesn't bring it. The text says who does.
    pub fn offered_elsewhere(words: CatalogKey<'static>) -> Self {
        Self::NotOffered { elsewhere: Some(store_catalog_key(words)) }
    }

    pub fn only_on_primary(words: CatalogKey<'static>) -> Self {
        Self::OnlyOnPrimary { words: store_catalog_key(words) }
    }

    pub fn unshown_session(words: CatalogKey<'static>, session: Option<String>) -> Self {
        Self::UnshownSession { words: store_catalog_key(words), session }
    }

    /// Whether [`Self::message`] says everything that stays unknown, so that nobody has to say it before.
    pub(crate) fn says_what_is_unknown(&self) -> bool {
        matches!(self, Self::UnshownSession { .. })
    }

    pub fn switched_off(setting: &str) -> Self {
        Self::SwitchedOff { setting: setting.to_owned(), switch_on: None }
    }

    /// With what stays unknown until somebody switches it on, and how to do that.
    pub fn switched_off_until(setting: &'static str, switch_on: SwitchOn) -> Self {
        Self::SwitchedOff { setting: setting.to_owned(), switch_on: Some(switch_on) }
    }

    /// Whether a saved one says what it has to say. Its text can only be one that an engine wrote.
    pub fn is_worded(&self) -> bool {
        match self {
            Self::SwitchedOff { setting, switch_on } => {
                switch_on.as_ref().is_none_or(|switch_on| switch_on.message(setting).is_some())
            }
            Self::NotOffered { elsewhere: Some(words) } | Self::OnlyOnPrimary { words } => {
                engine_sentence(words, &[]).is_some()
            }
            Self::UnshownSession { words, session } => {
                engine_sentence(words, &whose_session(session.as_deref())).is_some()
            }
            Self::UnapprovedRelease { .. }
            | Self::MissingRight { .. }
            | Self::NotOffered { .. }
            | Self::HiddenServer { .. }
            | Self::UnprovenRun { .. } => true,
        }
    }

    pub fn message(&self) -> Message {
        match self {
            Self::UnapprovedRelease { found, approved } => {
                let (found, approved) = (MessageValue::name(found), MessageValue::names_or(approved));
                crate::message!("collection.read_refused.release", found = found, approved = approved)
            }
            Self::MissingRight { rights, every_read_asks } => {
                let right = MessageValue::names_or(rights);
                match every_read_asks {
                    Some(view) => {
                        let view = MessageValue::name(view);
                        crate::message!("collection.read_refused.every_read", view = view, right = right)
                    }
                    None => crate::message!("collection.read_refused.right", right = right),
                }
            }
            Self::SwitchedOff { setting, switch_on } => {
                let words = switch_on.as_ref().and_then(|switch_on| switch_on.message(setting));
                words.unwrap_or_else(|| {
                    crate::message!("collection.read_refused.switched_off", setting = setting.as_str())
                })
            }
            Self::NotOffered { elsewhere } => {
                let words = elsewhere.as_ref().and_then(|words| engine_sentence(words, &[]));
                words.unwrap_or_else(|| crate::message!("collection.read_refused.not_offered"))
            }
            Self::HiddenServer { answer } => answer.message(),
            Self::UnprovenRun { right, answers, asks_again, .. } => match (right, asks_again) {
                (Some(right), false) => {
                    let right = MessageValue::name(right);
                    crate::message!("collection.read_refused.never_proven_run_right", right = right, answers = *answers)
                }
                (None, false) => crate::message!("collection.read_refused.never_proven_run", answers = *answers),
                (Some(right), true) => {
                    crate::message!("collection.read_refused.unproven_run_right", right = MessageValue::name(right))
                }
                (None, true) => crate::message!("collection.read_refused.unproven_run"),
            },
            Self::OnlyOnPrimary { words } => engine_sentence(words, &[])
                .unwrap_or_else(|| crate::message!("collection.read_refused.only_on_primary")),
            Self::UnshownSession { words, session } => {
                let said = whose_session(session.as_deref());
                let plain = || Message::catalog(crate::catalog_key!("collection.read_refused.unshown_session"), &said);
                engine_sentence(words, &said).unwrap_or_else(plain)
            }
        }
    }

    pub fn into_error(self) -> Error {
        let error = match self {
            Self::MissingRight { .. } => {
                let class = FailureClass::Database { kind: DatabaseFailure::Permission, code: None };
                Error::new(ErrorCode::PermissionDenied, self.message()).with_class(class)
            }
            Self::UnapprovedRelease { .. }
            | Self::SwitchedOff { .. }
            | Self::NotOffered { .. }
            | Self::OnlyOnPrimary { .. }
            | Self::HiddenServer { .. }
            | Self::UnshownSession { .. }
            | Self::UnprovenRun { .. } => Error::new(ErrorCode::Unsupported, self.message()),
        };
        error.with_refusal(self)
    }
}

#[cfg(test)]
mod tests;
