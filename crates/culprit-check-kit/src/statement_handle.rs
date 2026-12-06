use culprit_model::{i18n::LabelPosition, t};

/// What a statement does, as its handle names it (the query handle): decided from what the statement is, worded by
/// [`Handle::words`]. Code that asks what a statement does matches this, never the words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Handle {
    /// A statement in a stored procedure or function: "a statement in dbo.usp_refresh".
    InObject(String),
    /// "a read from orders"; `None` for a read from something else (a subquery, VALUES): "a read".
    Read(Option<String>),
    Insert(String),
    Update(String),
    Delete(String),
    Merge(String),
    /// A write behind a WITH list whose table isn't resolved: "an update in a WITH statement".
    UpdateInWith,
    DeleteInWith,
    /// SQL Server's UPDATE STATISTICS: "a statistics refresh on orders".
    StatisticsRefresh(String),
    /// A call of a routine or a function: "a call to SLEEP".
    Call(String),
    /// A driver's or a pool's statement, named as it is: "DISCARD ALL", "SELECT 1".
    Session(String),
    /// Anything else: "a query".
    Query,
}

impl Handle {
    /// "a read from orders", "an update of users": the handle in words, for titles and sentences.
    pub fn words(&self) -> String {
        self.words_at(LabelPosition::Inline)
    }

    pub fn leading_words(&self) -> String {
        self.words_at(LabelPosition::Initial)
    }

    fn words_at(&self, position: LabelPosition) -> String {
        match self {
            Handle::InObject(object) => t!("support.handle.in_object", position = position, object = object),
            Handle::Read(Some(table)) => t!("support.handle.read", position = position, table = table),
            Handle::Read(None) => t!("support.handle.read_any", position = position),
            Handle::Insert(table) => t!("support.handle.insert", position = position, table = table),
            Handle::Update(table) => t!("support.handle.update", position = position, table = table),
            Handle::Delete(table) => t!("support.handle.delete", position = position, table = table),
            Handle::Merge(table) => t!("support.handle.merge", position = position, table = table),
            Handle::UpdateInWith => t!("support.handle.update_in_with", position = position),
            Handle::DeleteInWith => t!("support.handle.delete_in_with", position = position),
            Handle::StatisticsRefresh(table) => {
                t!("support.handle.statistics_refresh", position = position, table = table)
            }
            Handle::Call(name) => t!("support.handle.call", position = position, name = name),
            Handle::Session(text) => text.clone(),
            Handle::Query => t!("support.handle.query", position = position),
        }
    }
}

pub fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

pub fn mentions_word(text: &str, word: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut start = 0;
    while let Some(pos) = lower[start..].find(word) {
        let at = start + pos;
        let before = lower[..at].chars().next_back();
        let after = lower[at + word.len()..].chars().next();
        let boundary = |c: Option<char>| c.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if boundary(before) && boundary(after) {
            return true;
        }
        start = at + word.len();
    }
    false
}
