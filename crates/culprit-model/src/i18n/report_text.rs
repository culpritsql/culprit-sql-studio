//! An immediate report shows a string, while a downstream diagnosis needs the original arguments.
//! The wire string is display-only. Reading it cannot confer catalog authority on arbitrary text.
use super::{CatalogKey, LocalizedText, Message};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Borrow;
use std::ops::Deref;
use ts_rs::TS;

#[derive(Clone, Debug, TS, crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
#[ts(export, type = "string")]
pub struct ReportText(LocalizedText);

impl ReportText {
    /// Fixed section titles have a declared key and never take user arguments.
    pub fn title(key: CatalogKey<'static>) -> Self {
        Message::catalog(key, &[]).into()
    }

    /// The declaration owns the title. Even matching body and header text cannot name
    /// another subject. An old display-only header stays raw after its wording checks out.
    pub fn checked_title<'a>(
        &'a self,
        key: CatalogKey<'static>,
        saved: Option<&'a LocalizedText>,
    ) -> Option<&'a LocalizedText> {
        let header = saved.unwrap_or(self.localized());
        let declared = Message::catalog(key, &[]);
        (header.text() == self.as_str()
            && self.source().is_none_or(|source| Some(source) == header.source())
            && header.source().is_none_or(|source| *source == declared)
            && declared.matches_rendering(header.text()))
        .then_some(header)
    }

    /// A wire value or an opaque placeholder has no replayable recipe.
    pub fn display_only(text: impl Into<String>) -> Self {
        Self(LocalizedText::raw(text))
    }

    /// Forward the producer's recipe to a retained section without reinterpreting displayed text.
    pub fn localized(&self) -> &LocalizedText {
        &self.0
    }

    /// Compare a display-only wire value with a separately recorded message. Never
    /// replace an existing producer's recipe or infer one from the displayed words.
    pub fn matching_localized<'a>(&'a self, stored: Option<&'a LocalizedText>) -> &'a LocalizedText {
        if self.source().is_none()
            && let Some(recorded) = stored
            && recorded.text() == self.as_str()
            && recorded.source().is_some_and(|recipe| recipe.matches_rendering(recorded.text()))
        {
            return recorded;
        }
        self.localized()
    }

    pub fn as_str(&self) -> &str {
        self.0.text()
    }

    pub fn source(&self) -> Option<&Message> {
        self.0.source()
    }

    pub fn message(&self) -> Message {
        self.0.message()
    }

    /// Extend a displayed recommendation without losing the source of either paragraph.
    pub fn append_paragraph(&mut self, paragraph: Message) {
        *self = Message::append_section(self.message(), paragraph).into();
    }

    pub fn into_message(self) -> Message {
        self.0.into()
    }
}

impl From<&ReportText> for super::Arg {
    fn from(value: &ReportText) -> Self {
        value.as_str().into()
    }
}

impl From<ReportText> for super::Arg {
    fn from(value: ReportText) -> Self {
        value.as_str().into()
    }
}

impl From<&LocalizedText> for ReportText {
    fn from(value: &LocalizedText) -> Self {
        match value.source() {
            Some(recipe) if recipe.matches_rendering(value.text()) => Self(value.clone()),
            _ => Self::display_only(value.text()),
        }
    }
}

impl From<Message> for ReportText {
    fn from(message: Message) -> Self {
        Self(LocalizedText::new(message))
    }
}

impl Deref for ReportText {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for ReportText {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for ReportText {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::fmt::Display for ReportText {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.as_str())
    }
}

// Equality of immediate reports is equality of their displayed text. Retained diagnoses
// carry and compare the recipes explicitly, independently of this projection.
impl<T: AsRef<str> + ?Sized> PartialEq<T> for ReportText {
    fn eq(&self, other: &T) -> bool {
        self.as_str() == other.as_ref()
    }
}
impl Eq for ReportText {}

impl Serialize for ReportText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ReportText {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        String::deserialize(input).map(Self::display_only)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_projection_preserves_only_authenticated_recorded_words() {
        let recipe = crate::message!("view.jobs.source.partial");
        let recorded = LocalizedText::new(recipe.clone());
        let shown = ReportText::from(&recorded);
        assert_eq!(shown.localized().source(), Some(&recipe));
        let raw = LocalizedText::raw(recorded.text());
        let mut stale = serde_json::to_value(&recorded).unwrap();
        stale["text"] = "stale-source-reason".into();
        for untrusted in [raw, serde_json::from_value(stale).unwrap()] {
            let shown = ReportText::from(&untrusted);
            assert_eq!(shown.as_str(), untrusted.text());
            assert!(shown.localized().source().is_none());
        }
    }

    #[test]
    fn only_a_producer_has_the_recipe_behind_a_display_string() {
        let recipe = crate::message!("common.list.pair", first = "a", last = "b");
        let text = ReportText::from(recipe.clone());
        assert_eq!(text.message(), recipe);
        let wire = serde_json::to_string(&text).unwrap();
        assert_eq!(wire, serde_json::to_string(&recipe.render()).unwrap());
        let shown = serde_json::from_str::<ReportText>(&wire).unwrap();
        assert_eq!(shown, text);
        assert!(!shown.message().is_catalog_message());
    }
}
