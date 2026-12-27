//! What a request was doing when a row recorded it: a statement, or code of which the server named no statement.
use culprit_model::{Digest, NativeIdentity, OriginalName, request_code::CodeIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What a request was doing when a row recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestWork<'a> {
    Statement(&'a NativeIdentity),
    Code(&'a CodeIdentity),
    /// The server named neither.
    Unnamed,
}

impl<'a> RequestWork<'a> {
    pub fn new(statement: Option<&'a NativeIdentity>, code: Option<&'a CodeIdentity>) -> Self {
        match (statement, code) {
            (Some(statement), _) => Self::Statement(statement),
            (None, Some(code)) => Self::Code(code),
            (None, None) => Self::Unnamed,
        }
    }

    /// Whether the same request, seen later, still does this work. From its code it goes on to a statement of that code.
    /// A statement that appears in any other request is new work, and so is other code.
    pub fn goes_on_as(self, now: RequestWork<'_>) -> bool {
        match (self, now) {
            (Self::Statement(before), RequestWork::Statement(now)) => before == now,
            (Self::Code(before), RequestWork::Code(now)) => before == now,
            (Self::Code(before), RequestWork::Statement(now)) => before.contains(now),
            (Self::Unnamed, RequestWork::Unnamed) => true,
            _ => false,
        }
    }
}

/// The native location of the work. For a statement, compare the recorded query hash as well.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct WorkName {
    pub kind: WorkKind,
    /// A digest of the server's name for the work. That one can be made from a text with its values, so this can too.
    pub name: OriginalName,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum WorkKind {
    Statement,
    Code,
    /// The session ran nothing. Only the same session can have ended the same request.
    LastRequest,
}

impl WorkName {
    /// `None` if the server named nothing, because two rows without a name can have run anything.
    pub fn of(work: RequestWork<'_>, last_request: Option<(&str, &str)>) -> Option<Self> {
        let (kind, name) = match (work, last_request) {
            (RequestWork::Statement(statement), _) => (WorkKind::Statement, Digest::json(statement)),
            (RequestWork::Code(code), _) => (WorkKind::Code, Digest::json(code)),
            (RequestWork::Unnamed, Some(times)) => (WorkKind::LastRequest, Digest::json(&times)),
            (RequestWork::Unnamed, None) => return None,
        };
        Some(Self { kind, name: OriginalName::new(name.ok()?.into_string()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(handle: &str) -> CodeIdentity {
        CodeIdentity::new(NativeIdentity::new(handle).qualified("database", "7"))
    }

    fn statement(handle: &str, database: &str) -> NativeIdentity {
        NativeIdentity::new(handle).qualified("database", database).qualified("start", "0")
    }

    #[test]
    fn a_request_goes_on_from_its_code_to_a_statement_of_it_and_never_back() {
        let (batch, other) = (code("AB"), code("CD"));
        let (first, foreign, elsewhere) = (statement("AB", "7"), statement("CD", "7"), statement("AB", "8"));
        let work = |statement| RequestWork::new(Some(statement), None);
        let before = RequestWork::new(None, Some(&batch));
        assert!(before.goes_on_as(work(&first)));
        assert!(before.goes_on_as(RequestWork::Code(&batch)));
        assert!(work(&first).goes_on_as(work(&first)));
        assert!(RequestWork::Unnamed.goes_on_as(RequestWork::new(None, None)));
        for (earlier, now) in [
            (before, work(&foreign)),
            (before, work(&elsewhere)),
            (before, RequestWork::Code(&other)),
            (before, RequestWork::Unnamed),
            (work(&first), before),
            (work(&first), work(&foreign)),
            (RequestWork::Unnamed, before),
            (RequestWork::Unnamed, work(&first)),
        ] {
            assert!(!earlier.goes_on_as(now), "{earlier:?} -> {now:?}");
        }
    }

    #[test]
    fn a_statement_is_named_before_the_code_around_it() {
        let (batch, first) = (code("AB"), statement("AB", "7"));
        assert_eq!(RequestWork::new(Some(&first), Some(&batch)), RequestWork::Statement(&first));
    }

    #[test]
    fn two_rows_have_the_same_name_only_if_the_server_named_the_same_work() {
        let (batch, first) = (code("AB"), statement("AB", "7"));
        let name = |statement, code, times| WorkName::of(RequestWork::new(statement, code), times);
        let (began, later) = (Some(("10:00", "10:01")), Some(("10:00", "10:02")));
        let named = name(Some(&first), Some(&batch), began).unwrap();
        assert_eq!(named.kind, WorkKind::Statement);
        assert_eq!(name(Some(&first), None, None), Some(named.clone()), "only the statement counts");
        let another = statement("AB", "8");
        assert_ne!(name(Some(&another), None, None), Some(named));
        assert_eq!(name(None, Some(&batch), began).unwrap().kind, WorkKind::Code);
        assert_eq!(name(None, None, began).unwrap().kind, WorkKind::LastRequest);
        assert_ne!(name(None, None, began), name(None, None, later));
        assert_eq!(name(None, None, None), None);
    }

    /// Whoever tries texts can compute the server's name of each text, and with it everything that covers the name.
    #[test]
    fn no_reader_without_the_originals_can_try_texts_on_the_name_of_their_work() {
        use culprit_model::{ActivityKey, ActivityScopeBasis, NativeActivityIdentity, advice_sql::for_any_reader};
        let batch = |handle: &str| NativeIdentity::withheld("batch", handle).qualified("database", "7");
        let named = |handle| WorkName::of(RequestWork::Statement(&batch(handle)), None).unwrap();
        let shown = |handle| for_any_reader(|| serde_json::to_string(&named(handle)).unwrap());
        assert_eq!(shown("02AB"), shown("02CD"));
        assert_ne!(named("02AB"), named("02CD"), "the server ran another text");
        let both = for_any_reader(|| serde_json::to_string(&["02AB", "02CD", "02AB"].map(named)).unwrap());
        let [first, second, third] = serde_json::from_str::<[serde_json::Value; 3]>(&both).unwrap();
        assert!(first != second && first == third, "a reader sees which rows ran the same: {both}");
        let session = NativeActivityIdentity { id: "61".into(), generation: "10:00".into() };
        let actor = ActivityKey { session, request: None, transaction: None };
        let key = |handle| {
            let scope = ActivityScopeBasis::RequestDatabase;
            crate::request_work::request_work_key(true, &actor, &batch(handle), "shop", scope).unwrap()
        };
        assert_eq!(key("02AB"), key("02CD"));
    }
}
