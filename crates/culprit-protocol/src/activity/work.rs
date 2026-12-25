//! What a request was doing when a row recorded it: a statement, or code of which the server named no statement.
use culprit_model::{NativeIdentity, request_code::CodeIdentity};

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
}
