//! Whether a later sentence takes the place of an earlier one.
use super::{Message, MessageValue};

impl Message {
    /// The same sentence about the same things. Only what was measured, and when, can differ.
    pub fn restates(&self, earlier: &Self) -> bool {
        match (self, earlier) {
            (Self::Text { text }, Self::Text { text: earlier }) => text == earlier,
            (Self::Catalog { key, arguments }, Self::Catalog { key: earlier_key, arguments: earlier }) => {
                key == earlier_key
                    && arguments.len() == earlier.len()
                    && arguments
                        .iter()
                        .zip(earlier)
                        .all(|((name, value), (earlier_name, earlier))| name == earlier_name && value.restates(earlier))
            }
            (Self::Sequence { messages, .. }, Self::Sequence { messages: earlier, .. }) => {
                messages.len() == earlier.len()
                    && messages.iter().zip(earlier).all(|(message, earlier)| message.restates(earlier))
            }
            _ => false,
        }
    }
}

impl MessageValue {
    /// `Digits` can be the number of a session or a query, so they have to be equal.
    fn restates(&self, earlier: &Self) -> bool {
        match (self, earlier) {
            (Self::Message(message), Self::Message(earlier)) => message.restates(earlier),
            (Self::Number(_), Self::Number(_))
            | (Self::Count(_), Self::Count(_))
            | (Self::Duration(_), Self::Duration(_))
            | (Self::Bytes(_), Self::Bytes(_))
            | (Self::Percent(_), Self::Percent(_))
            | (Self::Timestamp(_), Self::Timestamp(_))
            | (Self::DateSpan { .. }, Self::DateSpan { .. }) => true,
            _ => self == earlier,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waited(session: &str, ms: f64) -> Message {
        crate::message!(
            "view.case.wait.named_for",
            waiter = session,
            blocker = "Session 61",
            elapsed = MessageValue::Duration(ms)
        )
    }

    #[test]
    fn a_later_measurement_takes_the_place_of_the_earlier_one() {
        assert!(waited("75", 9_000.0).restates(&waited("75", 4_000.0)));
        let list = |ms| Message::paragraph(vec![waited("75", ms), "as it is".into()]);
        assert!(list(1.0).restates(&list(2.0)));
        let nested = |ms| Message::list(vec![waited("75", ms), waited("80", ms)]);
        assert!(nested(1.0).restates(&nested(2.0)));
    }

    #[test]
    fn a_sentence_about_something_else_stands_beside_it() {
        assert!(!waited("80", 4_000.0).restates(&waited("75", 4_000.0)));
        let session = |id: &str| {
            let waiter = MessageValue::Digits(id.into());
            crate::message!("view.case.wait.named", waiter = waiter, blocker = "Session 61")
        };
        assert!(session("75").restates(&session("75")) && !session("80").restates(&session("75")));
        assert!(!session("75").restates(&waited("75", 1.0)), "one of them says less");
        assert!(!Message::from("one").restates(&"two".into()));
        assert!(!Message::from("one").restates(&waited("75", 1.0)));
        let two = Message::paragraph(vec!["one".into(), "two".into()]);
        assert!(!two.restates(&Message::paragraph(vec!["one".into()])));
    }
}
