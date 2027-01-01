//! A sentence about several of something names the first ones, and says how many more there are.
use culprit_model::{i18n::MessageValue, message};

const MOST_NAMES: usize = 3;

/// `number` is how many there are, named or not. With `at_least` there can be even more. A name has to say that it is one,
/// see [`MessageValue::name`]. A saved incident hides every other text.
pub fn first_of(mut names: Vec<MessageValue>, number: usize, at_least: bool) -> MessageValue {
    names.truncate(MOST_NAMES);
    let more = number.saturating_sub(names.len());
    if more > 0 {
        let rest = if at_least {
            message!("view.case.headline.at_least_more", n = more, count = more)
        } else {
            message!("view.case.headline.more", n = more, count = more)
        };
        names.push(rest.into());
    }
    MessageValue::each(&names)
}
