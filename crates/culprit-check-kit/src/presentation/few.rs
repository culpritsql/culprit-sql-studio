//! A sentence about several of something names the first ones, and says how many more there are.
use culprit_model::{i18n::Message, message};

const MOST_NAMES: usize = 3;

/// `number` is how many there are, named or not. With `at_least` there can be even more.
pub fn first_of(mut names: Vec<Message>, number: usize, at_least: bool) -> Message {
    names.truncate(MOST_NAMES);
    let more = number.saturating_sub(names.len());
    if more > 0 {
        names.push(if at_least {
            message!("view.case.headline.at_least_more", n = more, count = more)
        } else {
            message!("view.case.headline.more", n = more, count = more)
        });
    }
    Message::list(names)
}
