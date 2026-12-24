//! The parameters that a statement was sent with, as SQL Server keeps them: `@id int,@rows dbo.Ids READONLY`.

/// Whether the whole text is a list of names and types. A default, a literal, a comment or a list that was cut off makes
/// it something else, which can hold a value of the application.
pub(crate) fn declares_parameters(text: &str) -> bool {
    let text = text.trim();
    let list = text.strip_prefix('(').map_or(Some(text), |rest| rest.strip_suffix(')'));
    list.is_some_and(|list| all_declared(list).is_some())
}

fn all_declared(mut list: &str) -> Option<()> {
    loop {
        list = declaration(list.trim_start())?.trim_start();
        if list.is_empty() {
            return Some(());
        }
        list = list.strip_prefix(',')?;
    }
}

/// The text after one `@name type`.
fn declaration(text: &str) -> Option<&str> {
    let name = text.strip_prefix('@').filter(|name| !name.starts_with('@'))?;
    let data_type = word(name)?.strip_prefix(char::is_whitespace)?.trim_start();
    let mut rest = type_name(data_type)?;
    if let Some(name) = rest.strip_prefix('.') {
        rest = type_name(name)?;
    }
    if let Some(size) = rest.trim_start().strip_prefix('(') {
        let (size, after) = size.split_once(')')?;
        if !is_size(size) {
            return None;
        }
        rest = after;
    }
    let last = rest.trim_start();
    let end = last.len() - word(last).map_or(last.len(), str::len);
    let modifier = ["OUTPUT", "READONLY"].iter().any(|modifier| last[..end].eq_ignore_ascii_case(modifier));
    Some(if modifier { &last[end..] } else { rest })
}

/// The text after the letters, digits and signs that a name without brackets can have.
fn word(text: &str) -> Option<&str> {
    let end = text.find(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '@' | '#' | '$')).unwrap_or(text.len());
    (end > 0).then(|| &text[end..])
}

/// The text after one part of a type's name.
fn type_name(text: &str) -> Option<&str> {
    let Some(quoted) = text.strip_prefix('[') else {
        return word(text).filter(|_| text.starts_with(|c: char| c.is_alphabetic() || c == '_'));
    };
    let mut at = 0;
    loop {
        at += quoted[at..].find(']')? + 1;
        if !quoted[at..].starts_with(']') {
            return (at > 1).then(|| &quoted[at..]);
        }
        at += 1;
    }
}

/// `max`, a length, or a precision and a scale.
fn is_size(size: &str) -> bool {
    let digits = |part: &str| (1..=4).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit());
    let number = |part: &str| digits(part.trim());
    size.trim().eq_ignore_ascii_case("max")
        || match size.split_once(',') {
            Some((precision, scale)) => number(precision) && number(scale),
            None => number(size),
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_of_names_and_types_is_a_declaration() {
        for declared in [
            "@1 tinyint",
            "@2 tinyint,@1 int",
            "@P1 nvarchar(4000)",
            "@__p_0 decimal(18, 2) output, @id int",
            "(@p nvarchar(max), @t dbo.Ids READONLY)",
            "@t [sales].[Order ]] lines] readonly",
        ] {
            assert!(declares_parameters(declared), "{declared}");
        }
    }

    #[test]
    fn anything_that_can_hold_a_value_is_no_declaration() {
        for other in [
            "",
            "alice owes 4217",
            "alice",
            "@p",
            "@p int = 5",
            "@p int 5",
            "@p 'x'",
            "@p 4217",
            "@p nvarchar(40) = N'alice'",
            "@p nvarchar('alice')",
            "@p nvarchar(4,2,1)",
            "@p int -- alice",
            "@p int /* alice */",
            "@p int, alice",
            "@p int; SELECT 1",
            "@p shop.dbo.Ids READONLY",
            "@@p int",
            // A list that was cut off.
            "@p nvarchar(40",
            "(@p nvarchar(max), @t",
            "(@p nvarchar(40)",
            "@p int,",
            "@p int, @q nvarch…",
            "@t [Order",
        ] {
            assert!(!declares_parameters(other), "{other}");
        }
    }
}
