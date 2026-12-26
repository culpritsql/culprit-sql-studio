//! Named values such as `host=db`, each with the separators, quotes and escapes of its own notation.
use super::Unreadable;

type Result<T> = std::result::Result<T, Unreadable>;

/// What stands between two named values. It also decides how a value is quoted.
#[derive(Clone, Copy)]
pub enum Separator {
    /// A doubled quote stands for one, and a name may contain spaces.
    Semicolon,
    /// A backslash takes the next character as it is.
    Space,
}

pub fn named_values(mut input: &str, separator: Separator) -> Result<Vec<(&str, String)>> {
    let mut properties = Vec::new();
    loop {
        input = input.trim_start();
        if input.is_empty() {
            return Ok(properties);
        }
        if matches!(separator, Separator::Semicolon)
            && let Some(rest) = input.strip_prefix(';')
        {
            input = rest;
            continue;
        }
        let (key, rest) = input.split_once('=').ok_or(Unreadable)?;
        let key = key.trim();
        if !valid_key(key, separator) {
            return Err(Unreadable);
        }
        let input_value = rest.trim_start();
        let (value, rest) = value(input_value, separator)?;
        if !matches!(key.to_ascii_lowercase().as_str(), "password" | "pwd") && value.contains_following_assignment() {
            return Err(Unreadable);
        }
        properties.push((key, value.text));
        input = after_separator(rest, separator)?;
    }
}

fn valid_key(key: &str, separator: Separator) -> bool {
    !key.is_empty()
        && key.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'_' | b'-')
                || matches!(separator, Separator::Semicolon) && byte == b' '
        })
}

/// Only characters actually read as syntax can introduce another property. Quotes and escapes own literals.
#[derive(Default)]
struct DecodedValue {
    text: String,
    syntax: Vec<(usize, char)>,
}
impl DecodedValue {
    fn push_literal(&mut self, character: char) {
        self.text.push(character);
    }
    fn push_unescaped(&mut self, character: char) {
        if character == '=' || character == ';' || character.is_whitespace() {
            self.syntax.push((self.text.len(), character));
        }
        self.text.push(character);
    }
    fn contains_following_assignment(&self) -> bool {
        self.syntax.iter().enumerate().any(|(index, &(offset, character))| {
            if character != '=' {
                return false;
            }
            let prefix = &self.syntax[..index];
            let mut end = offset;
            for &(offset, character) in prefix.iter().rev() {
                if character.is_whitespace() && offset + character.len_utf8() == end {
                    end = offset;
                } else {
                    break;
                }
            }
            prefix
                .iter()
                .rfind(|&&(offset, character)| offset < end && (character.is_whitespace() || character == ';'))
                .is_some_and(|&(offset, character)| {
                    valid_key(&self.text[offset + character.len_utf8()..end], Separator::Space)
                })
        })
    }
}

fn after_separator(input: &str, separator: Separator) -> Result<&str> {
    if input.is_empty() {
        return Ok(input);
    }
    match separator {
        Separator::Semicolon => {
            let rest = input.trim_start();
            if rest.is_empty() { Ok(rest) } else { rest.strip_prefix(';').ok_or(Unreadable) }
        }
        Separator::Space if input.chars().next().is_some_and(char::is_whitespace) => Ok(input),
        Separator::Space => Err(Unreadable),
    }
}

fn value(input: &str, separator: Separator) -> Result<(DecodedValue, &str)> {
    if let Some(quote) = input.chars().next()
        && (quote == '\'' || quote == '"' && matches!(separator, Separator::Semicolon))
    {
        return quoted(&input[quote.len_utf8()..], quote, separator);
    }
    if matches!(separator, Separator::Semicolon) {
        let end = input.find(';').unwrap_or(input.len());
        let mut value = DecodedValue::default();
        for character in input[..end].trim_end().chars() {
            value.push_unescaped(character);
        }
        return Ok((value, &input[end..]));
    }
    let mut rest = input;
    let mut value = DecodedValue::default();
    while rest.chars().next().is_some_and(|character| !character.is_whitespace()) {
        let character = take(&mut rest).ok_or(Unreadable)?;
        if character == '\\' {
            value.push_literal(take(&mut rest).ok_or(Unreadable)?);
        } else {
            value.push_unescaped(character);
        }
    }
    Ok((value, rest))
}

fn quoted(mut input: &str, quote: char, separator: Separator) -> Result<(DecodedValue, &str)> {
    let mut value = DecodedValue::default();
    while let Some(character) = take(&mut input) {
        if character == quote {
            if matches!(separator, Separator::Semicolon) && input.starts_with(quote) {
                let _ = take(&mut input);
                value.push_literal(quote);
                continue;
            }
            return Ok((value, input));
        }
        value.push_literal(if character == '\\' && matches!(separator, Separator::Space) {
            take(&mut input).ok_or(Unreadable)?
        } else {
            character
        });
    }
    Err(Unreadable)
}

fn take(input: &mut &str) -> Option<char> {
    let character = input.chars().next()?;
    *input = &input[character.len_utf8()..];
    Some(character)
}
