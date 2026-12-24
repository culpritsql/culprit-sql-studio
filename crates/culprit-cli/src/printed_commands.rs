//! Every command that Culprit tells a person to run is one that Culprit accepts. The commands are read out of the
//! messages of every language, and out of the help and the text in the source, so a new one is checked without being
//! listed here. The shell and the real argument parser decide, as they would for the person who pastes it. The
//! documents name commands that exist.

use std::path::{Path, PathBuf};

use clap::{CommandFactory, Parser, error::ErrorKind};

use crate::Cli;

/// The arguments a shell would pass for `text`; `None` when a quote is left open.
pub(crate) fn shell_words(text: &str) -> Option<Vec<String>> {
    let (mut words, mut word, mut quote) = (Vec::new(), None::<String>, None);
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some(open), _) if ch == open => quote = None,
            (Some('\''), _) => word.get_or_insert_default().push(ch),
            (None, '\'' | '"') => {
                quote = Some(ch);
                word.get_or_insert_default();
            }
            (_, '\\') => word.get_or_insert_default().push(chars.next()?),
            (None, _) if ch.is_whitespace() => words.extend(word.take()),
            _ => word.get_or_insert_default().push(ch),
        }
    }
    words.extend(word);
    quote.is_none().then_some(words)
}

/// The commands in a text: each one stands in quotes, in an HTML element or alone on an indented line. In the middle
/// of a sentence nothing marks where a command ends, so those are left out.
fn commands(text: &str) -> Vec<String> {
    text.match_indices("culprit ")
        .filter_map(|(at, _)| {
            let (before, rest) = text.split_at(at);
            let line = rest.lines().next()?;
            let end = match before.chars().next_back() {
                Some(quote @ ('`' | '\'')) => line.find(quote)?,
                Some('>') => line.find("</")?,
                Some(' ') if before.rsplit('\n').next()?.trim().is_empty() => line.len(),
                _ => return None,
            };
            Some(line[..end].replace("&lt;", "<").replace("&gt;", ">"))
        })
        // The name of this one is filled in when it is printed.
        .filter(|command| !command.starts_with("culprit {"))
        .collect()
}

/// Source text with every string literal on an indented line of its own.
fn literals_on_lines(source: &str) -> String {
    let lines = source.lines().map(|line| line.trim_start().replace("\\\"", "\0").replace("\\n", "\n"));
    lines.map(|line| line.replace('"', "\n  ").replace('\0', "\"")).collect::<Vec<_>>().join("\n")
}

/// A value for each placeholder: `{name}` in a message or a format string, `<name>` in words for a person.
fn filled(command: &str) -> String {
    let mut text = command.to_string();
    for (open, close) in [('{', '}'), ('<', '>')] {
        while let Some((start, end)) = text.find(open).and_then(|a| Some((a, a + text[a..].find(close)?))) {
            text.replace_range(start..=end, "shop");
        }
    }
    text
}

/// Why Culprit would refuse the command. A text may also just name one, such as `culprit saved add`, or name an option
/// of one, such as `culprit deadlocks --file`: that much must exist.
fn refused(command: &str) -> Option<String> {
    let Some(mut words) = shell_words(&filled(command)) else { return Some("a quote is left open".into()) };
    words.truncate(words.iter().position(|word| word == ">").unwrap_or(words.len()));
    let mut named = &Cli::command();
    let only_names = words[1..].iter().all(|word| {
        let next = named.find_subcommand(word);
        named = next.unwrap_or(named);
        next.is_some()
    });
    if only_names {
        return None;
    }
    let names_an_option = words.last().is_some_and(|word| word.starts_with("--"));
    let error = Cli::try_parse_from(&words).err()?;
    if names_an_option {
        words.push("shop".into());
        let with_value = Cli::try_parse_from(&words).err()?;
        if with_value.kind() == ErrorKind::MissingRequiredArgument {
            return None;
        }
    }
    Some(error.kind().to_string())
}

/// The commands in a document, inside a sentence or on a line of an example.
fn documented(text: &str) -> impl Iterator<Item = &str> {
    text.lines().flat_map(|line| {
        let example = line.starts_with("culprit ").then_some(line);
        let quoted = line.split('`').skip(1).step_by(2).filter(|words| words.starts_with("culprit "));
        example.into_iter().chain(quoted)
    })
}

/// The commands that a document runs in the published container, which are complete.
fn in_a_container(text: &str) -> Vec<String> {
    let text = text.replace("\\\n", " ");
    let after_the_image = text.lines().filter_map(|line| Some(line.split_once("culpritsql/culprit-collector:")?.1));
    let arguments = after_the_image.filter_map(|rest| Some(rest.split_once(' ')?.1.split(['|', '>']).next()?.trim()));
    arguments.filter(|words| words.starts_with(char::is_alphabetic)).map(|words| format!("culprit {words}")).collect()
}

/// The first word that no command has. An example leaves arguments out, so only the names are checked.
fn unknown_name(command: &str) -> Option<&str> {
    let cli = Cli::command();
    let mut named = &cli;
    for word in command.split_whitespace().skip(1) {
        let Some(next) = named.find_subcommand(word) else {
            let is_name = word.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'-') && !word.starts_with('-');
            return (named.has_subcommands() && is_name).then_some(word);
        };
        named = next;
    }
    None
}

#[test]
fn every_command_in_the_documents_exists() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (mut checked, mut in_containers, mut wrong) = (0, 0, Vec::new());
    // The changelog also names commands that are gone.
    let mut files = vec![root.join("README.md")];
    for directory in ["docs", "docs/providers", "docs/readme", "deploy/helm/culprit-collector"] {
        let found = std::fs::read_dir(root.join(directory)).unwrap().map(|entry| entry.unwrap().path());
        files.extend(found.filter(|file| file.extension().is_some_and(|extension| extension == "md")));
    }
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for command in documented(&text) {
            checked += 1;
            if let Some(word) = unknown_name(command) {
                wrong.push(format!("{}: `{command}`: no command {word}", file.display()));
            }
        }
        for command in in_a_container(&text) {
            in_containers += 1;
            if let Some(reason) = refused(&command) {
                wrong.push(format!("{}: `{command}`: {reason}", file.display()));
            }
        }
    }
    assert!(checked > 100, "only {checked} commands were found, so the documents are no longer read");
    assert!(in_containers > 8, "only {in_containers} container commands were found, so they are no longer read");
    assert!(wrong.is_empty(), "{checked} commands checked; Culprit doesn't have:\n{}", wrong.join("\n"));
}

fn sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name == "tests" || name.contains("test_support") || name.contains("fixture") || name.ends_with("tests") {
            continue;
        }
        if path.is_dir() {
            sources(&path, found);
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            found.push(path);
        }
    }
}

#[test]
fn every_command_in_a_message_or_in_the_source_is_accepted() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    sources(&root.join("crates"), &mut files);
    files.extend(std::fs::read_dir(root.join("locales")).unwrap().map(|entry| entry.unwrap().path()));
    let (mut checked, mut wrong) = (0, Vec::new());
    for file in files.iter().filter(|file| file.is_file()) {
        let text = std::fs::read_to_string(file).unwrap();
        let texts = if file.extension().is_some_and(|extension| extension == "json") {
            let messages: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&text).unwrap();
            messages.values().filter_map(|message| message.as_str().map(str::to_owned)).collect()
        } else {
            vec![literals_on_lines(&text)]
        };
        for command in texts.iter().flat_map(|text| commands(text)) {
            checked += 1;
            if let Some(reason) = refused(&command) {
                let file = file.strip_prefix(&root).unwrap().display();
                wrong.push(format!("{file}: `{command}`: {reason}"));
            }
        }
    }
    assert!(checked > 100, "only {checked} commands were found, so the texts are no longer read");
    assert!(wrong.is_empty(), "{checked} commands checked; Culprit refuses:\n{}", wrong.join("\n"));
}
