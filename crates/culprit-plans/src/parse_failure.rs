use culprit_core::{i18n::Message, message};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Category {
    Syntax,
    Data,
    EndOfInput,
    Io,
    XmlTags,
    XmlNamespace,
    XmlAttribute,
    XmlDtd,
    XmlLimit,
    XmlDepth,
}

impl Category {
    fn message(self) -> Message {
        match self {
            Self::Syntax => message!("plans.parse.syntax"),
            Self::Data => message!("plans.parse.data"),
            Self::EndOfInput => message!("plans.parse.end_of_input"),
            Self::Io => message!("plans.parse.io"),
            Self::XmlTags => message!("plans.parse.xml_tags"),
            Self::XmlNamespace => message!("plans.parse.xml_namespace"),
            Self::XmlAttribute => message!("plans.parse.xml_attribute"),
            Self::XmlDtd => message!("plans.parse.xml_dtd"),
            Self::XmlLimit => message!("plans.parse.xml_limit"),
            Self::XmlDepth => message!("plans.parse.xml_depth"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Position {
    line: usize,
    column: Option<usize>,
}

/// Safe parser evidence. Driver and parser text never enters this value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseFailure {
    category: Category,
    position: Option<Position>,
}

impl ParseFailure {
    pub(crate) fn xml_depth() -> Self {
        Self { category: Category::XmlDepth, position: None }
    }

    pub(crate) fn xml(error: roxmltree::Error) -> Self {
        use roxmltree::Error::*;
        let (category, position) = match error {
            UnexpectedCloseTag(_, _, position) => (Category::XmlTags, Some(position)),
            InvalidXmlPrefixUri(position)
            | UnexpectedXmlUri(position)
            | UnexpectedXmlnsUri(position)
            | InvalidElementNamePrefix(position)
            | DuplicatedNamespace(_, position)
            | UnknownNamespace(_, position) => (Category::XmlNamespace, Some(position)),
            DuplicatedAttribute(_, position) => (Category::XmlAttribute, Some(position)),
            DtdDetected => (Category::XmlDtd, None),
            NodesLimitReached | AttributesLimitReached | NamespacesLimitReached => (Category::XmlLimit, None),
            UnclosedRootNode | UnexpectedEndOfStream => (Category::EndOfInput, None),
            NoRootNode => (Category::Syntax, None),
            // Match position-bearing variants explicitly: roxmltree::Error::pos supplies a
            // placeholder for failures without coordinates.
            UnexpectedEntityCloseTag(position)
            | UnknownEntityReference(_, position)
            | MalformedEntityReference(position)
            | InvalidAttributeValue(position)
            | UnexpectedDeclaration(position)
            | InvalidName(position)
            | NonXmlChar(_, position)
            | InvalidChar(_, _, position)
            | InvalidChar2(_, _, position)
            | InvalidString(_, position)
            | InvalidExternalID(position)
            | EntityResolver(position, _)
            | InvalidComment(position)
            | InvalidCharacterData(position)
            | UnknownToken(position) => (Category::Syntax, Some(position)),
            EntityReferenceLoop(position) => (Category::XmlLimit, Some(position)),
        };
        Self {
            category,
            position: position.map(|pos| Position { line: pos.row as usize, column: Some(pos.col as usize) }),
        }
    }

    pub(crate) fn without_position(self) -> Self {
        Self { position: None, ..self }
    }

    pub fn message(self) -> Message {
        let category = self.category.message();
        match self.position {
            Some(Position { line, column: Some(column) }) => {
                message!("plans.parse.position", category = category, line = line, column = column)
            }
            Some(Position { line, column: None }) => message!("plans.parse.line", category = category, line = line),
            None => category,
        }
    }
}

impl std::fmt::Display for ParseFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message().render())
    }
}

/// Render the JSON failure category and, given the original parser input, its position in characters.
pub fn json_parse_message(error: &serde_json::Error, original: Option<&[u8]>) -> Message {
    use serde_json::error::Category as Json;
    let category = match error.classify() {
        Json::Io => Category::Io,
        Json::Syntax => Category::Syntax,
        Json::Data => Category::Data,
        Json::Eof => Category::EndOfInput,
    };
    let position = original.and_then(|text| json_position(error, text));
    ParseFailure { category, position }.message()
}

fn json_position(error: &serde_json::Error, original: &[u8]) -> Option<Position> {
    let line = error.line();
    let source_line = original.split(|byte| *byte == b'\n').nth(line.checked_sub(1)?)?;
    let column = match error.column() {
        0 => None,
        _ if error.is_eof() => None,
        byte_column => character_column(source_line, byte_column),
    };
    Some(Position { line, column })
}

fn character_column(line: &[u8], byte_column: usize) -> Option<usize> {
    let line = std::str::from_utf8(line).ok()?;
    // A JSON reader can stop on the first byte of a character. Count that character once.
    (byte_column <= line.len()).then(|| line[..line.ceil_char_boundary(byte_column)].chars().count())
}
