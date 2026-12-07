use culprit_model::{i18n::Message, message};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Category {
    Syntax,
    EndOfInput,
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
            Self::EndOfInput => message!("plans.parse.end_of_input"),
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
pub struct XmlFailure {
    category: Category,
    position: Option<Position>,
}

impl XmlFailure {
    pub(crate) fn xml_depth() -> Self {
        Self { category: Category::XmlDepth, position: None }
    }

    pub(crate) fn xml_limit() -> Self {
        Self { category: Category::XmlLimit, position: None }
    }

    pub(crate) fn xml_dtd() -> Self {
        Self { category: Category::XmlDtd, position: None }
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

impl std::fmt::Display for XmlFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message().render())
    }
}
