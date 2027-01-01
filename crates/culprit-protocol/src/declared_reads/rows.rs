//! What a row of a read says about itself, and how the host asks a row whose type it doesn't know.
use crate::{DefinitionContentKind, DefinitionFields, redact::FactShareDisposition};
use culprit_model::{GrammarProfile, MeasurementScope, Result, plan::DefinitionPayload, redact::HiddenValues};
use std::any::Any;

/// One row of a capture. A row that holds a request is one for every request type of a host.
pub trait ReadRow: Sized + 'static {
    const TEXTS: Texts<Self>;
    const SHARED: Shared;
    /// What one row is about, the server or the database. A row can be about either if its question goes to a database or to
    /// a whole server.
    const SCOPE: fn(&Self) -> MeasurementScope;
    /// Tells the row from the others of its capture, and finds the same one in the next capture.
    fn key(&self) -> Result<String>;
    fn is_valid(&self) -> bool;
}

/// The customer's own texts in a row. Everybody sees names, IDs, states, clocks and counts.
pub enum Texts<Row: 'static> {
    None,
    Masked(&'static [MaskedText<Row>]),
    /// The row has a request, a list or a plan with texts, so each row has them at other places.
    Nested(NestedTexts<Row>),
}

impl<Row> Texts<Row> {
    /// Every place that a saved row can have one at, also those that only repeat the question.
    pub fn places(&self) -> Vec<&'static str> {
        match self {
            Self::None => Vec::new(),
            Self::Masked(texts) => texts.iter().map(|text| text.at).collect(),
            Self::Nested(texts) => [texts.at, texts.asked].concat(),
        }
    }
}

/// The archive keeps the text by itself, and the row keeps its place. Both are declared with how it's masked.
pub struct MaskedText<Row> {
    pub kind: DefinitionContentKind,
    /// Where it is in the saved row.
    pub at: &'static str,
    /// `None` if this row has none.
    pub text: fn(&Row) -> Option<&DefinitionPayload>,
    pub mask: fn(&mut Row, &GrammarProfile),
}

pub struct NestedTexts<Row> {
    /// Every place that a saved row can have one at. A `*` is a position in a list, and `**` is wherever a request keeps the
    /// text of its statement or batch.
    pub at: &'static [&'static str],
    /// Those that the read itself leaves empty. The row repeats the request of the question as the poll saw it, and a poll
    /// reads no text. Or another read has the text.
    pub asked: &'static [&'static str],
    pub record: for<'a> fn(&'a Row, &mut DefinitionFields<'a, '_>),
    pub mask: fn(&mut Row, &GrammarProfile),
}

/// Who sees the rows outside the archive.
#[derive(Clone, Copy, Debug)]
pub enum Shared {
    /// Nobody. A report that is given away has what a check or a section made of them.
    Never,
    /// Everybody, once this has hidden what nobody else may see. It gets the row itself, and says what becomes of it.
    AfterHiding(fn(&mut dyn Any, &mut HiddenValues) -> FactShareDisposition),
}

/// A declared row without its type, for the places that hold one of any read.
pub trait AnyRow {
    fn row_key(&self) -> Result<String>;
    fn is_valid_row(&self) -> bool;
    fn scope(&self) -> MeasurementScope;
    /// Hides what a shared report may not show, and says what becomes of the row there.
    fn share(&mut self, hidden: &mut HiddenValues) -> FactShareDisposition;
    fn record_texts<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>);
    fn mask_texts(&mut self, grammar: &GrammarProfile);
    fn as_any(&self) -> &dyn Any;
    /// Where the row says that it has a customer's text, also if this one has none there.
    fn places(&self) -> Vec<&'static str>;
    /// Those of them that only repeat the question.
    fn asked_places(&self) -> &'static [&'static str];
}

impl<Row: ReadRow> AnyRow for Row {
    fn row_key(&self) -> Result<String> {
        ReadRow::key(self)
    }

    fn is_valid_row(&self) -> bool {
        ReadRow::is_valid(self)
    }

    fn scope(&self) -> MeasurementScope {
        Row::SCOPE(self)
    }

    fn share(&mut self, hidden: &mut HiddenValues) -> FactShareDisposition {
        match Row::SHARED {
            Shared::Never => FactShareDisposition::OutsideSnapshot,
            Shared::AfterHiding(hide) => hide(self, hidden),
        }
    }

    fn record_texts<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        match Row::TEXTS {
            Texts::None => {}
            Texts::Masked(texts) => {
                for MaskedText { kind, at, text, .. } in texts {
                    if let Some(text) = text(self) {
                        fields.add(*kind, at, text);
                    }
                }
            }
            Texts::Nested(texts) => (texts.record)(self, fields),
        }
    }

    fn mask_texts(&mut self, grammar: &GrammarProfile) {
        match Row::TEXTS {
            Texts::None => {}
            Texts::Masked(texts) => texts.iter().for_each(|text| (text.mask)(self, grammar)),
            Texts::Nested(texts) => (texts.mask)(self, grammar),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn places(&self) -> Vec<&'static str> {
        Row::TEXTS.places()
    }

    fn asked_places(&self) -> &'static [&'static str] {
        match Row::TEXTS {
            Texts::None | Texts::Masked(_) => &[],
            Texts::Nested(texts) => texts.asked,
        }
    }
}
