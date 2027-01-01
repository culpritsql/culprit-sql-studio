//! Reads whose rows come in pages, so the capture can have more of them than fit into memory.
use super::{Listed, WithoutRights};
use crate::dataset::{DatasetFacts, LocalResourceRead};
use crate::session::{Opening, StreamDeclaration, StreamHolder, StreamRequest};
use culprit_protocol::{CollectionTarget, SourcePartition, recipes::RecipeSubject};
use std::marker::PhantomData;

pub trait PagedRead: Listed {
    type Header: PageOpening;
    /// The body that proves the owner, asks for the pages and says at the end whether they are all.
    type Stream: StreamDeclaration<Header = Self::Header, Row = Self::Row> + PagesOfOneOwner + 'static;
    fn stream(opening: Opening) -> Self::Stream;
    /// Whether the row says everything that its entry has. One that doesn't makes the capture incomplete.
    fn is_whole(row: &Self::Row) -> bool;
}

/// The body of a paged read, by what it proves.
pub trait PagesOfOneOwner {
    /// Which process may answer for the database, so that the capture names both.
    fn answered_by() -> Option<LocalResourceRead>;
    /// Whether it looks for objects that the login may not see, as [`WithoutRights::ObjectsHidden`] promises.
    const LOOKS_FOR_HIDDEN_OBJECTS: bool;
}

pub(super) const fn assert_sound<R: PagedRead>() {
    super::checked::assert_none::<R>();
    assert!(matches!(R::RECIPE.subjects, [RecipeSubject::Database]), "every body of a paged read proves a database");
    assert!(
        R::Stream::LOOKS_FOR_HIDDEN_OBJECTS || matches!(R::RECIPE.without_rights, WithoutRights::Refused),
        "the body of this read doesn't look for the objects that a login can't see",
    );
}

pub(super) fn answered_by<R: PagedRead>() -> Option<LocalResourceRead> {
    R::Stream::answered_by()
}

pub(super) fn facts<R: PagedRead>() -> DatasetFacts {
    DatasetFacts::of_plain_rows(R::RECIPE.subjects, answered_by::<R>(), R::READ_BY)
}

/// What is known when the first page comes.
pub trait PageOpening: Send + Sync + 'static {
    fn owner(&self) -> (&CollectionTarget, &SourcePartition);
    fn observed_from(&self) -> &str;
}

/// Asks a paged read for all of its rows.
pub struct Paged<R>(PhantomData<fn() -> R>);

impl<R> Default for Paged<R> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<R: PagedRead> StreamRequest for Paged<R> {
    type Header = R::Header;
    type Row = R::Row;
    fn declare<H: StreamHolder<R::Header, R::Row>>(self, opening: Opening, holder: H) -> H::Held {
        holder.hold(R::stream(opening))
    }
}
