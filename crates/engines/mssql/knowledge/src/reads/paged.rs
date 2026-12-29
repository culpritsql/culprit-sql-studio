//! Reads whose rows come in pages, so the capture can have more of them than fit into memory.
use super::Listed;
use crate::session::{Opening, StreamDeclaration, StreamHolder, StreamRequest};
use culprit_protocol::{CollectionTarget, SourcePartition};
use std::marker::PhantomData;

pub trait PagedRead: Listed {
    type Header: PageOpening;
    /// The body that proves the owner, asks for the pages and says at the end whether they are all.
    type Stream: StreamDeclaration<Header = Self::Header, Row = Self::Row> + 'static;
    fn stream(opening: Opening) -> Self::Stream;
    /// Whether the row says everything that its entry has. One that doesn't makes the capture incomplete.
    fn is_whole(row: &Self::Row) -> bool;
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
