//! What only one engine counts about a statement, beside the errors and warnings that every engine can have.
use culprit_model::Metric;
use culprit_protocol::StatementPoint;

/// The counts themselves, such as how often the server repeated a statement by itself.
pub trait OwnStatementCounts: Sized {
    /// `None` if the row isn't one of this engine's, or nobody counted.
    fn counted(point: &StatementPoint<'_>) -> Option<Self>;

    /// The counts for a person. One that the server doesn't have is left out, because it isn't zero.
    fn metrics(&self) -> Vec<Metric>;
}
