/// Raise this when a delivery would write different rows for a saved capture. The warehouse must always see
/// the same rows under the same contract. The replay in `evidence_publication::delivered_again` verifies this.
pub const PREPARATION_VERSION: u32 = 69;
