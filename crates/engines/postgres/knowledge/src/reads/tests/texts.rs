//! A row declares each place where its type can hold a customer's text. The type decides, not what a recording has there, so
//! a place that is mostly empty counts too. `dev/generated_bindings.py` runs this, because only there the types say what they
//! look like.
// The table names the types of a host like this. A host can have others, but the texts are in the same places of each.
use crate::transaction_metadata::test_support::request::Point as Actor;
use culprit_model::{native_counters::NativeCounterSet as Conflicts, replication::NativeReplicationSample as Replay};
use culprit_protocol::{activity::ActivityRequestFocus, declared_reads::test_support::contracts::says_what_it_masks};

type Original = ActivityRequestFocus<Actor>;

#[test]
fn a_row_declares_every_place_that_can_hold_a_text_of_the_customer() {
    macro_rules! rows {
        (
            lists { $($list:ident = $list_read:ty => $list_fact:ident($list_row:ty);)* }
            pages { $($page:ident = $page_read:ty $(=> $($page_fact:ident($page_row:ty)),+)?;)* }
            questions { $($(#[$doc:meta])* $question:ident = $question_read:ty => $question_fact:ident($question_row:ty);)* }
            own { $($own:ident = $own_read:ty $(=> $($own_fact:ident($own_row:ty)),+)?;)* }
        ) => {
            $(says_what_it_masks::<$list_row, Actor>();)*
            $($($(says_what_it_masks::<$page_row, Actor>();)+)?)*
            $(says_what_it_masks::<$question_row, Actor>();)*
            $($($(says_what_it_masks::<$own_row, Actor>();)+)?)*
        };
    }
    crate::reads::every_read! { rows }
    says_what_it_masks::<super::trial::read::PostgresRowPolicy, Actor>();
}
