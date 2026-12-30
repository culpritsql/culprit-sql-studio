//! A row declares each place where its type can hold a customer's text. The type decides, not what a recording has there, so
//! a place that is mostly empty counts too. `dev/generated_bindings.py` runs this, because only there the types say what they
//! look like.
use super::*;
// The table names the request of a host like this. A host can have another one, but the texts are in the same places of each.
use crate::activity::MssqlActivityPoint as Request;
use culprit_protocol::declared_reads::test_support::contracts::{holds_no_text, says_what_it_masks};

#[test]
fn a_row_declares_every_place_that_can_hold_a_text_of_the_customer() {
    macro_rules! rows {
        (
            forms { $($dataset:ident = $form:ident $read:ty => $fact:ident($row:ty);)* }
            every_engine { $($common:ident = $common_form:ident $common_read:ty => $common_fact:ident($common_row:ty);)* }
            selected { $($about:ident = $about_read:ty => $about_fact:ident($about_row:ty), $selection:ident($target:ty), $scope:ident { $seen:ident: $seen_ty:ty };)* }
            own { $($own:ident = $own_read:ty => $($own_fact:ident($own_row:ty)),*;)* }
            shared { $($shared_read:ty => $($shared_fact:ident($shared_row:ty)),*;)* }
        ) => {
            $(says_what_it_masks::<$row, Request>();)*
            $(says_what_it_masks::<$common_row, Request>();)*
            $(says_what_it_masks::<$about_row, Request>();)*
            // Nothing masks a text there.
            $(holds_no_text::<$target>();)*
            $(holds_no_text::<$seen_ty>();)*
            $($(says_what_it_masks::<$own_row, Request>();)*)*
            $($(says_what_it_masks::<$shared_row, Request>();)*)*
        };
    }
    every_read! { rows }
    says_what_it_masks::<<super::trial::SecurityPredicates as DatasetRead>::Row, Request>();
}
