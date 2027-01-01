//! A row declares each place where its type can hold a customer's text. The type decides, not what an example has there, so
//! a place that is mostly empty counts too. `dev/generated_bindings.py` runs this, because only there the types say what they
//! look like.
use super::*;
use culprit_protocol::declared_reads::test_support::contracts::says_what_it_masks_in;

/// Where a saved fact has its row.
const ROW: &str = "observation/";

#[test]
fn a_row_declares_every_place_that_can_hold_a_text_of_the_customer() {
    macro_rules! rows {
        (
            scan { $($scan:tt)* }
            poll { $($poll:tt)* }
            saved { $($read:ty => $variant:ident($($row:ident)::+);)* }
            computed { $($computed:ident($($computed_row:ident)::+) from $of:ty;)* }
        ) => {
            // No row has the request of a session in the form that every engine has.
            $(says_what_it_masks_in::<$($row)::+, ()>(ROW);)*
            $(says_what_it_masks_in::<$($computed_row)::+, ()>(ROW);)*
        };
    }
    every_read! { rows }
}
