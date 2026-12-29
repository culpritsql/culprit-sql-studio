//! See `culprit-typescript`.

use proc_macro::TokenStream;

/// Stands in for the derive of `ts-rs` and accepts its attributes.
#[proc_macro_derive(TS, attributes(ts))]
pub fn ts(_: TokenStream) -> TokenStream {
    TokenStream::new()
}

/// An item that only the writer of the contracts needs. Every other build leaves it out.
#[proc_macro_attribute]
pub fn writer(_: TokenStream, item: TokenStream) -> TokenStream {
    if cfg!(feature = "contracts") { item } else { TokenStream::new() }
}
