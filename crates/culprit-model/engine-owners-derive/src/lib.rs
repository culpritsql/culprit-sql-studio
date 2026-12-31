//! Derive a fold over the Rust fields of a saved value, independent of the wire representation.

use proc_macro::TokenStream;
use proc_macro2::TokenStream as Tokens;
use quote::{format_ident, quote};
use syn::{Attribute, Data, DeriveInput, Field, Fields, Index, LitStr, Path, Result, parse_macro_input, parse_quote};

#[proc_macro_derive(EngineOwners, attributes(engine_owners))]
pub fn derive_engine_owners(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    expand(input).unwrap_or_else(syn::Error::into_compile_error).into()
}

#[derive(Default)]
struct Options {
    api: Option<Path>,
    id: Option<Path>,
    generic_id: bool,
    owner: Option<Path>,
    source: Option<Path>,
    attachment: Option<Path>,
    fixed: Option<Path>,
    fixed_of: Option<Path>,
    context: Option<Path>,
    validate: Option<Path>,
}

impl Options {
    fn parse(attrs: &[Attribute]) -> Result<Self> {
        let mut options = Self::default();
        for attr in attrs.iter().filter(|attr| attr.path().is_ident("engine_owners")) {
            attr.parse_nested_meta(|meta| {
                let slot = if meta.path.is_ident("api") {
                    &mut options.api
                } else if meta.path.is_ident("id") {
                    &mut options.id
                } else if meta.path.is_ident("generic_id") && !options.generic_id {
                    options.generic_id = true;
                    return Ok(());
                } else if meta.path.is_ident("source") {
                    &mut options.source
                } else if meta.path.is_ident("attachment") {
                    &mut options.attachment
                } else if meta.path.is_ident("owner") {
                    &mut options.owner
                } else if meta.path.is_ident("fixed") {
                    &mut options.fixed
                } else if meta.path.is_ident("fixed_of") {
                    &mut options.fixed_of
                } else if meta.path.is_ident("context") {
                    &mut options.context
                } else if meta.path.is_ident("validate") {
                    &mut options.validate
                } else {
                    return Err(meta.error("unexpected EngineOwners type attribute"));
                };
                if slot.is_some() {
                    return Err(meta.error("duplicate EngineOwners type attribute"));
                }
                *slot = Some(meta.value()?.parse()?);
                Ok(())
            })?;
        }
        Ok(options)
    }
}

fn ignored(attrs: &[Attribute]) -> Result<bool> {
    let mut ignored = false;
    for attr in attrs.iter().filter(|attr| attr.path().is_ident("engine_owners")) {
        attr.parse_nested_meta(|meta| {
            if ignored || !meta.path.is_ident("ignore") {
                return Err(meta.error("expected a single ignore = \"reason\" on a field"));
            }
            let reason: LitStr = meta.value()?.parse()?;
            if reason.value().trim().is_empty() {
                return Err(meta.error("an ignored EngineOwners field needs a reason"));
            }
            ignored = true;
            Ok(())
        })?;
    }
    Ok(ignored)
}

fn expand(input: DeriveInput) -> Result<Tokens> {
    let name = &input.ident;
    let options = Options::parse(&input.attrs)?;
    let api = options.api.unwrap_or_else(|| parse_quote!(::culprit_model));
    if (options.generic_id && options.id.is_some())
        || [
            options.owner.is_some(),
            options.fixed.is_some(),
            options.fixed_of.is_some(),
            options.context.is_some(),
            options.source.is_some(),
            options.attachment.is_some(),
        ]
        .into_iter()
        .filter(|classified| *classified)
        .count()
            > 1
    {
        return Err(syn::Error::new(name.span(), "conflicting EngineOwners type attributes"));
    }
    let id = options.id.unwrap_or_else(|| {
        if options.generic_id { parse_quote!(__EngineOwnerId) } else { parse_quote!(#api::EngineId) }
    });

    let mut generics = input.generics.clone();
    for param in generics.type_params_mut() {
        param.bounds.push(parse_quote!(#api::EngineOwners<#id>));
    }
    if options.generic_id {
        generics.params.push(parse_quote!(__EngineOwnerId));
    }
    let (impl_generics, _, where_clause) = generics.split_for_impl();
    let (_, type_generics, _) = input.generics.split_for_impl();

    let walk = match input.data {
        Data::Struct(ref data) => struct_walk(&data.fields, &api)?,
        Data::Enum(ref data) if data.variants.is_empty() => quote!(match *self {}),
        Data::Enum(ref data) => {
            let arms = data
                .variants
                .iter()
                .map(|variant| {
                    if let Some(attr) = variant.attrs.iter().find(|attr| attr.path().is_ident("engine_owners")) {
                        return Err(syn::Error::new_spanned(
                            attr,
                            "classify variant owners with an exhaustive resolver",
                        ));
                    }
                    let variant_name = &variant.ident;
                    let (pattern, walk) = variant_walk(&variant.fields, &api)?;
                    Ok(quote!(Self::#variant_name #pattern => { #walk }))
                })
                .collect::<Result<Vec<_>>>()?;
            quote!(match self { #(#arms),* })
        }
        Data::Union(_) => return Err(syn::Error::new(name.span(), "EngineOwners requires a struct or enum")),
    };

    // Validate against the enclosing scope unless this is an independent attachment.
    // The attachment's validator and all of its descendants see its own source.
    let validate = options.validate.map(|validate| quote!(#validate(self, __visitor)?;));
    let fixed_owner = options
        .fixed
        .map(|fixed| quote!(::core::option::Option::Some(#fixed)))
        // A type parameter that belongs to one engine gives its owner to the whole.
        .or_else(|| options.fixed_of.map(|part| quote!(<#part as #api::EngineOwners<#id>>::FIXED_OWNER)))
        .map(|owner| quote!(const FIXED_OWNER: ::core::option::Option<#id> = #owner;));
    let context = options.context.map(|accepts| quote!(__visitor.check_context(#accepts)?;));
    let owner = options
        .owner
        .map(|owner| quote!(#owner(self)))
        .or_else(|| fixed_owner.as_ref().map(|_| quote!(<Self as #api::EngineOwners<#id>>::FIXED_OWNER)));
    let body = if let Some(attachment) = options.attachment {
        quote!(__visitor.in_attachment(
            #attachment(self),
            |__visitor| { #validate ::core::result::Result::Ok(()) },
            |__visitor| { #walk },
        ))
    } else if let Some(source) = options.source {
        quote!(#validate __visitor.in_source(#source(self), |__visitor| { #walk }))
    } else if let Some(owner) = owner {
        quote!(#validate __visitor.in_owner(#owner, |__visitor| { #walk }))
    } else {
        quote!(#validate #context #walk)
    };
    Ok(quote! {
        impl #impl_generics #api::EngineOwners<#id> for #name #type_generics #where_clause {
            #fixed_owner

            fn visit_engine_owners(&self, __visitor: &mut #api::OwnerVisitor<'_, #id>) -> #api::OwnerWalkResult {
                __visitor.descend(|__visitor| { #body })
            }
        }
    })
}

fn visit_field(field: &Field, api: &Path, value: Tokens) -> Tokens {
    // Keep the declared type's source location on the trait obligation.
    let ty = &field.ty;
    quote!(<#ty as #api::EngineOwners<_>>::visit_engine_owners(#value, __visitor)?;)
}

fn struct_walk(fields: &Fields, api: &Path) -> Result<Tokens> {
    let visits = fields
        .iter()
        .enumerate()
        .map(|(index, field)| {
            if ignored(&field.attrs)? {
                return Ok(Tokens::new());
            }
            let member =
                field.ident.clone().map(syn::Member::Named).unwrap_or_else(|| syn::Member::Unnamed(Index::from(index)));
            Ok(visit_field(field, api, quote!(&self.#member)))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(quote!(#(#visits)* ::core::result::Result::Ok(())))
}

fn variant_walk(fields: &Fields, api: &Path) -> Result<(Tokens, Tokens)> {
    let mut patterns = Vec::new();
    let mut visits = Vec::new();
    for (index, field) in fields.iter().enumerate() {
        let pattern = if ignored(&field.attrs)? {
            quote!(_)
        } else {
            let binding = format_ident!("__engine_owner_field_{index}");
            visits.push(visit_field(field, api, quote!(#binding)));
            quote!(#binding)
        };
        patterns.push(if let Some(name) = &field.ident { quote!(#name: #pattern) } else { pattern });
    }
    let shape = match fields {
        Fields::Named(_) => quote!({ #(#patterns),* }),
        Fields::Unnamed(_) => quote!((#(#patterns),*)),
        Fields::Unit => Tokens::new(),
    };
    Ok((shape, quote!(#(#visits)* ::core::result::Result::Ok(()))))
}
