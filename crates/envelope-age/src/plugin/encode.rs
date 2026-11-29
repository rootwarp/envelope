//! The plugin key strings: `AGE-PLUGIN-<NAME>-1…` and `age1<name>1…`.
//!
//! The Go source is `plugin/encode.go` of `filippo.io/age` v1.3.1. The
//! bech32 rules are the rules of the Go decoder ([`crate::bech`]).
//!
//! The `bech32` crate refuses a human-readable part of more than 83
//! characters. Go has no such limit. Thus these functions refuse an identity
//! name of more than 71 characters and a recipient name of more than 79
//! characters. The refusal fails closed.

use bech32::Hrp;

use crate::Secret;
use crate::bech;
use crate::error::{Malformed, PluginKeyError};

/// The start of the human-readable part of a plugin identity.
const IDENTITY_PREFIX: &str = "AGE-PLUGIN-";

/// The end of the human-readable part of a plugin identity.
const IDENTITY_SUFFIX: &str = "-";

/// The start of the human-readable part of a plugin recipient.
const RECIPIENT_PREFIX: &str = "age1";

/// The characters of a plugin name other than the ASCII letters and digits.
const NAME_SYMBOLS: &[u8] = b"+-._";

/// Tells if `name` is a plugin name, as `validPluginName` of Go does: it is
/// not empty, and it has only ASCII letters, digits and `+-._`.
pub fn valid_plugin_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || NAME_SYMBOLS.contains(&b))
}

/// Gives the identity string `AGE-PLUGIN-<NAME>-1…` of the plugin `name`
/// and `data`, as `EncodeIdentity` of Go does. The string is uppercase.
///
/// The string is a [`Secret`]: it is cleared on drop, and its `Debug`
/// output shows no part of it.
///
/// Gives `None` for a name that is not valid, as Go gives an empty string.
/// Also gives `None` for a name of more than 71 characters, which Go
/// encodes.
pub fn encode_identity(name: &str, data: &[u8]) -> Option<Secret<String>> {
    if !valid_plugin_name(name) {
        return None;
    }
    let hrp = format!(
        "{IDENTITY_PREFIX}{}{IDENTITY_SUFFIX}",
        name.to_ascii_uppercase()
    );
    let hrp = Hrp::parse(&hrp).ok()?;
    Some(bech::to_upper_secret(hrp, data))
}

/// Gives the plugin name and the data of a plugin identity string, as
/// `ParseIdentity` of Go does. The name is lowercase.
///
/// The data is a [`Secret`]: it is cleared on drop, and its `Debug` output
/// shows no part of it.
///
/// # Errors
///
/// - [`PluginKeyError::IdentityEncoding`] if the string is not valid bech32.
/// - [`PluginKeyError::NotIdentity`] if the human-readable part does not
///   start with `AGE-PLUGIN-` and end with `-`. The comparison uses the case.
/// - [`PluginKeyError::Name`] if the name is not valid.
pub fn parse_identity(s: &str) -> Result<(String, Secret<Vec<u8>>), PluginKeyError> {
    let (hrp, data) = decode(s).map_err(PluginKeyError::IdentityEncoding)?;
    if !hrp.starts_with(IDENTITY_PREFIX) || !hrp.ends_with(IDENTITY_SUFFIX) {
        return Err(PluginKeyError::NotIdentity);
    }
    // Go trims the prefix, then the suffix. The part `AGE-PLUGIN-` gives an
    // empty name.
    let rest = &hrp[IDENTITY_PREFIX.len()..];
    let name = rest.strip_suffix(IDENTITY_SUFFIX).unwrap_or(rest);
    let name = name.to_ascii_lowercase();
    if !valid_plugin_name(&name) {
        return Err(PluginKeyError::Name);
    }
    Ok((name, data))
}

/// Gives the recipient string `age1<name>1…` of the plugin `name` and
/// `data`, as `EncodeRecipient` of Go does. The string is lowercase.
///
/// Gives `None` for a name that is not valid, as Go gives an empty string.
/// Also gives `None` for a name of more than 79 characters, which Go
/// encodes.
pub fn encode_recipient(name: &str, data: &[u8]) -> Option<String> {
    if !valid_plugin_name(name) {
        return None;
    }
    let hrp = format!("{RECIPIENT_PREFIX}{}", name.to_ascii_lowercase());
    let hrp = Hrp::parse(&hrp).ok()?;
    let mut out = String::new();
    bech::write_lower(&mut out, hrp, data).ok()?;
    Some(out)
}

/// Gives the plugin name and the data of a plugin recipient string, as
/// `ParseRecipient` of Go does.
///
/// Go accepts each human-readable part that starts with `age1`, so the part
/// `age1pq` of a hybrid recipient gives the name `pq`. The caller finds the
/// class of a recipient string first, with [`crate::decode_hrp`].
///
/// # Errors
///
/// - [`PluginKeyError::RecipientEncoding`] if the string is not valid bech32.
/// - [`PluginKeyError::NotRecipient`] if the human-readable part does not
///   start with `age1`. The comparison uses the case.
/// - [`PluginKeyError::Name`] if the name is not valid.
pub fn parse_recipient(s: &str) -> Result<(String, Vec<u8>), PluginKeyError> {
    let (hrp, data) = decode(s).map_err(PluginKeyError::RecipientEncoding)?;
    let name = hrp
        .strip_prefix(RECIPIENT_PREFIX)
        .ok_or(PluginKeyError::NotRecipient)?;
    if !valid_plugin_name(name) {
        return Err(PluginKeyError::Name);
    }
    Ok((name.to_owned(), data.expose().clone()))
}

/// Decodes a bech32 string with the rules of the Go decoder. Gives the
/// human-readable part with its case, and the data in a buffer that is
/// cleared on drop.
fn decode(s: &str) -> Result<(String, Secret<Vec<u8>>), Malformed> {
    bech::decode_with(s, |checked| {
        let bytes = checked.byte_iter();
        let mut data = Secret::new(Vec::with_capacity(bytes.len()));
        data.expose_mut().extend(bytes);
        Ok((checked.hrp().as_str().to_owned(), data))
    })
}

#[cfg(test)]
mod tests;
