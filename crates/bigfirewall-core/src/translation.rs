//! Translation of the text people read, through gettext and the catalogs in
//! `/usr/share/locale/<language>/LC_MESSAGES/bigfirewall.mo`.
//!
//! Messages are written with named placeholders (`{rule}`) and go through
//! [`tr!`](crate::tr) or [`ntr!`](crate::ntr), which `xgettext` extracts by name.
//! Command arguments, configuration keys and nftables text stay untranslated.

use std::fmt::Display;
use std::io;

use gettextrs::{LocaleCategory, bind_textdomain_codeset, bindtextdomain, setlocale, textdomain};
pub use gettextrs::{gettext, ngettext};

/// The gettext domain: the catalogs are `bigfirewall.mo`.
pub const DOMAIN: &str = "bigfirewall";
const LOCALE_DIR: &str = "/usr/share/locale";

/// Selects the person's language from the environment and the installed catalogs.
/// Without a catalog for that language, messages stay in English.
///
/// # Errors
/// When gettext cannot record the domain (out of memory).
///
/// # Safety
/// Call it before the program starts a second thread: `setlocale` changes
/// process-wide state that other threads read without synchronization.
pub unsafe fn init_translation() -> Result<(), io::Error> {
    // SAFETY: the caller guarantees no other thread runs yet.
    // None means the C library keeps "C": the environment names no installed locale.
    let _ = unsafe { setlocale(LocaleCategory::LcAll, "") };
    bindtextdomain(DOMAIN, LOCALE_DIR)?;
    bind_textdomain_codeset(DOMAIN, "UTF-8")?;
    textdomain(DOMAIN)?;
    Ok(())
}

/// Replaces each `{name}` in `template` with its value, in one pass, so a value
/// that holds braces is never substituted again. Unknown names stay as written.
#[must_use]
pub fn fill(template: &str, values: &[(&str, &dyn Display)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let (before, from_brace) = rest.split_at(open);
        out.push_str(before);
        let value = from_brace.get(1..).and_then(|after| {
            let close = after.find('}')?;
            let name = after.get(..close)?;
            let (_, value) = values.iter().find(|(key, _)| *key == name)?;
            Some((value, close))
        });
        match value {
            Some((value, close)) => {
                out.push_str(&value.to_string());
                // The brace, the name and the closing brace.
                rest = from_brace
                    .get(close.saturating_add(2)..)
                    .unwrap_or_default();
            }
            None => {
                out.push('{');
                rest = from_brace.get(1..).unwrap_or_default();
            }
        }
    }
    out.push_str(rest);
    out
}

/// The translation of a message, with its named placeholders filled:
/// `tr!("Rule {rule} is used twice", rule = id)`.
#[macro_export]
macro_rules! tr {
    ($msgid:literal $(,)?) => {
        $crate::translation::gettext($msgid)
    };
    ($msgid:literal, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::translation::fill(
            &$crate::translation::gettext($msgid),
            &[$((stringify!($name), &$value as &dyn ::std::fmt::Display)),+],
        )
    };
}

/// The translation of a message whose form depends on the count `n`:
/// `ntr!("{n} rule", "{n} rules", count, n = count)`.
#[macro_export]
macro_rules! ntr {
    ($singular:literal, $plural:literal, $count:expr, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::translation::fill(
            &$crate::translation::ngettext(
                $singular,
                $plural,
                u32::try_from($count).unwrap_or(u32::MAX),
            ),
            &[$((stringify!($name), &$value as &dyn ::std::fmt::Display)),+],
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_table() {
        assert_eq!(fill("rule {id} twice", &[("id", &"ssh")]), "rule ssh twice");
        assert_eq!(fill("{a}{b}", &[("a", &1), ("b", &2)]), "12");
        assert_eq!(fill("value {v}", &[("v", &"{v}")]), "value {v}");
        assert_eq!(fill("left {unknown} and {", &[]), "left {unknown} and {");
        assert_eq!(fill("no placeholders", &[]), "no placeholders");
    }
}
