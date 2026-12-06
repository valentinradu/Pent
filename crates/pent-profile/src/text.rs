//! The escape of text that a program chose, before it reaches a terminal
//! or a log: [`safe`] for one field of one line, [`safe_lines`] for a text
//! with more than one line.
//!
//! A path, a domain, a command line or a note of the advisor can hold a
//! control character (an escape sequence of the terminal) or an invisible
//! format character (a bidi override). Each screen and each log of pent
//! shows such text only through these functions.

use std::borrow::Cow;

/// Return true for a Unicode format character (category Cf) or a line or
/// paragraph separator.
///
/// These characters are invisible, and some of them change the order of the
/// text: a path with `U+202E` shows `exe.txt` for the file `txt.exe`. The
/// output escapes them, as it escapes the control characters.
///
/// The list follows the Unicode character database (the ranges of the
/// category Cf), plus `U+2028` and `U+2029`, which move the cursor in some
/// programs.
#[must_use]
pub const fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}'                  // soft hyphen
        | '\u{0600}'..='\u{0605}'   // Arabic number signs
        | '\u{061c}'                // Arabic letter mark
        | '\u{06dd}' | '\u{070f}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08e2}'
        | '\u{180e}'                // Mongolian vowel separator
        | '\u{200b}'..='\u{200f}'   // zero width space to right-to-left mark
        | '\u{2028}'..='\u{2029}'   // line and paragraph separator
        | '\u{202a}'..='\u{202e}'   // bidi embedding and override
        | '\u{2060}'..='\u{2064}'   // word joiner and invisible operators
        | '\u{2066}'..='\u{206f}'   // bidi isolate and deprecated formats
        | '\u{feff}'                // byte order mark
        | '\u{fff9}'..='\u{fffb}'   // interlinear annotation
        | '\u{110bd}' | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}'
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}' // tag characters
    )
}

/// Return true for a character that the output must escape: a control
/// character (C0, DEL, C1) or a format character.
///
/// The function is not `const`: `char::is_control` became usable in a
/// constant only after the Rust that the end-to-end image pins, and each
/// caller gives the function to `escape_with`, where `const` buys nothing.
#[must_use]
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control() || is_format_char(c)
}

/// Replace with escapes (`\u{1b}`) each character that
/// [`is_unsafe_char`] names, the newline too. Use this function for one
/// field of one line.
#[must_use]
pub fn safe(text: &str) -> Cow<'_, str> {
    escape_with(text, is_unsafe_char)
}

/// Replace with escapes (`\u{1b}`) each character that
/// `is_unsafe_char` names, but keep the newline. Use this function for a
/// text with more than one line, for example the text of a draft or of a
/// profile file.
///
/// `pent trust` and `pent profile show` print the file as it is. A file
/// that pent wrote has no such character, but a file that a person edited
/// can have one.
#[must_use]
pub fn safe_lines(text: &str) -> Cow<'_, str> {
    escape_with(text, |c| c != '\n' && is_unsafe_char(c))
}

/// Replace each character for which `unsafe_char` returns true with its
/// `\u{...}` escape.
fn escape_with(text: &str, unsafe_char: impl Fn(char) -> bool) -> Cow<'_, str> {
    if !text.chars().any(&unsafe_char) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if unsafe_char(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_escaped_for_the_terminal() {
        assert_eq!(safe("a\u{1b}[31mb"), "a\\u{1b}[31mb");
        assert_eq!(safe("a\nb"), "a\\u{a}b");
        assert_eq!(safe("plain"), "plain");
    }

    #[test]
    fn format_characters_are_escaped_too() {
        assert_eq!(safe("a\u{202e}b"), "a\\u{202e}b");
        assert_eq!(safe("iso\u{2066}x\u{2069}"), "iso\\u{2066}x\\u{2069}");
        assert_eq!(safe_lines("a\nb"), "a\nb");
        assert_eq!(safe_lines("a\n\u{200f}b"), "a\n\\u{200f}b");
        assert_eq!(safe_lines("plain"), "plain");
    }

    /// Each control character (C0, DEL, C1) is escaped; `safe_lines` keeps
    /// only the newline.
    #[test]
    fn each_control_character_is_escaped() {
        for c in (0_u32..0x20).chain(0x7f..0xa0).filter_map(char::from_u32) {
            let text = format!("x{c}y");
            assert!(!safe(&text).chars().any(char::is_control), "{c:?}");
            let lines = safe_lines(&text);
            assert!(!lines.chars().any(|k| k.is_control() && k != '\n'), "{c:?}");
        }
    }
}
