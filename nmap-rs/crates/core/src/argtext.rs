//! A command-line argument as text, with every byte kept.
//!
//! 7.94 takes each argument as bytes. The option parser here reads text, so a byte that
//! is not part of valid UTF-8 is carried through it as a character of its own, one of
//! U+10FF80 to U+10FFFF (the end of a private-use plane, which no name or file is likely
//! to hold), and is that byte again in [`to_bytes`]. Text that has one of these
//! characters of its own is carried byte by byte in the same way, so nothing is lost.

/// The stand-in for the byte 0x00. Only those for 0x80 and up are used: a lower byte is
/// always valid UTF-8.
const BASE: u32 = 0x10_FF00;

fn stand_in(byte: u8) -> char {
    char::from_u32(BASE | u32::from(byte)).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// The byte `c` stands for, if it is a stand-in.
fn byte_of(c: char) -> Option<u8> {
    let byte = u8::try_from(u32::from(c).checked_sub(BASE)?).ok()?;
    (byte >= 0x80).then_some(byte)
}

/// An argument's bytes as text for the option parser.
#[must_use]
pub fn from_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if byte_of(c).is_some() {
                let mut buf = [0; 4];
                out.extend(c.encode_utf8(&mut buf).bytes().map(stand_in));
            } else {
                out.push(c);
            }
        }
        out.extend(chunk.invalid().iter().copied().map(stand_in));
    }
    out
}

/// The bytes `text` was made from, or has in it: the inverse of [`from_bytes`].
#[must_use]
pub fn to_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        if let Some(byte) = byte_of(c) {
            out.push(byte);
        } else {
            let mut buf = [0; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

/// Whether `text` is its own bytes, with no stand-in.
#[must_use]
pub fn is_plain(text: &str) -> bool {
    !text.chars().any(|c| byte_of(c).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_byte_string_comes_back() {
        // Each pair of bytes, which has every byte, valid and not, beside every other.
        // Miri takes a few.
        let step = if cfg!(miri) { 51 } else { 1 };
        for a in (0..=255u8).step_by(step) {
            for b in (0..=255u8).step_by(step) {
                let bytes = [a, b'x', a, b, 0xC3, b];
                let text = from_bytes(&bytes);
                assert_eq!(to_bytes(&text), bytes);
                let valid = std::str::from_utf8(&bytes).ok();
                assert_eq!(is_plain(&text), valid.is_some(), "{bytes:?}");
                // Valid text is itself to the parser.
                assert!(valid.is_none_or(|v| v == text), "{bytes:?}");
            }
        }
    }

    #[test]
    fn a_stand_in_typed_as_text_comes_back() {
        for typed in ["\u{10FFFF}", "a\u{10FF80}b", "\u{10FF7F}", "\u{10FEFF}"] {
            assert_eq!(to_bytes(&from_bytes(typed.as_bytes())), typed.as_bytes());
        }
        assert!(!is_plain(&from_bytes("\u{10FFFF}".as_bytes())));
        assert!(is_plain(&from_bytes("caf\u{e9} \u{10FF7F}".as_bytes())));
        assert_eq!(from_bytes(b"x\xff"), "x\u{10FFFF}");
    }
}
