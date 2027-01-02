// cargo-fuzz target for `nmap_core::argtext`, which carries each command-line
// argument, as the bytes it is, through a parser that reads text.
//
// It must never panic, and no byte may be lost or changed on the way: what the
// port opens, sends and records is what `to_bytes` gives back. Text it takes as
// plain must be the argument itself, so that the parser reads what was typed.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nmap_core::argtext::{from_bytes, is_plain, to_bytes};

fuzz_target!(|data: &[u8]| {
    let text = from_bytes(data);
    assert_eq!(to_bytes(&text), data);

    // Plain is exactly: valid UTF-8 with none of the characters that stand for
    // a byte. Computed from the input alone, not with the module's own test.
    let plain = std::str::from_utf8(data).ok().filter(|t| {
        !t.chars()
            .any(|c| ('\u{10FF80}'..='\u{10FFFF}').contains(&c))
    });
    assert_eq!(is_plain(&text), plain.is_some());
    if let Some(typed) = plain {
        assert_eq!(text, typed);
    }

    // Each byte that is carried is one character, so ASCII, which every option
    // and separator is, stays itself and in order.
    let ascii = |s: &[u8]| s.iter().copied().filter(u8::is_ascii).collect::<Vec<_>>();
    assert_eq!(ascii(text.as_bytes()), ascii(data));

    // Text from elsewhere (a file's) never panics, whatever it holds.
    if let Ok(typed) = std::str::from_utf8(data) {
        let _ = to_bytes(typed);
    }
});
