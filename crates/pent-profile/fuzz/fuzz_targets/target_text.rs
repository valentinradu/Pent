//! The text of a target.
//!
//! `Target::from_str` reads each line that the judge writes before a run
//! (`parse_prediction` of pentd), and the model reads text that an attacker
//! controls. The parser must not panic. A target that it accepts must write
//! back to a text that reads to the same target, so a grant shows and
//! records as the target that pentd checked.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pent_profile::Target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(target) = text.parse::<Target>() else {
        return;
    };
    let written = target.to_string();
    match written.parse::<Target>() {
        Ok(again) => assert_eq!(again, target, "{text:?} wrote {written:?}"),
        Err(e) => panic!("{text:?} wrote {written:?}, which does not read back: {e}"),
    }
});
