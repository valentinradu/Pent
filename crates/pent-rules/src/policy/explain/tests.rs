//! A policy in plain words, and the changes between two versions.

use std::path::Path;

use super::*;
use crate::rule_file::project_policy;

fn body(text: &str) -> PolicyBody {
    project_policy(&format!("version = 2\n{text}"), Path::new("/p"), None).unwrap()
}

#[test]
fn a_policy_reads_as_plain_words() {
    let lines = describe(&body(
        "[files]\ndeny.read = [\"./.env\"]\ndeny.all = [\"./secret/**\"]\n\
         [network]\nonly = [\"*.crates.io\"]\ndefault = \"ask\"\n[localhost]\nonly = []\n",
    ));
    assert_eq!(
        lines,
        [
            "refuse reads of /p/.env",
            "refuse each access to /p/secret/**",
            "refuse each network access outside: *.crates.io",
            "refuse each localhost access",
            "ask for each network access that no line names",
        ]
    );
}

#[test]
fn a_change_that_gives_more_is_marked() {
    let old = body(
        "[files]\ndeny.read = [\"./.env\"]\n[network]\nonly = [\"a.com\"]\ndefault = \"deny\"\n",
    );
    let new = body(
        "[files]\ndeny.write = [\"./.env\"]\n[network]\nonly = [\"a.com\", \"b.com\"]\ndefault = \"ask\"\n[sockets]\nonly = []\n",
    );
    let list = changes(&old, &new);
    let removes: Vec<&str> = list
        .iter()
        .filter(|c| c.removes)
        .map(|c| c.text.as_str())
        .collect();
    let adds: Vec<&str> = list
        .iter()
        .filter(|c| !c.removes)
        .map(|c| c.text.as_str())
        .collect();
    assert_eq!(
        removes,
        [
            "no longer refuse reads of /p/.env",
            "let in the network b.com",
            "ask for each network access that no line names",
        ]
    );
    assert_eq!(
        adds,
        ["refuse writes of /p/.env", "refuse each socket access"]
    );
    assert!(changes(&new, &new).is_empty());
    // A removed `only` list and a removed default give more.
    let none = body("");
    assert!(changes(&old, &none).iter().all(|c| c.removes));
    assert!(changes(&none, &old).iter().all(|c| !c.removes));
}
