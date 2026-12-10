//! The table: the rules and the kernel agree on each row, and the lists
//! of the table name real rows.

use crate::common::e2e::TestResult;
use crate::differential::{fs_closed, FS_CASES};
use crate::rules::HELD_BACK_ROWS;
use crate::run::{ready, run_rows};

/// Every row of the table without an open disagreement: the result of
/// a real `pent run` is the result that the rules state.
#[test]
fn the_rules_and_the_kernel_agree() -> TestResult {
    let test = "fs_rules_vs_kernel";
    if !ready(test) {
        return Ok(());
    }
    run_rows(test, &fs_closed())
}

/// Each row of [`HELD_BACK_ROWS`] names a row of the table.
#[test]
fn each_held_back_row_names_a_row() {
    for (id, _) in HELD_BACK_ROWS {
        assert!(
            FS_CASES.iter().any(|c| c.id == *id),
            "HELD_BACK_ROWS names {id:?}, and FS_CASES has no such row"
        );
    }
}

/// The table must stay a table: a row with an open disagreement needs
/// its own ignored test, else the disagreement is silent.
#[test]
fn every_open_row_has_a_test() {
    let mut ids: Vec<&str> = FS_CASES.iter().filter_map(|c| c.open).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(
        ids,
        Vec::<&str>::new(),
        "a row of FS_CASES names a disagreement without an ignored test \
             in this file"
    );
}
