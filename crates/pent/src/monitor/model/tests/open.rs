//! The tests of `space`: the editor for the file of a request.

use super::*;

#[test]
fn space_opens_the_file_of_the_selected_request() {
    let mut m = model_with(vec![read(1, "cargo", "/h/r/a", "/h/r")]);
    let actions = m.key(Key::Char(' '));
    assert!(
        matches!(actions.as_slice(), [Action::Open(p)] if p == std::path::Path::new("/h/r/a")),
        "{actions:?}"
    );
    // A port names no file: the key only says so.
    let mut m = model_with(vec![port(2, "psql", 5432)]);
    assert!(m.key(Key::Char(' ')).is_empty());
    assert_eq!(m.status(), Some("this request names no file"));
}
