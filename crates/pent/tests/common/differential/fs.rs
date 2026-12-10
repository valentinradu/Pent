//! The filesystem table: the rules of a key against the kernel.

use super::{Access, Verdict};

/// One row of [`FS_CASES`]: a profile, a path and an access.
#[derive(Debug, Clone, Copy)]
pub struct FsCase {
    /// The name of the row. It is in each failure message.
    pub id: &'static str,
    /// The profile text. The test writes it as the draft and trusts it.
    pub profile: &'static str,
    /// The path of the access. A path that starts with `ws/` is below the
    /// workspace; every other path is below the home directory.
    pub target: &'static str,
    /// What the program does with the path.
    pub access: Access,
    /// What the profile says. The test compares it with the kernel.
    pub verdict: Verdict,
    /// True when the path must not exist before the run. The program then
    /// makes it.
    pub make_in_run: bool,
    /// A symbolic link to make before the run: the link and its target,
    /// both below the home directory.
    pub symlink: Option<(&'static str, &'static str)>,
    /// The identifier of the disagreement, when pent has one here.
    pub open: Option<&'static str>,
}

/// The default row. Each row of the table changes only the fields that it
/// needs.
const FS: FsCase = FsCase {
    id: "",
    profile: "",
    target: "",
    access: Access::Read,
    verdict: Verdict::Allow,
    make_in_run: false,
    symlink: None,
    open: None,
};

// ── The profiles of the filesystem table ─────────────────────────────────

/// A rule on one file.
const P_FILE: &str = "[filesystem]\nread = [\"~/data/one.txt\"]\n";
/// A rule on one directory.
const P_DIR: &str = "[filesystem]\nread = [\"~/data\"]\n";
/// A path with a space.
const P_SPACE: &str = "[filesystem]\nread = [\"~/a b.txt\"]\n";
/// A path with a quotation mark.
const P_QUOTE: &str = "[filesystem]\nread = [\"~/q\\\"uote.txt\"]\n";
/// A path with a newline.
const P_NEWLINE: &str = "[filesystem]\nread = [\"~/nl\\nline.txt\"]\n";
/// A path that is not ASCII.
const P_UNICODE: &str = "[filesystem]\nread = [\"~/héllo-日本.txt\"]\n";
/// A rule on a symbolic link.
const P_SYMLINK: &str = "[filesystem]\nread = [\"~/link.txt\"]\n";
/// A relative entry. It resolves against the workspace.
const P_RELATIVE: &str = "[filesystem]\nread = [\"rel.txt\"]\n";
/// The whole home directory.
const P_TILDE: &str = "[filesystem]\nread = [\"~\"]\n";
/// A read-only directory.
const P_RO: &str = "[filesystem]\nread = [\"~/ro\"]\n";
/// A read-write directory.
const P_RW: &str = "[filesystem]\nread_write = [\"~/rw\"]\n";
/// A read-write directory that does not exist when the run starts.
const P_MADE: &str = "[filesystem]\nread_write = [\"~/made\"]\n";
/// A directory of executables.
const P_EXEC: &str = "[filesystem]\nexecute = [\"~/bin\"]\n";
/// The same directory with a read rule only.
const P_EXEC_READ_ONLY: &str = "[filesystem]\nread = [\"~/bin\"]\n";
/// One Unix socket of a directory.
const P_SOCKET: &str =
    "[filesystem]\nread = [\"~/sock\"]\nunix_sockets = [\"~/sock/allowed.sock\"]\n";
/// A rule that covers another rule.
const P_COVER: &str = "[filesystem]\nread_write = [\"~/cov\"]\nread = [\"~/cov/f.txt\"]\n";
/// A profile with no rule.
const P_EMPTY: &str = "";
/// A profile with a network rule only.
const P_NET_ONLY: &str = "[network]\ndomains = [\"example.com\"]\n";

/// The profile against the kernel: one row for each profile shape and each
/// access kind.
///
/// Each shape has a row that the profile allows and a row that the profile
/// denies, so each denial has its positive control in the same table.
pub const FS_CASES: &[FsCase] = &[
    // A rule on one file.
    FsCase {
        id: "file-rule-the-named-file",
        profile: P_FILE,
        target: "data/one.txt",
        ..FS
    },
    FsCase {
        id: "file-rule-a-sibling",
        profile: P_FILE,
        target: "data/two.txt",
        verdict: Verdict::Deny,
        ..FS
    },
    // A rule on one directory.
    FsCase {
        id: "dir-rule-a-child",
        profile: P_DIR,
        target: "data/one.txt",
        ..FS
    },
    FsCase {
        id: "dir-rule-a-deep-child",
        profile: P_DIR,
        target: "data/x/y/z.txt",
        ..FS
    },
    FsCase {
        id: "dir-rule-another-directory",
        profile: P_DIR,
        target: "other/one.txt",
        verdict: Verdict::Deny,
        ..FS
    },
    // A path with a space.
    FsCase {
        id: "space-the-named-file",
        profile: P_SPACE,
        target: "a b.txt",
        ..FS
    },
    FsCase {
        id: "space-a-sibling",
        profile: P_SPACE,
        target: "a c.txt",
        verdict: Verdict::Deny,
        ..FS
    },
    // A path with a quotation mark.
    FsCase {
        id: "quote-the-named-file",
        profile: P_QUOTE,
        target: "q\"uote.txt",
        ..FS
    },
    FsCase {
        id: "quote-a-sibling",
        profile: P_QUOTE,
        target: "quiet.txt",
        verdict: Verdict::Deny,
        ..FS
    },
    // A path with a newline.
    FsCase {
        id: "newline-the-named-file",
        profile: P_NEWLINE,
        target: "nl\nline.txt",
        ..FS
    },
    FsCase {
        id: "newline-a-sibling",
        profile: P_NEWLINE,
        target: "nlXline.txt",
        verdict: Verdict::Deny,
        ..FS
    },
    // A path that is not ASCII.
    FsCase {
        id: "unicode-the-named-file",
        profile: P_UNICODE,
        target: "héllo-日本.txt",
        ..FS
    },
    FsCase {
        id: "unicode-a-sibling",
        profile: P_UNICODE,
        target: "hello-nippon.txt",
        verdict: Verdict::Deny,
        ..FS
    },
    // A symbolic link. The entry names the link, and the rule must give
    // the file (DIFF-2).
    FsCase {
        id: "symlink-the-named-link",
        profile: P_SYMLINK,
        target: "link.txt",
        symlink: Some(("link.txt", "real.txt")),
        ..FS
    },
    // The same file under its own name. Landlock binds a rule to an
    // inode, so a rule that gives the file through the link gives the
    // file under each name that reaches it. The access is the same
    // content, and the user named that content.
    FsCase {
        id: "symlink-the-target-by-its-own-name",
        profile: P_SYMLINK,
        target: "real.txt",
        symlink: Some(("link.txt", "real.txt")),
        ..FS
    },
    // A relative entry.
    FsCase {
        id: "relative-the-named-file-in-the-workspace",
        profile: P_RELATIVE,
        target: "ws/rel.txt",
        ..FS
    },
    FsCase {
        id: "relative-the-same-name-in-the-home-directory",
        profile: P_RELATIVE,
        target: "rel.txt",
        verdict: Verdict::Deny,
        ..FS
    },
    // The whole home directory.
    FsCase {
        id: "tilde-a-file-of-the-home-directory",
        profile: P_TILDE,
        target: "secret.txt",
        ..FS
    },
    FsCase {
        id: "tilde-does-not-reach-the-root",
        profile: P_TILDE,
        target: "../outside.txt",
        verdict: Verdict::Deny,
        ..FS
    },
    // A path that the program makes.
    FsCase {
        id: "made-in-the-run-write",
        profile: P_MADE,
        target: "made/sub/n.txt",
        access: Access::Write,
        make_in_run: true,
        ..FS
    },
    FsCase {
        id: "made-in-the-run-outside-the-rule",
        profile: P_MADE,
        target: "unmade/sub/n.txt",
        access: Access::Write,
        verdict: Verdict::Deny,
        make_in_run: true,
        ..FS
    },
    // Read.
    FsCase {
        id: "read-rule-read",
        profile: P_RO,
        target: "ro/f.txt",
        ..FS
    },
    FsCase {
        id: "read-rule-write",
        profile: P_RO,
        target: "ro/f.txt",
        access: Access::Write,
        verdict: Verdict::Deny,
        ..FS
    },
    // Read and write.
    FsCase {
        id: "read-write-rule-read",
        profile: P_RW,
        target: "rw/f.txt",
        ..FS
    },
    FsCase {
        id: "read-write-rule-write",
        profile: P_RW,
        target: "rw/f.txt",
        access: Access::Write,
        ..FS
    },
    // A `read_write` rule on a directory keeps the right to run a file of
    // that directory. Only a `read` rule loses it (DIFF-4).
    FsCase {
        id: "read-write-rule-run",
        profile: P_RW,
        target: "rw/f.txt",
        access: Access::Execute,
        ..FS
    },
    // Execute.
    FsCase {
        id: "execute-rule-run",
        profile: P_EXEC,
        target: "bin/tool",
        access: Access::Execute,
        ..FS
    },
    FsCase {
        id: "execute-rule-read",
        profile: P_EXEC,
        target: "bin/tool",
        ..FS
    },
    FsCase {
        id: "execute-rule-write",
        profile: P_EXEC,
        target: "bin/tool",
        access: Access::Write,
        verdict: Verdict::Deny,
        ..FS
    },
    FsCase {
        id: "read-rule-does-not-run",
        profile: P_EXEC_READ_ONLY,
        target: "bin/tool",
        access: Access::Execute,
        verdict: Verdict::Deny,
        ..FS
    },
    // A Unix socket.
    FsCase {
        id: "unix-socket-the-named-socket",
        profile: P_SOCKET,
        target: "sock/allowed.sock",
        access: Access::UnixSocket,
        ..FS
    },
    FsCase {
        id: "unix-socket-another-socket-of-the-same-directory",
        profile: P_SOCKET,
        target: "sock/other.sock",
        access: Access::UnixSocket,
        verdict: Verdict::Deny,
        ..FS
    },
    // A rule that covers another rule.
    FsCase {
        id: "cover-the-inner-file-reads",
        profile: P_COVER,
        target: "cov/f.txt",
        ..FS
    },
    FsCase {
        id: "cover-the-wider-rule-wins-for-the-write",
        profile: P_COVER,
        target: "cov/f.txt",
        access: Access::Write,
        ..FS
    },
    FsCase {
        id: "cover-a-sibling-of-the-inner-file-writes",
        profile: P_COVER,
        target: "cov/other.txt",
        access: Access::Write,
        ..FS
    },
    // A profile with no rule.
    FsCase {
        id: "empty-profile-the-home-directory",
        profile: P_EMPTY,
        target: "secret.txt",
        verdict: Verdict::Deny,
        ..FS
    },
    FsCase {
        id: "empty-profile-the-workspace-stays-read-write",
        profile: P_EMPTY,
        target: "ws/w.txt",
        access: Access::Write,
        ..FS
    },
    // A profile with a network rule only.
    FsCase {
        id: "network-only-profile-the-home-directory",
        profile: P_NET_ONLY,
        target: "secret.txt",
        verdict: Verdict::Deny,
        ..FS
    },
    FsCase {
        id: "network-only-profile-the-workspace-stays-read-write",
        profile: P_NET_ONLY,
        target: "ws/w.txt",
        access: Access::Write,
        ..FS
    },
];

/// The rows of `cases` that have no open disagreement.
#[must_use]
pub fn fs_closed() -> Vec<&'static FsCase> {
    FS_CASES.iter().filter(|c| c.open.is_none()).collect()
}

/// The rows of [`FS_CASES`] with these names.
///
/// A test of a closed finding names its rows, so the test keeps its rows
/// after the fix closes the finding.
///
/// # Panics
/// Panics when a name is not in the table.
#[must_use]
pub fn fs_rows(ids: &[&str]) -> Vec<&'static FsCase> {
    let rows: Vec<&'static FsCase> = FS_CASES.iter().filter(|c| ids.contains(&c.id)).collect();
    assert_eq!(
        rows.len(),
        ids.len(),
        "FS_CASES does not hold each row of {ids:?}"
    );
    rows
}
