//! The temporary siblings (stand-ins): a new name such as `notes.txt~`
//! gets the answer of the file that it stands for.

use fuser::INodeNo;
use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::sys::{component, lock, open_path, stat_fd};
use super::Tree;

/// The names that a temporary sibling `name` can stand for, the longest
/// first: `.claude.json.tmp.123` stands for `.claude.json.tmp`,
/// `.claude.json` and `.claude`; `notes.txt~` for `notes.txt`; the swap
/// file `.notes.txt.swp` also for `notes.txt` and `notes`.
fn sibling_candidates(name: &[u8]) -> Vec<&[u8]> {
    let mut out: Vec<&[u8]> = Vec::new();
    dot_prefixes(name, &mut out);
    if let Some(rest) = name.strip_suffix(b"~") {
        out.push(rest);
    }
    if let Some(rest) = name.strip_prefix(b".") {
        dot_prefixes(rest, &mut out);
    }
    out.retain(|c| !c.is_empty() && *c != name && *c != b".");
    out.sort_by_key(|c| std::cmp::Reverse(c.len()));
    out.dedup();
    out
}

/// Push each part of `text` before a `.` that is not the first byte.
fn dot_prefixes<'a>(text: &'a [u8], out: &mut Vec<&'a [u8]>) {
    for (i, b) in text.iter().enumerate() {
        if *b == b'.' && i > 0 {
            if let Some(prefix) = text.get(..i) {
                out.push(prefix);
            }
        }
    }
}

impl Tree {
    /// Remember the new temporary sibling `path` of `target`.
    pub(super) fn keep_stand_in(&self, path: &Path, target: Option<PathBuf>) {
        if let Some(target) = target {
            lock(&self.stand_ins).insert(path.to_path_buf(), target);
        }
    }

    /// Forget the temporary sibling `path`: it was renamed or removed.
    pub(super) fn drop_stand_in(&self, path: &Path) {
        lock(&self.stand_ins).remove(path);
    }

    /// Fix the stand-ins after a rename of `from` to `to`. A stand-in
    /// holds only for the file that the program made under its name:
    ///
    /// - A failed rename gives `to` back its stand-in of before the call
    ///   (`before`), so the check of the rename leaves no new stand-in.
    /// - After a rename, `from`, `to` and each path below them hold other
    ///   files, so their stand-ins go.
    /// - `to` keeps the stand-in of the check of the rename only when the
    ///   moved file had that answer already (`answer`: the target of the
    ///   stand-in of `from`, or `from` itself). Else a file that the
    ///   program can only delete gets the answer of another name.
    pub(super) fn move_stand_ins(
        &self,
        from: &Path,
        to: &Path,
        answer: &Path,
        before: Option<PathBuf>,
        done: bool,
        exchange: bool,
    ) {
        let mut stand_ins = lock(&self.stand_ins);
        if !done {
            match before {
                Some(target) => stand_ins.insert(to.to_path_buf(), target),
                None => stand_ins.remove(to),
            };
            return;
        }
        let kept = stand_ins
            .get(to)
            .filter(|target| !exchange && target.as_path() == answer)
            .cloned();
        stand_ins.retain(|path, _| !path.starts_with(from) && !path.starts_with(to));
        if let Some(target) = kept {
            stand_ins.insert(to.to_path_buf(), target);
        }
    }

    /// The file whose answer the new name `name` in the directory `dir`
    /// gets: the longest candidate (see [`sibling_candidates`]) that is a
    /// regular file in the directory, or that a grant lets the program
    /// write.
    pub(super) fn sibling_target(&self, dir: INodeNo, name: &OsStr) -> Option<PathBuf> {
        let policy = self.policy.as_ref()?;
        let dir_path = self.path(dir).ok()?;
        let dir_fd = self.fd(dir).ok()?;
        for candidate in sibling_candidates(name.as_bytes()) {
            let candidate = OsStr::from_bytes(candidate);
            let target = dir_path.join(candidate);
            let is_file = component(candidate)
                .ok()
                .and_then(|c| open_path(dir_fd.as_fd(), &c).ok())
                .and_then(|fd| stat_fd(fd.as_fd()).ok())
                .is_some_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFREG);
            let writable = policy.grants.rights_in_area(&target, &policy.private_above)
                & crate::linux_landlock::access::WRITE_FILE
                != 0;
            if is_file || writable {
                return Some(target);
            }
        }
        None
    }
}
