//! The tests of the end of the orphans, on a model of the tree.

use super::*;

/// A number without a space after it is a part of a PID, and 0 is
/// never a PID: `kill(0)` would reach the whole process group.
#[test]
fn the_children_list_gives_only_whole_pids_above_zero() {
    let pids = |list: &[u8]| child_pids(list).collect::<Vec<_>>();
    assert_eq!(pids(b"12 345 "), [12, 345]);
    assert_eq!(pids(b"12 345"), [12]);
    assert_eq!(pids(b"123"), Vec::<libc::pid_t>::new());
    assert_eq!(pids(b""), Vec::<libc::pid_t>::new());
    assert_eq!(pids(b"0 7 "), [7]);
    assert_eq!(pids(b"-1 x1 8 "), [8]);
    assert_eq!(pids(b"99999999999 9 "), [9]);
    assert_eq!(pids(b"  4  "), [4]);
}

/// A model of the children of the stub for [`end_tree`]. A process
/// dies one reap after its kill, unless it is `stuck` (an
/// uninterruptible sleep). When it dies, its own children come up to
/// the stub.
#[derive(Default)]
struct ModelTree {
    children: Vec<libc::pid_t>,
    killed: Vec<libc::pid_t>,
    reaped: Vec<libc::pid_t>,
    stuck: Vec<libc::pid_t>,
    /// The children of each process: they come up when it dies.
    below: Vec<(libc::pid_t, Vec<libc::pid_t>)>,
    /// The number of `expired` calls that answer false.
    time_left: usize,
    pauses: usize,
    read_error: bool,
}

impl OrphanTree for ModelTree {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.read_error {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        let text: String = self.children.iter().map(|p| format!("{p} ")).collect();
        let bytes = text.as_bytes();
        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn kill(&mut self, pid: libc::pid_t) {
        assert!(
            self.children.contains(&pid),
            "a kill of {pid}, which is no child"
        );
        self.killed.push(pid);
    }

    fn reap(&mut self, pid: libc::pid_t) -> bool {
        assert!(
            self.children.contains(&pid),
            "a reap of {pid}, which is no child"
        );
        if !self.killed.contains(&pid) || self.stuck.contains(&pid) {
            return false;
        }
        self.children.retain(|p| *p != pid);
        self.reaped.push(pid);
        if let Some((_, below)) = self.below.iter().find(|(p, _)| *p == pid) {
            self.children.extend(below.iter().copied());
        }
        true
    }

    fn expired(&mut self) -> bool {
        match self.time_left.checked_sub(1) {
            Some(left) => {
                self.time_left = left;
                false
            }
            None => true,
        }
    }

    fn pause(&mut self) {
        self.pauses += 1;
        assert!(self.pauses < 10_000, "end_tree waits without end");
    }
}

/// Each level of the tree comes up to the stub and dies: the
/// grandchildren of a killed process too.
#[test]
fn the_end_of_the_orphans_reaches_each_level_of_the_tree() {
    let mut tree = ModelTree {
        children: vec![10, 11],
        below: vec![(10, vec![20, 21]), (21, vec![30])],
        time_left: 100,
        ..ModelTree::default()
    };
    assert_eq!(end_tree(&mut tree), OrphanEnd::Done);
    let mut reaped = tree.reaped.clone();
    reaped.sort_unstable();
    assert_eq!(reaped, [10, 11, 20, 21, 30]);
    assert!(tree.children.is_empty());
}

/// A child that does not die (an uninterruptible sleep) does not hold
/// the stub without end: after the deadline, the result names the
/// children that are left, and each other child is reaped.
#[test]
fn the_end_of_the_orphans_stops_at_the_deadline() {
    let mut tree = ModelTree {
        children: vec![10, 11],
        stuck: vec![11],
        time_left: 50,
        ..ModelTree::default()
    };
    assert_eq!(end_tree(&mut tree), OrphanEnd::Left(1));
    assert_eq!(tree.reaped, [10]);
    assert!(tree.killed.contains(&11));
    assert!(tree.pauses > 0, "the loop must pause between two reads");
}

/// An empty list ends at once, and a list that cannot be read ends
/// with its own result.
#[test]
fn the_end_of_the_orphans_ends_on_an_empty_or_a_broken_list() {
    let mut empty = ModelTree::default();
    assert_eq!(end_tree(&mut empty), OrphanEnd::Done);
    assert!(empty.killed.is_empty());
    let mut broken = ModelTree {
        children: vec![10],
        read_error: true,
        ..ModelTree::default()
    };
    assert_eq!(end_tree(&mut broken), OrphanEnd::ReadFailed);
    assert!(broken.killed.is_empty());
}

#[test]
fn decimal_writes_the_digits_of_a_number() {
    let mut buf = [0u8; 20];
    assert_eq!(decimal(0, &mut buf), b"0");
    assert_eq!(decimal(7, &mut buf), b"7");
    assert_eq!(decimal(4096, &mut buf), b"4096");
    assert_eq!(
        decimal(usize::MAX, &mut buf),
        usize::MAX.to_string().as_bytes()
    );
}
