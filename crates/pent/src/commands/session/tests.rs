
use super::*;

/// Spawn `sh -c script`, or `None` (with a message) when there is no
/// `sh`.
fn spawn_sh(script: &str) -> Option<std::process::Child> {
    match std::process::Command::new("sh")
        .args(["-c", script])
        .spawn()
    {
        Ok(child) => Some(child),
        Err(error) => {
            eprintln!("skip: no sh: {error}");
            None
        }
    }
}

/// The drop asks the child to end first: a child that ends on
/// `SIGTERM` ends from it, before the grace time passes.
#[test]
fn the_cleanup_asks_the_child_to_end_first() {
    use std::os::unix::process::ExitStatusExt as _;
    let Some(mut child) = spawn_sh("sleep 30") else {
        return;
    };
    let start = std::time::Instant::now();
    drop(SessionCleanup::with_grace(
        child.id(),
        Duration::from_secs(5),
    ));
    let took = start.elapsed();
    let status = child.wait();
    assert!(
        matches!(&status, Ok(s) if s.signal() == Some(libc::SIGTERM)),
        "{status:?}"
    );
    assert!(took < Duration::from_secs(4), "the drop took {took:?}");
}

/// A child that ignores `SIGTERM` gets `SIGKILL` after the grace time,
/// not before.
#[test]
fn the_cleanup_kills_a_child_that_stays_after_the_grace() {
    use std::os::unix::process::ExitStatusExt as _;
    let Some(mut child) = spawn_sh("trap '' TERM; while :; do sleep 0.05; done") else {
        return;
    };
    // Let the shell set its trap.
    std::thread::sleep(Duration::from_millis(300));
    let start = std::time::Instant::now();
    drop(SessionCleanup::with_grace(
        child.id(),
        Duration::from_millis(500),
    ));
    let took = start.elapsed();
    let status = child.wait();
    assert!(
        matches!(&status, Ok(s) if s.signal() == Some(libc::SIGKILL)),
        "{status:?}"
    );
    assert!(took >= Duration::from_millis(500), "the drop took {took:?}");
}

/// `finish` keeps the child: the drop sends nothing.
#[test]
fn a_finished_cleanup_sends_nothing() {
    let Some(mut child) = spawn_sh("sleep 0.3") else {
        return;
    };
    SessionCleanup::with_grace(child.id(), Duration::from_millis(100)).finish();
    let status = child.wait();
    assert!(matches!(&status, Ok(s) if s.success()), "{status:?}");
}

#[test]
fn failed_wait_is_exit_code_one() {
    assert_eq!(failed_wait_status().code(), Some(1));
}

#[test]
fn root_is_a_broad_workspace() {
    assert!(is_broad_workspace(Path::new("/")));
    assert!(!is_broad_workspace(Path::new(
        "/definitely/not/home/pent-test"
    )));
}

#[tokio::test]
async fn forwarders_stop_and_drain_ends() {
    let (out_tx, out_rx) = tokio::sync::mpsc::unbounded_channel::<u32>();
    let (in_tx, in_rx) = tokio::sync::mpsc::unbounded_channel::<u32>();
    let stop = ForwardStop::default();
    forward_tokio(in_rx, out_tx.clone(), |v| v + 1, &stop);
    let (std_tx, std_rx) = std::sync::mpsc::channel::<u32>();
    forward_std(std_rx, out_tx, |v| v * 10);
    assert!(in_tx.send(1).is_ok());
    assert!(std_tx.send(2).is_ok());
    drop(std_tx);
    // The input sender stays open, as the proxy keeps its sender.
    let mut seen = Vec::new();
    let rest = drain(Some(out_rx), Duration::from_millis(100), &mut |v| {
        seen.push(v)
    })
    .await;
    assert!(rest.is_some(), "the tokio forwarder still runs");
    stop.stop();
    let rest = drain(rest, Duration::from_secs(5), &mut |v| seen.push(v)).await;
    assert!(rest.is_none(), "all senders are gone after the stop");
    seen.sort_unstable();
    assert_eq!(seen, vec![2, 20]);
}
