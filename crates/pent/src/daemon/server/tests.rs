
use super::*;

#[test]
fn a_merged_connection_starts_the_idle_time_again() {
    use super::super::hub::Activity;
    let t0 = tokio::time::Instant::now();
    let later = t0 + Duration::from_secs(4);
    let mut last = 0;
    let idle = Activity::default();
    assert_eq!(next_idle(Some(t0), idle, &mut last, false, later), Some(t0));
    // A connection opened and closed between two looks: the channel
    // shows only an idle state, but `opened` moved.
    let merged = Activity {
        opened: 1,
        ..Activity::default()
    };
    assert_eq!(
        next_idle(Some(t0), merged, &mut last, false, later),
        Some(later)
    );
    assert_eq!(last, 1);
    // A live connection keeps pentd alive, and a holder never idles.
    let live = Activity {
        connections: 1,
        opened: 2,
        ..Activity::default()
    };
    assert_eq!(next_idle(Some(t0), live, &mut last, false, later), None);
    assert_eq!(next_idle(Some(t0), idle, &mut last, true, later), None);
}

/// The check of `pentd.sock` and `agent.sock`: a peer of the same user
/// passes, and the same peer fails for another user.
#[tokio::test]
async fn only_the_same_user_may_talk_to_pentd() -> std::io::Result<()> {
    let (ours, _theirs) = tokio::net::UnixStream::pair()?;
    let own = pent_settings::current_uid();
    assert!(super::super::is_same_user(&ours, own));
    assert!(!super::super::is_same_user(&ours, own.wrapping_add(1)));
    Ok(())
}

#[test]
fn bind_refuses_a_file_that_is_not_a_socket() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let path = tmp.path().join("pentd.sock");
    std::fs::write(&path, "x")?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = rt.block_on(async { bind(&path).map(drop) });
    assert!(matches!(result, Err(DaemonError::NotASocket { .. })));
    assert_eq!(std::fs::read_to_string(&path)?, "x");
    Ok(())
}
