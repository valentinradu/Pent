//! The wait of a connection for a question: no deadline, and a client
//! that closes the connection ends its wait.

use super::*;
use crate::test_support::{eventually, Gate};
use std::sync::atomic::Ordering;

/// A connection to a name off the allowlist waits for the question with
/// no deadline. When the client closes the connection, the wait ends;
/// the question itself stays open in pentd.
#[tokio::test]
async fn a_client_that_closes_ends_its_wait() {
    let gate = Arc::new(Gate::default());
    let decider: Arc<dyn crate::DomainDecider> = Arc::clone(&gate) as _;
    let state = Arc::new(crate::SharedState::new(Vec::new()).with_decider(Some(decider)));
    let Some((proxy, _run)) = start_proxy(state, TcpProxyConfig::default()).await else {
        return;
    };
    let mut client = TcpStream::connect(proxy).await.unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    read_exact_in_time(&mut client, &mut greeting).await;
    client
        .write_all(&socks5_domain_request("asked.example", 443))
        .await
        .unwrap();
    assert!(eventually(|| gate.calls.load(Ordering::SeqCst) == 1).await);
    // The control: while the client is open, the connection waits.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(gate.dropped.load(Ordering::SeqCst), 0, "the wait ended");
    drop(client);
    assert!(
        eventually(|| gate.dropped.load(Ordering::SeqCst) == 1).await,
        "the wait did not end with the client"
    );
}
