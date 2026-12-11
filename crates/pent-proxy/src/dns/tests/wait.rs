//! The wait of a query for a question: no deadline, a retry of the
//! client waits with the first query, and a TCP client that closes ends
//! its wait.

use super::*;
use crate::test_support::{eventually, Gate};
use std::sync::atomic::Ordering;
use tokio::io::AsyncWriteExt;

/// A DNS server whose questions go to a new [`Gate`], with an upstream
/// that answers.
async fn gated_server() -> Option<(DnsServer, Arc<Gate>, tokio::task::JoinHandle<()>)> {
    let (upstream, task) = fake_upstream("127.0.0.1:0").await?;
    let gate = Arc::new(Gate::default());
    let decider: Arc<dyn crate::DomainDecider> = Arc::clone(&gate) as _;
    let state = Arc::new(SharedState::new(Vec::new()).with_decider(Some(decider)));
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(3),
        ..Default::default()
    };
    Some((DnsServer::new(config, state).unwrap(), gate, task))
}

/// The resolver of a client sends the same query again on its own
/// timeout. The copy asks nothing and gets no reply of its own; the
/// reply to the first query, with the same ID, comes after the answer.
#[tokio::test]
async fn a_retry_of_a_waiting_query_waits_with_it() {
    let Some((server, gate, _upstream)) = gated_server().await else {
        return;
    };
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let bound = socket.local_addr().unwrap();
    let run = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_on(socket).await;
    });
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let query = build_test_dns_query("asked.example", rtype::A);
    client.send_to(&query, bound).await.unwrap();
    assert!(eventually(|| gate.calls.load(Ordering::SeqCst) == 1).await);
    client.send_to(&query, bound).await.unwrap();
    // No deadline: after the time of a resolver, nothing came back.
    let mut buf = [0u8; 512];
    let early = tokio::time::timeout(Duration::from_millis(500), client.recv(&mut buf)).await;
    assert!(early.is_err(), "a reply came before the answer");
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1, "the copy asked");

    gate.open.store(true, Ordering::SeqCst);
    let len = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf.get(..2), query.get(..2), "the reply has another ID");
    assert_eq!(rcode_of(&buf[..len]), rcode::NOERROR);
    let second = tokio::time::timeout(Duration::from_millis(300), client.recv(&mut buf)).await;
    assert!(second.is_err(), "the copy got a reply of its own");
    run.abort();
}

/// A TCP client that closes the connection while its query waits ends
/// the wait; the question itself stays open in pentd.
#[tokio::test]
async fn a_tcp_client_that_closes_ends_its_wait() {
    let Some((server, gate, _upstream)) = gated_server().await else {
        return;
    };
    let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
        crate::test_support::skip("this machine cannot bind a TCP socket on the loopback");
        return;
    };
    let bound = listener.local_addr().unwrap();
    let run = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_tcp_on(listener).await;
    });
    let query = build_test_dns_query("asked.example", rtype::A);
    let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    let mut stream = tokio::net::TcpStream::connect(bound).await.unwrap();
    stream.write_all(&framed).await.unwrap();
    assert!(eventually(|| gate.calls.load(Ordering::SeqCst) == 1).await);
    // The control: while the client is open, the query waits.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(gate.dropped.load(Ordering::SeqCst), 0, "the wait ended");
    drop(stream);
    assert!(
        eventually(|| gate.dropped.load(Ordering::SeqCst) == 1).await,
        "the wait did not end with the client"
    );
    run.abort();
}
