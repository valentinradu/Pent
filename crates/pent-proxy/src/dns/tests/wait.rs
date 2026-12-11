//! The wait of a query for a question: no deadline, a retry of the
//! client waits with the first query, and a TCP client that closes ends
//! its wait.

use super::*;
use crate::test_support::{eventually, Gate};
use std::sync::atomic::Ordering;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A DNS server whose questions go to a new [`Gate`], with an upstream
/// that answers.
async fn gated_server() -> Option<(DnsServer, Arc<Gate>, tokio::task::JoinHandle<()>)> {
    gated_server_with(Duration::from_secs(60)).await
}

/// [`gated_server`] with the UDP wait `udp_wait`.
async fn gated_server_with(
    udp_wait: Duration,
) -> Option<(DnsServer, Arc<Gate>, tokio::task::JoinHandle<()>)> {
    let (upstream, task) = fake_upstream("127.0.0.1:0").await?;
    let gate = Arc::new(Gate::default());
    let decider: Arc<dyn crate::DomainDecider> = Arc::clone(&gate) as _;
    let state = Arc::new(SharedState::new(Vec::new()).with_decider(Some(decider)));
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(3),
        udp_wait,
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

/// UDP gives no sign that the resolver of the client stopped. So a UDP
/// query waits at most `udp_wait`, then gets `SERVFAIL`, and its wait (and
/// its slot) ends; the question stays open in pentd (RN-19).
#[tokio::test]
async fn a_udp_query_waits_at_most_the_udp_wait() {
    let Some((server, gate, _upstream)) = gated_server_with(Duration::from_millis(400)).await
    else {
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
    let mut buf = [0u8; 512];
    let len = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
        .await
        .expect("no reply after the UDP wait")
        .unwrap();
    assert_eq!(buf.get(..2), query.get(..2), "the reply has another ID");
    assert_eq!(rcode_of(&buf[..len]), rcode::SERVFAIL);
    assert!(
        eventually(|| gate.dropped.load(Ordering::SeqCst) == 1).await,
        "the wait did not end"
    );
    run.abort();
}

/// A TCP client that closes the connection while its query waits ends
/// the wait, also with a second query that the server did not read yet;
/// the question itself stays open in pentd.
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
    // glibc writes two queries (A and AAAA) before it reads: the second
    // waits in the socket while the first waits for the question.
    let mut two = framed.clone();
    two.extend_from_slice(&framed);
    stream.write_all(&two).await.unwrap();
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

/// A TCP client can half-close its socket (`shutdown(SHUT_WR)`) and still
/// read the reply. Only the wait for a question races with the close, so
/// the answer of a listed name, which comes from a slow upstream, still
/// reaches the client.
#[tokio::test]
async fn a_half_closed_tcp_client_gets_the_answer_of_a_listed_name() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _events) = server_with_upstream(upstream, &[SLOW_NAME]);
    let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
        crate::test_support::skip("this machine cannot bind a TCP socket on the loopback");
        return;
    };
    let bound = listener.local_addr().unwrap();
    let run = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_tcp_on(listener).await;
    });
    let query = build_test_dns_query(SLOW_NAME, rtype::A);
    let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    let mut stream = tokio::net::TcpStream::connect(bound).await.unwrap();
    stream.write_all(&framed).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut len = [0u8; 2];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len)).await;
    assert!(
        matches!(read, Ok(Ok(_))),
        "no reply after a half-close: {read:?}"
    );
    let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(rcode_of(&reply), rcode::NOERROR);
    run.abort();
}

/// The UDP loop never waits for a slot: when each slot is taken (here the
/// one slot, by a query to a slow upstream), the next query gets SERVFAIL
/// at once, and the loop goes on.
#[tokio::test]
async fn a_full_udp_server_answers_servfail_at_once() {
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let state = Arc::new(
        SharedState::new(vec![SLOW_NAME.to_string(), "fast.example".to_string()])
            .with_question_limit(0),
    );
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(3),
        max_concurrent_queries: 1,
        ..Default::default()
    };
    let server = DnsServer::new(config, state).unwrap();
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let bound = socket.local_addr().unwrap();
    let run = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_on(socket).await;
    });
    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let slow = build_test_dns_query(SLOW_NAME, rtype::A);
    client.send_to(&slow, bound).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut fast = build_test_dns_query("fast.example", rtype::A);
    if let Some(id) = fast.get_mut(..2) {
        id.copy_from_slice(&[0x55, 0xaa]);
    }
    client.send_to(&fast, bound).await.unwrap();
    let mut buf = [0u8; 512];
    let len = tokio::time::timeout(Duration::from_millis(700), client.recv(&mut buf))
        .await
        .expect("the full server did not answer at once")
        .unwrap();
    assert_eq!(
        buf.get(..2),
        Some(&[0x55, 0xaa][..]),
        "the first reply is not for the second query"
    );
    assert_eq!(rcode_of(&buf[..len]), rcode::SERVFAIL);
    run.abort();
}
