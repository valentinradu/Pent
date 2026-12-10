//! The tests of the serve loops: the bind, the concurrent queries, the
//! shutdown, and the TCP server with its limits.

use super::*;

#[tokio::test]
async fn test_dns_server_binds_to_port() {
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(), // OS assigns port
        ..Default::default()
    };

    // Pre-bind to get the actual port
    let Some(socket) = udp_bind_or_skip(&config.bind_addr.to_string()).await else {
        return;
    };
    let bound_addr = socket.local_addr().unwrap();
    drop(socket);

    let config = DnsServerConfig {
        bind_addr: bound_addr,
        ..Default::default()
    };
    let server = DnsServer::new(config.clone(), state).unwrap();

    // Start server in background
    let handle = tokio::spawn(async move { server.run().await });

    // Give server time to start
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // The proof is an answer, not a connect: a UDP connect to a port
    // that nothing serves also succeeds.
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        handle.abort();
        return;
    };
    let query = build_test_dns_query("blocked.example", 1);
    socket.send_to(&query, config.bind_addr).await.unwrap();
    let mut buf = [0u8; 512];
    let answer =
        tokio::time::timeout(std::time::Duration::from_secs(2), socket.recv(&mut buf)).await;
    handle.abort();
    let Ok(Ok(len)) = answer else {
        panic!("the DNS server did not answer the query");
    };
    assert!(len >= 12, "the answer is shorter than a DNS header");
    assert_eq!(&buf[0..2], &query[0..2], "the answer has the query id");
    assert_eq!(buf[2] & 0x80, 0x80, "the answer has the response bit");
}

#[tokio::test]
async fn test_dns_server_handles_concurrent_queries() {
    use crate::SharedState;
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let state = Arc::new(SharedState::new(vec!["*.example.com".to_string()]));

    // Pre-bind to get a free port.
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let bound_addr = socket.local_addr().unwrap();
    drop(socket);

    let config = DnsServerConfig {
        bind_addr: bound_addr,
        upstream: Some(vec![upstream]),
        resolve_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let server = DnsServer::new(config.clone(), state).unwrap();

    let handle = tokio::spawn(async move { server.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    /// Send one query and wait for the answer. Returns the answer.
    async fn ask(addr: SocketAddr, name: &str) -> Option<Vec<u8>> {
        let socket = udp_bind_or_skip("127.0.0.1:0").await?;
        let query = build_test_dns_query(name, rtype::A);
        socket.send_to(&query, addr).await.ok()?;
        let mut buf = [0u8; 512];
        let got = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buf)).await;
        match got {
            Ok(Ok(len)) => buf.get(..len).map(<[u8]>::to_vec),
            _ => None,
        }
    }

    // One query for which the upstream waits one second, and nine
    // queries that the upstream answers at once.
    let addr = config.bind_addr;
    let slow = tokio::spawn(async move { ask(addr, SLOW_NAME).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let fast: Vec<_> = (0..9)
        .map(|_| tokio::spawn(async move { ask(addr, "fast.example.com").await }))
        .collect();

    let start = std::time::Instant::now();
    let mut answered = 0;
    for task in fast {
        if matches!(task.await, Ok(Some(ref answer)) if rcode_of(answer) == rcode::NOERROR) {
            answered += 1;
        }
    }
    let fast_time = start.elapsed();

    // The nine fast answers come back while the slow one still waits.
    // A server that handles one query at a time needs more than the
    // second of the slow query.
    assert_eq!(answered, 9, "the server answered {answered} of 9 queries");
    assert!(
        fast_time < Duration::from_millis(800),
        "a slow query blocked the others: the fast answers took {fast_time:?}"
    );

    // The slow query gets its answer too.
    let slow = slow.await;
    handle.abort();
    let Ok(Some(answer)) = slow else {
        panic!("the server lost the slow query");
    };
    assert_eq!(rcode_of(&answer), rcode::NOERROR);
}

#[tokio::test]
async fn test_dns_server_graceful_shutdown() {
    use crate::SharedState;
    // Pre-bind to get port
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let bound_addr = socket.local_addr().unwrap();
    drop(socket);

    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]));
    let config = DnsServerConfig {
        bind_addr: bound_addr,
        ..Default::default()
    };
    let server = DnsServer::new(config, state).unwrap();

    let handle = tokio::spawn(async move { server.run().await });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Abort the server (simulating shutdown)
    handle.abort();
    let result = handle.await;

    // Should have been cancelled
    assert!(result.is_err());
}

#[tokio::test]
async fn test_dns_server_bind_address_in_use() {
    use crate::SharedState;
    // Pre-bind to get a specific port
    let Some(socket) = udp_bind_or_skip("127.0.0.1:0").await else {
        return;
    };
    let bound_addr = socket.local_addr().unwrap();
    // Keep socket bound to cause conflict

    let state = Arc::new(SharedState::new(vec![]));
    let config = DnsServerConfig {
        bind_addr: bound_addr, // Same port
        ..Default::default()
    };
    let server = DnsServer::new(config, state).unwrap();

    let result = server.run().await;
    assert!(result.is_err());

    drop(socket);
}

/// The TCP server closes a connection that sends nothing, and it
/// refuses a connection above the limit. Without the limit one client
/// could hold every connection slot.
#[tokio::test]
async fn the_tcp_server_closes_an_empty_connection_and_holds_its_limit() {
    use tokio::io::AsyncReadExt;
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::test_support::skip("this machine cannot bind a TCP socket on the loopback");
            return;
        }
        Err(err) => panic!("Failed to bind TCP listener for test: {err}"),
    };
    let Ok(bound) = listener.local_addr() else {
        panic!("the listener of the test must have an address");
    };
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    use crate::SharedState;
    let state = Arc::new(SharedState::new(vec!["example.com".to_string()]).with_question_limit(0));
    let config = DnsServerConfig {
        upstream: Some(vec![upstream]),
        // One connection at a time.
        max_concurrent_queries: 1,
        ..Default::default()
    };
    let Ok(server) = DnsServer::new(config, state) else {
        panic!("DnsServer::new must accept the configuration");
    };
    let run = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_tcp_on(listener).await;
    });

    // The first connection stays open and holds the only slot.
    let mut held = tokio::net::TcpStream::connect(bound).await.unwrap();
    // Wait until the server took the connection and the permit.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // The second connection is above the limit: the server closes it.
    let mut extra = tokio::net::TcpStream::connect(bound).await.unwrap();
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), extra.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0))),
        "the server must close the connection above the limit: {read:?}"
    );

    // The first connection closes with no query, and the server frees
    // the slot, so a new connection gets served.
    drop(held);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let third = tokio::net::TcpStream::connect(bound).await;
    assert!(third.is_ok(), "the server must accept a new connection");
    held = third.unwrap();
    drop(held);
    run.abort();
}

/// The TCP server answers a query with the two-byte length prefix, and
/// it closes the connection when the client sends a response.
#[tokio::test]
async fn the_tcp_server_answers_and_closes_on_a_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::test_support::skip("this machine cannot bind a TCP socket on the loopback");
            return;
        }
        Err(err) => panic!("Failed to bind TCP listener for test: {err}"),
    };
    let Ok(bound) = listener.local_addr() else {
        panic!("the listener of the test must have an address");
    };
    let Some((upstream, _task)) = fake_upstream("127.0.0.1:0").await else {
        return;
    };
    let (server, _state, _rx) = server_with_upstream(upstream, &["example.com"]);
    let run = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_tcp_on(listener).await;
    });

    let query = build_test_dns_query("example.com", rtype::A);
    let mut stream = tokio::net::TcpStream::connect(bound).await.unwrap();
    let mut framed = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    stream.write_all(&framed).await.unwrap();
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.unwrap();
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(rcode_of(&answer), rcode::NOERROR);

    // A message with the QR bit closes the connection.
    let mut response = build_test_dns_query("example.com", rtype::A);
    response[2] = FLAG_QR;
    let mut framed = u16::try_from(response.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(&response);
    stream.write_all(&framed).await.unwrap();
    let mut tail = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tail)).await;
    assert!(
        matches!(read, Ok(Ok(0))),
        "the server must close the connection: {read:?}"
    );
    run.abort();
}

/// A client that closes the connection in the middle of the length
/// prefix must not stop the server, and it must not hold its place.
/// The next client gets its answer on a new connection.
///
/// The server of the test serves one connection at a time
/// (`max_concurrent_queries` is 1). Thus the test sees the end of the
/// broken connection: the next connection gets an answer only when the
/// server gave the place of the broken connection back.
#[tokio::test]
async fn a_broken_length_prefix_does_not_stop_the_tcp_server() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
        crate::test_support::skip("this machine cannot bind a TCP socket on the loopback");
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        crate::test_support::skip("this machine gives no address for a TCP listener");
        return;
    };
    let state = Arc::new(SharedState::new(vec!["allowed.com".to_string()]).with_question_limit(0));
    let config = DnsServerConfig {
        max_concurrent_queries: 1,
        ..Default::default()
    };
    let server = DnsServer::new(config, state).unwrap();
    let task = tokio::spawn(async move {
        // The task ends with the test; its result does not matter here.
        let _ = server.run_tcp_on(listener).await;
    });

    // One byte of the two-byte length prefix, then the close.
    let mut broken = tokio::net::TcpStream::connect(addr).await.unwrap();
    broken.write_all(&[0x00]).await.unwrap();
    drop(broken);

    // A new connection with a complete query. The name is not on the
    // allowlist, thus the server answers REFUSED and asks no upstream.
    let query = build_test_dns_query("blocked.example", rtype::A);
    let mut request = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    request.extend_from_slice(&query);

    let mut answer = None;
    // The server ends the broken connection in its own task. The test
    // gives it up to two seconds for that.
    for _ in 0..20u32 {
        let Ok(mut client) = tokio::net::TcpStream::connect(addr).await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if client.write_all(&request).await.is_err() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        let mut len_buf = [0u8; 2];
        let read = client.read_exact(&mut len_buf);
        let complete = matches!(
            tokio::time::timeout(Duration::from_millis(100), read).await,
            Ok(Ok(_))
        );
        if !complete {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        let mut response = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
        let read = client.read_exact(&mut response);
        assert!(
            tokio::time::timeout(Duration::from_secs(5), read)
                .await
                .is_ok(),
            "the answer is shorter than its length"
        );
        answer = Some(response);
        break;
    }

    let Some(response) = answer else {
        task.abort();
        panic!("the server gave no answer after the broken connection");
    };
    assert_eq!(rcode_of(&response), rcode::REFUSED);
    assert_eq!(response.get(..2), query.get(..2), "another transaction");

    task.abort();
}
