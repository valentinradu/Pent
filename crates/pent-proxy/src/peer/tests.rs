//! The tests of the end of a client.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A connected pair: the client side and the server side.
async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

#[tokio::test]
async fn a_close_of_the_client_ends_the_wait() {
    let (client, server) = pair().await;
    // The control: while the client is open, the wait goes on.
    let early = tokio::time::timeout(Duration::from_millis(200), super::closed(&server)).await;
    assert!(early.is_err(), "the wait ended with an open client");
    drop(client);
    let late = tokio::time::timeout(Duration::from_secs(5), super::closed(&server)).await;
    assert!(late.is_ok(), "the wait did not see the close");
}

/// Data of the client does not end the wait, and the server still reads
/// it after the wait.
#[tokio::test]
async fn data_of_the_client_keeps_the_wait() {
    let (mut client, mut server) = pair().await;
    client.write_all(b"x").await.unwrap();
    let wait = tokio::time::timeout(Duration::from_millis(300), super::closed(&server)).await;
    assert!(wait.is_err(), "the wait ended on data");
    client.write_all(b"y").await.unwrap();
    let wait = tokio::time::timeout(Duration::from_millis(300), super::closed(&server)).await;
    assert!(wait.is_err(), "the wait ended on more data");
    let mut buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut buf))
        .await
        .expect("the read of the server did not see the data")
        .unwrap();
    assert_eq!(&buf, b"xy");
}

/// A client that sent data that the server did not read yet (the body of
/// a request, a second DNS query), then closes: the close ends the wait.
#[tokio::test]
async fn a_close_after_data_ends_the_wait() {
    let (mut client, server) = pair().await;
    client.write_all(b"POST body").await.unwrap();
    let early = tokio::time::timeout(Duration::from_millis(200), super::closed(&server)).await;
    assert!(early.is_err(), "the wait ended with an open client");
    drop(client);
    let late = tokio::time::timeout(Duration::from_secs(5), super::closed(&server)).await;
    assert!(late.is_ok(), "the wait did not see the close after data");
}
