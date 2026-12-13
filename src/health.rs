//! A load-balancer health-check port that is not a honeypot.
//!
//! Load balancers in front of owl (for example an AWS NLB with `ip` targets)
//! probe a port by opening a TCP connection. Pointed at a honeypot port, every
//! probe is logged as an attack from the balancer's own address. This listener
//! accepts and closes each connection without logging an event or consulting
//! the central policy, so probes leave no trace in the event stream.

use std::io;
use tokio::net::TcpListener;

/// Accepts connections and closes them at once.
pub(crate) async fn serve(listener: TcpListener) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        drop(stream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn accepts_and_closes_without_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(serve(listener));
        for _ in 0..3 {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let mut buffer = [0u8; 16];
            let read =
                tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut buffer))
                    .await
                    .expect("health listener closes the connection")
                    .unwrap_or(0);
            assert_eq!(read, 0);
        }
        server.abort();
    }
}
