// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Óscar García Amor <ogarcia@connectical.com>

//! Reaching the broker by whichever of its addresses answers first, IPv6
//! before IPv4, as Happy Eyeballs does (RFC 8305).
//!
//! Trying a broker's addresses one after another, where IPv6 is routed but
//! goes nowhere, the first address hangs until the timeout runs out, every
//! time, and the one that works is never reached. Here each address gets a
//! head start of [`ATTEMPT_DELAY`], no more, before the next is tried too.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpStream, lookup_host};
use tokio::task::JoinSet;

/// How long an attempt gets before the next address is tried as well: the
/// "Connection Attempt Delay" RFC 8305 recommends.
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// The addresses in the order RFC 8305 tries them: the families taking turns,
/// starting with the one the resolver put first, IPv6 where there is any.
fn interleave(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_v6 = addrs.first().is_none_or(SocketAddr::is_ipv6);
    let (mut v6, mut v4): (Vec<_>, Vec<_>) = addrs.into_iter().partition(SocketAddr::is_ipv6);
    v6.reverse();
    v4.reverse();
    let mut ordered = Vec::with_capacity(v6.len() + v4.len());
    let (mut first, mut second) = if first_v6 { (v6, v4) } else { (v4, v6) };
    while !first.is_empty() || !second.is_empty() {
        ordered.extend(first.pop());
        ordered.extend(second.pop());
    }
    ordered
}

/// Connects to `host:port` as Happy Eyeballs does: each address in turn,
/// the next one started `delay` after the last, or at once if that one
/// failed, and the first to connect kept.
///
/// # Errors
///
/// When the name does not resolve, or no address connects: the last error.
pub async fn connect(host: &str, port: u16, delay: Duration) -> io::Result<TcpStream> {
    let addrs = interleave(lookup_host((host, port)).await?.collect());
    connect_to(addrs, delay).await
}

/// [`connect`], to addresses already resolved and ordered.
///
/// # Errors
///
/// When there are none, or none connects: the last error.
pub async fn connect_to(addrs: Vec<SocketAddr>, delay: Duration) -> io::Result<TcpStream> {
    let mut pending = addrs.into_iter();
    let mut attempts = JoinSet::new();
    let mut last_error = None;

    loop {
        if let Some(addr) = pending.next() {
            attempts.spawn(async move { TcpStream::connect(addr).await });
        } else if attempts.is_empty() {
            return Err(last_error
                .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no addresses")));
        }
        // Until the next attempt is due, or until one finishes: a success is
        // the answer; a failure starts the next one at once. With nothing
        // left to start, only the attempts running are waited for.
        tokio::select! {
            Some(done) = attempts.join_next() => match done {
                Ok(Ok(stream)) => {
                    stream.set_nodelay(true)?;
                    return Ok(stream);
                }
                Ok(Err(e)) => last_error = Some(e),
                Err(e) => last_error = Some(io::Error::other(e)),
            },
            () = tokio::time::sleep(delay), if pending.len() > 0 => {}
            // Nothing running and nothing left to start.
            else => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Instant;
    use tokio::net::TcpListener;

    fn v4(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), 443)
    }

    fn v6(last: u16) -> SocketAddr {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)),
            443,
        )
    }

    #[test]
    fn the_families_take_turns_starting_with_the_first() {
        assert_eq!(
            interleave(vec![v6(1), v6(2), v4(1), v4(2), v4(3)]),
            [v6(1), v4(1), v6(2), v4(2), v4(3)]
        );
        assert_eq!(interleave(vec![v4(1), v6(1)]), [v4(1), v6(1)]);
        assert!(interleave(Vec::new()).is_empty());
    }

    /// An address that never answers: one of TEST-NET's, routed nowhere, or,
    /// where the network says so at once, one that fails. Either way it must
    /// not hold the connection up for longer than the attempt delay.
    #[tokio::test]
    async fn an_address_that_hangs_does_not_hold_the_others_up() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let working = listener.local_addr().unwrap();
        let hanging = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9);
        let delay = Duration::from_millis(100);

        let started = Instant::now();
        let stream = connect_to(vec![hanging, working], delay).await.unwrap();

        assert_eq!(stream.peer_addr().unwrap(), working);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn the_first_address_wins_when_it_answers() {
        let first = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let second = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let (first, second) = (first.local_addr().unwrap(), second.local_addr().unwrap());

        let stream = connect_to(vec![first, second], Duration::from_millis(250))
            .await
            .unwrap();

        assert_eq!(stream.peer_addr().unwrap(), first);
    }

    #[tokio::test]
    async fn when_none_answers_the_last_error_is_said() {
        // A port nothing listens on, on the loopback: refused at once.
        let closed = {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            listener.local_addr().unwrap()
        };
        let error = connect_to(vec![closed], Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
        assert!(
            connect_to(Vec::new(), Duration::from_millis(50))
                .await
                .is_err()
        );
    }
}
