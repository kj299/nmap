//! Async network I/O for the unprivileged connect scan — the `sys`-side
//! primitives the (pure) scan engine drives. Built on tokio's safe socket API,
//! so this module holds **no `unsafe`**.
//!
//! Two primitives:
//!   - [`tcp_connect`] — one TCP connect probe, mapped to a port state/reason
//!     the way nmap's connect scan (`scan_engine_connect.cc`) interprets it:
//!     handshake completes → **open**; RST/refused → **closed**; timeout or
//!     unreachable → **filtered**.
//!   - [`resolve_host`] — forward DNS via the system resolver (tokio's
//!     `getaddrinfo` pool), the MVP's resolution path.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use nmap_core::model::{PortState, Reason};

/// Outcome of a single TCP connect probe against one `addr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectResult {
    pub state: PortState,
    pub reason: Reason,
    /// Measured round-trip time when something came back (`None` for a
    /// timed-out probe, which has no meaningful RTT). With `no-response` it
    /// is a self-connect's: no answer to a probe, but one to a timing ping
    /// ([`ConnectFailure::SelfConnect`]).
    pub rtt: Option<Duration>,
}

/// Why a connect failed, as 7.94's connect scan tells the errors apart
/// (`handleConnectResult`, `scan_engine_connect.cc:243-319`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectFailure {
    /// `ECONNREFUSED`: the port answered with a RST.
    Refused,
    /// `ETIMEDOUT`, `EHOSTDOWN`: nothing came back.
    NoResponse,
    /// `EHOSTUNREACH`: an ICMP host unreachable, or on Linux an
    /// administratively prohibited reject (codes 10, 13).
    HostUnreach,
    /// `ENETUNREACH`.
    NetUnreach,
    /// `EACCES`: an administratively prohibited reject, where the system
    /// reports it so (C notes IPv6 hosts).
    AdminProhibited,
    /// `ENOPROTOOPT`: an ICMP protocol unreachable.
    ProtoUnreach,
    /// `ENONET`: on Linux, ICMP host isolated (type 3 code 8).
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        allow(dead_code, reason = "ENONET is Linux's; elsewhere nothing maps to it")
    )]
    DestUnreach,
    /// The connect reached itself, not a listener: a local port in the
    /// ephemeral range, given to the connect as its source too. 7.94 calls
    /// the probe timed out, to be tried again
    /// (`scan_engine_connect.cc:338-360`), but a timing ping answered, as it
    /// sees to pings before it looks (`:324-325`).
    SelfConnect,
    /// Anything else, `EPERM` among them. 7.94 calls an error it does not
    /// name "Strange" and leaves the port as it was; some it treats apart
    /// (`ENETDOWN`, `ENETRESET` and `ECONNABORTED` end the scan, `EAGAIN`
    /// marks the host up, `scan_engine_connect.cc:263-318`), which the port
    /// does not (`connect-scan-other-errors`). Here, as before, it is
    /// filtered with no response.
    Other,
}

impl ConnectFailure {
    /// The failure an I/O error from `connect` stands for: by `errno` where
    /// the standard library has no kind for it, else by kind.
    fn of(e: &io::Error) -> Self {
        #[cfg(unix)]
        if let Some(code) = e.raw_os_error() {
            if code == libc::ENOPROTOOPT {
                return Self::ProtoUnreach;
            }
            // 7.94 names `EACCES` only; `EPERM`, which `std` folds into the
            // same `PermissionDenied` kind, falls to its "Strange" branch.
            if code == libc::EPERM {
                return Self::Other;
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if code == libc::ENONET {
                return Self::DestUnreach;
            }
            if code == libc::EHOSTDOWN {
                return Self::NoResponse;
            }
        }
        match e.kind() {
            io::ErrorKind::ConnectionRefused => Self::Refused,
            io::ErrorKind::TimedOut => Self::NoResponse,
            io::ErrorKind::HostUnreachable => Self::HostUnreach,
            io::ErrorKind::NetworkUnreachable => Self::NetUnreach,
            io::ErrorKind::PermissionDenied => Self::AdminProhibited,
            _ => Self::Other,
        }
    }
}

/// Interpret a connect attempt's raw outcome into a [`ConnectResult`] — the
/// pure decision logic, split out from the I/O so every branch is unit-testable
/// without real network timing.
///
/// `connect` is `None` if the timeout fired, else `Some(Ok(()))` for a completed
/// handshake or `Some(Err(failure))` for a connect error. A refusal is
/// **closed**. An ICMP-reported failure is **filtered** with its own reason
/// and the RTT it took, a definite answer as in 7.94; a timeout, or an error
/// 7.94 does not name, is **filtered**, `no-response`, with no RTT, a probe to
/// try again.
fn verdict(connect: Option<Result<(), ConnectFailure>>, elapsed: Duration) -> ConnectResult {
    let answered = |state, reason| ConnectResult {
        state,
        reason,
        rtt: Some(elapsed),
    };
    match connect {
        // Handshake completed → open; the connect itself is a real round-trip.
        Some(Ok(())) => answered(PortState::Open, Reason::ConnAccept),
        // Explicit refusal (RST) → closed; also a real round-trip.
        Some(Err(ConnectFailure::Refused)) => answered(PortState::Closed, Reason::ConnRefused),
        Some(Err(ConnectFailure::HostUnreach)) => {
            answered(PortState::Filtered, Reason::HostUnreach)
        }
        Some(Err(ConnectFailure::NetUnreach)) => answered(PortState::Filtered, Reason::NetUnreach),
        Some(Err(ConnectFailure::AdminProhibited)) => {
            answered(PortState::Filtered, Reason::AdminProhibited)
        }
        Some(Err(ConnectFailure::ProtoUnreach)) => {
            answered(PortState::Filtered, Reason::ProtoUnreach)
        }
        Some(Err(ConnectFailure::DestUnreach)) => {
            answered(PortState::Filtered, Reason::DestUnreach)
        }
        Some(Err(ConnectFailure::SelfConnect)) => answered(PortState::Filtered, Reason::NoResponse),
        // Timeout, `ETIMEDOUT`/`EHOSTDOWN`, or an error 7.94 does not name →
        // no useful answer → filtered, and the probe times out.
        None | Some(Err(ConnectFailure::NoResponse | ConnectFailure::Other)) => ConnectResult {
            state: PortState::Filtered,
            reason: Reason::NoResponse,
            rtt: None,
        },
    }
}

/// What a completed handshake to `addr` stands for: a listener, or the
/// connect itself, its own address the one it went to
/// (`scan_engine_connect.cc:341-360`). Should the socket not say its
/// address, the handshake stands.
fn handshake(local: io::Result<SocketAddr>, addr: SocketAddr) -> Result<(), ConnectFailure> {
    match local {
        Ok(l) if l.ip() == addr.ip() && l.port() == addr.port() => Err(ConnectFailure::SelfConnect),
        _ => Ok(()),
    }
}

/// Probe one TCP port by attempting a full connect, bounded by `timeout`.
///
/// - Handshake completes → **open** (`syn-ack`); the socket is dropped
///   immediately (we only needed to confirm the handshake), with a zero
///   linger so the drop is a RST, as nmap's `init_socket` sets it
///   (`scan_engine_connect.cc:379-392`): the service sees the scan end as
///   nmap's ends, not as a graceful close.
/// - It completes with the connect itself ([`handshake`]) → `no-response`, to
///   be tried again, with the RTT.
/// - `ConnectionRefused` → **closed** (`conn-refused`).
/// - An ICMP-reported failure → **filtered**, with its reason
///   (`host-unreach`, `net-unreach`, `admin-prohibited`, `proto-unreach`,
///   `dest-unreach`), as 7.94's connect scan names it.
/// - `timeout` elapsed, or any other error → **filtered** (`no-response`).
///
/// Never panics; all outcomes map to a [`ConnectResult`].
///
/// It is made from `source`, if there is one (`-S`): see [`connect_from`].
pub async fn tcp_connect(
    source: Option<IpAddr>,
    addr: SocketAddr,
    timeout: Duration,
) -> ConnectResult {
    judge(connect_from(source, addr), addr, timeout).await
}

/// A connection to `remote`, from `source` if there is one, as 7.94 binds its sockets
/// to `-S` (`init_socket`, `scan_engine_connect.cc:436-443`).
///
/// 7.94 goes on without an address it cannot bind, from whichever the system picks.
/// This does not: no connection is made from an address that was not asked for. It is
/// said once, since [`check_source`] has found the address good before the scan.
async fn connect_from(
    source: Option<IpAddr>,
    remote: SocketAddr,
) -> io::Result<tokio::net::TcpStream> {
    static SAID: std::sync::Once = std::sync::Once::new();
    let socket = if remote.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    if let Some(source) = source {
        socket.bind(SocketAddr::new(source, 0)).map_err(|e| {
            let says = format!("cannot connect from {source}: {e}");
            SAID.call_once(|| eprintln!("nmap-rs: {says}"));
            // Not the target's doing, so without the error number of one that is.
            io::Error::other(says)
        })?;
    }
    socket.connect(remote).await
}

/// Whether connections can be made from `source`: it is an address of one of the
/// host's interfaces, which 7.94 wants of `-S` without `-e` (`ipaddr2devname`,
/// `nmap.cc:1734-1737`), and the system lets a socket have it, which it does not for
/// an IPv6 link-local one without its interface.
///
/// For IPv6, that the system allows it is enough: on a point-to-point interface
/// [`crate::netif::interfaces`] gives the far end's address for our own, and only IPv4
/// has addresses that are no interface's but can be bound (`127.0.0.5`).
///
/// # Errors
/// What is wrong with it.
pub fn check_source(source: IpAddr) -> Result<(), String> {
    let ours = match source {
        IpAddr::V4(ip) => crate::netif::interfaces()
            .map_err(|e| e.to_string())?
            .iter()
            .any(|i| i.ipv4.iter().any(|n| n.addr == ip)),
        IpAddr::V6(ip) => {
            !ip.is_unspecified() && !ip.is_multicast() && ip.to_ipv4_mapped().is_none()
        }
    };
    if !ours {
        return Err("it is not an address of this machine".to_string());
    }
    std::net::UdpSocket::bind((source, 0)).map_or_else(|e| Err(e.to_string()), |_| Ok(()))
}

/// [`tcp_connect`] with the connect to `addr` given, for a test to make one
/// from a socket of its own.
async fn judge(
    connecting: impl std::future::Future<Output = io::Result<tokio::net::TcpStream>>,
    addr: SocketAddr,
    timeout: Duration,
) -> ConnectResult {
    let start = Instant::now();
    let connect = match tokio::time::timeout(timeout, connecting).await {
        Ok(Ok(stream)) => {
            let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
            Some(handshake(stream.local_addr(), addr))
        }
        Ok(Err(e)) => Some(Err(ConnectFailure::of(&e))),
        Err(_elapsed) => None,
    };
    verdict(connect, start.elapsed())
}

/// Resolve `host` to its IP addresses via the system resolver, preserving order
/// and dropping duplicates. `host` may itself be an IP literal (resolves to
/// itself). The port is irrelevant here (we only want addresses).
pub async fn resolve_host(host: &str) -> io::Result<Vec<IpAddr>> {
    let mut out = Vec::new();
    for sockaddr in tokio::net::lookup_host((host, 0u16)).await? {
        let ip = sockaddr.ip();
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    Ok(out)
}

/// Outcome of a service-detection probe: connect, optionally send bytes, then
/// read whatever the port volunteers within a window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BannerResult {
    /// The TCP handshake completed.
    pub connected: bool,
    /// Bytes read from the port (capped at the caller's `max_bytes`).
    pub data: Vec<u8>,
    /// The peer closed the connection (EOF) during the read window.
    pub closed: bool,
    /// Wall-clock time from connect start to end of the read window.
    pub elapsed: Duration,
}

/// Connect to `addr`, optionally send `send`, then read up to `max_bytes` of
/// banner within `read_timeout`. Keeps the stream for the read (unlike
/// [`tcp_connect`], which drops it). Total, non-panicking: connect failure yields
/// `connected == false`; any read error or the timeout simply ends the window.
///
/// The connection is made from `source`, if there is one (`-S`).
///
/// This is the I/O primitive `nmap-core::servicescan` drives — one probe send +
/// response read. Built on tokio's safe socket API — **no `unsafe`**.
pub async fn grab_banner(
    source: Option<IpAddr>,
    addr: SocketAddr,
    send: &[u8],
    connect_timeout: Duration,
    read_timeout: Duration,
    max_bytes: usize,
) -> BannerResult {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let start = Instant::now();
    let mut stream = match tokio::time::timeout(connect_timeout, connect_from(source, addr)).await {
        Ok(Ok(s)) => s,
        _ => {
            return BannerResult {
                connected: false,
                data: Vec::new(),
                closed: false,
                elapsed: start.elapsed(),
            }
        }
    };

    // Send the probe payload (if any), bounded by the read window.
    if !send.is_empty()
        && tokio::time::timeout(read_timeout, stream.write_all(send))
            .await
            .map(|r| r.is_ok())
            != Ok(true)
    {
        // Write failed or timed out — still try to read whatever's there.
    }

    // Read until the window closes, the peer closes, or we hit the byte cap.
    let deadline = tokio::time::Instant::now()
        .checked_add(read_timeout)
        .unwrap_or_else(tokio::time::Instant::now);
    let mut data: Vec<u8> = Vec::new();
    let mut closed = false;
    let mut buf = [0u8; 4096];
    while data.len() < max_bytes {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(0)) => {
                closed = true;
                break;
            }
            Ok(Ok(n)) => {
                let room = max_bytes.saturating_sub(data.len());
                data.extend_from_slice(&buf[..n.min(room)]);
            }
            // Read error or window elapsed — stop with whatever we have.
            Ok(Err(_)) | Err(_) => break,
        }
    }

    BannerResult {
        connected: true,
        data,
        closed,
        elapsed: start.elapsed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn verdict_covers_every_branch() {
        let rtt = Duration::from_millis(5);
        // Handshake completed → open, with an RTT.
        let open = verdict(Some(Ok(())), rtt);
        assert_eq!(
            (open.state, open.reason),
            (PortState::Open, Reason::ConnAccept)
        );
        assert_eq!(open.rtt, Some(rtt));
        // Refused → closed, with an RTT.
        let closed = verdict(Some(Err(ConnectFailure::Refused)), rtt);
        assert_eq!(
            (closed.state, closed.reason),
            (PortState::Closed, Reason::ConnRefused)
        );
        assert_eq!(closed.rtt, Some(rtt));
        // Timeout → filtered, no RTT.
        let timed_out = verdict(None, rtt);
        assert_eq!(
            (timed_out.state, timed_out.reason),
            (PortState::Filtered, Reason::NoResponse)
        );
        assert!(timed_out.rtt.is_none());
        // No answer, or one 7.94 does not name → filtered, no-response, no RTT.
        for f in [ConnectFailure::NoResponse, ConnectFailure::Other] {
            let r = verdict(Some(Err(f)), rtt);
            assert_eq!(
                (r.state, r.reason),
                (PortState::Filtered, Reason::NoResponse)
            );
            assert!(r.rtt.is_none());
        }
        // An ICMP-reported failure → filtered with its own reason and an RTT
        // (`scan_engine_connect.cc:249-310`).
        for (f, reason) in [
            (ConnectFailure::HostUnreach, Reason::HostUnreach),
            (ConnectFailure::NetUnreach, Reason::NetUnreach),
            (ConnectFailure::AdminProhibited, Reason::AdminProhibited),
            (ConnectFailure::ProtoUnreach, Reason::ProtoUnreach),
            (ConnectFailure::DestUnreach, Reason::DestUnreach),
        ] {
            let r = verdict(Some(Err(f)), rtt);
            assert_eq!((r.state, r.reason), (PortState::Filtered, reason));
            assert_eq!(r.rtt, Some(rtt));
        }
    }

    /// A connect that reached itself is no open port: it goes unanswered,
    /// with an RTT (`scan_engine_connect.cc:338-360`). The same address with
    /// another port, or port with another address, is a listener's.
    #[test]
    fn a_self_connect_is_not_an_open_port() {
        let at = |ip: [u8; 4], port| SocketAddr::from((ip, port));
        let target = at([127, 0, 0, 1], 40000);
        assert_eq!(
            handshake(Ok(target), target),
            Err(ConnectFailure::SelfConnect)
        );
        for local in [at([127, 0, 0, 1], 40001), at([127, 0, 0, 2], 40000)] {
            assert_eq!(handshake(Ok(local), target), Ok(()));
        }
        let gone = io::Error::from(io::ErrorKind::InvalidInput);
        assert_eq!(handshake(Err(gone), target), Ok(()));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 40000));
        assert_eq!(handshake(Ok(v6), v6), Err(ConnectFailure::SelfConnect));

        let rtt = Duration::from_millis(5);
        let r = verdict(Some(Err(ConnectFailure::SelfConnect)), rtt);
        assert_eq!(
            (r.state, r.reason, r.rtt),
            (PortState::Filtered, Reason::NoResponse, Some(rtt))
        );
    }

    /// Connect errors as 7.94 tells them apart (`scan_engine_connect.cc:243-319`).
    #[test]
    fn connect_errors_are_told_apart_as_7_94_does() {
        let of = |e: io::Error| ConnectFailure::of(&e);
        assert_eq!(
            of(io::ErrorKind::ConnectionRefused.into()),
            ConnectFailure::Refused
        );
        assert_eq!(
            of(io::ErrorKind::TimedOut.into()),
            ConnectFailure::NoResponse
        );
        assert_eq!(
            of(io::ErrorKind::HostUnreachable.into()),
            ConnectFailure::HostUnreach
        );
        assert_eq!(
            of(io::ErrorKind::NetworkUnreachable.into()),
            ConnectFailure::NetUnreach
        );
        assert_eq!(
            of(io::ErrorKind::PermissionDenied.into()),
            ConnectFailure::AdminProhibited
        );
        assert_eq!(
            of(io::ErrorKind::ConnectionReset.into()),
            ConnectFailure::Other
        );
        #[cfg(unix)]
        {
            let os = io::Error::from_raw_os_error;
            assert_eq!(of(os(libc::ECONNREFUSED)), ConnectFailure::Refused);
            assert_eq!(of(os(libc::EHOSTUNREACH)), ConnectFailure::HostUnreach);
            assert_eq!(of(os(libc::ENETUNREACH)), ConnectFailure::NetUnreach);
            assert_eq!(of(os(libc::EACCES)), ConnectFailure::AdminProhibited);
            assert_eq!(of(os(libc::EPERM)), ConnectFailure::Other);
            assert_eq!(of(os(libc::ENOPROTOOPT)), ConnectFailure::ProtoUnreach);
            assert_eq!(of(os(libc::EHOSTDOWN)), ConnectFailure::NoResponse);
            assert_eq!(of(os(libc::ETIMEDOUT)), ConnectFailure::NoResponse);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(
            of(io::Error::from_raw_os_error(libc::ENONET)),
            ConnectFailure::DestUnreach
        );
    }

    /// A real one: a socket given a closed port as its own, connecting to it,
    /// as the system does by chance to a scan of the ephemeral range.
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn a_socket_connected_to_itself_is_told() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let addr = socket.local_addr().unwrap();
        let r = judge(socket.connect(addr), addr, Duration::from_secs(5)).await;
        assert_eq!(
            (r.state, r.reason),
            (PortState::Filtered, Reason::NoResponse)
        );
        assert!(r.rtt.is_some(), "it connected, to itself");
    }

    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn open_port_is_detected() {
        // A bound listener accepts the handshake from the backlog even without
        // calling accept(), so connect() succeeds → open.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let r = tcp_connect(None, addr, Duration::from_secs(2)).await;
        assert_eq!(r.state, PortState::Open);
        assert_eq!(r.reason, Reason::ConnAccept);
        assert!(r.rtt.is_some());
    }

    /// `-S`: a scan's and a version probe's connections, and a script's sockets, come
    /// from it. (On Linux all of 127/8 can be bound.)
    #[cfg(target_os = "linux")]
    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn connections_come_from_the_source_given() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let source = Some(IpAddr::from([127, 0, 0, 5]));
        let t = Duration::from_secs(2);
        assert_eq!(tcp_connect(source, addr, t).await.state, PortState::Open);
        assert_eq!(Some(listener.accept().await.unwrap().1.ip()), source);
        let short = Duration::from_millis(50);
        assert!(grab_banner(source, addr, b"", t, short, 9).await.connected);
        assert_eq!(Some(listener.accept().await.unwrap().1.ip()), source);
        // One that cannot be had: no connection, rather than one from elsewhere.
        let foreign = Some(IpAddr::from([192, 0, 2, 50]));
        let r = tcp_connect(foreign, addr, t).await;
        assert_eq!(
            (r.state, r.reason),
            (PortState::Filtered, Reason::NoResponse)
        );
        assert!(!grab_banner(foreign, addr, b"", t, short, 9).await.connected);
        let more = tokio::time::timeout(short, listener.accept()).await;
        assert!(more.is_err(), "{more:?}");
    }

    #[cfg(not(miri))]
    #[test]
    fn a_source_is_one_of_our_own_addresses() {
        assert_eq!(check_source(Ipv4Addr::LOCALHOST.into()), Ok(()));
        for foreign in ["192.0.2.50", "0.0.0.0", "127.0.0.5", "2001:db8::50"] {
            assert!(check_source(foreign.parse().unwrap()).is_err(), "{foreign}");
        }
    }

    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn an_open_port_probe_ends_in_a_reset() {
        // nmap's connect scan lingers 0, so the service reads ECONNRESET,
        // not a clean end of file (found by the M6.5 f1 TLS fixtures: a TLS
        // server logs the two differently).
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let r = tcp_connect(None, addr, Duration::from_secs(2)).await;
        assert_eq!(r.state, PortState::Open);
        // Linux keeps a connection reset in the accept queue, and the read
        // gets ECONNRESET. FreeBSD drops it from the queue, and `accept`
        // itself fails with ECONNABORTED (docs/FREEBSD-ANALYSIS.md §4a).
        // Either way it was a reset; a graceful close would be accepted
        // and read as end of file.
        match listener.accept().await {
            Ok((mut peer, _)) => {
                let mut buf = [0u8; 1];
                let got = tokio::io::AsyncReadExt::read(&mut peer, &mut buf).await;
                assert_eq!(
                    got.map_err(|e| e.kind()),
                    Err(io::ErrorKind::ConnectionReset),
                    "a graceful close"
                );
            }
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted, "{e}"),
        }
    }

    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn closed_port_is_refused() {
        // Bind then drop to obtain a port that is (almost certainly) now free;
        // connecting to it on loopback yields an immediate ECONNREFUSED.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let r = tcp_connect(None, addr, Duration::from_secs(2)).await;
        assert_eq!(r.state, PortState::Closed);
        assert_eq!(r.reason, Reason::ConnRefused);
    }

    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn resolve_ip_literal_is_identity() {
        let ips = resolve_host("127.0.0.1").await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }

    #[cfg_attr(miri, ignore = "miri cannot execute real network syscalls")]
    #[tokio::test]
    async fn resolve_localhost_yields_loopback() {
        let ips = resolve_host("localhost").await.unwrap();
        assert!(
            ips.iter().any(|ip| ip.is_loopback()),
            "expected a loopback address, got {ips:?}"
        );
    }

    // The timeout → filtered branch is covered deterministically by
    // `verdict_covers_every_branch` (the `None` case); a real-network timeout
    // test is intentionally omitted — connect timing is environment-dependent
    // and this sandbox even completes connects to non-routable addresses.
}
