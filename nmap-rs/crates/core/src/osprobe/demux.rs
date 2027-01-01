//! Attributing a captured reply to the probe that caused it.
//!
//! The OS-detection battery puts 23 differently-shaped packets on the wire at once, and
//! the replies come back interleaved on a shared capture. Before any of them can be
//! analysed they must be matched to the probe that provoked them — and getting that wrong
//! is worse than dropping the reply, because an attribute recorded against the wrong test
//! silently produces a fingerprint that matches the wrong OS.
//!
//! Each probe carries its own identity on the wire, so attribution never has to guess:
//!
//! * **TCP** probes each use a distinct **source** port ([`source_port`]), so a reply's
//!   *destination* port names the probe.
//! * **`IE`** echo probes carry an ICMP identifier and sequence; the second uses the
//!   first's values plus one.
//! * **`U1`** is found by the UDP source port **quoted back inside** the ICMP error.
//!
//! Everything here is a pure function of the frame bytes, which are entirely
//! attacker-chosen: a hostile target picks every field it echoes. Parsing is therefore
//! done with checked slicing throughout, and anything that does not match a probe we
//! actually sent yields `None` rather than being forced into the nearest slot.

use super::build::{source_port, OsProbe, ProbeParams};
use super::icmpreply::{EchoReply, UdpErrorReply};
use super::tcpreply::TcpReply;
use crate::packet_parser::{parse_packet, Header};
use crate::recv_validate::validate_packet;

/// ICMP type for an echo reply.
const ICMP_ECHO_REPLY: u8 = 0;
/// ICMP type/code for a destination-unreachable, port-unreachable error.
const ICMP_DEST_UNREACH: u8 = 3;
const ICMP_CODE_PORT_UNREACH: u8 = 3;
/// IP protocol numbers we probe with.
const PROTO_TCP: u8 = 6;
const PROTO_ICMP: u8 = 1;
/// Minimum IPv4 header length.
const IP_MIN_HEADER: usize = 20;
/// Minimum TCP header length.
const TCP_MIN_HEADER: usize = 20;
/// The Don't-Fragment bit within the IPv4 flags/fragment field.
const IP_FLAG_DF: u16 = 0x4000;

/// A reply, in the shape the matching analysis expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeReply {
    /// A TCP segment, answering a `SEQ`/`OPS`/`ECN`/`T1`–`T7` probe.
    Tcp(TcpReply),
    /// An ICMP echo reply, answering an `IE` probe.
    Echo(EchoReply),
    /// An ICMP port-unreachable, answering the `U1` probe.
    UdpError(UdpErrorReply),
}

/// A reply matched to its probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Demuxed {
    /// Which probe this answers.
    pub probe: OsProbe,
    /// The reply itself.
    pub reply: ProbeReply,
    /// IP identification from the reply's own header, which the `SEQ` test's `TI`/`CI`/`II`
    /// attributes classify.
    pub ip_id: u16,
}

fn be16(buf: &[u8], off: usize) -> Option<u16> {
    let hi = *buf.get(off)?;
    let lo = *buf.get(off.checked_add(1)?)?;
    Some(u16::from(hi) << 8 | u16::from(lo))
}

fn be32(buf: &[u8], off: usize) -> Option<u32> {
    let hi = be16(buf, off)?;
    let lo = be16(buf, off.checked_add(2)?)?;
    Some(u32::from(hi) << 16 | u32::from(lo))
}

/// The TCP timestamp option's `TSval`, or `None` when the option is absent.
///
/// The `SEQ` test's `TS` attribute is a *frequency*, derived from how these values advance
/// between probes, so the driver needs the raw number rather than the rendered attribute.
#[must_use]
pub fn tcp_timestamp(segment: &[u8]) -> Option<u32> {
    let data_offset = usize::from(segment.get(12)? >> 4).checked_mul(4)?;
    if data_offset < TCP_MIN_HEADER {
        return None;
    }
    let mut options = segment.get(TCP_MIN_HEADER..data_offset.min(segment.len()))?;
    loop {
        let len = match options.first()? {
            // End of options. 7.94 stops here, by measurement; the tree's later source
            // reads on (`TCPHeader.cc:774-802`).
            0 => return None,
            // No-op: one byte, no length field.
            1 => 1,
            kind => {
                let len = usize::from(*options.get(1)?);
                // One that cannot advance, or does not fit, ends the walk.
                if len < 2 || len > options.len() {
                    return None;
                }
                // Any other length is not a timestamp (`tcpip.cc:1641`).
                if *kind == 8 && len == 10 {
                    return be32(options, 2);
                }
                len
            }
        };
        options = options.get(len..)?;
    }
}

/// Match one captured frame to the probe it answers.
///
/// Returns `None` for anything that is not a reply to a probe we sent — including frames
/// from another host, protocols we did not probe with, and replies whose identifying port
/// or ICMP identifier does not correspond to any probe in the battery.
#[must_use]
pub fn demux(frame: &[u8], eth_included: bool, params: &ProbeParams) -> Option<Demuxed> {
    let off = outer_ipv4_offset(frame, eth_included)?;
    let ip = frame.get(off..)?;
    // The C reads with `readipv4_pcap(..., true)`, which drops a malformed packet
    // (`osscan2.cc:562`, `:736`): one whose TCP options are wrong is no reply at all.
    validate_packet(ip).ok()?;

    // The reply must come from the host we probed; otherwise it belongs to someone else's
    // conversation and attributing it here would corrupt this host's fingerprint.
    let src = ip.get(12..16)?;
    if src != params.dst.as_slice() {
        return None;
    }

    let ihl = usize::from(ip.first()? & 0x0f).checked_mul(4)?;
    if ihl < IP_MIN_HEADER {
        return None;
    }
    let ip_id = be16(ip, 4)?;
    let flags_frag = be16(ip, 6)?;
    let df = flags_frag & IP_FLAG_DF != 0;
    let ttl = *ip.get(8)?;
    let total_len = be16(ip, 2)?;
    let protocol = *ip.get(9)?;
    let payload = ip.get(ihl..)?;

    match protocol {
        PROTO_TCP => demux_tcp(payload, params, df, ttl, ip_id),
        PROTO_ICMP => demux_icmp(payload, params, df, ttl, ip_id, total_len),
        // We never probe with anything else, so a reply carrying another protocol is not
        // ours to interpret.
        _ => None,
    }
}

/// Offset of the **outermost** IPv4 header, or `None` when the frame's network layer is
/// not IPv4. Only link-layer headers are skipped on the way to it.
///
/// Deliberately NOT `icmp_quote::ipv4_offset`, which returns the first IPv4 header found
/// anywhere in the chain. That is right for its own job — the quoted datagram inside an
/// ICMP error genuinely *is* nested — and wrong here, where the frame is a reply arriving
/// on the wire.
///
/// Using the chain-walking version let `demux` attribute a reply from an IPv4 header
/// **inside an IPv6 tunnel** (an IPv6 packet with next-header 4). The host filter below
/// then checked that inner header's source, which is entirely attacker-authored, and
/// never looked at the outer one. Spoofing a bare IPv4 source is blocked wherever ingress
/// filtering (BCP 38) is deployed; encapsulating a forged IPv4 header inside a
/// legitimately-sourced IPv6 packet is not, so the filter could be bypassed exactly where
/// it was supposed to hold. A reply attributed to the wrong host has no error path — it
/// silently becomes part of that host's fingerprint.
///
/// C nmap does not do this: `HostOsScan::processResp` (`osscan2.cc:1888`) does
/// `memcpy(&ip, pkt, sizeof(ip))` straight off the pointer `readipv4_pcap` returns, which
/// strips the datalink header and nothing else. The outermost header is the IPv4 header
/// or the packet is not a reply.
///
/// Found by the `osprobe_demux` fuzz target added in M7.1 — by the attribution invariant
/// it asserts, not by a panic. See `DIVERGENCES.md`.
fn outer_ipv4_offset(frame: &[u8], eth_included: bool) -> Option<usize> {
    let mut off = 0usize;
    for h in parse_packet(frame, eth_included) {
        match h {
            Header::Ipv4(_) => return Some(off),
            // Link layer only: keep walking down to the network layer.
            Header::Ethernet(_) => {}
            // Anything else means the outermost network header is not IPv4, so this is
            // not a reply to one of our IPv4 probes.
            _ => return None,
        }
        off = off.checked_add(h.len())?;
    }
    None
}

/// A TCP reply, identified by the destination port it came back to.
fn demux_tcp(
    segment: &[u8],
    params: &ProbeParams,
    df: bool,
    ttl: u8,
    ip_id: u16,
) -> Option<Demuxed> {
    let dport = be16(segment, 2)?;
    // Which probe used that source port? Only the TCP probes are candidates.
    let probe = OsProbe::all().into_iter().find(|&p| {
        !matches!(p, OsProbe::U1 | OsProbe::Ie(_)) && source_port(p, params) == Some(dport)
    })?;

    let data_offset = usize::from(segment.get(12)? >> 4).checked_mul(4)?;
    if data_offset < TCP_MIN_HEADER || segment.len() < TCP_MIN_HEADER {
        return None;
    }

    let reply = TcpReply {
        df,
        ttl,
        window: be16(segment, 14)?,
        seq: be32(segment, 4)?,
        ack: be32(segment, 8)?,
        flags: *segment.get(13)?,
        // The four reserved bits sit in the low nibble of byte 12.
        reserved: segment.get(12)? & 0x0f,
        urgent_ptr: be16(segment, 18)?,
        segment: segment.to_vec(),
    };
    Some(Demuxed {
        probe,
        reply: ProbeReply::Tcp(reply),
        ip_id,
    })
}

/// An ICMP reply: either an `IE` echo reply or the `U1` port-unreachable.
fn demux_icmp(
    icmp: &[u8],
    params: &ProbeParams,
    df: bool,
    ttl: u8,
    ip_id: u16,
    total_len: u16,
) -> Option<Demuxed> {
    let icmp_type = *icmp.first()?;
    let icmp_code = *icmp.get(1)?;

    if icmp_type == ICMP_ECHO_REPLY {
        // The two echo probes are told apart by the identifier and sequence we chose; the
        // second probe used the first's values plus one.
        let id = be16(icmp, 4)?;
        let seq = be16(icmp, 6)?;
        let probe = if id == params.icmp_echo_id && seq == params.icmp_echo_seq {
            OsProbe::Ie(0)
        } else if id == params.icmp_echo_id.wrapping_add(1)
            && seq == params.icmp_echo_seq.wrapping_add(1)
        {
            OsProbe::Ie(1)
        } else {
            return None;
        };
        return Some(Demuxed {
            probe,
            reply: ProbeReply::Echo(EchoReply { df, icmp_code, ttl }),
            ip_id,
        });
    }

    if icmp_type == ICMP_DEST_UNREACH && icmp_code == ICMP_CODE_PORT_UNREACH {
        // Everything after the 8-byte ICMP header is our own datagram, echoed back.
        let quote = icmp.get(8..)?;
        // Confirm it really is our `U1` probe before claiming it: the quoted UDP source
        // port must be the one we sent from. `u1_test` re-checks both ports against what
        // was sent, so a quote that merely looks plausible here is still rejected there.
        let quoted_ihl = usize::from(quote.first()? & 0x0f).checked_mul(4)?;
        if quoted_ihl < IP_MIN_HEADER {
            return None;
        }
        let quoted_sport = be16(quote, quoted_ihl)?;
        if quoted_sport != params.udp_port_base {
            return None;
        }
        return Some(Demuxed {
            probe: OsProbe::U1,
            reply: ProbeReply::UdpError(UdpErrorReply {
                outer_df: df,
                outer_ttl: ttl,
                outer_total_len: total_len,
                icmp_unused: be32(icmp, 4)?,
                quote: quote.to_vec(),
            }),
            ip_id,
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osprobe::build::{build_probe, ProbeHeader, ICMP_ECHO_SEQ, PROBE_COUNT};

    fn params() -> ProbeParams {
        ProbeParams {
            src: [10, 0, 0, 1],
            dst: [10, 0, 0, 2],
            headers: [ProbeHeader {
                ttl: 64,
                ip_id: 0x1111,
            }; PROBE_COUNT],
            udp_ttl: 57,
            tcp_port_base: 40000,
            udp_port_base: 44444,
            tcp_seq_base: 0x1000_0000,
            tcp_ack: 0,
            icmp_echo_id: 0x1234,
            icmp_echo_seq: ICMP_ECHO_SEQ,
            open_tcp_port: Some(22),
            closed_tcp_port: Some(1),
            closed_udp_port: Some(65000),
        }
    }

    /// A bare IPv4 packet with the given protocol and payload.
    fn ipv4(p: &ProbeParams, proto: u8, ttl: u8, ip_id: u16, df: bool, payload: &[u8]) -> Vec<u8> {
        let total = 20usize.saturating_add(payload.len());
        let mut v = vec![0u8; 20];
        v[0] = 0x45;
        v[2] = u8::try_from(total >> 8).unwrap_or(0);
        v[3] = u8::try_from(total & 0xff).unwrap_or(0);
        v[4] = u8::try_from(ip_id >> 8).unwrap_or(0);
        v[5] = u8::try_from(ip_id & 0xff).unwrap_or(0);
        if df {
            v[6] = 0x40;
        }
        v[8] = ttl;
        v[9] = proto;
        v[12..16].copy_from_slice(&p.dst); // from the target
        v[16..20].copy_from_slice(&p.src);
        v.extend_from_slice(payload);
        v
    }

    /// A TCP segment addressed back to `dport`.
    fn tcp(dport: u16, seq: u32, ack: u32, flags: u8, window: u16) -> Vec<u8> {
        let mut t = vec![0u8; 20];
        t[0..2].copy_from_slice(&22u16.to_be_bytes());
        t[2..4].copy_from_slice(&dport.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = 5 << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&window.to_be_bytes());
        t
    }

    #[test]
    fn every_tcp_probe_is_attributed_to_itself() {
        let p = params();
        // Each TCP probe used a distinct source port, so its reply must come back to
        // exactly that probe — never to a neighbour.
        for probe in OsProbe::all() {
            let Some(sport) = source_port(probe, &p) else {
                continue;
            };
            if matches!(probe, OsProbe::U1 | OsProbe::Ie(_)) {
                continue;
            }
            let frame = ipv4(&p, PROTO_TCP, 61, 7, true, &tcp(sport, 99, 1, 0x12, 1024));
            let d = demux(&frame, false, &p).unwrap_or_else(|| panic!("{probe:?} not matched"));
            assert_eq!(d.probe, probe, "reply attributed to the wrong probe");
            assert_eq!(d.ip_id, 7);
            match d.reply {
                ProbeReply::Tcp(t) => {
                    assert_eq!(t.seq, 99);
                    assert_eq!(t.window, 1024);
                    assert!(t.df);
                    assert_eq!(t.ttl, 61);
                }
                other => panic!("expected a TCP reply, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_reply_from_another_host_is_never_attributed() {
        let p = params();
        let sport = source_port(OsProbe::Seq(0), &p).expect("port");
        let mut frame = ipv4(&p, PROTO_TCP, 61, 7, true, &tcp(sport, 1, 1, 0x12, 1));
        // Same port, different source address: it belongs to someone else's conversation.
        frame[12..16].copy_from_slice(&[10, 0, 0, 99]);
        assert!(demux(&frame, false, &p).is_none());
    }

    /// A forged IPv4 reply wrapped in an IPv6 packet is NOT attributed, even though the
    /// inner header names the probed host.
    ///
    /// Regression for the bug the `osprobe_demux` fuzz target found in M7.1. `demux` used
    /// `icmp_quote::ipv4_offset`, which returns the first IPv4 header found *anywhere* in
    /// the chain — correct for a quoted datagram nested inside an ICMP error, wrong for a
    /// frame arriving on the wire. An IPv6 packet with next-header 4 carries an IPv4
    /// header at offset 40, and the host filter then validated that inner, entirely
    /// attacker-authored source while never looking at the outer one.
    ///
    /// Why it mattered: spoofing a bare IPv4 source is blocked wherever ingress filtering
    /// (BCP 38) is deployed, but encapsulating a forged IPv4 header inside a
    /// legitimately-sourced IPv6 packet is not — so the filter failed exactly where it was
    /// meant to hold, and a wrongly attributed reply has no error path. It just becomes
    /// part of the wrong host's fingerprint.
    #[test]
    fn an_ipv4_reply_tunnelled_inside_ipv6_is_not_attributed() {
        let p = params();
        let sport = source_port(OsProbe::Seq(0), &p).expect("port");
        // A frame that WOULD be attributed on its own: right source, right port.
        let inner = ipv4(&p, PROTO_TCP, 61, 7, true, &tcp(sport, 1, 1, 0x12, 1));
        assert!(
            demux(&inner, false, &p).is_some(),
            "the inner packet must be attributable on its own, or this test proves nothing"
        );

        // Now wrap it in an IPv6 header whose next-header is 4 (IPv4 encapsulation).
        let mut tunnelled = vec![0u8; 40];
        tunnelled[0] = 0x60; // version 6
        let plen = u16::try_from(inner.len()).expect("fits");
        tunnelled[4..6].copy_from_slice(&plen.to_be_bytes());
        tunnelled[6] = 4; // next header: IPv4
        tunnelled[7] = 64; // hop limit
        tunnelled.extend_from_slice(&inner);

        assert!(
            demux(&tunnelled, false, &p).is_none(),
            "an IPv4 reply inside an IPv6 tunnel must not be attributed: the outer source \
             is unchecked, so the host filter would be bypassed"
        );
    }

    /// The outermost network header must be IPv4 — an IPv6 frame is not a reply to an
    /// IPv4 probe battery, whatever it contains.
    #[test]
    fn a_plain_ipv6_frame_is_rejected() {
        let p = params();
        let mut frame = vec![0u8; 40];
        frame[0] = 0x60;
        frame[6] = PROTO_TCP;
        frame.extend_from_slice(&tcp(1, 1, 1, 0x12, 1));
        assert!(demux(&frame, false, &p).is_none());
    }

    #[test]
    fn an_unknown_port_matches_no_probe() {
        let p = params();
        let frame = ipv4(&p, PROTO_TCP, 61, 7, true, &tcp(9999, 1, 1, 0x12, 1));
        assert!(demux(&frame, false, &p).is_none());
    }

    #[test]
    fn the_two_echo_probes_are_told_apart() {
        let p = params();
        let echo = |id: u16, seq: u16, code: u8| {
            let mut i = vec![0u8; 8];
            i[0] = ICMP_ECHO_REPLY;
            i[1] = code;
            i[4..6].copy_from_slice(&id.to_be_bytes());
            i[6..8].copy_from_slice(&seq.to_be_bytes());
            i
        };

        let f0 = ipv4(
            &p,
            PROTO_ICMP,
            61,
            3,
            false,
            &echo(p.icmp_echo_id, p.icmp_echo_seq, 0),
        );
        let d0 = demux(&f0, false, &p).expect("first echo");
        assert_eq!(d0.probe, OsProbe::Ie(0));

        let f1 = ipv4(
            &p,
            PROTO_ICMP,
            61,
            3,
            true,
            &echo(
                p.icmp_echo_id.wrapping_add(1),
                p.icmp_echo_seq.wrapping_add(1),
                9,
            ),
        );
        let d1 = demux(&f1, false, &p).expect("second echo");
        assert_eq!(d1.probe, OsProbe::Ie(1));
        match d1.reply {
            ProbeReply::Echo(e) => {
                assert!(e.df);
                assert_eq!(e.icmp_code, 9);
            }
            other => panic!("expected an echo reply, got {other:?}"),
        }

        // An echo reply we did not solicit is not ours.
        let stray = ipv4(&p, PROTO_ICMP, 61, 3, false, &echo(0xbeef, 1, 0));
        assert!(demux(&stray, false, &p).is_none());
    }

    #[test]
    fn u1_is_found_by_the_quoted_source_port() {
        let p = params();
        // Quote back a plausible copy of our own UDP probe.
        let mut quote = vec![0u8; 28];
        quote[0] = 0x45;
        quote[9] = 17;
        quote[20..22].copy_from_slice(&p.udp_port_base.to_be_bytes());
        quote[22..24].copy_from_slice(&65000u16.to_be_bytes());

        let mut icmp = vec![0u8; 8];
        icmp[0] = ICMP_DEST_UNREACH;
        icmp[1] = ICMP_CODE_PORT_UNREACH;
        icmp.extend_from_slice(&quote);

        let frame = ipv4(&p, PROTO_ICMP, 57, 5, false, &icmp);
        let d = demux(&frame, false, &p).expect("U1");
        assert_eq!(d.probe, OsProbe::U1);
        match d.reply {
            ProbeReply::UdpError(u) => {
                assert_eq!(u.outer_ttl, 57);
                assert_eq!(u.quote.len(), 28);
                assert!(!u.outer_df);
            }
            other => panic!("expected a UDP error, got {other:?}"),
        }

        // A quote naming a port we never sent from is not our probe.
        let mut wrong = icmp.clone();
        wrong[8 + 20..8 + 22].copy_from_slice(&1234u16.to_be_bytes());
        let frame = ipv4(&p, PROTO_ICMP, 57, 5, false, &wrong);
        assert!(demux(&frame, false, &p).is_none());
    }

    #[test]
    fn other_icmp_types_are_ignored() {
        let p = params();
        // Time-exceeded is a real ICMP error but answers none of our probes.
        let mut icmp = vec![0u8; 8];
        icmp[0] = 11;
        icmp.extend_from_slice(&[0x45, 0, 0, 28, 0, 0, 0, 0, 0, 17, 0, 0]);
        let frame = ipv4(&p, PROTO_ICMP, 61, 1, false, &icmp);
        assert!(demux(&frame, false, &p).is_none());
    }

    #[test]
    fn truncated_frames_are_rejected_without_panicking() {
        let p = params();
        let sport = source_port(OsProbe::Seq(0), &p).expect("port");
        let full = ipv4(&p, PROTO_TCP, 61, 7, true, &tcp(sport, 1, 1, 0x12, 1));
        // Every prefix must be handled; none may panic.
        for n in 0..full.len() {
            let _ = demux(&full[..n], false, &p);
        }
        assert!(demux(&[], false, &p).is_none());
    }

    #[test]
    fn the_timestamp_option_is_found_wherever_it_sits() {
        // MSS, NOP, then timestamp: the walk must skip variable-length options correctly.
        let mut seg = vec![0u8; 20];
        let opts: Vec<u8> = vec![
            0x02, 0x04, 0x05, 0xb4, // MSS
            0x01, // NOP
            0x08, 0x0a, 0x00, 0x00, 0x27, 0x10, 0x00, 0x00, 0x13, 0x88, // TS
            0x00, // EOL
        ];
        seg.extend_from_slice(&opts);
        while !seg.len().is_multiple_of(4) {
            seg.push(0);
        }
        let off = u8::try_from(seg.len() / 4).unwrap_or(5);
        seg[12] = off << 4;
        assert_eq!(tcp_timestamp(&seg), Some(0x2710));

        // No options at all.
        let mut bare = vec![0u8; 20];
        bare[12] = 5 << 4;
        assert_eq!(tcp_timestamp(&bare), None);

        // A zero-length option must not spin forever.
        let mut bad = vec![0u8; 20];
        bad.extend_from_slice(&[0x08, 0x00, 0x00, 0x00]);
        bad[12] = 6 << 4;
        assert_eq!(tcp_timestamp(&bad), None);

        // Kind 8, but not ten bytes long, or running past the end, or behind the end of
        // options: not a timestamp.
        let with = |opts: &[u8]| {
            let mut seg = vec![0u8; 20];
            seg.extend_from_slice(opts);
            seg[12] = 8 << 4;
            seg
        };
        let ts = [8, 10, 0, 0, 0, 7, 0, 0, 0, 0];
        assert_eq!(tcp_timestamp(&with(&[&ts[..], &[1, 1]].concat())), Some(7));
        assert_eq!(tcp_timestamp(&with(&[&[1, 1], &ts[..]].concat())), Some(7));
        assert_eq!(tcp_timestamp(&with(&[&[1, 0], &ts[..]].concat())), None);
        assert_eq!(
            tcp_timestamp(&with(&[8, 12, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0])),
            None
        );
        assert_eq!(
            tcp_timestamp(&with(&[1, 1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0])),
            None
        );
        // Cut short by the capture, what is there still counts.
        let cut = &with(&[&ts[..], &[1, 1]].concat())[..30];
        assert_eq!(tcp_timestamp(cut), Some(7));
    }

    #[test]
    fn a_built_probes_reply_round_trips_through_its_own_source_port() {
        // Tie demux to the builder: take the port the builder actually put on the wire
        // and confirm a reply to it comes back to the same probe.
        let p = params();
        for probe in [
            OsProbe::Seq(3),
            OsProbe::Ops(5),
            OsProbe::Ecn,
            OsProbe::T(4),
        ] {
            let packet = build_probe(probe, &p).expect("probe builds");
            // Source port is bytes 20..22 of the built IPv4+TCP packet.
            let sport = u16::from_be_bytes([packet[20], packet[21]]);
            assert_eq!(Some(sport), source_port(probe, &p));
            let frame = ipv4(&p, PROTO_TCP, 61, 1, true, &tcp(sport, 1, 1, 0x12, 1));
            assert_eq!(demux(&frame, false, &p).map(|d| d.probe), Some(probe));
        }
    }
}
