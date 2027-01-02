//! The scan data model — the Rust analog of nmap's C structs (`Port`/`Host`/
//! port-state defines in `portlist.h`, `portreasons.h`). Prefer owned, bounded
//! types (`String`, `Vec`, enums) over the C habit of raw pointers + length
//! fields and integer state codes; that habit is where the bugs lived.
//!
//! Fidelity anchors (must match the C so the differential passes):
//!
//!   - [`PortState::as_str`] mirrors `statenum2str()` (portlist.cc) exactly.
//!   - [`Protocol::as_str`] mirrors `proto2ascii_lowercase()`.
//!
//! Milestone 1 (connect scan) only ever *produces* `Open`/`Closed`/`Filtered`,
//! but the full state set is modeled so later milestones don't reshape the type.

use std::net::IpAddr;

/// Transport protocol of a scanned port. Mirrors nmap's `IPPROTO_TCP/UDP/SCTP`
/// usage; the string form matches `proto2ascii_lowercase()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Udp,
    Sctp,
}

impl Protocol {
    /// Lowercase protocol name as printed by nmap (`"tcp"`/`"udp"`/`"sctp"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Sctp => "sctp",
        }
    }
}

/// State of a scanned port. Discriminants match the `PORT_*` defines in
/// `portlist.h` so a numeric round-trip against the C is exact; [`as_str`]
/// matches `statenum2str()`.
///
/// [`as_str`]: PortState::as_str
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PortState {
    Unknown = 0,
    Closed = 1,
    Open = 2,
    Filtered = 3,
    // 4 (PORT_TESTING) and 5 (PORT_FRESH) are transient internal engine states,
    // never a final result; intentionally omitted from the result model.
    Unfiltered = 6,
    OpenFiltered = 7,
    ClosedFiltered = 8,
}

impl PortState {
    /// Human string exactly as `statenum2str()` (portlist.cc) prints it.
    pub fn as_str(self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Filtered => "filtered",
            PortState::Unfiltered => "unfiltered",
            PortState::Closed => "closed",
            PortState::OpenFiltered => "open|filtered",
            PortState::ClosedFiltered => "closed|filtered",
            PortState::Unknown => "unknown",
        }
    }
}

/// Why a port is in its state — the analog of `portreasons.h` `reason_codes`.
/// Only the subset reachable from an unprivileged connect scan (Milestone 1) is
/// modeled; more variants land with the raw scans (M4). [`as_str`] returns the
/// short reason token nmap prints under `--reason` / in XML `reason=`.
///
/// [`as_str`]: Reason::as_str
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// TCP connection accepted → port open (`ER_CONACCEPT`).
    ConnAccept,
    /// TCP connection refused (RST) → port closed (`ER_CONREFUSED`).
    ConnRefused,
    /// A raw RST from the peer → port closed (`ER_RESETPEER`, SYN scan's "reset").
    Reset,
    /// A UDP datagram back from the target → port open (`ER_UDPRESPONSE`).
    UdpResponse,
    /// ICMP port-unreachable → port closed (`ER_PORTUNREACH`, UDP scan's "port-unreach").
    PortUnreach,
    /// No response within the timeout → filtered/open|filtered (`ER_NORESPONSE`).
    NoResponse,
    /// Host administratively unreachable → filtered (`ER_HOSTUNREACH`).
    HostUnreach,
    /// Network unreachable → filtered (`ER_NETUNREACH`).
    NetUnreach,
    /// Loopback / local address (`ER_LOCALHOST`).
    Localhost,
    /// ICMP protocol-unreachable → filtered (`ER_PROTOUNREACH`).
    ProtoUnreach,
    /// ICMP destination-unreachable with a code we do not name (`ER_DESTUNREACH`).
    DestUnreach,
    /// ICMP net administratively prohibited, code 9 (`ER_NETPROHIBITED`).
    NetProhibited,
    /// ICMP host administratively prohibited, code 10 (`ER_HOSTPROHIBITED`).
    HostProhibited,
    /// ICMP communication administratively prohibited, code 13 (`ER_ADMINPROHIBITED`).
    AdminProhibited,
    /// ICMP time-exceeded → filtered (`ER_TIMEEXCEEDED`).
    TimeExceeded,
    /// ICMPv6 unreachable, no route to destination, code 0 (`ER_NOROUTE`).
    NoRoute,
    /// ICMPv6 unreachable, beyond scope of source address, code 2 (`ER_BEYONDSCOPE`).
    BeyondScope,
    /// ICMPv6 unreachable, reject route to destination, code 6 (`ER_REJECTROUTE`).
    RejectRoute,
    /// ICMPv6 parameter problem, any code (`ER_PARAMPROBLEM`).
    ParamProblem,
    /// The operator asserted it (`ER_USER`, "user-set"). `-Pn` marks every host
    /// up without probing, so this is the only honest host reason there is:
    /// nothing was received, the liveness was declared.
    UserSet,
    /// A Neighbor Advertisement answered our solicitation (`ER_NDRESPONSE`,
    /// "nd-response"): an on-link IPv6 host is up. The C's implicit ND ping
    /// (`targets.cc`'s `arpping`) decides this even under `-Pn`.
    NdResponse,
    /// Reason not otherwise classified (`ER_UNKNOWN`).
    Unknown,
}

impl Reason {
    /// Short reason token as nmap emits it (e.g. `"conn-refused"`, `"syn-ack"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::UserSet => "user-set",
            Reason::NdResponse => "nd-response",
            Reason::ConnAccept => "syn-ack",
            Reason::ConnRefused => "conn-refused",
            Reason::Reset => "reset",
            Reason::UdpResponse => "udp-response",
            Reason::PortUnreach => "port-unreach",
            Reason::NoResponse => "no-response",
            Reason::HostUnreach => "host-unreach",
            Reason::NetUnreach => "net-unreach",
            Reason::ProtoUnreach => "proto-unreach",
            Reason::DestUnreach => "dest-unreach",
            Reason::NetProhibited => "net-prohibited",
            Reason::HostProhibited => "host-prohibited",
            Reason::AdminProhibited => "admin-prohibited",
            Reason::TimeExceeded => "time-exceeded",
            Reason::NoRoute => "no-route",
            Reason::BeyondScope => "beyond-scope",
            Reason::RejectRoute => "reject-route",
            Reason::ParamProblem => "param-problem",
            Reason::Localhost => "localhost-response",
            Reason::Unknown => "unknown",
        }
    }
}

/// Service name/info attached to a port. The `name` starts as the `nmap-services`
/// table lookup; a `-sV` probe (M3) may overwrite it and fill the version fields.
/// All version strings are display-ready (printable-escaped by the caller).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceInfo {
    /// Service name (e.g. `"http"`), from `nmap-services` or a `-sV` match.
    pub name: Option<String>,
    /// `-sV` product name (e.g. `OpenSSH`).
    pub product: Option<String>,
    /// `-sV` version string (e.g. `9.6`).
    pub version: Option<String>,
    /// `-sV` extra info (e.g. `protocol 2.0`).
    pub extra_info: Option<String>,
    /// `-sV` OS type (e.g. `Unix`).
    pub ostype: Option<String>,
    /// `-sV` device type (e.g. `router`).
    pub devicetype: Option<String>,
    /// `-sV` hostname reported by the service.
    pub hostname: Option<String>,
    /// The escaped transcript of what this service said, when `-sV` got data but
    /// nothing matched it and the observation is worth submitting. `None` on a hard
    /// match, below the `--version-intensity` floor, or when no probe got data.
    /// Produced by [`crate::servicefp`].
    pub fingerprint: Option<String>,
    /// `-sV` CPE identifiers (`cpe:/a:…`).
    pub cpe: Vec<String>,
    /// How the service was identified: `"table"` (nmap-services) or `"probed"`
    /// (`-sV`). `None` until set.
    pub method: Option<String>,
    /// Detection confidence 0..=10 (nmap uses 10 for a hard `-sV` match, 3 for a
    /// table guess). `None` until set.
    pub conf: Option<u8>,
}

/// One scanned port on one host — the analog of C `struct port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub number: u16,
    pub protocol: Protocol,
    pub state: PortState,
    pub reason: Reason,
    /// TTL of the response that set the reason, if known (0 = unknown).
    pub reason_ttl: u8,
    pub service: ServiceInfo,
}

impl Port {
    /// A freshly observed port with no service info and an unknown TTL.
    pub fn new(number: u16, protocol: Protocol, state: PortState, reason: Reason) -> Self {
        Self {
            number,
            protocol,
            state,
            reason,
            reason_ttl: 0,
            service: ServiceInfo::default(),
        }
    }
}

/// Whether a host is up (analog of `HOST_UP`/`HOST_DOWN` in the C).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostState {
    Up,
    Down,
    Unknown,
}

/// One scanned host — the analog of the parts of C `class Target` the M1 output
/// path needs: address, resolved name(s), liveness, and its port table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub address: IpAddr,
    /// Reverse-DNS / user-supplied name, if resolved.
    pub hostname: Option<String>,
    pub state: HostState,
    /// Ports in the order discovered; render sorts as needed.
    pub ports: Vec<Port>,
    /// OS-detection result, when `-O` ran and produced one. Lives on the host because
    /// that is what it describes, and because the XML and grepable renderers need it
    /// per host without a second lookup.
    pub os: Option<crate::osscan::HostOsReport>,
    /// Why this host is believed up — C's `currenths->reason`, printed by
    /// `--reason` as "Host is up, received syn-ack". `None` when nothing
    /// established it (a list scan, or a host that is down).
    ///
    /// With `-Pn` C reports `user-set`: the operator asserted liveness, so the
    /// honest answer is "because you said so" rather than a probe result.
    pub reason: Option<Reason>,
    /// Whether the host ran out of its `--host-timeout` budget
    /// (`Target::timedOut`, `core::hosttimeout`). Its results are not reported
    /// and its ports are dropped (`nmap.cc:2296-2310`; decision D3). One found
    /// up is still up, and counts as up: every format writes its header and
    /// "timed out" instead of its ports. One that nothing found up before it
    /// was cut off is down, and reported as down: no port answered, there was
    /// no `-Pn`, and neither a loopback route nor the IPv6 ND ping vouched for
    /// it (`host-timeout-before-any-answer-is-down`). Any port left on it is
    /// ignored.
    pub timed_out: bool,
    /// The host's `--host-timeout` clock (`core::hosttimeout`), carried with
    /// it through every phase of its group so its budget is spent across them,
    /// as 7.94's lives on the `Target`.
    pub clock: crate::hosttimeout::HostClock,
    /// For a timed-out host, the reason its first answering port gave, kept
    /// when its ports are dropped (D3): without `-Pn` that port is why the host
    /// is up, and 7.94 still prints why (`Host is up, received …`) on the
    /// header it writes for a timed-out host. `None` otherwise.
    pub discarded_reason: Option<Reason>,
    /// What the port scan measured of how long the host takes to answer (C's
    /// `Target::to`), which OS detection starts from. `None` if it timed no answer.
    pub rtt: Option<crate::timing::TimeoutInfo>,
}

impl Host {
    pub fn new(address: IpAddr, state: HostState) -> Self {
        Self {
            address,
            hostname: None,
            state,
            reason: None,
            ports: Vec::new(),
            os: None,
            timed_out: false,
            clock: crate::hosttimeout::HostClock::new(0),
            discarded_reason: None,
            rtt: None,
        }
    }

    /// Settle liveness, and why, once the scan is done; `assume_up` is `-Pn`.
    ///
    /// - A list scan's host (`Unknown`) was never probed and stays as it is: C
    ///   counts no listed host up, `-Pn` or not (`nmap.cc:2116`).
    /// - A target on a loopback route was found up without a probe,
    ///   `localhost-response`; under `-Pn` C reports `user-set` instead, since it
    ///   checks for no ping first (`targets.cc:593`).
    /// - Any other verdict the scan itself reached (a reason already set) stands,
    ///   `-Pn` or not: an on-link IPv6 target is put to the implicit ND ping, which
    ///   `-Pn` does not skip (`targets.cc`'s `arpping`), and is up with
    ///   `nd-response` or down.
    /// - Otherwise `-Pn` makes the host up, `user-set`: the operator asserted
    ///   liveness and nothing probed it, so a packet reason would be inventing
    ///   evidence. Without it the host is up because some port answered, with that
    ///   port's reason, or down, `no-response`, as a ping that went unanswered
    ///   leaves it in C (`scan_engine.cc:2660`).
    pub fn settle_liveness(&mut self, assume_up: bool) {
        if self.state == HostState::Unknown {
            return;
        }
        match self.reason {
            Some(Reason::Localhost) if assume_up => {
                self.reason = Some(Reason::UserSet);
                return;
            }
            Some(_) => return,
            None => {}
        }
        if assume_up {
            self.state = HostState::Up;
        }
        self.reason = match self.state {
            HostState::Up if assume_up => Some(Reason::UserSet),
            // The first port that answered: any state but the two silence leaves,
            // so an ACK scan's `unfiltered` counts, as it made the host up.
            HostState::Up => self
                .ports
                .iter()
                .find(|p| !matches!(p.state, PortState::Filtered | PortState::OpenFiltered))
                .map(|p| p.reason)
                .or(self.discarded_reason),
            HostState::Down => Some(Reason::NoResponse),
            HostState::Unknown => None,
        };
    }

    /// Ports matching `state`, sorted by (protocol, number) — the order nmap
    /// prints them in.
    pub fn ports_in_state(&self, state: PortState) -> Vec<&Port> {
        let mut v: Vec<&Port> = self.ports.iter().filter(|p| p.state == state).collect();
        v.sort_by_key(|p| (p.protocol, p.number));
        v
    }
}

/// The whole scan's result set — every host, in scan order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanResults {
    pub hosts: Vec<Host>,
    /// What NSE scripts reported, when scripts ran.
    pub scripts: ScriptReport,
}

/// NSE results (M6.4e). nmap keeps them on the run, on each `Target` and on
/// each `Port`; this port keeps them beside the hosts, so the scan's own
/// records stay as the scan left them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptReport {
    /// Pre-scan results (`<prescript>`, "Pre-scan script results:").
    pub pre: Vec<crate::nse::results::ScriptOutput>,
    /// Post-scan results (`<postscript>`, "Post-scan script results:").
    pub post: Vec<crate::nse::results::ScriptOutput>,
    /// Per host, by its index in [`ScanResults::hosts`].
    pub hosts: std::collections::BTreeMap<usize, HostScripts>,
}

/// One host's script results.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostScripts {
    /// Host-script results (`<hostscript>`, "Host script results:").
    pub host: Vec<crate::nse::results::ScriptOutput>,
    /// Port-script results, per port.
    pub ports: Vec<(Protocol, u16, Vec<crate::nse::results::ScriptOutput>)>,
}

impl HostScripts {
    /// The results for one port, if any.
    pub fn port(&self, proto: Protocol, number: u16) -> &[crate::nse::results::ScriptOutput] {
        self.ports
            .iter()
            .find(|(p, n, _)| *p == proto && *n == number)
            .map_or(&[], |(_, _, v)| v.as_slice())
    }
}

impl ScanResults {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `-Pn` makes a host up, `user-set`, unless the scan reached a verdict of its
    /// own: the ND ping's `nd-response` up, or its silence down.
    #[test]
    fn liveness_settles_as_c_does() {
        let addr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let with = |state, reason: Option<Reason>, assume_up| {
            let mut h = Host::new(addr, state);
            h.reason = reason;
            h.ports.push(Port::new(
                80,
                Protocol::Tcp,
                PortState::Closed,
                Reason::Reset,
            ));
            h.settle_liveness(assume_up);
            (h.state, h.reason)
        };
        assert_eq!(
            with(HostState::Down, None, true),
            (HostState::Up, Some(Reason::UserSet))
        );
        assert_eq!(
            with(HostState::Up, None, true),
            (HostState::Up, Some(Reason::UserSet))
        );
        assert_eq!(
            with(HostState::Down, Some(Reason::NoResponse), true),
            (HostState::Down, Some(Reason::NoResponse)),
            "a silent neighbor stays down under -Pn"
        );
        assert_eq!(
            with(HostState::Up, Some(Reason::NdResponse), true),
            (HostState::Up, Some(Reason::NdResponse))
        );
        assert_eq!(
            with(HostState::Up, None, false),
            (HostState::Up, Some(Reason::Reset)),
            "the first port that answered"
        );
        assert_eq!(
            with(HostState::Down, None, false),
            (HostState::Down, Some(Reason::NoResponse)),
            "an unanswered ping's reason"
        );
        // An ACK scan's answer: unfiltered, behind a filtered port that came first.
        let mut ack = Host::new(addr, HostState::Up);
        ack.ports.push(Port::new(
            79,
            Protocol::Tcp,
            PortState::Filtered,
            Reason::NoResponse,
        ));
        ack.ports.push(Port::new(
            80,
            Protocol::Tcp,
            PortState::Unfiltered,
            Reason::Reset,
        ));
        ack.settle_liveness(false);
        assert_eq!(
            ack.reason,
            Some(Reason::Reset),
            "an unfiltered port answered"
        );
        // This host's own address: up without a probe, user-set under -Pn.
        assert_eq!(
            with(HostState::Up, Some(Reason::Localhost), false),
            (HostState::Up, Some(Reason::Localhost))
        );
        assert_eq!(
            with(HostState::Up, Some(Reason::Localhost), true),
            (HostState::Up, Some(Reason::UserSet))
        );
        // A list scan probes nothing: unknown, -Pn or not.
        assert_eq!(
            with(HostState::Unknown, None, true),
            (HostState::Unknown, None)
        );
        // As C's reason table spells them (`portreasons.cc:135`, `:137`, `:142`).
        assert_eq!(Reason::NdResponse.as_str(), "nd-response");
        assert_eq!(Reason::NoResponse.as_str(), "no-response");
        assert_eq!(Reason::Localhost.as_str(), "localhost-response");
    }
    use std::net::Ipv4Addr;

    #[test]
    fn port_state_strings_match_statenum2str() {
        // Exact fidelity to portlist.cc statenum2str().
        assert_eq!(PortState::Open.as_str(), "open");
        assert_eq!(PortState::Closed.as_str(), "closed");
        assert_eq!(PortState::Filtered.as_str(), "filtered");
        assert_eq!(PortState::Unfiltered.as_str(), "unfiltered");
        assert_eq!(PortState::OpenFiltered.as_str(), "open|filtered");
        assert_eq!(PortState::ClosedFiltered.as_str(), "closed|filtered");
        assert_eq!(PortState::Unknown.as_str(), "unknown");
    }

    #[test]
    fn port_state_discriminants_match_c_defines() {
        assert_eq!(PortState::Unknown as u8, 0);
        assert_eq!(PortState::Closed as u8, 1);
        assert_eq!(PortState::Open as u8, 2);
        assert_eq!(PortState::Filtered as u8, 3);
        assert_eq!(PortState::Unfiltered as u8, 6);
        assert_eq!(PortState::OpenFiltered as u8, 7);
        assert_eq!(PortState::ClosedFiltered as u8, 8);
    }

    #[test]
    fn protocol_strings() {
        assert_eq!(Protocol::Tcp.as_str(), "tcp");
        assert_eq!(Protocol::Udp.as_str(), "udp");
        assert_eq!(Protocol::Sctp.as_str(), "sctp");
    }

    #[test]
    fn ports_in_state_sorts_by_proto_then_number() {
        let mut h = Host::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HostState::Up);
        h.ports.push(Port::new(
            80,
            Protocol::Tcp,
            PortState::Open,
            Reason::ConnAccept,
        ));
        h.ports.push(Port::new(
            22,
            Protocol::Tcp,
            PortState::Open,
            Reason::ConnAccept,
        ));
        h.ports.push(Port::new(
            53,
            Protocol::Tcp,
            PortState::Closed,
            Reason::ConnRefused,
        ));
        let open = h.ports_in_state(PortState::Open);
        assert_eq!(
            open.iter().map(|p| p.number).collect::<Vec<_>>(),
            vec![22, 80]
        );
    }
}
