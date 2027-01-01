//! `nmap-core` — the platform-agnostic heart of the nmap port. This is where
//! MOST of the translated C logic lives: data model, target/port parsing, the
//! scan-result model, timing math, and output rendering.
//!
//! `#![forbid(unsafe_code)]` is the single highest-leverage line in the project
//! (the kit retrospective's finding). It makes "is the unsafe contained?" a
//! compile-time fact: nothing here can reach for `unsafe`, so all memory-safety
//! risk is pushed into `nmap-sys`, where the audit harness enforces a `// SAFETY:`
//! on every block. Keep this crate dependency-light.
#![forbid(unsafe_code)]

pub mod argtext;
pub mod build;
pub mod build6;
pub mod bytes;
pub mod checksum;
pub mod classify;
pub mod congestion;
pub mod engine;
pub mod fingerprint_store;
pub mod flagscan;
pub mod fp6;
pub mod fp6_match;
pub mod fpmodel;
pub mod headers;
pub mod hostgroup;
pub mod hosttimeout;
pub mod icmp_quote;
pub mod ipfamily;
pub mod ipid;
pub mod log;
pub mod logfile;
pub mod macvendor;
pub mod matcher;
pub mod model;
pub mod ndp;
pub mod nse;
pub mod options;
pub mod osdb;
pub mod osprobe;
pub mod osscan;
pub mod output;
pub mod packet_parser;
pub mod payload;
pub mod pcre_translate;
pub mod ports;
pub mod probedb;
pub mod protocols;
pub mod recv_validate;
pub mod servicefp;
pub mod servicescan;
pub mod sigstore;
pub mod synscan;
pub mod targets;
pub mod timespec;
pub mod timing;
pub mod trace;
pub mod udpscan;
pub mod versioninfo;

pub use congestion::{PerfVars, TimingVals};
pub use engine::{GroupScheduler, HostScheduler, Probe, RateLimiter, RateVerdict};
pub use matcher::{CompileWarning, CompiledDb, CompiledProbe, CompiledRule, MatchOutcome};
pub use model::{Host, HostState, Port, PortState, Protocol, Reason, ScanResults, ServiceInfo};
pub use options::{parse_args, RunConfig};
pub use output::{render_grepable, render_normal, render_normal_stdout, render_xml, ScanMeta};
pub use pcre_translate::translate as pcre_translate;
pub use ports::{parse_port_spec, PortList, PortSpecError, ServiceTable};
pub use probedb::{MatchRule, Probe as ServiceProbe, ProbeDb, ProbeProtocol, ProbeWarning};
pub use servicescan::{MatchKind, ProbeRef, Resolution, Scheduler as ServiceScheduler};
pub use targets::{
    exclude_specs, host_specs, parse_target, Added, ExcludeSet, HostListError, HostSpecReader,
    Ipv4Ranges, TargetParseError, TargetSpec,
};
pub use timing::{TimeoutInfo, TimingParams, TimingTemplate};
pub use versioninfo::{build as build_version_info, VersionInfo};
