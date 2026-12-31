//! Interactive console firewall example built on the WinpkFilter kernel static filter API.
//!
//! Requires WinpkFilter 3.7.1 or later for dynamic static-filter operations
//! (`add_packet_filter_front`, `add_packet_filter_back`, `remove_packet_filter`).
//!
//! Demonstrates dynamic management of kernel-mode static packet filters:
//! - Adding and removing `DROP`/`PASS` rules (`add_packet_filter_front`, `add_packet_filter_back`, `remove_packet_filter`)
//! - Matching IPv4 and IPv6 addresses/CIDR subnets, protocols (TCP, UDP, ICMP, any), and port ranges
//!   (TCP, UDP and ICMP rules match IPv4 only, unless `--ipv6` or an IPv6 address is given)
//! - Inspecting active rules and per-rule hit statistics (`get_packet_filter_table`, `get_packet_filter_table_reset_stats`)
//! - Toggling the kernel packet filter cache (`enable_packet_filter_cache`, `disable_packet_filter_cache`)
//! - Safe cleanup on normal exit, Ctrl+C, closing of the console window or a panic: assumes
//!   exclusive use of the driver's global static filter table during the session, refuses to
//!   start if the table is already non-empty unless `--allow-existing` is passed, and resets the
//!   global table on exit only when this session modified it and neither `--keep-rules` nor
//!   `--allow-existing` was specified. A packet filter cache that this session turned off is
//!   turned back on in every case; the driver has no call to query the state it had before.

use clap::Parser;
use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use ndisapi::{
    DataLinkLayerFilter, DirectionFlags, FilterLayerFlags, IpAddressV4, IpAddressV4Union,
    IpAddressV6, IpAddressV6Union, IpSubnetV4, IpSubnetV6, IpV4Filter, IpV4FilterFlags, IpV6Filter,
    IpV6FilterFlags, MacAddress, Ndisapi, NetworkAdapterInfo, NetworkLayerFilter,
    NetworkLayerFilterUnion, PortRange, StaticFilter, StaticFilterTable, TcpUdpFilter,
    TcpUdpFilterFlags, TransportLayerFilter, TransportLayerFilterUnion, FILTER_PACKET_DROP,
    FILTER_PACKET_DROP_RDR, FILTER_PACKET_PASS, FILTER_PACKET_PASS_RDR, FILTER_PACKET_REDIRECT,
    IPV4, IPV6, IP_RANGE_V4_TYPE, IP_RANGE_V6_TYPE, IP_SUBNET_V4_TYPE, IP_SUBNET_V6_TYPE, TCPUDP,
};
use prettytable::{row, Table};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, OnceLock};
use windows::{
    core::{Result, BOOL},
    Win32::Networking::WinSock::{IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0},
    Win32::System::Console::{
        SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
    },
};

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

/// Tiered heap-allocated capacities for querying the driver's static filter table.
const SMALL_FILTER_TABLE_CAP: usize = 256;
const LARGE_FILTER_TABLE_CAP: usize = 1024;

/// Session state shared between `main` and the console control handler, which receives no
/// context argument and can only reach statics.
static SESSION: OnceLock<Mutex<SessionState>> = OnceLock::new();

#[derive(Parser, Debug)]
#[command(
    name = "firewall",
    about = "Interactive console firewall using the WinpkFilter static filter API (requires WinpkFilter 3.7.1+; assumes exclusive use of the global filter table)"
)]
struct Cli {
    /// Default 1-based network interface index (omit to apply rules to all adapters)
    #[arg(short, long)]
    interface_index: Option<usize>,

    /// Keep active firewall rules in the driver after exiting (default: clear the whole filter table if this session modified it)
    #[arg(short, long, default_value_t = false)]
    keep_rules: bool,

    /// Allow starting when the driver's global static filter table is already non-empty (disables auto-flush on exit)
    #[arg(long, default_value_t = false)]
    allow_existing: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionState {
    started_non_empty: bool,
    allow_existing: bool,
    keep_rules: bool,
    modified: bool,
    cache_disabled: bool,
    shutting_down: bool,
}

impl SessionState {
    fn new(started_non_empty: bool, allow_existing: bool, keep_rules: bool) -> Self {
        Self {
            started_non_empty,
            allow_existing,
            keep_rules,
            modified: false,
            cache_disabled: false,
            shutting_down: false,
        }
    }

    fn should_auto_flush(&self) -> bool {
        !self.allow_existing && !self.started_non_empty && !self.keep_rules && self.modified
    }

    /// Marks the session as shutting down. Returns `true` only for the first caller, which is
    /// the one that must run the cleanup.
    fn begin_shutdown(&mut self) -> bool {
        !std::mem::replace(&mut self.shutting_down, true)
    }
}

/// Locks the session state. A poisoned lock is still usable: cleanup has to run after a panic too.
fn lock_session(session: &Mutex<SessionState>) -> MutexGuard<'_, SessionState> {
    session.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleAction {
    Block,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    In,
    Out,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortSpec {
    start: u16,
    end: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RuleSpec {
    action: RuleAction,
    protocol: Protocol,
    direction: Direction,
    src: Option<IpNetwork>,
    dst: Option<IpNetwork>,
    sport: Option<PortSpec>,
    dport: Option<PortSpec>,
    adapter_index: Option<usize>,
    ipv6: bool,
    append_back: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Help,
    Adapters,
    List,
    AddRule(RuleSpec),
    Delete(u32),
    Stats { reset: bool },
    Cache(bool),
    Flush,
    Quit,
}

fn parse_ip_network(input: &str) -> std::result::Result<IpNetwork, String> {
    if input.contains('/') {
        input
            .parse::<IpNetwork>()
            .map_err(|e| format!("Invalid CIDR '{input}': {e}"))
    } else {
        let addr = input
            .parse::<IpAddr>()
            .map_err(|e| format!("Invalid IP address '{input}': {e}"))?;
        match addr {
            IpAddr::V4(v4) => Ok(IpNetwork::V4(
                Ipv4Network::new(v4, 32).expect("prefix 32 is valid for IPv4"),
            )),
            IpAddr::V6(v6) => Ok(IpNetwork::V6(
                Ipv6Network::new(v6, 128).expect("prefix 128 is valid for IPv6"),
            )),
        }
    }
}

fn parse_port_spec(input: &str) -> std::result::Result<PortSpec, String> {
    if let Some((start_s, end_s)) = input.split_once('-') {
        let start = start_s
            .parse::<u16>()
            .map_err(|_| format!("Invalid start port in '{input}'"))?;
        let end = end_s
            .parse::<u16>()
            .map_err(|_| format!("Invalid end port in '{input}'"))?;
        if start > end {
            return Err(format!(
                "Invalid port range '{input}': start port ({start}) > end port ({end})"
            ));
        }
        Ok(PortSpec { start, end })
    } else {
        let port = input
            .parse::<u16>()
            .map_err(|_| format!("Invalid port '{input}'"))?;
        Ok(PortSpec {
            start: port,
            end: port,
        })
    }
}

fn parse_protocol(token: &str) -> std::result::Result<Protocol, String> {
    match token.to_ascii_lowercase().as_str() {
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        "icmp" => Ok(Protocol::Icmp),
        "any" => Ok(Protocol::Any),
        _ => Err(format!(
            "Unknown protocol '{token}'. Expected: tcp, udp, icmp, or any"
        )),
    }
}

fn try_parse_direction(token: &str) -> Option<Direction> {
    match token.to_ascii_lowercase().as_str() {
        "in" => Some(Direction::In),
        "out" => Some(Direction::Out),
        "both" => Some(Direction::Both),
        _ => None,
    }
}

fn parse_rule(action: RuleAction, args: &[&str]) -> std::result::Result<RuleSpec, String> {
    if args.is_empty() {
        return Err(
            "Missing protocol. Usage: block|allow <tcp|udp|icmp|any> [in|out|both] [--src IP[/CIDR]] [--dst IP[/CIDR]] [--sport PORT[-PORT]] [--dport PORT[-PORT]] [--adapter IDX] [--ipv6] [--back]"
                .to_string(),
        );
    }

    let protocol = parse_protocol(args[0])?;
    let mut idx = 1;
    let direction = if idx < args.len() {
        if let Some(dir) = try_parse_direction(args[idx]) {
            idx += 1;
            dir
        } else {
            Direction::Both
        }
    } else {
        Direction::Both
    };

    let mut src: Option<IpNetwork> = None;
    let mut dst: Option<IpNetwork> = None;
    let mut sport: Option<PortSpec> = None;
    let mut dport: Option<PortSpec> = None;
    let mut adapter_index: Option<usize> = None;
    let mut ipv6 = false;
    let mut append_back = false;

    while idx < args.len() {
        match args[idx] {
            "--src" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "Missing value for --src".to_string())?;
                src = Some(parse_ip_network(val)?);
            }
            "--dst" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "Missing value for --dst".to_string())?;
                dst = Some(parse_ip_network(val)?);
            }
            "--sport" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "Missing value for --sport".to_string())?;
                sport = Some(parse_port_spec(val)?);
            }
            "--dport" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "Missing value for --dport".to_string())?;
                dport = Some(parse_port_spec(val)?);
            }
            "--adapter" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| "Missing value for --adapter".to_string())?;
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid adapter index '{val}'"))?;
                adapter_index = Some(parsed);
            }
            "--ipv6" | "-6" => {
                ipv6 = true;
            }
            "--back" => {
                append_back = true;
            }
            other => {
                return Err(format!("Unknown option '{other}'"));
            }
        }
        idx += 1;
    }

    if (sport.is_some() || dport.is_some()) && !matches!(protocol, Protocol::Tcp | Protocol::Udp) {
        return Err("--sport and --dport can only be used with tcp or udp".to_string());
    }

    match (src, dst) {
        (Some(IpNetwork::V4(_)), Some(IpNetwork::V6(_)))
        | (Some(IpNetwork::V6(_)), Some(IpNetwork::V4(_))) => {
            return Err("Cannot mix IPv4 and IPv6 addresses in the same rule".to_string());
        }
        (Some(IpNetwork::V4(_)), _) | (_, Some(IpNetwork::V4(_))) if ipv6 => {
            return Err("Cannot combine --ipv6 with an IPv4 address".to_string());
        }
        (Some(IpNetwork::V6(_)), _) | (_, Some(IpNetwork::V6(_))) => {
            ipv6 = true;
        }
        _ => {}
    }

    Ok(RuleSpec {
        action,
        protocol,
        direction,
        src,
        dst,
        sport,
        dport,
        adapter_index,
        ipv6,
        append_back,
    })
}

fn parse_command(line: &str) -> std::result::Result<Option<Command>, String> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return Ok(None);
    }

    let cmd = match tokens[0].to_ascii_lowercase().as_str() {
        "help" | "?" => Command::Help,
        "adapters" => Command::Adapters,
        "list" | "rules" => Command::List,
        "block" => Command::AddRule(parse_rule(RuleAction::Block, &tokens[1..])?),
        "allow" => Command::AddRule(parse_rule(RuleAction::Allow, &tokens[1..])?),
        "del" | "delete" | "rm" => {
            if tokens.len() != 2 {
                return Err("Usage: del <index>".to_string());
            }
            let index = tokens[1]
                .parse::<u32>()
                .map_err(|_| format!("Invalid rule index '{}'", tokens[1]))?;
            Command::Delete(index)
        }
        "stats" => match tokens.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
            None => Command::Stats { reset: false },
            Some("reset") if tokens.len() == 2 => Command::Stats { reset: true },
            _ => return Err("Usage: stats [reset]".to_string()),
        },
        "cache" => {
            if tokens.len() != 2 {
                return Err("Usage: cache <on|off>".to_string());
            }
            match tokens[1].to_ascii_lowercase().as_str() {
                "on" | "enable" => Command::Cache(true),
                "off" | "disable" => Command::Cache(false),
                _ => return Err("Usage: cache <on|off>".to_string()),
            }
        }
        "flush" => Command::Flush,
        "quit" | "exit" => Command::Quit,
        other => return Err(format!("Unknown command '{other}'. Type 'help' for usage.")),
    };

    Ok(Some(cmd))
}

fn ipv4_to_in_addr(ip: Ipv4Addr) -> IN_ADDR {
    IN_ADDR {
        S_un: IN_ADDR_0 {
            S_addr: u32::from_ne_bytes(ip.octets()),
        },
    }
}

fn in_addr_to_ipv4(addr: IN_ADDR) -> Ipv4Addr {
    let raw = unsafe { addr.S_un.S_addr };
    Ipv4Addr::from(raw.to_ne_bytes())
}

fn ipv6_to_in6_addr(ip: Ipv6Addr) -> IN6_ADDR {
    IN6_ADDR {
        u: IN6_ADDR_0 { Byte: ip.octets() },
    }
}

fn in6_addr_to_ipv6(addr: IN6_ADDR) -> Ipv6Addr {
    let bytes = unsafe { addr.u.Byte };
    Ipv6Addr::from(bytes)
}

fn ipv4_network_to_filter_addr(net: Ipv4Network) -> IpAddressV4 {
    IpAddressV4::new(
        IP_SUBNET_V4_TYPE,
        IpAddressV4Union {
            ip_subnet: IpSubnetV4::new(ipv4_to_in_addr(net.network()), ipv4_to_in_addr(net.mask())),
        },
    )
}

fn ipv6_network_to_filter_addr(net: Ipv6Network) -> IpAddressV6 {
    IpAddressV6::new(
        IP_SUBNET_V6_TYPE,
        IpAddressV6Union {
            ip_subnet: IpSubnetV6::new(
                ipv6_to_in6_addr(net.network()),
                ipv6_to_in6_addr(net.mask()),
            ),
        },
    )
}

fn build_static_filter(rule: &RuleSpec, adapter_handle: u64) -> StaticFilter {
    let direction_flags = match rule.direction {
        Direction::In => DirectionFlags::PACKET_FLAG_ON_RECEIVE,
        Direction::Out => DirectionFlags::PACKET_FLAG_ON_SEND,
        Direction::Both => DirectionFlags::PACKET_FLAG_ON_SEND_RECEIVE,
    };

    let filter_action = match rule.action {
        RuleAction::Block => FILTER_PACKET_DROP,
        RuleAction::Allow => FILTER_PACKET_PASS,
    };

    let mut valid_fields = FilterLayerFlags::empty();
    let mut network_filter = NetworkLayerFilter::default();
    let mut transport_filter = TransportLayerFilter::default();

    let needs_network =
        rule.protocol != Protocol::Any || rule.src.is_some() || rule.dst.is_some() || rule.ipv6;

    if needs_network {
        valid_fields |= FilterLayerFlags::NETWORK_LAYER_VALID;

        if rule.ipv6 {
            let mut v6_flags = IpV6FilterFlags::empty();
            let src_addr = match rule.src {
                Some(IpNetwork::V6(net)) => {
                    v6_flags |= IpV6FilterFlags::IP_V6_FILTER_SRC_ADDRESS;
                    ipv6_network_to_filter_addr(net)
                }
                _ => IpAddressV6::default(),
            };
            let dst_addr = match rule.dst {
                Some(IpNetwork::V6(net)) => {
                    v6_flags |= IpV6FilterFlags::IP_V6_FILTER_DEST_ADDRESS;
                    ipv6_network_to_filter_addr(net)
                }
                _ => IpAddressV6::default(),
            };
            let proto = match rule.protocol {
                Protocol::Tcp => {
                    v6_flags |= IpV6FilterFlags::IP_V6_FILTER_PROTOCOL;
                    IPPROTO_TCP
                }
                Protocol::Udp => {
                    v6_flags |= IpV6FilterFlags::IP_V6_FILTER_PROTOCOL;
                    IPPROTO_UDP
                }
                Protocol::Icmp => {
                    v6_flags |= IpV6FilterFlags::IP_V6_FILTER_PROTOCOL;
                    IPPROTO_ICMPV6
                }
                Protocol::Any => 0,
            };

            network_filter = NetworkLayerFilter::new(
                IPV6,
                NetworkLayerFilterUnion {
                    ipv6: IpV6Filter::new(v6_flags, src_addr, dst_addr, proto),
                },
            );
        } else {
            let mut v4_flags = IpV4FilterFlags::empty();
            let src_addr = match rule.src {
                Some(IpNetwork::V4(net)) => {
                    v4_flags |= IpV4FilterFlags::IP_V4_FILTER_SRC_ADDRESS;
                    ipv4_network_to_filter_addr(net)
                }
                _ => IpAddressV4::default(),
            };
            let dst_addr = match rule.dst {
                Some(IpNetwork::V4(net)) => {
                    v4_flags |= IpV4FilterFlags::IP_V4_FILTER_DEST_ADDRESS;
                    ipv4_network_to_filter_addr(net)
                }
                _ => IpAddressV4::default(),
            };
            let proto = match rule.protocol {
                Protocol::Tcp => {
                    v4_flags |= IpV4FilterFlags::IP_V4_FILTER_PROTOCOL;
                    IPPROTO_TCP
                }
                Protocol::Udp => {
                    v4_flags |= IpV4FilterFlags::IP_V4_FILTER_PROTOCOL;
                    IPPROTO_UDP
                }
                Protocol::Icmp => {
                    v4_flags |= IpV4FilterFlags::IP_V4_FILTER_PROTOCOL;
                    IPPROTO_ICMP
                }
                Protocol::Any => 0,
            };

            network_filter = NetworkLayerFilter::new(
                IPV4,
                NetworkLayerFilterUnion {
                    ipv4: IpV4Filter::new(v4_flags, src_addr, dst_addr, proto),
                },
            );
        }
    }

    if rule.sport.is_some() || rule.dport.is_some() {
        valid_fields |= FilterLayerFlags::TRANSPORT_LAYER_VALID;
        let mut t_flags = TcpUdpFilterFlags::empty();
        let src_port = match rule.sport {
            Some(p) => {
                t_flags |= TcpUdpFilterFlags::TCPUDP_SRC_PORT;
                PortRange::new(p.start, p.end)
            }
            None => PortRange::default(),
        };
        let dst_port = match rule.dport {
            Some(p) => {
                t_flags |= TcpUdpFilterFlags::TCPUDP_DEST_PORT;
                PortRange::new(p.start, p.end)
            }
            None => PortRange::default(),
        };

        transport_filter = TransportLayerFilter::new(
            TCPUDP,
            TransportLayerFilterUnion {
                tcp_udp: TcpUdpFilter::new(t_flags, src_port, dst_port, 0),
            },
        );
    }

    StaticFilter::new(
        adapter_handle,
        direction_flags,
        filter_action,
        valid_fields,
        DataLinkLayerFilter::default(),
        network_filter,
        transport_filter,
    )
}

fn format_ipv4_filter_addr(addr: IpAddressV4) -> String {
    let addr_type = addr.address_type;
    match addr_type {
        IP_SUBNET_V4_TYPE => {
            let subnet = unsafe { addr.address.ip_subnet };
            let ip = in_addr_to_ipv4(subnet.ip);
            let mask = in_addr_to_ipv4(subnet.ip_mask);
            let mask_bits = u32::from(mask);
            if mask_bits == u32::MAX {
                ip.to_string()
            } else if mask_bits.leading_ones() == mask_bits.count_ones() {
                format!("{ip}/{}", mask_bits.leading_ones())
            } else {
                format!("{ip}/{mask}")
            }
        }
        IP_RANGE_V4_TYPE => {
            let range = unsafe { addr.address.ip_range };
            format!(
                "{}-{}",
                in_addr_to_ipv4(range.start_ip),
                in_addr_to_ipv4(range.end_ip)
            )
        }
        _ => "*".to_string(),
    }
}

fn format_ipv6_filter_addr(addr: IpAddressV6) -> String {
    let addr_type = addr.address_type;
    match addr_type {
        IP_SUBNET_V6_TYPE => {
            let subnet = unsafe { addr.address.ip_subnet };
            let ip = in6_addr_to_ipv6(subnet.ip);
            let mask = in6_addr_to_ipv6(subnet.ip_mask);
            let mask_bits = u128::from(mask);
            if mask_bits == u128::MAX {
                ip.to_string()
            } else if mask_bits.leading_ones() == mask_bits.count_ones() {
                format!("{ip}/{}", mask_bits.leading_ones())
            } else {
                format!("{ip}/{mask}")
            }
        }
        IP_RANGE_V6_TYPE => {
            let range = unsafe { addr.address.ip_range };
            format!(
                "{}-{}",
                in6_addr_to_ipv6(range.start_ip),
                in6_addr_to_ipv6(range.end_ip)
            )
        }
        _ => "*".to_string(),
    }
}

fn format_port_range(range: PortRange) -> String {
    let start = range.start_range;
    let end = range.end_range;
    if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    }
}

fn format_direction(flags: DirectionFlags) -> &'static str {
    if flags == DirectionFlags::PACKET_FLAG_ON_SEND_RECEIVE {
        "both"
    } else if flags == DirectionFlags::PACKET_FLAG_ON_SEND {
        "out"
    } else if flags == DirectionFlags::PACKET_FLAG_ON_RECEIVE {
        "in"
    } else {
        "-"
    }
}

fn format_action(action: u32) -> &'static str {
    match action {
        FILTER_PACKET_PASS => "PASS",
        FILTER_PACKET_DROP => "DROP",
        FILTER_PACKET_REDIRECT => "REDIRECT",
        FILTER_PACKET_PASS_RDR => "PASS+RDR",
        FILTER_PACKET_DROP_RDR => "DROP+RDR",
        _ => "UNKNOWN",
    }
}

fn format_proto(proto: u8, ipv6: bool) -> String {
    match proto {
        IPPROTO_TCP => if ipv6 { "tcp6" } else { "tcp" }.to_string(),
        IPPROTO_UDP => if ipv6 { "udp6" } else { "udp" }.to_string(),
        IPPROTO_ICMP => "icmp".to_string(),
        IPPROTO_ICMPV6 => "icmpv6".to_string(),
        other => format!("proto({other})"),
    }
}

fn format_adapter(handle: u64, adapters: &[NetworkAdapterInfo]) -> String {
    if handle == 0 {
        return "all".to_string();
    }
    for (i, adapter) in adapters.iter().enumerate() {
        if adapter.get_handle().0 as usize as u64 == handle {
            return format!("#{}", i + 1);
        }
    }
    format!("0x{handle:x}")
}

fn describe_filter_match(filter: &StaticFilter) -> (String, String, String, String, String) {
    let valid = filter.valid_fields;
    let mut proto = "any".to_string();
    let mut src_ip = "*".to_string();
    let mut dst_ip = "*".to_string();
    let mut src_port = "*".to_string();
    let mut dst_port = "*".to_string();

    if valid.contains(FilterLayerFlags::NETWORK_LAYER_VALID) {
        let net = filter.network_filter;
        let selector = net.union_selector;
        match selector {
            IPV4 => {
                let v4 = unsafe { net.network_layer.ipv4 };
                let v4_flags = v4.valid_fields;
                if v4_flags.contains(IpV4FilterFlags::IP_V4_FILTER_PROTOCOL) {
                    proto = format_proto(v4.protocol, false);
                } else {
                    proto = "ipv4".to_string();
                }
                if v4_flags.contains(IpV4FilterFlags::IP_V4_FILTER_SRC_ADDRESS) {
                    src_ip = format_ipv4_filter_addr(v4.src_address);
                }
                if v4_flags.contains(IpV4FilterFlags::IP_V4_FILTER_DEST_ADDRESS) {
                    dst_ip = format_ipv4_filter_addr(v4.dest_address);
                }
            }
            IPV6 => {
                let v6 = unsafe { net.network_layer.ipv6 };
                let v6_flags = v6.valid_fields;
                if v6_flags.contains(IpV6FilterFlags::IP_V6_FILTER_PROTOCOL) {
                    proto = format_proto(v6.protocol, true);
                } else {
                    proto = "ipv6".to_string();
                }
                if v6_flags.contains(IpV6FilterFlags::IP_V6_FILTER_SRC_ADDRESS) {
                    src_ip = format_ipv6_filter_addr(v6.src_address);
                }
                if v6_flags.contains(IpV6FilterFlags::IP_V6_FILTER_DEST_ADDRESS) {
                    dst_ip = format_ipv6_filter_addr(v6.dest_address);
                }
            }
            _ => {}
        }
    }

    if valid.contains(FilterLayerFlags::TRANSPORT_LAYER_VALID) {
        let tr = filter.transport_filter;
        let selector = tr.union_selector;
        if selector == TCPUDP {
            let tu = unsafe { tr.transport_layer.tcp_udp };
            let tu_flags = tu.valid_fields;
            if tu_flags.contains(TcpUdpFilterFlags::TCPUDP_SRC_PORT) {
                src_port = format_port_range(tu.source_port);
            }
            if tu_flags.contains(TcpUdpFilterFlags::TCPUDP_DEST_PORT) {
                dst_port = format_port_range(tu.dest_port);
            }
        }
    }

    (proto, src_ip, dst_ip, src_port, dst_port)
}

fn print_help() {
    println!("Commands:");
    println!("  adapters                     List TCP/IP-bound network adapters");
    println!("  list | rules                 Show active static filter rules and counters");
    println!("  block <proto> [dir] [opts]   Add a DROP rule (default: inserted at front)");
    println!("  allow <proto> [dir] [opts]   Add a PASS rule (default: inserted at front)");
    println!("    <proto>: tcp | udp | icmp | any");
    println!("    [dir]:   in | out | both (default: both)");
    println!("    [opts]:  --src IP[/CIDR]  --dst IP[/CIDR]");
    println!("             --sport PORT[-PORT]  --dport PORT[-PORT]");
    println!("             --adapter IDX (0 = all)  --ipv6 (-6)  --back");
    println!("  del <index>                  Remove rule by 0-based index");
    println!("  stats [reset]                Show per-rule hit counters (optionally reset)");
    println!("  cache <on|off>               Enable or disable kernel packet filter cache");
    println!("                               (re-enabled on exit if left off by this session)");
    println!("  flush                        Remove all rules from the filter table");
    println!("  help                         Show this help message");
    println!("  quit | exit                  Exit; if this session modified the filter table, the");
    println!(
        "                               whole table is cleared, not only this session's rules"
    );
    println!("                               (unless --keep-rules or --allow-existing was given)");
    println!();
    println!("IPv4 and IPv6:");
    println!(
        "  tcp, udp and icmp rules match IPv4 only, unless --ipv6 or an IPv6 address is given."
    );
    println!("  To cover both, add the rule twice: once as is and once with --ipv6.");
    println!("  'any' without addresses and without --ipv6 matches all traffic, IPv6 included.");
}

fn print_adapters(adapters: &[NetworkAdapterInfo]) {
    let mut table = Table::new();
    table.add_row(row!["Index", "Friendly Name", "MAC", "MTU"]);
    for (i, adapter) in adapters.iter().enumerate() {
        let friendly = Ndisapi::get_friendly_adapter_name(adapter.get_name())
            .unwrap_or_else(|_| adapter.get_name().to_string());
        let mac = MacAddress::from_slice(adapter.get_hw_address())
            .map(|m| m.to_string())
            .unwrap_or_else(|| "-".to_string());
        table.add_row(row![i + 1, friendly, mac, adapter.get_mtu()]);
    }
    table.printstd();
}

fn fetch_filters_with_cap<const N: usize>(
    driver: &Ndisapi,
    reset_stats: bool,
) -> std::result::Result<Vec<StaticFilter>, String> {
    let mut filter_table = Box::new(StaticFilterTable::<N>::new());
    let res = if reset_stats {
        driver.get_packet_filter_table_reset_stats(&mut filter_table)
    } else {
        driver.get_packet_filter_table(&mut filter_table)
    };
    res.map_err(|e| format!("Driver IOCTL failed: {e}"))?;

    let count = (filter_table.table_size as usize).min(N);
    let mut filters = Vec::with_capacity(count);
    let base = std::ptr::addr_of!(filter_table.static_filters).cast::<StaticFilter>();
    for i in 0..count {
        // SAFETY: `StaticFilterTable` is `#[repr(C, packed)]`, so elements are read via
        // `read_unaligned` within the valid `0..count` (`<= N`) bounds of `static_filters`.
        filters.push(unsafe { base.add(i).read_unaligned() });
    }
    Ok(filters)
}

fn fetch_filters(
    driver: &Ndisapi,
    reset_stats: bool,
) -> std::result::Result<Vec<StaticFilter>, String> {
    let table_size = driver
        .get_packet_filter_table_size()
        .map_err(|e| format!("Failed to query filter table size: {e}"))?;

    if table_size == 0 {
        return Ok(Vec::new());
    }

    if table_size <= SMALL_FILTER_TABLE_CAP {
        fetch_filters_with_cap::<SMALL_FILTER_TABLE_CAP>(driver, reset_stats)
    } else if table_size <= LARGE_FILTER_TABLE_CAP {
        fetch_filters_with_cap::<LARGE_FILTER_TABLE_CAP>(driver, reset_stats)
    } else {
        Err(format!(
            "Driver filter table contains {table_size} rules, which exceeds this example's maximum buffer capacity of {LARGE_FILTER_TABLE_CAP} rules."
        ))
    }
}

fn print_rules(
    filters: &[StaticFilter],
    adapters: &[NetworkAdapterInfo],
    reset_stats: bool,
    stats_only: bool,
) {
    if filters.is_empty() {
        println!("Filter table is empty.");
        return;
    }

    let mut table = Table::new();
    if stats_only {
        table.add_row(row![
            "#",
            "Adapter",
            "Dir",
            "Action",
            "Proto",
            "In Pkts",
            "In Bytes",
            "Out Pkts",
            "Out Bytes"
        ]);
    } else {
        table.add_row(row![
            "#",
            "Adapter",
            "Dir",
            "Action",
            "Proto",
            "Src IP",
            "Dst IP",
            "Src Port",
            "Dst Port",
            "In (pkts/B)",
            "Out (pkts/B)"
        ]);
    }

    for (i, &filter) in filters.iter().enumerate() {
        let handle = filter.adapter_handle;
        let dir = format_direction(filter.direction_flags);
        let action = format_action(filter.filter_action);
        let packets_in = filter.packets_in;
        let bytes_in = filter.bytes_in;
        let packets_out = filter.packets_out;
        let bytes_out = filter.bytes_out;
        let adapter_label = format_adapter(handle, adapters);
        let (proto, src_ip, dst_ip, src_port, dst_port) = describe_filter_match(&filter);

        if stats_only {
            table.add_row(row![
                i,
                adapter_label,
                dir,
                action,
                proto,
                packets_in,
                bytes_in,
                packets_out,
                bytes_out
            ]);
        } else {
            table.add_row(row![
                i,
                adapter_label,
                dir,
                action,
                proto,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                format!("{packets_in}/{bytes_in}"),
                format!("{packets_out}/{bytes_out}")
            ]);
        }
    }

    table.printstd();
    if reset_stats {
        println!("Filter statistics counters have been reset.");
    }
}

fn resolve_adapter_handle(
    rule_adapter: Option<usize>,
    default_handle: u64,
    adapters: &[NetworkAdapterInfo],
) -> std::result::Result<u64, String> {
    match rule_adapter {
        None => Ok(default_handle),
        Some(0) => Ok(0),
        Some(idx) => adapters
            .get(idx - 1)
            .map(|a| a.get_handle().0 as usize as u64)
            .ok_or_else(|| {
                format!(
                    "Adapter index {idx} out of range (valid: 1..={} or 0 for all)",
                    adapters.len()
                )
            }),
    }
}

/// Exit cleanup shared by normal exit, unwinding and the console control handler. The caller must
/// hold the session lock and must have won `SessionState::begin_shutdown`.
///
/// The driver is updated before anything is printed, so a blocked or closed console cannot delay
/// or skip the cleanup, and output errors are ignored for the same reason.
/// Returns the process exit code (0 on success, 1 if any driver call failed).
fn cleanup_on_exit(state: &SessionState, driver: Option<&Ndisapi>, prefix: &str) -> i32 {
    let on_driver = |op: fn(&Ndisapi) -> Result<()>| match driver {
        Some(drv) => op(drv),
        None => Ndisapi::new("NDISRD").and_then(|drv| op(&drv)),
    };

    let flush_result = state
        .should_auto_flush()
        .then(|| on_driver(Ndisapi::reset_packet_filter_table));
    // The cache switch is not a rule, so it is undone regardless of --keep-rules/--allow-existing.
    let cache_result = state
        .cache_disabled
        .then(|| on_driver(Ndisapi::enable_packet_filter_cache));

    if !prefix.is_empty() {
        // Move off the interactive prompt line.
        let _ = writeln!(io::stdout());
    }
    let mut exit_code = 0;
    match cache_result {
        None => {}
        Some(Ok(())) => {
            let _ = writeln!(io::stdout(), "{prefix}packet filter cache re-enabled.");
        }
        Some(Err(e)) => {
            exit_code = 1;
            let _ = writeln!(
                io::stderr(),
                "{prefix}ERROR: failed to re-enable packet filter cache on exit: {e}"
            );
        }
    }
    match flush_result {
        None => {
            let reason = if state.allow_existing || state.started_non_empty {
                "preserving filter table (--allow-existing)."
            } else if state.keep_rules {
                "preserving active rules (--keep-rules)."
            } else {
                "no rules were modified; exiting."
            };
            let _ = writeln!(io::stdout(), "{prefix}{reason}");
        }
        Some(Ok(())) => {
            let _ = writeln!(io::stdout(), "{prefix}filter table flushed. Goodbye.");
        }
        Some(Err(e)) => {
            exit_code = 1;
            let _ = writeln!(
                io::stderr(),
                "{prefix}ERROR: failed to flush filter table on exit: {e}"
            );
        }
    }
    exit_code
}

/// Runs the exit cleanup on the main thread: explicitly through `finish` on normal exit, or from
/// `Drop` if `main` returns early or unwinds.
struct ExitCleanup<'a> {
    session: &'a Mutex<SessionState>,
    driver: &'a Ndisapi,
}

impl ExitCleanup<'_> {
    /// Cleans up unless that has already been done, and returns the process exit code.
    fn finish(&self) -> i32 {
        let mut state = lock_session(self.session);
        if state.begin_shutdown() {
            cleanup_on_exit(&state, Some(self.driver), "")
        } else {
            0
        }
    }
}

impl Drop for ExitCleanup<'_> {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Handles Ctrl+C, Ctrl+Break and closing of the console window.
///
/// The system calls this on a thread of its own and, for a close event, terminates the process as
/// soon as the handler returns. The cleanup therefore has to complete right here instead of being
/// handed over to another thread.
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
    let Some(session) = SESSION.get() else {
        return false.into();
    };

    let mut state = lock_session(session);
    if !state.begin_shutdown() {
        // The main thread finished the cleanup before releasing the lock and is about to exit.
        return true.into();
    }

    let prefix = match ctrl_type {
        CTRL_C_EVENT => "Ctrl+C received: ",
        CTRL_BREAK_EVENT => "Ctrl+Break received: ",
        CTRL_CLOSE_EVENT => "Console window closed: ",
        _ => "Session ending: ",
    };
    let exit_code = cleanup_on_exit(&state, None, prefix);
    // Exit while still holding the session lock so no main-thread mutation can run afterward.
    std::process::exit(exit_code);
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let driver = Ndisapi::new("NDISRD").expect("WinpkFilter driver could not be loaded");
    println!(
        "Detected Windows Packet Filter version {}",
        driver.get_version()?
    );

    let initial_table_size = driver.get_packet_filter_table_size()?;
    let started_non_empty = initial_table_size > 0;
    if started_non_empty && !cli.allow_existing {
        eprintln!(
            "Refusing to start: the WinpkFilter global static filter table already contains {initial_table_size} rule(s) (possibly owned by another application)."
        );
        eprintln!(
            "Re-run with --allow-existing to inspect or modify the existing table without auto-flushing on exit."
        );
        std::process::exit(1);
    }

    let adapters = driver.get_tcpip_bound_adapters_info()?;
    let default_handle = match cli.interface_index {
        None => {
            println!("Default scope: all network adapters (use --adapter IDX to target one)");
            0u64
        }
        Some(idx) if idx >= 1 && idx <= adapters.len() => {
            let adapter = &adapters[idx - 1];
            let friendly = Ndisapi::get_friendly_adapter_name(adapter.get_name())
                .unwrap_or_else(|_| adapter.get_name().to_string());
            println!("Default scope: adapter #{idx} ({friendly})");
            adapter.get_handle().0 as usize as u64
        }
        Some(idx) => {
            eprintln!(
                "Invalid --interface-index {idx}. Valid range: 1..={}",
                adapters.len()
            );
            std::process::exit(1);
        }
    };

    let session = SESSION.get_or_init(|| {
        Mutex::new(SessionState::new(
            started_non_empty,
            cli.allow_existing,
            cli.keep_rules,
        ))
    });
    let cleanup = ExitCleanup {
        session,
        driver: &driver,
    };
    // SAFETY: `console_ctrl_handler` has the required signature and lives as long as the process.
    unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), true) }?;

    println!("Interactive console firewall ready. Type 'help' for commands.");
    if cli.allow_existing {
        if started_non_empty {
            println!(
                "Note: {initial_table_size} pre-existing rule(s) detected (--allow-existing); auto-flush on exit is disabled."
            );
        } else {
            println!("Note: --allow-existing is active; auto-flush on exit is disabled.");
        }
    } else if cli.keep_rules {
        println!("Note: --keep-rules is active; rules will remain loaded after exit.");
    } else {
        println!(
            "Safety: assumes exclusive use of the global filter table; auto-flush resets it on exit if modified."
        );
    }

    let stdin = io::stdin();
    let mut line = String::new();

    loop {
        print!("firewall> ");
        let _ = io::stdout().flush();

        line.clear();
        match stdin.read_line(&mut line) {
            Ok(0) => break, // EOF
            Ok(_) => {}
            Err(e) => {
                eprintln!("Input error: {e}");
                break;
            }
        }

        let cmd = match parse_command(&line) {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(msg) => {
                eprintln!("Error: {msg}");
                continue;
            }
        };

        match cmd {
            Command::Help => print_help(),
            Command::Adapters => print_adapters(&adapters),
            Command::List => match fetch_filters(&driver, false) {
                Ok(filters) => print_rules(&filters, &adapters, false, false),
                Err(msg) => eprintln!("Failed to read filter table: {msg}"),
            },
            Command::AddRule(rule) => {
                let handle =
                    match resolve_adapter_handle(rule.adapter_index, default_handle, &adapters) {
                        Ok(h) => h,
                        Err(msg) => {
                            eprintln!("Error: {msg}");
                            continue;
                        }
                    };
                let filter = build_static_filter(&rule, handle);
                let mut guard = lock_session(session);
                if guard.shutting_down {
                    break;
                }
                let res = if rule.append_back {
                    driver.add_packet_filter_back(&filter)
                } else {
                    driver.add_packet_filter_front(&filter)
                };
                guard.modified |= res.is_ok();
                // Release the lock before printing: a blocked console must not hold up the cleanup.
                drop(guard);
                match res {
                    Ok(()) => {
                        let pos = if rule.append_back { "back" } else { "front" };
                        println!("Rule added at {pos} of filter table.");
                    }
                    Err(e) => eprintln!("Failed to add rule: {e}"),
                }
            }
            Command::Delete(index) => {
                let mut guard = lock_session(session);
                if guard.shutting_down {
                    break;
                }
                let res = driver.remove_packet_filter(index);
                guard.modified |= res.is_ok();
                drop(guard);
                match res {
                    Ok(()) => println!("Removed rule #{index}."),
                    Err(e) => eprintln!("Failed to remove rule #{index}: {e}"),
                }
            }
            Command::Stats { reset } => {
                let res = if reset {
                    let guard = lock_session(session);
                    if guard.shutting_down {
                        break;
                    }
                    fetch_filters(&driver, true)
                } else {
                    fetch_filters(&driver, false)
                };
                match res {
                    Ok(filters) => print_rules(&filters, &adapters, reset, true),
                    Err(msg) => eprintln!("Failed to read filter stats: {msg}"),
                }
            }
            Command::Cache(enable) => {
                let mut guard = lock_session(session);
                if guard.shutting_down {
                    break;
                }
                let res = if enable {
                    driver.enable_packet_filter_cache()
                } else {
                    driver.disable_packet_filter_cache()
                };
                if res.is_ok() {
                    guard.cache_disabled = !enable;
                }
                drop(guard);
                match res {
                    Ok(()) => println!(
                        "Packet filter cache {}.",
                        if enable { "enabled" } else { "disabled" }
                    ),
                    Err(e) => eprintln!("Failed to update filter cache state: {e}"),
                }
            }
            Command::Flush => {
                let mut guard = lock_session(session);
                if guard.shutting_down {
                    break;
                }
                let res = driver.reset_packet_filter_table();
                guard.modified |= res.is_ok();
                drop(guard);
                match res {
                    Ok(()) => println!("Filter table flushed."),
                    Err(e) => eprintln!("Failed to flush filter table: {e}"),
                }
            }
            Command::Quit => break,
        }
    }

    let exit_code = cleanup.finish();
    if exit_code != 0 {
        std::process::exit(exit_code);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_auto_flush_policy() {
        // Fresh table, not keeping rules, modified -> auto-flush
        let mut s = SessionState::new(false, false, false);
        assert!(!s.should_auto_flush());
        s.modified = true;
        assert!(s.should_auto_flush());

        // Fresh table, --keep-rules -> never auto-flush
        let mut s_keep = SessionState::new(false, false, true);
        s_keep.modified = true;
        assert!(!s_keep.should_auto_flush());

        // Fresh table with --allow-existing -> never auto-flush even if modified
        let mut s_allow_empty = SessionState::new(false, true, false);
        assert!(!s_allow_empty.should_auto_flush());
        s_allow_empty.modified = true;
        assert!(!s_allow_empty.should_auto_flush());

        // Pre-existing table (--allow-existing) -> never auto-flush even if modified
        let mut s_existing = SessionState::new(true, true, false);
        assert!(!s_existing.should_auto_flush());
        s_existing.modified = true;
        assert!(!s_existing.should_auto_flush());
    }

    #[test]
    fn session_shutdown_begins_only_once() {
        let mut s = SessionState::new(false, false, false);
        assert!(s.begin_shutdown());
        assert!(!s.begin_shutdown());
        assert!(s.shutting_down);
    }

    #[test]
    fn parse_basic_commands() {
        assert_eq!(parse_command("").unwrap(), None);
        assert_eq!(parse_command("   ").unwrap(), None);
        assert_eq!(parse_command("help").unwrap(), Some(Command::Help));
        assert_eq!(parse_command("adapters").unwrap(), Some(Command::Adapters));
        assert_eq!(parse_command("list").unwrap(), Some(Command::List));
        assert_eq!(parse_command("rules").unwrap(), Some(Command::List));
        assert_eq!(parse_command("flush").unwrap(), Some(Command::Flush));
        assert_eq!(parse_command("quit").unwrap(), Some(Command::Quit));
        assert_eq!(parse_command("exit").unwrap(), Some(Command::Quit));
        assert_eq!(parse_command("del 2").unwrap(), Some(Command::Delete(2)));
        assert_eq!(
            parse_command("stats").unwrap(),
            Some(Command::Stats { reset: false })
        );
        assert_eq!(
            parse_command("stats reset").unwrap(),
            Some(Command::Stats { reset: true })
        );
        assert_eq!(
            parse_command("cache on").unwrap(),
            Some(Command::Cache(true))
        );
        assert_eq!(
            parse_command("cache off").unwrap(),
            Some(Command::Cache(false))
        );
    }

    #[test]
    fn parse_block_ipv4_cidr_and_ports() {
        let cmd = parse_command(
            "block tcp out --src 192.168.1.0/24 --dst 93.184.216.34 --sport 1024-65535 --dport 443 --adapter 2 --back",
        )
        .unwrap()
        .unwrap();

        match cmd {
            Command::AddRule(rule) => {
                assert_eq!(rule.action, RuleAction::Block);
                assert_eq!(rule.protocol, Protocol::Tcp);
                assert_eq!(rule.direction, Direction::Out);
                assert_eq!(rule.src, Some("192.168.1.0/24".parse().unwrap()));
                assert_eq!(rule.dst, Some("93.184.216.34/32".parse().unwrap()));
                assert_eq!(
                    rule.sport,
                    Some(PortSpec {
                        start: 1024,
                        end: 65535
                    })
                );
                assert_eq!(
                    rule.dport,
                    Some(PortSpec {
                        start: 443,
                        end: 443
                    })
                );
                assert_eq!(rule.adapter_index, Some(2));
                assert!(!rule.ipv6);
                assert!(rule.append_back);
            }
            other => panic!("Unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_allow_ipv6_auto_detection() {
        let cmd = parse_command("allow udp --dst 2001:4860:4860::8888 --dport 53")
            .unwrap()
            .unwrap();

        match cmd {
            Command::AddRule(rule) => {
                assert_eq!(rule.action, RuleAction::Allow);
                assert_eq!(rule.protocol, Protocol::Udp);
                assert_eq!(rule.direction, Direction::Both);
                assert!(rule.ipv6);
                assert_eq!(rule.dst, Some("2001:4860:4860::8888/128".parse().unwrap()));
                assert_eq!(rule.dport, Some(PortSpec { start: 53, end: 53 }));
                assert!(!rule.append_back);
            }
            other => panic!("Unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_invalid_inputs() {
        assert!(parse_command("unknown").is_err());
        assert!(parse_command("del").is_err());
        assert!(parse_command("del abc").is_err());
        assert!(parse_command("stats foo").is_err());
        assert!(parse_command("cache maybe").is_err());
        assert!(parse_command("block").is_err());
        assert!(parse_command("block sctp").is_err());
        // Ports on non-TCP/UDP
        assert!(parse_command("block icmp --dport 80").is_err());
        assert!(parse_command("allow any --sport 1234").is_err());
        // Reversed port range
        assert!(parse_command("block tcp --dport 8080-80").is_err());
        // Mixed IPv4 and IPv6
        assert!(parse_command("block tcp --src 10.0.0.1 --dst ::1").is_err());
        assert!(parse_command("block tcp --src 10.0.0.1 --ipv6").is_err());
    }

    #[test]
    fn build_ipv4_tcp_static_filter() {
        let Command::AddRule(rule) =
            parse_command("block tcp out --dst 10.20.30.0/24 --dport 80-81")
                .unwrap()
                .unwrap()
        else {
            panic!("Expected AddRule");
        };

        let filter = build_static_filter(&rule, 42);
        let handle = filter.adapter_handle;
        let dir = filter.direction_flags;
        let action = filter.filter_action;
        let valid = filter.valid_fields;

        assert_eq!(handle, 42);
        assert_eq!(dir, DirectionFlags::PACKET_FLAG_ON_SEND);
        assert_eq!(action, FILTER_PACKET_DROP);
        assert_eq!(
            valid,
            FilterLayerFlags::NETWORK_LAYER_VALID | FilterLayerFlags::TRANSPORT_LAYER_VALID
        );

        let (proto, src_ip, dst_ip, src_port, dst_port) = describe_filter_match(&filter);
        assert_eq!(proto, "tcp");
        assert_eq!(src_ip, "*");
        assert_eq!(dst_ip, "10.20.30.0/24");
        assert_eq!(src_port, "*");
        assert_eq!(dst_port, "80-81");
    }

    #[test]
    fn build_wildcard_any_filter() {
        let Command::AddRule(rule) = parse_command("allow any in").unwrap().unwrap() else {
            panic!("Expected AddRule");
        };

        let filter = build_static_filter(&rule, 0);
        let dir = filter.direction_flags;
        let action = filter.filter_action;
        let valid = filter.valid_fields;

        assert_eq!(dir, DirectionFlags::PACKET_FLAG_ON_RECEIVE);
        assert_eq!(action, FILTER_PACKET_PASS);
        assert_eq!(valid, FilterLayerFlags::empty());

        let (proto, src_ip, dst_ip, src_port, dst_port) = describe_filter_match(&filter);
        assert_eq!(proto, "any");
        assert_eq!(src_ip, "*");
        assert_eq!(dst_ip, "*");
        assert_eq!(src_port, "*");
        assert_eq!(dst_port, "*");
    }

    #[test]
    fn build_ipv6_icmp_filter() {
        let Command::AddRule(rule) = parse_command("block icmp in --src fe80::/10")
            .unwrap()
            .unwrap()
        else {
            panic!("Expected AddRule");
        };

        let filter = build_static_filter(&rule, 0);
        let (proto, src_ip, dst_ip, src_port, dst_port) = describe_filter_match(&filter);
        assert_eq!(proto, "icmpv6");
        assert_eq!(src_ip, "fe80::/10");
        assert_eq!(dst_ip, "*");
        assert_eq!(src_port, "*");
        assert_eq!(dst_port, "*");
    }
}
