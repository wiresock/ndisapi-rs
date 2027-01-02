//! Interactive console firewall example built on the WinpkFilter kernel static filter API.
//!
//! Requires WinpkFilter 3.7.1 or later for dynamic static-filter operations
//! (`add_packet_filter_front`, `add_packet_filter_back`, `remove_packet_filter`).
//!
//! Demonstrates dynamic management of kernel-mode static packet filters:
//! - Adding and removing `DROP`/`PASS` rules (`add_packet_filter_front`, `add_packet_filter_back`, `remove_packet_filter`)
//! - Matching IPv4 and IPv6 addresses/CIDR subnets, protocols (TCP, UDP, ICMP, any), and port ranges
//!   (TCP, UDP and ICMP rules match IPv4 only, unless `--ipv6` or an IPv6 address is given)
//! - Finding out what a failed driver call has done: every rule gets a random unique ID, so that it can be
//!   found in the table. No rule is added to a table that already contains 65536 rules, except for a
//!   missing pass-all rule of an adapter in tunnel mode (see below), whose traffic would stop without it
//! - Inspecting active rules and per-rule hit statistics (`get_packet_filter_table`, `get_packet_filter_table_reset_stats`)
//! - Switching adapters to tunnel mode, in which the driver applies the rules. In this mode, packets
//!   that match no rule wait for a program to read them, so the example keeps a pass-all rule for each
//!   adapter behind the other rules. An adapter that is already in tunnel mode is left as it is,
//!   because another program probably reads its packets. An adapter that reconnects or appears later
//!   is not filtered until the next command other than `help`, `del` and `cache`
//! - Toggling the kernel packet filter cache (`enable_packet_filter_cache`, `disable_packet_filter_cache`)
//! - Safe cleanup on normal exit, Ctrl+C, closing of the console window or a panic: assumes
//!   exclusive use of the driver's global static filter table during the session, refuses to start
//!   if the table is already non-empty unless `--allow-existing` is passed, and resets the global
//!   table on exit only when this session modified it and neither `--keep-rules` nor
//!   `--allow-existing` was specified. The adapters return to their previous mode, unless another
//!   program has changed it since. The driver does not tell who has set a mode, so if another
//!   program sets the same tunnel mode on an adapter that this session filters, exiting switches it
//!   off. If a mode cannot be restored, or if it is unknown whose mode it is, the example reports
//!   it and leaves the pass-all rule, so that traffic continues. A packet filter cache that this
//!   session turned off is turned back on in every case; the driver has no call to query the state
//!   it had before
//!
//! The driver itself clears the filter table and resets the adapter modes when the last program that
//! has it open closes it. Rules kept with `--keep-rules` or `--allow-existing` therefore stay loaded
//! only while another program has the driver open, and apply only to adapters in tunnel mode. If this
//! process is killed while another program has the driver open, tunnel mode and the rules stay.

use clap::Parser;
use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
use ndisapi::{
    DataLinkLayerFilter, DirectionFlags, FilterFlags, FilterLayerFlags, IpAddressV4,
    IpAddressV4Union, IpAddressV6, IpAddressV6Union, IpSubnetV4, IpSubnetV6, IpV4Filter,
    IpV4FilterFlags, IpV6Filter, IpV6FilterFlags, MacAddress, Ndisapi, NetworkAdapterInfo,
    NetworkLayerFilter, NetworkLayerFilterUnion, PortRange, StaticFilter, StaticFilterTable,
    TcpUdpFilter, TcpUdpFilterFlags, TransportLayerFilter, TransportLayerFilterUnion,
    FILTER_PACKET_DROP, FILTER_PACKET_DROP_RDR, FILTER_PACKET_PASS, FILTER_PACKET_PASS_RDR,
    FILTER_PACKET_REDIRECT, IPV4, IPV6, IP_RANGE_V4_TYPE, IP_RANGE_V6_TYPE, IP_SUBNET_V4_TYPE,
    IP_SUBNET_V6_TYPE, TCPUDP,
};
use prettytable::{row, Table};
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use windows::{
    core::{Error, Result, BOOL},
    Win32::Foundation::HANDLE,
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
const MEDIUM_FILTER_TABLE_CAP: usize = 4096;
const LARGE_FILTER_TABLE_CAP: usize = 65536;
/// A table can grow beyond [`LARGE_FILTER_TABLE_CAP`], because other programs add rules or a missing
/// pass-all rule has to be added again, and must still be readable then.
const HUGE_FILTER_TABLE_CAP: usize = 4 * LARGE_FILTER_TABLE_CAP;

/// The largest number of adapters that the driver reports.
const MAX_ADAPTERS: usize = 32;

/// The adapter mode that this session sets.
const TUNNEL_MODE: FilterFlags = FilterFlags::MSTCP_FLAG_SENT_RECEIVE_TUNNEL;

const UNKNOWN_TUNNEL_MODE: &str =
    "it is unknown whether this session or another program has set tunnel mode, so it is left as it is";

/// How often the adapter list, a mode or the filter table is read before a failure counts.
const READ_ATTEMPTS: usize = 3;
const READ_RETRY_DELAY: Duration = Duration::from_millis(if cfg!(test) { 0 } else { 50 });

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

    /// Do not clear the filter table on exit (default: clear the whole table if this session modified it). The rules stay only while another program has the driver open, and apply only to adapters in tunnel mode
    #[arg(short, long, default_value_t = false)]
    keep_rules: bool,

    /// Allow starting when the driver's global static filter table is already non-empty (disables auto-flush on exit)
    #[arg(long, default_value_t = false)]
    allow_existing: bool,
}

/// Identifies an adapter. Its handle alone does not, because an adapter can get the handle that
/// another one had before, and gets a new one when it reconnects.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct AdapterId {
    name: String,
    handle: u64,
}

impl From<&NetworkAdapterInfo> for AdapterId {
    fn from(info: &NetworkAdapterInfo) -> Self {
        Self {
            name: info.get_name().to_string(),
            handle: info.get_handle().0 as usize as u64,
        }
    }
}

/// A rule of this session that passes everything on an adapter that no earlier rule matches.
#[derive(Debug, Clone, PartialEq)]
struct PassAllRule {
    adapter: u64,
    /// The unique ID of the rule. It is random, and no other rule had it when this one was added.
    id: Option<u64>,
}

impl PassAllRule {
    fn new(adapter: u64) -> Self {
        Self { adapter, id: None }
    }

    fn filter(&self, id: u64) -> StaticFilter {
        StaticFilter::new(
            self.adapter,
            DirectionFlags::PACKET_FLAG_ON_SEND_RECEIVE,
            FILTER_PACKET_PASS,
            FilterLayerFlags::empty(),
            DataLinkLayerFilter::default(),
            NetworkLayerFilter::default(),
            TransportLayerFilter::default(),
        )
        .with_unique_filter_id(id)
    }

    /// Checks whether `rule` is this one. The ID alone does not tell, because another program can use
    /// the same one.
    fn is(&self, rule: &StaticFilter) -> bool {
        self.id.is_some_and(|id| same_rule(rule, &self.filter(id)))
    }
}

/// Whose tunnel mode it is if an adapter is in it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Tunnel {
    /// This session has not set tunnel mode, or has ended it.
    NotOurs,
    Ours,
    /// A change has failed, and the result could not be read. Another program can have set tunnel mode
    /// by now, so this session no longer changes it.
    Unknown,
}

/// An adapter that this session switched to tunnel mode.
#[derive(Debug, Clone, PartialEq)]
struct FilteredAdapter {
    id: AdapterId,
    previous_mode: FilterFlags,
    tunnel: Tunnel,
    pass_all: PassAllRule,
}

#[derive(Debug, Clone, PartialEq)]
struct SessionState {
    started_non_empty: bool,
    allow_existing: bool,
    keep_rules: bool,
    modified: bool,
    cache_disabled: bool,
    shutting_down: bool,
    /// Each of these adapters has a pass-all rule behind the other rules of this session.
    filtered: Vec<FilteredAdapter>,
    /// Pass-all rules that could not be removed yet. The modes of their adapters are no longer this
    /// session's concern.
    leftover_rules: Vec<PassAllRule>,
    /// Indices of the adapters to filter whenever they are present. Zero stands for all adapters.
    scope: BTreeSet<usize>,
    /// Why adapters are not filtered. Each failure is reported once, and not again for every command.
    failures: BTreeMap<AdapterId, String>,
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
            filtered: Vec::new(),
            leftover_rules: Vec::new(),
            scope: BTreeSet::new(),
            failures: BTreeMap::new(),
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

/// Why a change of the filter table has failed.
#[derive(Debug, Clone, PartialEq)]
enum Failure {
    /// The table is as it was.
    NotDone(String),
    /// The call has failed, and the table could not be read to see whether it had an effect.
    Unknown(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotDone(e) => f.write_str(e),
            Self::Unknown(e) => write!(
                f,
                "{e}. The filter table cannot be read, so this may have had an effect nevertheless"
            ),
        }
    }
}

/// The driver calls that change or read the rules and adapter modes. Unit tests simulate them.
trait FilterDriver {
    /// This session adds no rule to a table with this many, except for a missing pass-all rule of an
    /// adapter in tunnel mode.
    const MAX_RULES: usize = LARGE_FILTER_TABLE_CAP;
    /// The largest table that can be read.
    const MAX_READABLE_RULES: usize = HUGE_FILTER_TABLE_CAP;

    fn adapters(&self) -> Result<Vec<NetworkAdapterInfo>>;
    fn mode(&self, adapter: u64) -> Result<FilterFlags>;
    fn set_mode(&self, adapter: u64, mode: FilterFlags) -> Result<()>;
    fn rules(&self) -> std::result::Result<Vec<StaticFilter>, String>;
    fn add_front(&self, rule: &StaticFilter) -> Result<()>;
    fn add_back(&self, rule: &StaticFilter) -> Result<()>;
    fn insert(&self, rule: &StaticFilter, position: u32) -> Result<()>;
    fn remove(&self, index: u32) -> Result<()>;
    fn remove_by_id(&self, id: u64) -> Result<()>;
    /// Returns a random rule ID.
    fn random_id(&self) -> u64;
    /// Turns the packet filter cache on or off.
    fn set_cache(&self, enable: bool) -> Result<()>;
    /// Replaces all rules with at most [`MAX_ADAPTERS`] new ones in a single step.
    fn replace(&self, rules: &[StaticFilter]) -> Result<()>;
}

impl FilterDriver for Ndisapi {
    fn adapters(&self) -> Result<Vec<NetworkAdapterInfo>> {
        self.get_tcpip_bound_adapters_info()
    }

    fn mode(&self, adapter: u64) -> Result<FilterFlags> {
        self.get_adapter_mode(HANDLE(adapter as usize as *mut _))
    }

    fn set_mode(&self, adapter: u64, mode: FilterFlags) -> Result<()> {
        self.set_adapter_mode(HANDLE(adapter as usize as *mut _), mode)
    }

    fn rules(&self) -> std::result::Result<Vec<StaticFilter>, String> {
        fetch_filters(self, false)
    }

    fn add_front(&self, rule: &StaticFilter) -> Result<()> {
        self.add_packet_filter_front(rule)
    }

    fn add_back(&self, rule: &StaticFilter) -> Result<()> {
        self.add_packet_filter_back(rule)
    }

    fn insert(&self, rule: &StaticFilter, position: u32) -> Result<()> {
        self.insert_packet_filter(rule, position)
    }

    fn remove(&self, index: u32) -> Result<()> {
        self.remove_packet_filter(index)
    }

    fn remove_by_id(&self, id: u64) -> Result<()> {
        self.delete_packet_filter_by_id(id)
    }

    fn random_id(&self) -> u64 {
        // Every `RandomState` has random keys.
        RandomState::new().build_hasher().finish()
    }

    fn set_cache(&self, enable: bool) -> Result<()> {
        if enable {
            self.enable_packet_filter_cache()
        } else {
            self.disable_packet_filter_cache()
        }
    }

    fn replace(&self, rules: &[StaticFilter]) -> Result<()> {
        if rules.is_empty() {
            return self.reset_packet_filter_table();
        }
        let mut table = StaticFilterTable::<MAX_ADAPTERS>::new();
        table.table_size = rules.len() as u32;
        for (row, rule) in table.static_filters.iter_mut().zip(rules) {
            *row = *rule;
        }
        self.set_packet_filter_table(&table)
    }
}

fn has_id(rule: &StaticFilter, id: u64) -> bool {
    rule.unique_filter_id == id
}

/// Checks whether two rules have the same ID, match the same packets and do the same with them.
fn same_rule(a: &StaticFilter, b: &StaticFilter) -> bool {
    let key = |r: &StaticFilter| {
        (
            r.adapter_handle,
            { r.direction_flags }.bits(),
            r.filter_action,
            { r.valid_fields }.bits(),
            describe_filter_match(r),
        )
    };
    has_id(a, b.unique_filter_id) && key(a) == key(b)
}

/// Returns an ID that none of the rules has.
fn unused_id(driver: &impl FilterDriver, rules: &[StaticFilter]) -> u64 {
    loop {
        let id = driver.random_id();
        if id != 0 && !rules.iter().any(|rule| has_id(rule, id)) {
            return id;
        }
    }
}

fn check_room(rules: &[StaticFilter], limit: usize) -> std::result::Result<(), String> {
    if rules.len() < limit {
        return Ok(());
    }
    let count = rules.len();
    Err(format!(
        "the filter table already contains {count} rules, and this example could not manage more"
    ))
}

/// Finds out what a change of the filter table has done. A call that fails can have had its effect
/// nevertheless, so `is_done` then checks the table.
fn settle(
    driver: &impl FilterDriver,
    result: Result<()>,
    is_done: impl Fn(&[StaticFilter]) -> bool,
) -> std::result::Result<(), Failure> {
    let Err(e) = result else {
        return Ok(());
    };
    match retry(|| driver.rules()) {
        Ok(rules) if is_done(&rules) => Ok(()),
        Ok(_) => Err(Failure::NotDone(e.to_string())),
        Err(_) => Err(Failure::Unknown(e.to_string())),
    }
}

/// Checks whether `rule` is a pass-all rule of this session. Another program may add rules behind them,
/// so their position does not tell.
fn is_session_pass_all(rule: &StaticFilter, state: &SessionState) -> bool {
    let filtered = state.filtered.iter().map(|adapter| &adapter.pass_all);
    filtered
        .chain(&state.leftover_rules)
        .any(|pass_all| pass_all.is(rule))
}

fn is_tunnel(mode: FilterFlags) -> bool {
    mode.intersects(TUNNEL_MODE)
}

/// Tries a read again if it fails.
fn retry<T, E>(read: impl Fn() -> std::result::Result<T, E>) -> std::result::Result<T, E> {
    let mut result = read();
    for _ in 1..READ_ATTEMPTS {
        if result.is_ok() {
            break;
        }
        std::thread::sleep(READ_RETRY_DELAY);
        result = read();
    }
    result
}

/// Reads the adapter list. Without it, it is unknown which adapter a handle belongs to, so no mode can
/// be changed.
fn read_adapters(driver: &impl FilterDriver) -> Result<Vec<NetworkAdapterInfo>> {
    retry(|| driver.adapters())
}

/// What the adapter list says about an adapter that this session filters.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Listing {
    Present,
    /// Another adapter has the handle now.
    Replaced,
    /// No adapter has the handle.
    Missing,
    /// The list could not be read.
    Unknown,
}

fn find_listing(id: &AdapterId, adapters: Option<&[AdapterId]>) -> Listing {
    let Some(adapters) = adapters else {
        return Listing::Unknown;
    };
    match adapters.iter().find(|a| a.handle == id.handle) {
        Some(adapter) if adapter == id => Listing::Present,
        Some(_) => Listing::Replaced,
        None => Listing::Missing,
    }
}

/// What [`start_filtering`] and [`update_filtering`] have done.
#[derive(Debug, Default, PartialEq)]
struct FilteringUpdate {
    /// Adapters that have been switched to tunnel mode.
    started: Vec<u64>,
    /// Adapters that another program has switched to tunnel mode. They are left as they are.
    left_alone: Vec<u64>,
    /// The ones among them that this session has filtered until now.
    taken_over: Vec<u64>,
    /// Filtered adapters whose pass-all rule was missing. It has been added again.
    restored: Vec<u64>,
    /// The number of adapters that cannot be filtered.
    failed: usize,
    /// The failures that have not been reported before.
    new_failures: Vec<(u64, String)>,
    /// Adapters that have been switched back to their previous mode.
    ended: Vec<u64>,
    /// Whether pass-all rules are gone, so that rule numbers can have changed.
    removed: bool,
    /// Adapters that are to be no longer filtered, but whose mode or pass-all rule could not be restored
    /// or removed. This is tried again at the next update and at exit.
    not_ended: Vec<(u64, String)>,
}

/// Switches `adapters` to tunnel mode, in which the driver applies the rules, and remembers their
/// previous modes in `state`. An adapter that fails does not stop the others.
///
/// The adapters must come from a list that has just been read. `state` covers everything that has to be
/// undone, also after failures.
fn start_filtering(
    driver: &impl FilterDriver,
    state: &mut SessionState,
    adapters: &[AdapterId],
) -> FilteringUpdate {
    let mut update = FilteringUpdate::default();
    for id in adapters {
        match filter_adapter(driver, state, id, &mut update) {
            Ok(()) => {
                state.failures.remove(id);
            }
            Err(e) => {
                update.failed += 1;
                if state.failures.insert(id.clone(), e.clone()).as_ref() != Some(&e) {
                    update.new_failures.push((id.handle, e));
                }
            }
        }
    }
    update
}

/// Makes sure that an adapter is in tunnel mode and has its pass-all rule, unless another program has set
/// tunnel mode. If this fails, nothing of it is left, or `state` covers what could not be undone.
fn filter_adapter(
    driver: &impl FilterDriver,
    state: &mut SessionState,
    id: &AdapterId,
    update: &mut FilteringUpdate,
) -> std::result::Result<(), String> {
    let mode = driver.mode(id.handle).map_err(|e| e.to_string())?;
    let position = state.filtered.iter().position(|a| a.id == *id);
    if is_tunnel(mode) && (position.is_none() || mode != TUNNEL_MODE) {
        update.left_alone.push(id.handle);
        if let Some(i) = position {
            update.taken_over.push(id.handle);
            let adapter = state.filtered.remove(i);
            discard_rule(driver, state, adapter.pass_all, update);
        }
        return Ok(());
    }

    // Another program can have cleared the table or changed the mode, and an adapter that reconnects
    // with the same handle has its default mode.
    let mut adapter = match position {
        Some(i) => state.filtered.remove(i),
        None => FilteredAdapter {
            id: id.clone(),
            previous_mode: mode,
            tunnel: Tunnel::NotOurs,
            pass_all: PassAllRule::new(id.handle),
        },
    };
    if !is_tunnel(mode) {
        adapter.previous_mode = mode;
        adapter.tunnel = Tunnel::NotOurs;
    }
    // The pass-all rule has to be there before the mode changes, or unmatched packets would get stuck.
    let mut result = ensure_pass_all_rule(driver, &mut adapter.pass_all, is_tunnel(mode));
    if result.is_ok() && adapter.tunnel == Tunnel::NotOurs {
        match set_tunnel_mode(driver, &mut adapter) {
            Ok(()) => update.started.push(id.handle),
            Err(e) => result = Err(e),
        }
    } else if result.is_ok() && adapter.tunnel == Tunnel::Unknown {
        result = Err(UNKNOWN_TUNNEL_MODE.to_string());
    }
    if position.is_some() && result == Ok(true) {
        update.restored.push(id.handle);
    }
    if adapter.tunnel == Tunnel::NotOurs {
        let removed = update.removed;
        discard_rule(driver, state, adapter.pass_all, update);
        // A rule that has only just been added is not worth a message.
        update.removed = removed || (update.removed && position.is_some());
    } else {
        let end = state.filtered.len();
        state.filtered.insert(position.unwrap_or(end), adapter);
    }
    result.map(|_| ())
}

/// Switches an adapter to tunnel mode. After an error, `adapter.tunnel` tells whether it can be in tunnel
/// mode now.
fn set_tunnel_mode(
    driver: &impl FilterDriver,
    adapter: &mut FilteredAdapter,
) -> std::result::Result<(), String> {
    let handle = adapter.id.handle;
    let result = driver.set_mode(handle, TUNNEL_MODE);
    adapter.tunnel = match &result {
        Ok(()) => Tunnel::Ours,
        Err(_) => match retry(|| driver.mode(handle)) {
            Ok(mode) if mode != TUNNEL_MODE => Tunnel::NotOurs,
            // Another program can have been faster.
            _ => Tunnel::Unknown,
        },
    };
    result.map_err(|e| match adapter.tunnel {
        Tunnel::Unknown => format!("{e}; {UNKNOWN_TUNNEL_MODE}"),
        _ => e.to_string(),
    })
}

/// Takes an adapter out of this session's tunnel mode. After an error, this has to be tried again, unless
/// `adapter.tunnel` is unknown.
fn reset_tunnel_mode(
    driver: &impl FilterDriver,
    adapter: &mut FilteredAdapter,
) -> std::result::Result<(), String> {
    let handle = adapter.id.handle;
    if let Err(e) = driver.set_mode(handle, adapter.previous_mode) {
        match retry(|| driver.mode(handle)) {
            Ok(mode) if mode != TUNNEL_MODE => {}
            Ok(_) => return Err(e.to_string()),
            Err(_) => {
                adapter.tunnel = Tunnel::Unknown;
                return Err(format!(
                    "{e}. The mode cannot be read, so it may be restored nevertheless"
                ));
            }
        }
    }
    adapter.tunnel = Tunnel::NotOurs;
    Ok(())
}

/// What [`stop_filtering`] has done.
#[derive(Debug, Clone, PartialEq)]
struct ExitReport {
    /// The number of adapters that are back in their previous mode.
    restored: usize,
    /// The number of adapters that had another mode than this session has set, and keep it.
    left_alone: usize,
    /// Why modes could not be restored.
    mode_errors: Vec<String>,
    /// The result of the rule changes.
    rules: std::result::Result<(), String>,
}

/// Ends the filtering of all adapters: restores their previous mode, and then removes their pass-all
/// rules, or all rules if this session has to clear the table.
///
/// An adapter that may still be in tunnel mode stays in `state` and keeps its pass-all rule, so that its
/// traffic does not stop.
fn stop_filtering(driver: &impl FilterDriver, state: &mut SessionState) -> ExitReport {
    // The adapters can have changed since the last command.
    let adapters: Option<Vec<_>> = read_adapters(driver)
        .ok()
        .map(|adapters| adapters.iter().map(AdapterId::from).collect());
    let mut report = ExitReport {
        restored: 0,
        left_alone: 0,
        mode_errors: Vec::new(),
        rules: Ok(()),
    };
    for mut adapter in std::mem::take(&mut state.filtered) {
        let listing = find_listing(&adapter.id, adapters.as_deref());
        match restore_mode(driver, &mut adapter, listing) {
            Ok(restored) => {
                match restored {
                    Restored::Now => report.restored += 1,
                    Restored::LeftAlone => report.left_alone += 1,
                    Restored::Gone => {}
                }
                state.leftover_rules.push(adapter.pass_all);
            }
            Err(e) => {
                report.mode_errors.push(e);
                state.filtered.push(adapter);
            }
        }
    }

    if state.should_auto_flush() {
        report.rules = flush_rules(driver, state).map_err(|e| e.to_string());
    } else {
        // Try all of them, even if one fails.
        state.leftover_rules.retain(|pass_all| {
            let Err(e) = remove_pass_all_rule(driver, pass_all) else {
                return false;
            };
            report.rules = Err(e);
            true
        });
    }
    report
}

/// How this session's tunnel mode on an adapter has ended.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Restored {
    /// The adapter has just been switched back to its previous mode.
    Now,
    /// The adapter had another mode already, and keeps it.
    LeftAlone,
    /// The adapter is gone.
    Gone,
}

/// Takes a filtered adapter out of tunnel mode, unless this session's tunnel mode has already ended.
///
/// After an error, the adapter may still be in tunnel mode. It then has its pass-all rule, if the
/// driver allows that.
fn restore_mode(
    driver: &impl FilterDriver,
    adapter: &mut FilteredAdapter,
    listing: Listing,
) -> std::result::Result<Restored, String> {
    let handle = adapter.id.handle;
    let mode = match listing {
        // The mode of the adapter that has the handle now is not this session's.
        Listing::Replaced => return Ok(Restored::Gone),
        Listing::Present => retry(|| driver.mode(handle)),
        Listing::Missing | Listing::Unknown => driver.mode(handle),
    };
    let error = match (listing, mode) {
        // Another program has changed the mode, or the adapter has reconnected.
        (_, Ok(mode)) if mode != TUNNEL_MODE => return Ok(Restored::LeftAlone),
        // The adapter is gone. In all other cases, an unknown mode can be tunnel mode.
        (Listing::Missing, Err(_)) => return Ok(Restored::Gone),
        // The handle can belong to another adapter now, which another program filters.
        (Listing::Unknown, _) => "the adapter list cannot be read".to_string(),
        // Another program can have changed the mode.
        (_, Err(e)) => format!("the mode cannot be read: {e}"),
        (_, Ok(_)) if adapter.tunnel != Tunnel::Ours => UNKNOWN_TUNNEL_MODE.to_string(),
        (_, Ok(_)) => match reset_tunnel_mode(driver, adapter) {
            Ok(()) => return Ok(Restored::Now),
            Err(e) => e,
        },
    };
    match ensure_pass_all_rule(driver, &mut adapter.pass_all, true) {
        Ok(_) => Err(error),
        Err(e) => Err(format!(
            "{error}. Its pass-all rule may be missing, so its traffic may stop: {e}"
        )),
    }
}

/// Checks whether this session's tunnel mode has ended because the adapter is gone.
fn is_gone(driver: &impl FilterDriver, id: &AdapterId, listing: Listing) -> bool {
    match listing {
        Listing::Present | Listing::Unknown => false,
        Listing::Replaced => true,
        // An adapter that is not listed, but still in tunnel mode, needs its pass-all rule.
        Listing::Missing => !driver.mode(id.handle).is_ok_and(|mode| mode == TUNNEL_MODE),
    }
}

/// Ends the filtering of the adapters that are gone or not in the session's scope, and removes the
/// pass-all rules that could not be removed before.
fn end_unwanted_filtering(
    driver: &impl FilterDriver,
    state: &mut SessionState,
    adapters: &Adapters,
    update: &mut FilteringUpdate,
) {
    for pass_all in std::mem::take(&mut state.leftover_rules) {
        discard_rule(driver, state, pass_all, update);
    }

    let present = covered_adapters(0, adapters);
    for mut adapter in std::mem::take(&mut state.filtered) {
        let listing = find_listing(&adapter.id, Some(&present));
        if adapters.in_scope(&adapter.id, &state.scope) && !is_gone(driver, &adapter.id, listing) {
            state.filtered.push(adapter);
            continue;
        }
        match restore_mode(driver, &mut adapter, listing) {
            Ok(restored) => {
                if restored == Restored::Now {
                    update.ended.push(adapter.id.handle);
                }
                discard_rule(driver, state, adapter.pass_all, update);
            }
            Err(e) => {
                update.not_ended.push((adapter.id.handle, e));
                state.filtered.push(adapter);
            }
        }
    }
}

/// Adapts the filtering to the adapters that are present now: stops tracking the ones that are gone,
/// and filters the ones in the session's scope that have reconnected or are new.
fn update_filtering(
    driver: &impl FilterDriver,
    state: &mut SessionState,
    adapters: &Adapters,
) -> FilteringUpdate {
    let mut ended = FilteringUpdate::default();
    end_unwanted_filtering(driver, state, adapters, &mut ended);

    let present = covered_adapters(0, adapters);
    // Adapters that are still in tunnel mode although they are not listed need their pass-all rule.
    let unlisted = state
        .filtered
        .iter()
        .map(|adapter| &adapter.id)
        .filter(|id| {
            find_listing(id, Some(&present)) == Listing::Missing
                && !is_gone(driver, id, Listing::Missing)
        });
    let mut wanted: Vec<_> = present.iter().chain(unlisted).cloned().collect();
    wanted.retain(|id| adapters.in_scope(id, &state.scope));
    state.failures.retain(|id, _| wanted.contains(id));

    let mut update = start_filtering(driver, state, &wanted);
    update.ended = ended.ended;
    update.removed |= ended.removed;
    update.not_ended.append(&mut ended.not_ended);
    update
}

/// Adds a pass-all rule if it is missing. Returns whether it was. In tunnel mode, the adapter depends on
/// the rule, so it is added to any table that can still be read afterwards.
fn ensure_pass_all_rule<D: FilterDriver>(
    driver: &D,
    pass_all: &mut PassAllRule,
    in_tunnel_mode: bool,
) -> std::result::Result<bool, String> {
    let rules = retry(|| driver.rules())?;
    if rules.iter().any(|rule| pass_all.is(rule)) {
        return Ok(false);
    }
    let limit = if in_tunnel_mode {
        D::MAX_READABLE_RULES
    } else {
        D::MAX_RULES
    };
    check_room(&rules, limit)?;
    let id = unused_id(driver, &rules);
    pass_all.id = Some(id);
    let added = driver.add_back(&pass_all.filter(id));
    settle(driver, added, |rules| {
        rules.iter().any(|rule| pass_all.is(rule))
    })
    .map_err(|e| e.to_string())?;
    Ok(true)
}

/// Removes a pass-all rule, unless it was never added or another program has already removed it. Rules of
/// other programs stay, even if they have the same ID.
fn remove_pass_all_rule(
    driver: &impl FilterDriver,
    pass_all: &PassAllRule,
) -> std::result::Result<(), String> {
    let Some(id) = pass_all.id else {
        return Ok(());
    };
    // The ID alone does not tell whose rule it is, so nothing is removed without reading the table.
    let rules = retry(|| driver.rules())?;
    if !rules.iter().any(|rule| pass_all.is(rule)) {
        return Ok(());
    }
    // The driver would remove the first rule with the ID.
    if rules
        .iter()
        .any(|rule| has_id(rule, id) && !pass_all.is(rule))
    {
        return Err("another program has added a rule with the same ID".to_string());
    }
    settle(driver, driver.remove_by_id(id), |rules| {
        !rules.iter().any(|rule| pass_all.is(rule))
    })
    .map_err(|e| e.to_string())
}

/// Removes the pass-all rule of an adapter that is not filtered, or remembers it if that fails.
fn discard_rule(
    driver: &impl FilterDriver,
    state: &mut SessionState,
    pass_all: PassAllRule,
    update: &mut FilteringUpdate,
) {
    match remove_pass_all_rule(driver, &pass_all) {
        Ok(()) => update.removed |= pass_all.id.is_some(),
        Err(e) => {
            let e = format!("its pass-all rule cannot be removed: {e}");
            update.not_ended.push((pass_all.adapter, e));
            state.leftover_rules.push(pass_all);
        }
    }
}

/// Removes all rules except the pass-all rules of the filtered adapters.
fn flush_rules(
    driver: &impl FilterDriver,
    state: &mut SessionState,
) -> std::result::Result<(), Failure> {
    let filtered = state.filtered.iter().map(|adapter| &adapter.pass_all);
    let rules: Vec<_> = filtered
        .filter_map(|pass_all| pass_all.id.map(|id| pass_all.filter(id)))
        .collect();
    let result = settle(driver, driver.replace(&rules), |now| {
        now.len() == rules.len() && now.iter().zip(&rules).all(|(a, b)| same_rule(a, b))
    });
    state.modified |= !matches!(result, Err(Failure::NotDone(_)));
    if result.is_ok() {
        state.leftover_rules.clear();
    }
    result
}

/// Adds a rule for the adapters that `index` stands for, and filters them from now on. If this fails, the
/// adapters that the session did not filter before are restored.
fn add_filter(
    driver: &impl FilterDriver,
    state: &mut SessionState,
    adapters: &Adapters,
    index: usize,
    rule: &RuleSpec,
) -> (FilteringUpdate, std::result::Result<(), Failure>) {
    let handle = match resolve_adapter_handle(index, adapters) {
        Ok(handle) => handle,
        Err(e) => return (FilteringUpdate::default(), Err(Failure::NotDone(e))),
    };
    let covered = covered_adapters(index, adapters);
    let mut update = start_filtering(driver, state, &covered);
    // A rule is of no use if none of its adapters can be filtered.
    let failure = covered.iter().find_map(|id| state.failures.get(id));
    let result = match failure {
        Some(e) if update.failed == covered.len() => {
            let e = format!("the adapter cannot be filtered: {e}");
            Err(Failure::NotDone(e))
        }
        _ => {
            let filter = build_static_filter(rule, handle);
            add_rule(driver, state, &filter, rule.append_back)
        }
    };
    if result.is_ok() {
        state.scope.insert(index);
    } else {
        // This tries again what has just failed.
        update.not_ended.clear();
        end_unwanted_filtering(driver, state, adapters, &mut update);
        let is_filtered =
            |a: &FilteredAdapter, handle| a.id.handle == handle && a.tunnel == Tunnel::Ours;
        update
            .started
            .retain(|&handle| state.filtered.iter().any(|a| is_filtered(a, handle)));
    }
    (update, result)
}

/// Adds a rule in front of all others, or behind them but in front of the session's pass-all rules. It
/// gets a unique ID, so that it can be found in the table if the driver call fails.
fn add_rule<D: FilterDriver>(
    driver: &D,
    state: &mut SessionState,
    rule: &StaticFilter,
    append_back: bool,
) -> std::result::Result<(), Failure> {
    let rules = retry(|| driver.rules()).map_err(Failure::NotDone)?;
    check_room(&rules, D::MAX_RULES).map_err(Failure::NotDone)?;
    let rule = rule.with_unique_filter_id(unused_id(driver, &rules));
    let pass_all = rules.iter().position(|r| is_session_pass_all(r, state));
    let added = match pass_all {
        _ if !append_back => driver.add_front(&rule),
        Some(position) => driver.insert(&rule, position as u32),
        None => driver.add_back(&rule),
    };
    let result = settle(driver, added, |rules| {
        rules.iter().any(|r| same_rule(r, &rule))
    });
    state.modified |= !matches!(result, Err(Failure::NotDone(_)));
    result
}

/// Removes a rule, but not the pass-all rule of a filtered adapter.
fn delete_rule(
    driver: &impl FilterDriver,
    state: &mut SessionState,
    index: u32,
) -> std::result::Result<(), Failure> {
    let rules = retry(|| driver.rules()).map_err(Failure::NotDone)?;
    let Some(rule) = rules.get(index as usize) else {
        return Err(Failure::NotDone("there is no such rule".to_string()));
    };
    if state.filtered.iter().any(|a| a.pass_all.is(rule)) {
        let e = "this pass-all rule stays in place while its adapter is filtered";
        return Err(Failure::NotDone(e.to_string()));
    }
    // Rules of other programs can be the same.
    let count = |rules: &[StaticFilter]| rules.iter().filter(|r| same_rule(r, rule)).count();
    let result = settle(driver, driver.remove(index), |now| {
        count(now) < count(&rules)
    });
    state.modified |= !matches!(result, Err(Failure::NotDone(_)));
    result
}

/// Turns the packet filter cache on or off. A call that fails can have had its effect nevertheless, so
/// the cache is turned on at exit also if turning it off has failed.
fn switch_cache(driver: &impl FilterDriver, state: &mut SessionState, enable: bool) -> Result<()> {
    let result = driver.set_cache(enable);
    if !enable {
        state.cache_disabled = true;
    } else if result.is_ok() {
        state.cache_disabled = false;
    }
    result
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

/// An adapter that has been present at some point of the session.
struct KnownAdapter {
    info: NetworkAdapterInfo,
    present: bool,
}

/// All adapters that have been present at some point of the session.
///
/// An adapter is identified by its name and keeps its index, which starts at one, for the whole
/// session, so that an index never comes to mean another adapter.
#[derive(Default)]
struct Adapters {
    known: Vec<KnownAdapter>,
    /// The index of the last adapter that had each handle. Rules keep the handle that they were added
    /// with, so this covers old handles too.
    owners: BTreeMap<u64, usize>,
    /// Whether the last attempt to read the adapter list failed. A handle can belong to another adapter
    /// then.
    outdated: bool,
}

/// What [`Adapters::update`] has found. Adapters are given by their index.
#[derive(Debug, Default, PartialEq)]
struct AdapterChanges {
    /// Adapters that have a new handle.
    reconnected: Vec<usize>,
    /// Adapters that have a handle which belonged to another adapter before, and that adapter.
    reused: Vec<(usize, usize)>,
}

impl Adapters {
    /// Updates the adapters with the ones that are present now.
    fn update(&mut self, current: Vec<NetworkAdapterInfo>) -> AdapterChanges {
        let mut changes = AdapterChanges::default();
        self.outdated = false;
        for adapter in &mut self.known {
            adapter.present = false;
        }
        for info in current {
            let id = AdapterId::from(&info);
            let same_name = self
                .known
                .iter()
                .position(|k| !k.present && k.info.get_name() == id.name);
            let adapter = KnownAdapter {
                info,
                present: true,
            };
            let index = match same_name {
                Some(i) => {
                    if AdapterId::from(&self.known[i].info) != id {
                        changes.reconnected.push(i + 1);
                    }
                    self.known[i] = adapter;
                    i + 1
                }
                None => {
                    self.known.push(adapter);
                    self.known.len()
                }
            };
            match self.owners.insert(id.handle, index) {
                Some(owner) if owner != index => changes.reused.push((index, owner)),
                _ => {}
            }
        }
        changes
    }

    /// Checks whether an adapter is one of those that the indices in `scope` stand for.
    fn in_scope(&self, id: &AdapterId, scope: &BTreeSet<usize>) -> bool {
        let mut known = self.known.iter();
        let index = known.position(|adapter| adapter.info.get_name() == id.name);
        scope.contains(&0) || index.is_some_and(|i| scope.contains(&(i + 1)))
    }
}

/// Reads the adapter list again, and adapts the filtering to it. This can change rule numbers.
///
/// If the list cannot be read, nothing changes, and no rule can be added until it can.
fn refresh_adapters(
    driver: &impl FilterDriver,
    state: &mut SessionState,
    adapters: &mut Adapters,
) -> Result<(AdapterChanges, FilteringUpdate)> {
    match read_adapters(driver) {
        Ok(current) => {
            let changes = adapters.update(current);
            Ok((changes, update_filtering(driver, state, adapters)))
        }
        Err(e) => {
            adapters.outdated = true;
            Err(e)
        }
    }
}

fn print_refresh(result: Result<(AdapterChanges, FilteringUpdate)>, adapters: &Adapters) {
    let (changes, update) = match result {
        Ok(result) => result,
        Err(e) => {
            eprintln!("Failed to refresh the adapter list, so adapters may be shown wrongly: {e}");
            return;
        }
    };
    for index in changes.reconnected {
        println!(
            "Adapter #{index} has reconnected. Rules that name this adapter no longer apply to it; add them again."
        );
    }
    for (index, owner) in changes.reused {
        println!(
            "Adapter #{index} has the handle that adapter #{owner} had before. Rules for #{owner} now apply to #{index}; check them with 'list'."
        );
    }
    print_filtering_update(&update, adapters);
}

fn print_failures(update: &FilteringUpdate, adapters: &Adapters) {
    for (handle, e) in &update.new_failures {
        eprintln!(
            "Adapter {} cannot be filtered, so rules may not apply there: {e}",
            format_adapter(*handle, adapters)
        );
    }
    for (handle, e) in &update.not_ended {
        eprintln!(
            "Adapter {} is not completely restored yet: {e}",
            format_adapter(*handle, adapters)
        );
    }
}

fn print_filtering_update(update: &FilteringUpdate, adapters: &Adapters) {
    if !update.started.is_empty() {
        println!(
            "Filtering is now active on {}. Until now, no rule applied there.",
            format_adapters(&update.started, adapters)
        );
    }
    if !update.restored.is_empty() {
        println!(
            "The pass-all rule was missing and has been added again for {}. Another program has changed the filter table, so check your rules with 'list'.",
            format_adapters(&update.restored, adapters)
        );
    }
    if !update.taken_over.is_empty() {
        println!(
            "Another program has changed the tunnel mode of {}. The mode is left as it is.",
            format_adapters(&update.taken_over, adapters)
        );
    }
    if !update.ended.is_empty() {
        println!(
            "Filtering has ended on {}. The previous mode is restored.",
            format_adapters(&update.ended, adapters)
        );
    }
    if update.removed {
        println!(
            "The pass-all rule of an adapter that is no longer filtered has been removed, so rule numbers may have changed."
        );
    }
    print_failures(update, adapters);
}

fn format_adapter(handle: u64, adapters: &Adapters) -> String {
    if handle == 0 {
        return "all".to_string();
    }
    if let Some(&index) = adapters.owners.get(&handle) {
        let adapter = &adapters.known[index - 1];
        let note = if !adapter.present {
            " (removed)"
        } else if AdapterId::from(&adapter.info).handle != handle {
            " (old handle)"
        } else {
            ""
        };
        return format!("#{index}{note}");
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
    println!("  del <index>                  Remove rule by 0-based index (not the pass-all rules");
    println!("                               that this session keeps behind the others)");
    println!("  stats [reset]                Show per-rule hit counters (optionally reset)");
    println!("  cache <on|off>               Enable or disable kernel packet filter cache");
    println!("                               (re-enabled on exit if left off by this session)");
    println!("  flush                        Remove all rules but those pass-all rules");
    println!("  help                         Show this help message");
    println!("  quit | exit                  Exit and restore the adapter modes. If this session");
    println!(
        "                               modified the filter table, the whole table is cleared,"
    );
    println!(
        "                               not only this session's rules (unless --keep-rules or"
    );
    println!("                               --allow-existing was given)");
    println!();
    println!("IPv4 and IPv6:");
    println!(
        "  tcp, udp and icmp rules match IPv4 only, unless --ipv6 or an IPv6 address is given."
    );
    println!("  To cover both, add the rule twice: once as is and once with --ipv6.");
    println!("  'any' without addresses and without --ipv6 matches all traffic, IPv6 included.");
}

fn print_adapters(adapters: &Adapters) {
    let mut table = Table::new();
    table.add_row(row!["Index", "Friendly Name", "MAC", "MTU"]);
    for (i, known) in adapters.known.iter().enumerate() {
        if !known.present {
            table.add_row(row![i + 1, "(removed)", "-", "-"]);
            continue;
        }
        let adapter = &known.info;
        let friendly = Ndisapi::get_friendly_adapter_name(adapter.get_name())
            .unwrap_or_else(|_| adapter.get_name().to_string());
        let mac = MacAddress::from_slice(adapter.get_hw_address())
            .map(|m| m.to_string())
            .unwrap_or_else(|| "-".to_string());
        table.add_row(row![i + 1, friendly, mac, adapter.get_mtu()]);
    }
    table.printstd();
}

/// Allocates a filter table with `N` rows directly on the heap, because a large one does not fit on the
/// stack.
fn new_filter_table<const N: usize>() -> Box<StaticFilterTable<N>> {
    let mut table = Box::<StaticFilterTable<N>>::new_uninit();
    // SAFETY: the table consists of integers, flags, and structures and unions of these, for which
    // zeros are valid.
    let mut table = unsafe {
        table.as_mut_ptr().write_bytes(0, 1);
        table.assume_init()
    };
    table.table_size = N as u32;
    table
}

fn fetch_filters_with_cap<const N: usize>(
    driver: &Ndisapi,
    reset_stats: bool,
) -> std::result::Result<Vec<StaticFilter>, String> {
    let mut filter_table = new_filter_table::<N>();
    let res = if reset_stats {
        driver.get_packet_filter_table_reset_stats(&mut filter_table)
    } else {
        driver.get_packet_filter_table(&mut filter_table)
    };
    res.map_err(|e| format!("Driver IOCTL failed: {e}"))?;

    let count = filter_table.table_size as usize;
    if count > N {
        return Err("The filter table has grown while it was read.".to_string());
    }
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
    } else if table_size <= MEDIUM_FILTER_TABLE_CAP {
        fetch_filters_with_cap::<MEDIUM_FILTER_TABLE_CAP>(driver, reset_stats)
    } else if table_size <= LARGE_FILTER_TABLE_CAP {
        fetch_filters_with_cap::<LARGE_FILTER_TABLE_CAP>(driver, reset_stats)
    } else if table_size <= HUGE_FILTER_TABLE_CAP {
        fetch_filters_with_cap::<HUGE_FILTER_TABLE_CAP>(driver, reset_stats)
    } else {
        Err(format!(
            "Driver filter table contains {table_size} rules, which exceeds this example's maximum buffer capacity of {HUGE_FILTER_TABLE_CAP} rules."
        ))
    }
}

fn print_rules(filters: &[StaticFilter], adapters: &Adapters, reset_stats: bool, stats_only: bool) {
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

/// Returns the handle for a rule. Index and handle zero stand for all adapters.
fn resolve_adapter_handle(index: usize, adapters: &Adapters) -> std::result::Result<u64, String> {
    if adapters.outdated {
        return Err("the adapter list could not be read".to_string());
    }
    if index == 0 {
        return Ok(0);
    }
    let adapter = adapters.known.get(index - 1).ok_or_else(|| {
        format!(
            "Adapter index {index} out of range (valid: 1..={} or 0 for all)",
            adapters.known.len()
        )
    })?;
    if adapter.present {
        Ok(AdapterId::from(&adapter.info).handle)
    } else {
        Err(format!("Adapter #{index} has been removed"))
    }
}

/// Returns the present adapters that an index stands for. Index zero stands for all adapters.
fn covered_adapters(index: usize, adapters: &Adapters) -> Vec<AdapterId> {
    let covered = adapters.known.iter().enumerate();
    covered
        .filter(|(i, adapter)| adapter.present && (index == 0 || index == i + 1))
        .map(|(_, adapter)| AdapterId::from(&adapter.info))
        .collect()
}

fn format_adapters(handles: &[u64], adapters: &Adapters) -> String {
    let labels: Vec<_> = handles
        .iter()
        .map(|&handle| format_adapter(handle, adapters))
        .collect();
    labels.join(", ")
}

/// Describes what the exit cleanup has done. Errors are failures.
fn describe_exit(
    report: &ExitReport,
    state: &SessionState,
) -> Vec<std::result::Result<String, String>> {
    let mut lines = Vec::new();
    if report.restored > 0 {
        let count = report.restored;
        lines.push(Ok(format!("previous mode of {count} adapter(s) restored.")));
    }
    if report.left_alone > 0 {
        let count = report.left_alone;
        lines.push(Ok(format!(
            "{count} adapter(s) no longer had the mode that this session has set, and keep their mode."
        )));
    }
    for e in &report.mode_errors {
        lines.push(Err(format!(
            "failed to restore the mode of an adapter on exit: {e}"
        )));
    }

    let kept = state.filtered.len();
    lines.push(match &report.rules {
        Err(e) => Err(format!("failed to clean up the filter table on exit: {e}")),
        Ok(()) if state.should_auto_flush() && kept > 0 => Ok(format!(
            "filter table flushed, except for the pass-all rules of {kept} adapter(s) that may still be in tunnel mode."
        )),
        Ok(()) if state.should_auto_flush() => Ok("filter table flushed. Goodbye.".to_string()),
        Ok(()) if state.allow_existing || state.started_non_empty => Ok("not clearing the filter table (--allow-existing); it stays only while another program has the driver open.".to_string()),
        Ok(()) if state.keep_rules => Ok("not clearing the rules (--keep-rules); they stay only while another program has the driver open.".to_string()),
        Ok(()) => Ok("no rules were modified; exiting.".to_string()),
    });
    lines
}

/// Exit cleanup shared by normal exit, unwinding and the console control handler. The caller must
/// hold the session lock and must have won `SessionState::begin_shutdown`.
///
/// The driver is updated before anything is printed, so a blocked or closed console cannot delay
/// or skip the cleanup, and output errors are ignored for the same reason.
/// Returns the process exit code (0 on success, 1 if any driver call failed).
fn cleanup_on_exit(
    state: &mut SessionState,
    driver: std::result::Result<&Ndisapi, &Error>,
    prefix: &str,
) -> i32 {
    let report = match driver {
        Ok(driver) => stop_filtering(driver, state),
        Err(e) => {
            let has_rules = !state.filtered.is_empty() || !state.leftover_rules.is_empty();
            let unchanged = !has_rules && !state.should_auto_flush();
            ExitReport {
                restored: 0,
                left_alone: 0,
                mode_errors: state.filtered.iter().map(|_| e.to_string()).collect(),
                rules: unchanged.then_some(()).ok_or_else(|| e.to_string()),
            }
        }
    };
    let mut lines = describe_exit(&report, state);
    // The cache switch is not a rule, so it is undone regardless of --keep-rules/--allow-existing.
    if state.cache_disabled {
        let result = driver
            .map_err(Error::clone)
            .and_then(Ndisapi::enable_packet_filter_cache);
        lines.push(match result {
            Ok(()) => Ok("packet filter cache re-enabled.".to_string()),
            Err(e) => Err(format!(
                "failed to re-enable packet filter cache on exit: {e}"
            )),
        });
    }

    if !prefix.is_empty() {
        // Move off the interactive prompt line.
        let _ = writeln!(io::stdout());
    }
    let mut exit_code = 0;
    for line in lines {
        let _ = match line {
            Ok(line) => writeln!(io::stdout(), "{prefix}{line}"),
            Err(e) => {
                exit_code = 1;
                writeln!(io::stderr(), "{prefix}ERROR: {e}")
            }
        };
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
            cleanup_on_exit(&mut state, Ok(self.driver), "")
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
    let driver = Ndisapi::new("NDISRD");
    let exit_code = cleanup_on_exit(&mut state, driver.as_ref(), prefix);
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

    let mut adapters = Adapters::default();
    adapters.update(driver.get_tcpip_bound_adapters_info()?);
    let default_index = match cli.interface_index {
        None => {
            println!("Default scope: all network adapters (use --adapter IDX to target one)");
            0
        }
        Some(idx) if idx >= 1 && idx <= adapters.known.len() => {
            let adapter = &adapters.known[idx - 1].info;
            let friendly = Ndisapi::get_friendly_adapter_name(adapter.get_name())
                .unwrap_or_else(|_| adapter.get_name().to_string());
            println!("Default scope: adapter #{idx} ({friendly})");
            idx
        }
        Some(idx) => {
            eprintln!(
                "Invalid --interface-index {idx}. Valid range: 1..={}",
                adapters.known.len()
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

    let scope = covered_adapters(default_index, &adapters);
    let update = {
        let mut guard = lock_session(session);
        guard.scope.insert(default_index);
        start_filtering(&driver, &mut guard, &scope)
    };
    print_failures(&update, &adapters);
    if update.failed > 0 && update.failed == scope.len() {
        cleanup.finish();
        std::process::exit(1);
    }
    if !update.left_alone.is_empty() {
        println!(
            "Note: already in tunnel mode, so another program probably reads the packets that match no rule: {}. The mode is left as it is.",
            format_adapters(&update.left_alone, &adapters)
        );
    }
    if !update.started.is_empty() {
        println!(
            "Filtering is active. Packets that match no rule pass; 'list' shows the pass-all rules for this behind the other rules."
        );
    }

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
        println!(
            "Note: --keep-rules is active; after exit, the rules stay only while another program has the driver open, and apply only to adapters in tunnel mode."
        );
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

        // Adapters can come and go, and a rule cannot be added for one that is gone. `del` works on
        // the table as it was listed, because a refresh can change the rule numbers.
        if !matches!(
            cmd,
            Command::Help | Command::Quit | Command::Delete(_) | Command::Cache(_)
        ) {
            let mut guard = lock_session(session);
            if guard.shutting_down {
                break;
            }
            let result = refresh_adapters(&driver, &mut guard, &mut adapters);
            drop(guard);
            print_refresh(result, &adapters);
        }

        match cmd {
            Command::Help => print_help(),
            Command::Adapters => print_adapters(&adapters),
            Command::List => match fetch_filters(&driver, false) {
                Ok(filters) => print_rules(&filters, &adapters, false, false),
                Err(msg) => eprintln!("Failed to read filter table: {msg}"),
            },
            Command::AddRule(rule) => {
                let index = rule.adapter_index.unwrap_or(default_index);
                let mut guard = lock_session(session);
                if guard.shutting_down {
                    break;
                }
                let (update, res) = add_filter(&driver, &mut guard, &adapters, index, &rule);
                // Release the lock before printing: a blocked console must not hold up the cleanup.
                drop(guard);
                print_filtering_update(&update, &adapters);
                match res {
                    Ok(()) => {
                        let pos = if rule.append_back { "back" } else { "front" };
                        println!("Rule added at {pos} of the rules.");
                    }
                    Err(e) => eprintln!("Failed to add rule: {e}"),
                }
            }
            Command::Delete(index) => {
                let mut guard = lock_session(session);
                if guard.shutting_down {
                    break;
                }
                let res = delete_rule(&driver, &mut guard, index);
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
                    Err(msg) if reset => eprintln!(
                        "Failed to read filter stats, which may have been reset nevertheless: {msg}"
                    ),
                    Err(msg) => eprintln!("Failed to read filter stats: {msg}"),
                }
            }
            Command::Cache(enable) => {
                let mut guard = lock_session(session);
                if guard.shutting_down {
                    break;
                }
                let res = switch_cache(&driver, &mut guard, enable);
                drop(guard);
                match res {
                    Ok(()) => println!(
                        "Packet filter cache {}.",
                        if enable { "enabled" } else { "disabled" }
                    ),
                    Err(e) => eprintln!(
                        "Failed to update filter cache state, which may have changed nevertheless: {e}"
                    ),
                }
            }
            Command::Flush => {
                let mut guard = lock_session(session);
                if guard.shutting_down {
                    break;
                }
                let res = flush_rules(&driver, &mut guard);
                let kept = !guard.filtered.is_empty();
                drop(guard);
                match res {
                    Ok(()) if kept => {
                        println!("Filter table flushed, except for the pass-all rules.");
                    }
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
    use std::cell::{Cell, RefCell};
    use windows::Win32::Foundation::ERROR_INVALID_PARAMETER;

    const TUNNEL: FilterFlags = FilterFlags::MSTCP_FLAG_SENT_RECEIVE_TUNNEL;

    const NONE: FilterFlags = FilterFlags::empty();
    const LISTEN: FilterFlags = FilterFlags::MSTCP_FLAG_SENT_RECEIVE_LISTEN;

    /// Keeps rules and adapter modes like the driver. It checks that no change leaves an adapter in
    /// tunnel mode without a pass-all rule, and that the adapters and rules of another program stay.
    #[derive(Default)]
    struct FakeDriver {
        modes: RefCell<BTreeMap<u64, FilterFlags>>,
        rules: RefCell<Vec<StaticFilter>>,
        /// Adapter names other than the default ones.
        names: RefCell<BTreeMap<u64, &'static str>>,
        /// Adapters whose packets another program reads.
        foreign: RefCell<BTreeSet<u64>>,
        /// Adapters that are in tunnel mode because of the session, as far as it can know.
        owned: RefCell<BTreeSet<AdapterId>>,
        /// The number of changes that succeed before all others fail.
        changes_left: Cell<Option<usize>>,
        /// Whether nothing can be read after a change has failed.
        fails_for_good: Cell<bool>,
        /// Whether this has happened.
        failed: Cell<bool>,
        /// Whether the driver cannot report adapters and modes.
        unreadable: Cell<bool>,
        /// Whether the driver cannot report rules.
        rules_unreadable: Cell<bool>,
        /// Whether the next change reports an error although it has had its effect.
        late_failure: Cell<bool>,
        cache_disabled: Cell<bool>,
        /// Whether modes cannot be changed.
        stuck: Cell<bool>,
        /// The last rule ID that has been handed out. They are consecutive, so that another program can
        /// use the next ones.
        last_id: Cell<u64>,
        /// Makes calls fail at random, before or after they have had their effect.
        faults: RefCell<Option<Random>>,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Fault {
        None,
        Before,
        After,
    }

    struct Random(u32);

    impl Random {
        fn below(&mut self, limit: u32) -> u32 {
            self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (self.0 >> 16) % limit
        }
    }

    impl FakeDriver {
        fn new(adapters: &[(u64, FilterFlags)]) -> Self {
            Self {
                modes: RefCell::new(adapters.iter().copied().collect()),
                foreign: RefCell::new(
                    adapters
                        .iter()
                        .filter(|(_, mode)| is_tunnel(*mode))
                        .map(|&(handle, _)| handle)
                        .collect(),
                ),
                ..Default::default()
            }
        }

        fn fault(&self) -> Fault {
            let mut faults = self.faults.borrow_mut();
            match faults.as_mut().map(|random| random.below(12)) {
                Some(0 | 1) => Fault::Before,
                Some(2) => Fault::After,
                _ => Fault::None,
            }
        }

        fn query<T>(
            &self,
            unreadable: &Cell<bool>,
            query: impl FnOnce() -> Option<T>,
        ) -> Result<T> {
            let result = query().filter(|_| {
                let readable = !unreadable.get() && !self.failed.get();
                readable && self.fault() == Fault::None
            });
            result.ok_or_else(|| ERROR_INVALID_PARAMETER.into())
        }

        fn change(&self, change: impl FnOnce() -> bool) -> Result<()> {
            let result = self.try_change(change);
            self.failed
                .set(self.failed.get() || result.is_err() && self.fails_for_good.get());
            result
        }

        fn try_change(&self, change: impl FnOnce() -> bool) -> Result<()> {
            let fault = match self.late_failure.take() {
                true => Fault::After,
                false => self.fault(),
            };
            let mut possible = fault != Fault::Before;
            if let Some(left) = self.changes_left.get() {
                possible &= left > 0;
                self.changes_left.set(Some(left.saturating_sub(1)));
            }
            let stuck_before = self.adapters_without_pass_all();
            if !possible || !change() {
                return Err(ERROR_INVALID_PARAMETER.into());
            }
            let stuck = self.adapters_without_pass_all();
            assert!(stuck.is_subset(&stuck_before), "packets get stuck");
            match fault {
                Fault::After => Err(ERROR_INVALID_PARAMETER.into()),
                _ => Ok(()),
            }
        }

        /// Returns the adapters on which packets that match no rule get stuck.
        fn adapters_without_pass_all(&self) -> BTreeSet<u64> {
            let rules = self.rules.borrow();
            let has_pass_all = |handle| {
                let mut rules = rules.iter();
                rules.any(|r| r.adapter_handle == handle && is_pass_all(r))
            };
            let filtered = self.filtered_handles();
            filtered.into_iter().filter(|&h| !has_pass_all(h)).collect()
        }

        /// Returns the adapters in tunnel mode whose packets no other program reads.
        fn filtered_handles(&self) -> BTreeSet<u64> {
            let (modes, foreign) = (self.modes.borrow(), self.foreign.borrow());
            let tunnel = modes.iter().filter(|(_, mode)| is_tunnel(**mode));
            tunnel
                .map(|(&handle, _)| handle)
                .filter(|handle| !foreign.contains(handle))
                .collect()
        }

        /// Connects an adapter in its default mode, or reconnects it.
        fn connect(&self, name: &'static str, handle: u64) {
            self.names.borrow_mut().insert(handle, name);
            self.modes.borrow_mut().insert(handle, FilterFlags::empty());
            self.foreign.borrow_mut().remove(&handle);
        }

        fn disconnect(&self, handle: u64) {
            self.modes.borrow_mut().remove(&handle);
        }

        /// Lets another program switch an adapter to a tunnel mode and read its packets.
        fn take_over(&self, handle: u64, mode: FilterFlags) {
            self.modes.borrow_mut().insert(handle, mode);
            self.foreign.borrow_mut().insert(handle);
        }

        fn id(&self, handle: u64) -> AdapterId {
            let default = ["a", "b", "c", "d"][(handle - 1) as usize % 4];
            let name = self.names.borrow().get(&handle).copied();
            AdapterId {
                name: name.unwrap_or(default).to_string(),
                handle,
            }
        }

        fn list(&self) -> Vec<NetworkAdapterInfo> {
            let modes = self.modes.borrow();
            let ids = modes.keys().map(|&handle| self.id(handle));
            ids.map(|id| adapter(&id.name, id.handle as usize))
                .collect()
        }

        /// Lets another program add a rule with an ID.
        fn add_foreign_rule(&self, id: u64) {
            let rule = rule(FOREIGN_RULE, 1).with_unique_filter_id(id);
            self.rules.borrow_mut().insert(0, rule);
        }

        fn foreign_rules(&self) -> usize {
            self.rules.borrow().iter().filter(|r| is_foreign(r)).count()
        }

        /// Returns the IDs of the pass-all rules, and of all other rules.
        fn ids(&self) -> (Vec<u64>, Vec<u64>) {
            let rules = self.rules.borrow();
            let (pass_all, others): (Vec<_>, Vec<_>) = rules.iter().partition(|r| is_pass_all(r));
            let ids =
                |rules: Vec<&StaticFilter>| rules.iter().map(|r| r.unique_filter_id).collect();
            (ids(pass_all), ids(others))
        }

        /// Describes each rule by the adapter and the destination port, if it has one.
        fn table(&self) -> Vec<(u64, String)> {
            let describe = |r: &StaticFilter| (r.adapter_handle, describe_filter_match(r).4);
            self.rules.borrow().iter().map(describe).collect()
        }

        fn modes(&self) -> Vec<FilterFlags> {
            self.modes.borrow().values().copied().collect()
        }
    }

    impl FilterDriver for FakeDriver {
        const MAX_RULES: usize = 10;
        const MAX_READABLE_RULES: usize = 20;

        fn adapters(&self) -> Result<Vec<NetworkAdapterInfo>> {
            self.query(&self.unreadable, || Some(self.list()))
        }

        fn mode(&self, adapter: u64) -> Result<FilterFlags> {
            let mode = self.query(&self.unreadable, || {
                self.modes.borrow().get(&adapter).copied()
            })?;
            if mode != TUNNEL {
                self.owned.borrow_mut().retain(|id| id.handle != adapter);
            }
            Ok(mode)
        }

        fn set_mode(&self, adapter: u64, mode: FilterFlags) -> Result<()> {
            assert!(
                !self.foreign.borrow().contains(&adapter),
                "the adapter belongs to another program"
            );
            self.change(|| match self.modes.borrow_mut().get_mut(&adapter) {
                Some(current) if !self.stuck.get() => {
                    *current = mode;
                    let mut owned = self.owned.borrow_mut();
                    if mode == TUNNEL {
                        owned.insert(self.id(adapter));
                    } else {
                        owned.remove(&self.id(adapter));
                    }
                    true
                }
                _ => false,
            })
        }

        fn rules(&self) -> std::result::Result<Vec<StaticFilter>, String> {
            let rules = self.rules.borrow().clone();
            let readable = rules.len() <= Self::MAX_READABLE_RULES;
            self.query(&self.rules_unreadable, || readable.then_some(rules))
                .map_err(|e| e.to_string())
        }

        fn add_front(&self, rule: &StaticFilter) -> Result<()> {
            self.insert(rule, 0)
        }

        fn add_back(&self, rule: &StaticFilter) -> Result<()> {
            let end = self.rules.borrow().len() as u32;
            self.insert(rule, end)
        }

        fn insert(&self, rule: &StaticFilter, position: u32) -> Result<()> {
            let in_tunnel = self.filtered_handles().contains(&{ rule.adapter_handle });
            self.change(|| {
                let mut rules = self.rules.borrow_mut();
                let needed = in_tunnel && rule.unique_filter_id != 0 && is_pass_all(rule);
                let limit = [Self::MAX_RULES, Self::MAX_READABLE_RULES][usize::from(needed)];
                assert!(rules.len() < limit, "the table is full");
                rules.insert(position as usize, *rule);
                true
            })
        }

        fn remove(&self, index: u32) -> Result<()> {
            self.change(|| {
                let mut rules = self.rules.borrow_mut();
                let exists = (index as usize) < rules.len();
                if exists {
                    rules.remove(index as usize);
                }
                exists
            })
        }

        fn remove_by_id(&self, id: u64) -> Result<()> {
            self.change(|| {
                let mut rules = self.rules.borrow_mut();
                let index = rules.iter().position(|r| has_id(r, id));
                let removed = index.map(|i| rules.remove(i));
                let foreign = removed.as_ref().is_some_and(is_foreign);
                assert!(!foreign, "the rule belongs to another program");
                removed.is_some()
            })
        }

        fn random_id(&self) -> u64 {
            self.last_id.set(self.last_id.get() + 1);
            self.last_id.get()
        }

        fn set_cache(&self, enable: bool) -> Result<()> {
            self.change(|| {
                self.cache_disabled.set(!enable);
                true
            })
        }

        fn replace(&self, rules: &[StaticFilter]) -> Result<()> {
            self.change(|| {
                *self.rules.borrow_mut() = rules.to_vec();
                true
            })
        }
    }

    const FOREIGN_RULE: &str = "block tcp --dport 90";

    fn is_pass_all(rule: &StaticFilter) -> bool {
        let valid = rule.valid_fields;
        valid == FilterLayerFlags::FILTER_ID_VALID
    }

    fn is_foreign(rule: &StaticFilter) -> bool {
        describe_filter_match(rule).4 == "90"
    }

    fn rule(line: &str, adapter: u64) -> StaticFilter {
        match parse_command(line).unwrap().unwrap() {
            Command::AddRule(rule) => build_static_filter(&rule, adapter),
            other => panic!("Unexpected command: {other:?}"),
        }
    }

    fn start(driver: &FakeDriver, state: &mut SessionState, adapters: &[u64]) -> FilteringUpdate {
        let ids: Vec<_> = adapters.iter().map(|&handle| driver.id(handle)).collect();
        start_filtering(driver, state, &ids)
    }

    fn start_all(driver: &FakeDriver, state: &mut SessionState, adapters: &[u64]) {
        let update = start(driver, state, adapters);
        assert_eq!((update.failed, update.left_alone), (0, vec![]));
    }

    /// Starts a session that filters the adapters with these indices. Zero stands for all adapters.
    fn session(driver: &FakeDriver, scope: &[usize]) -> (SessionState, Adapters) {
        let mut state = SessionState::new(false, false, false);
        state.scope.extend(scope);
        let mut adapters = Adapters::default();
        let update = refresh(driver, &mut state, &mut adapters);
        assert_eq!(update.failed, 0);
        (state, adapters)
    }

    fn refresh(
        driver: &FakeDriver,
        state: &mut SessionState,
        adapters: &mut Adapters,
    ) -> FilteringUpdate {
        refresh_adapters(driver, state, adapters).unwrap().1
    }

    fn add(
        driver: &FakeDriver,
        state: &mut SessionState,
        adapters: &Adapters,
        index: usize,
    ) -> (FilteringUpdate, std::result::Result<(), Failure>) {
        match parse_command("block tcp --dport 80").unwrap() {
            Some(Command::AddRule(rule)) => add_filter(driver, state, adapters, index, &rule),
            other => panic!("Unexpected command: {other:?}"),
        }
    }

    fn stop(
        driver: &FakeDriver,
        state: &mut SessionState,
    ) -> (Vec<String>, std::result::Result<(), String>) {
        let report = stop_filtering(driver, state);
        (report.mode_errors, report.rules)
    }

    /// Compares the reported result of a change with what is really there.
    fn check_result<T: PartialEq + std::fmt::Debug>(
        result: &std::result::Result<(), Failure>,
        before: &T,
        after: &T,
        expected: &T,
    ) {
        match result {
            Ok(()) => assert_eq!(after, expected),
            Err(Failure::NotDone(_)) => assert_eq!(after, before),
            Err(Failure::Unknown(_)) => assert!(after == before || after == expected),
        }
    }

    /// Checks that `update` covers every change since `tunnel` and `pass_all` were current.
    fn check_update(
        driver: &FakeDriver,
        state: &SessionState,
        update: &FilteringUpdate,
        tunnel: &BTreeSet<u64>,
        pass_all: &[u64],
    ) {
        let now = driver.filtered_handles();
        let failed: BTreeSet<u64> = state.failures.keys().map(|id| id.handle).collect();
        let not_ended: BTreeSet<u64> = update.not_ended.iter().map(|(h, _)| *h).collect();
        assert!(update.started.iter().all(|h| now.contains(h)));
        for handle in now.difference(tunnel) {
            let reported = update.started.contains(handle) || failed.contains(handle);
            assert!(reported || not_ended.contains(handle));
        }
        for handle in tunnel.difference(&now) {
            assert!(update.ended.contains(handle) || not_ended.contains(handle));
        }
        let foreign = driver.foreign.borrow();
        assert!(update.left_alone.iter().all(|h| foreign.contains(h)));
        assert!(update.taken_over.iter().all(|h| foreign.contains(h)));

        let rules_now = driver.ids().0;
        let lost = pass_all.iter().any(|id| !rules_now.contains(id));
        assert!(!lost || update.removed || !not_ended.is_empty());
        let rules = driver.rules.borrow();
        let has_rule = |&h: &u64| {
            rules
                .iter()
                .any(|r| r.adapter_handle == h && is_pass_all(r))
        };
        assert!(update.restored.iter().all(has_rule));
    }

    fn handles(index: usize, adapters: &Adapters) -> Vec<u64> {
        let covered = covered_adapters(index, adapters);
        covered.iter().map(|id| id.handle).collect()
    }

    fn row(adapter: u64, port: &str) -> (u64, String) {
        (adapter, port.to_string())
    }

    #[test]
    fn pass_all_rules_stay_last() {
        let driver = FakeDriver::new(&[(1, FilterFlags::empty()), (2, FilterFlags::empty())]);
        let mut state = SessionState::new(false, false, false);
        start_all(&driver, &mut state, &[1]);
        assert_eq!(driver.modes(), [TUNNEL, FilterFlags::empty()]);

        add_rule(&driver, &mut state, &rule("block tcp --dport 80", 1), false).unwrap();
        add_rule(&driver, &mut state, &rule("block tcp --dport 81", 1), true).unwrap();
        // A rule for another adapter extends the filtering to it.
        start_all(&driver, &mut state, &[1, 2]);
        assert_eq!(driver.modes(), [TUNNEL, TUNNEL]);
        add_rule(&driver, &mut state, &rule("block tcp --dport 82", 2), true).unwrap();
        // The user's own pass-all rule is an ordinary rule.
        add_rule(&driver, &mut state, &rule("allow any", 2), true).unwrap();
        assert_eq!(
            driver.table(),
            [
                row(1, "80"),
                row(1, "81"),
                row(2, "82"),
                row(2, "*"),
                row(1, "*"),
                row(2, "*")
            ]
        );

        assert!(delete_rule(&driver, &mut state, 5).is_err());
        assert!(delete_rule(&driver, &mut state, 4).is_err());
        assert!(delete_rule(&driver, &mut state, 6).is_err());
        delete_rule(&driver, &mut state, 3).unwrap();
        delete_rule(&driver, &mut state, 0).unwrap();
        assert_eq!(
            driver.table(),
            [row(1, "81"), row(2, "82"), row(1, "*"), row(2, "*")]
        );

        flush_rules(&driver, &mut state).unwrap();
        assert_eq!(driver.table(), [row(1, "*"), row(2, "*")]);
    }

    #[test]
    fn pass_all_rules_are_found_in_front_of_foreign_rules() {
        let driver = FakeDriver::new(&[(1, FilterFlags::empty()), (2, FilterFlags::empty())]);
        let mut state = SessionState::new(true, true, false);
        start_all(&driver, &mut state, &[1]);
        // Another program appends its own rule.
        driver.add_back(&rule("block tcp --dport 90", 1)).unwrap();
        start_all(&driver, &mut state, &[2]);

        add_rule(&driver, &mut state, &rule("block tcp --dport 80", 1), true).unwrap();
        assert_eq!(
            driver.table(),
            [row(1, "80"), row(1, "*"), row(1, "90"), row(2, "*")]
        );
        assert!(delete_rule(&driver, &mut state, 1).is_err());
        assert!(delete_rule(&driver, &mut state, 3).is_err());

        assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
        assert_eq!(driver.table(), [row(1, "80"), row(1, "90")]);
    }

    fn adapter(name: &str, handle: usize) -> NetworkAdapterInfo {
        NetworkAdapterInfo::new(name.to_string(), HANDLE(handle as *mut _), 0, [0; 6], 1500)
    }

    fn changes(reconnected: &[usize], reused: &[(usize, usize)]) -> AdapterChanges {
        AdapterChanges {
            reconnected: reconnected.to_vec(),
            reused: reused.to_vec(),
        }
    }

    #[test]
    fn reused_handles_are_reported() {
        let mut known = Adapters::default();
        known.update(vec![adapter("a", 1), adapter("b", 2)]);

        // "c" gets the handle of "a", which is gone. This is reported once.
        let second = || vec![adapter("c", 1), adapter("b", 2)];
        assert_eq!(known.update(second()), changes(&[], &[(3, 1)]));
        assert_eq!(format_adapter(1, &known), "#3");
        assert_eq!(known.update(second()), changes(&[], &[]));

        // "a" takes its handle back.
        let third = vec![adapter("a", 1), adapter("b", 2)];
        assert_eq!(known.update(third), changes(&[], &[(1, 3)]));
        assert_eq!(format_adapter(1, &known), "#1");

        // Two adapters swap their handles.
        let fourth = vec![adapter("a", 2), adapter("b", 1)];
        assert_eq!(known.update(fourth), changes(&[1, 2], &[(1, 2), (2, 1)]));
        assert_eq!(handles(0, &known), [2, 1]);
    }

    #[test]
    fn reuse_of_older_handles_is_reported() {
        let mut known = Adapters::default();
        known.update(vec![adapter("a", 1)]);
        for handle in [2, 3] {
            let update = known.update(vec![adapter("a", handle)]);
            assert_eq!(update, changes(&[1], &[]));
        }
        assert_eq!(format_adapter(1, &known), "#1 (old handle)");

        let update = known.update(vec![adapter("a", 3), adapter("b", 1)]);
        assert_eq!(update, changes(&[], &[(2, 1)]));
        assert_eq!(format_adapter(1, &known), "#2");
        assert_eq!(format_adapter(2, &known), "#1 (old handle)");
    }

    #[test]
    fn reused_handles_do_not_extend_the_scope() {
        let driver = FakeDriver::new(&[(1, FilterFlags::empty())]);
        let (mut state, mut adapters) = session(&driver, &[1]);

        // The new adapter "b" gets the handle of "a".
        driver.connect("b", 1);
        let update = refresh(&driver, &mut state, &mut adapters);
        assert_eq!((update.started, update.removed), (vec![], true));
        assert_eq!(driver.modes(), [FilterFlags::empty()]);
        assert_eq!(driver.table(), []);
    }

    #[test]
    fn replaced_adapter_keeps_the_mode_of_another_program() {
        for refreshed in [true, false] {
            let driver = FakeDriver::new(&[(1, FilterFlags::empty())]);
            let (mut state, mut adapters) = session(&driver, &[0]);

            // "b" gets the handle of "a", and another program filters it.
            driver.connect("b", 1);
            driver.take_over(1, TUNNEL);
            if refreshed {
                let update = refresh(&driver, &mut state, &mut adapters);
                assert_eq!((update.left_alone, update.removed), (vec![1], true));
                assert_eq!(driver.table(), []);
            }
            assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
            assert_eq!(driver.modes(), [TUNNEL]);
            assert_eq!(driver.table(), []);
        }
    }

    #[test]
    fn unknown_mode_keeps_the_pass_all_rule() {
        let driver = FakeDriver::new(&[(1, FilterFlags::empty()), (2, FilterFlags::empty())]);
        // With and without an automatic flush.
        for modified in [true, false] {
            let (mut state, _) = session(&driver, &[0]);
            state.modified = modified;

            // Neither the adapter list nor the modes can be read for now, but the rules can. Another
            // program has cleared them.
            driver.unreadable.set(true);
            driver.rules.borrow_mut().clear();
            let (errors, result) = stop(&driver, &mut state);
            assert_eq!((errors.len(), result), (2, Ok(())));
            assert_eq!(driver.modes(), [TUNNEL, TUNNEL]);
            assert_eq!(driver.table(), [row(1, "*"), row(2, "*")]);

            driver.unreadable.set(false);
            driver.stuck.set(true);
            let (errors, result) = stop(&driver, &mut state);
            assert_eq!((errors.len(), result), (2, Ok(())));
            assert_eq!(driver.table(), [row(1, "*"), row(2, "*")]);

            driver.stuck.set(false);
            assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
            assert_eq!(driver.modes(), [FilterFlags::empty(); 2]);
            assert_eq!(driver.table(), []);
        }
    }

    #[test]
    fn unidentified_adapter_keeps_its_mode_at_exit() {
        let driver = FakeDriver::new(&[(1, FilterFlags::empty())]);
        let (mut state, _) = session(&driver, &[1]);
        // "b" gets the handle of "a", and another program filters it.
        driver.connect("b", 1);
        driver.take_over(1, TUNNEL);
        driver.unreadable.set(true);
        let (errors, _) = stop(&driver, &mut state);
        assert_eq!(errors.len(), 1);
        assert_eq!(driver.modes(), [TUNNEL]);
    }

    #[test]
    fn rules_need_an_up_to_date_adapter_list() {
        let none = FilterFlags::empty();
        let driver = FakeDriver::new(&[(1, none), (2, none)]);
        let (mut state, mut adapters) = session(&driver, &[1]);

        // "x" gets the handle of "b", but the adapter list cannot be read.
        driver.connect("x", 2);
        driver.unreadable.set(true);
        assert!(refresh_adapters(&driver, &mut state, &mut adapters).is_err());
        driver.unreadable.set(false);
        for index in [0, 1, 2] {
            assert!(add(&driver, &mut state, &adapters, index).1.is_err());
        }
        assert_eq!(driver.modes(), [TUNNEL, none]);
        assert_eq!(driver.table(), [row(1, "*")]);

        refresh(&driver, &mut state, &mut adapters);
        assert!(add(&driver, &mut state, &adapters, 2).1.is_err());
        assert_eq!(add(&driver, &mut state, &adapters, 3).1, Ok(()));
        assert_eq!(driver.modes(), [TUNNEL, TUNNEL]);
    }

    #[test]
    fn failed_rule_does_not_extend_the_scope() {
        let none = FilterFlags::empty();
        // The pass-all rule, the mode change, or the rule itself fails.
        for changes in 0..3 {
            let driver = FakeDriver::new(&[(1, none), (2, none)]);
            let (mut state, mut adapters) = session(&driver, &[1]);
            driver.changes_left.set(Some(changes));
            let (update, result) = add(&driver, &mut state, &adapters, 2);
            assert!(result.is_err());
            // Without any further change, what has been done so far cannot be undone yet.
            let left = (state.filtered.len() - 1, state.leftover_rules.len());
            assert_eq!(left, [(0, 0), (0, 1), (1, 0)][changes]);
            assert_eq!(update.not_ended.len(), left.0 + left.1);

            driver.changes_left.set(None);
            let update = refresh(&driver, &mut state, &mut adapters);
            assert_eq!((update.started, update.not_ended), (vec![], vec![]));
            assert_eq!(driver.modes(), [TUNNEL, none], "{changes}");
            assert_eq!(driver.table(), [row(1, "*")], "{changes}");
        }

        // If only the mode change fails, nothing is left after the command.
        let driver = FakeDriver::new(&[(1, none), (2, none)]);
        let (mut state, adapters) = session(&driver, &[1]);
        driver.stuck.set(true);
        assert!(add(&driver, &mut state, &adapters, 2).1.is_err());
        assert_eq!(state.filtered.len(), 1);
        assert_eq!(driver.table(), [row(1, "*")]);
    }

    #[test]
    fn settled_mode_is_not_restored_again() {
        // Tunnel mode cannot be set for the second adapter, and its rule cannot be removed yet.
        let driver = FakeDriver::new(&[(1, NONE), (2, NONE)]);
        let (mut state, mut adapters) = session(&driver, &[1]);
        driver.changes_left.set(Some(1));
        let (update, result) = add(&driver, &mut state, &adapters, 2);
        assert!(result.is_err());
        assert_eq!((update.not_ended.len(), state.leftover_rules.len()), (1, 1));
        driver.changes_left.set(None);

        // Another program filters the adapter now.
        driver.take_over(2, TUNNEL);
        let update = refresh(&driver, &mut state, &mut adapters);
        assert_eq!((update.not_ended, update.removed), (vec![], true));
        assert_eq!(driver.modes(), [TUNNEL, TUNNEL]);
        assert_eq!(driver.table(), [row(1, "*")]);
        assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
        assert_eq!(driver.modes(), [NONE, TUNNEL]);
    }

    #[test]
    fn unknown_tunnel_mode_is_left_alone() {
        // Ending tunnel mode fails, and it cannot be read whether this has had an effect.
        let driver = FakeDriver::new(&[(1, NONE)]);
        let (mut state, _) = session(&driver, &[1]);
        driver.stuck.set(true);
        driver.fails_for_good.set(true);
        assert_eq!(stop(&driver, &mut state).0.len(), 1);
        driver.stuck.set(false);
        driver.failed.set(false);

        // Another program can have set tunnel mode since.
        driver.take_over(1, TUNNEL);
        let (errors, _) = stop(&driver, &mut state);
        assert_eq!(errors, [UNKNOWN_TUNNEL_MODE]);
        assert_eq!(driver.modes(), [TUNNEL]);
        assert_eq!(driver.table(), [row(1, "*")]);

        // Once the mode is off, the adapter can be filtered again.
        driver.connect("a", 1);
        start_all(&driver, &mut state, &[1]);
        assert_eq!(state.filtered[0].tunnel, Tunnel::Ours);
        assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
        assert_eq!(driver.modes(), [NONE]);
        assert_eq!(driver.table(), []);
    }

    #[test]
    fn other_tunnel_mode_is_left_alone() {
        let other = FilterFlags::MSTCP_FLAG_RECV_TUNNEL;
        for refreshed in [true, false] {
            let driver = FakeDriver::new(&[(1, NONE)]);
            let (mut state, mut adapters) = session(&driver, &[1]);
            driver.take_over(1, other);
            if refreshed {
                let update = refresh(&driver, &mut state, &mut adapters);
                assert_eq!((update.taken_over, update.removed), (vec![1], true));
                assert_eq!(driver.table(), []);
            }
            assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
            assert_eq!(driver.modes(), [other]);
            assert_eq!(driver.table(), []);
        }
    }

    #[test]
    fn rules_with_the_same_id_stay() {
        // The first IDs are in use. Adding the pass-all rule works, or fails.
        for changes in [None, Some(0)] {
            let driver = FakeDriver::new(&[(1, NONE)]);
            driver.add_foreign_rule(1);
            driver.add_foreign_rule(2);
            let mut state = SessionState::new(true, true, false);
            driver.changes_left.set(changes);
            let update = start(&driver, &mut state, &[1]);
            assert_eq!(update.failed, changes.map_or(0, |_| 1));
            assert_eq!(driver.last_id.get(), 3);
            driver.changes_left.set(None);

            assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
            assert_eq!(driver.table(), [row(1, "90"), row(1, "90")]);
        }

        // Another program uses the ID later. Its rule is in front, so the ID alone would remove it.
        let driver = FakeDriver::new(&[(1, NONE)]);
        let mut state = SessionState::new(true, true, false);
        start_all(&driver, &mut state, &[1]);
        driver.add_foreign_rule(1);
        let (errors, result) = stop(&driver, &mut state);
        assert_eq!((errors, result.is_err()), (vec![], true));
        assert_eq!(driver.table(), [row(1, "90"), row(1, "*")]);
        driver.rules.borrow_mut().remove(0);
        assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
        assert_eq!(driver.table(), []);
    }

    #[test]
    fn failed_rule_does_not_clear_the_table_at_exit() {
        let driver = FakeDriver::new(&[(1, NONE)]);
        let (mut state, adapters) = session(&driver, &[1]);
        driver.add_foreign_rule(9);
        driver.changes_left.set(Some(0));
        assert!(add(&driver, &mut state, &adapters, 1).1.is_err());
        driver.changes_left.set(None);
        assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
        assert_eq!(driver.table(), [row(1, "90")]);
    }

    #[test]
    fn rules_stay_if_the_table_cannot_be_read() {
        let driver = FakeDriver::new(&[(1, NONE)]);
        let (mut state, _) = session(&driver, &[1]);
        // Another program uses the ID of the pass-all rule.
        driver.add_foreign_rule(1);
        driver.rules_unreadable.set(true);
        let (errors, result) = stop(&driver, &mut state);
        assert_eq!((errors, result.is_err()), (vec![], true));
        assert_eq!(driver.modes(), [NONE]);
        assert_eq!(driver.table(), [row(1, "90"), row(1, "*")]);

        driver.rules.borrow_mut().remove(0);
        driver.rules_unreadable.set(false);
        assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
        assert_eq!(driver.table(), []);
    }

    #[test]
    fn large_filter_tables_fit() {
        let table = new_filter_table::<HUGE_FILTER_TABLE_CAP>();
        assert_eq!({ table.table_size } as usize, HUGE_FILTER_TABLE_CAP);
        let last = { table.static_filters[HUGE_FILTER_TABLE_CAP - 1].valid_fields };
        assert!(last.is_empty());
    }

    #[test]
    fn full_table_gets_no_more_rules() {
        let driver = FakeDriver::new(&[(1, NONE), (2, NONE)]);
        let (mut state, mut adapters) = session(&driver, &[1]);
        (100..108).for_each(|id| driver.add_foreign_rule(id));
        // The last rule that fits belongs to adapter 1. The pass-all rule of adapter 2 has no room.
        assert_eq!(add(&driver, &mut state, &adapters, 1).1, Ok(()));
        for index in [1, 2] {
            let (update, result) = add(&driver, &mut state, &adapters, index);
            assert!(matches!(result, Err(Failure::NotDone(_))));
            assert_eq!((update.started, update.not_ended), (vec![], vec![]));
        }
        assert_eq!(driver.rules.borrow().len(), FakeDriver::MAX_RULES);
        assert_eq!(driver.modes(), [TUNNEL, NONE]);

        // The table can still be managed if another program adds rules, or replaces them.
        driver.add_foreign_rule(108);
        driver.rules.borrow_mut().retain(|r| !is_pass_all(r));
        let update = refresh(&driver, &mut state, &mut adapters);
        assert_eq!(update.restored, [1]);
        state.allow_existing = true;
        assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
        assert_eq!(driver.ids().0, []);
        assert_eq!(driver.foreign_rules(), 9);
    }

    #[test]
    fn late_failures_are_reported_as_they_are() {
        let driver = FakeDriver::new(&[(1, NONE)]);
        let (mut state, adapters) = session(&driver, &[1]);

        // The call fails, but the rule is there, so this is no failure.
        driver.late_failure.set(true);
        assert_eq!(add(&driver, &mut state, &adapters, 1).1, Ok(()));
        assert_eq!(driver.table(), [row(1, "80"), row(1, "*")]);
        assert!(state.modified);
        driver.late_failure.set(true);
        assert_eq!(delete_rule(&driver, &mut state, 0), Ok(()));
        assert_eq!(driver.table(), [row(1, "*")]);
        assert_eq!(add(&driver, &mut state, &adapters, 1).1, Ok(()));
        driver.late_failure.set(true);
        assert_eq!(flush_rules(&driver, &mut state), Ok(()));
        assert_eq!(driver.table(), [row(1, "*")]);

        // If the table cannot be read, the result is unknown.
        state.modified = false;
        driver.late_failure.set(true);
        driver.fails_for_good.set(true);
        let (_, result) = add(&driver, &mut state, &adapters, 1);
        assert!(matches!(result, Err(Failure::Unknown(_))));
        assert!(state.modified);
        driver.fails_for_good.set(false);
        driver.failed.set(false);

        // The cache is turned on again even if turning it off seems to have failed.
        driver.late_failure.set(true);
        assert!(switch_cache(&driver, &mut state, false).is_err());
        assert!(state.cache_disabled);
        assert!(switch_cache(&driver, &mut state, true).is_ok());
        assert!(!state.cache_disabled);
    }

    #[test]
    fn exit_is_described_as_it_was() {
        let describe = |driver: &FakeDriver, state: &mut SessionState| {
            let report = stop_filtering(driver, state);
            let lines = describe_exit(&report, state);
            lines
                .into_iter()
                .map(|line| line.unwrap_or_else(|e| format!("ERROR: {e}")))
                .collect::<Vec<_>>()
        };
        let driver = FakeDriver::new(&[(1, NONE), (2, NONE)]);
        let (mut state, _) = session(&driver, &[0]);
        state.modified = true;
        let lines = describe(&driver, &mut state);
        assert_eq!(lines[0], "previous mode of 2 adapter(s) restored.");
        assert_eq!(lines[1..], ["filter table flushed. Goodbye."]);

        // Another program has changed the mode of one adapter, and the other one is stuck.
        let (mut state, _) = session(&driver, &[0]);
        state.modified = true;
        driver.take_over(1, FilterFlags::MSTCP_FLAG_RECV_TUNNEL);
        driver.stuck.set(true);
        let lines = describe(&driver, &mut state);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("1 adapter(s) no longer had the mode"));
        assert!(lines[1].starts_with("ERROR: failed to restore the mode"));
        assert!(lines[2].starts_with("filter table flushed, except for the pass-all rules of 1"));
        assert_eq!(driver.table(), [row(2, "*")]);
    }

    #[test]
    fn missing_pass_all_rule_is_added_again() {
        let listen = FilterFlags::MSTCP_FLAG_SENT_RECEIVE_LISTEN;
        let driver = FakeDriver::new(&[(1, FilterFlags::empty())]);
        let (mut state, mut adapters) = session(&driver, &[1]);

        // Another program clears the table, with and without a change of the mode. `FakeDriver`
        // checks that the rule is there before the mode changes.
        for (mode, started) in [(listen, vec![1]), (TUNNEL, vec![])] {
            driver.rules.borrow_mut().clear();
            driver.modes.borrow_mut().insert(1, mode);
            let update = refresh(&driver, &mut state, &mut adapters);
            assert_eq!((update.started, update.restored), (started, vec![1]));
            assert_eq!(driver.modes(), [TUNNEL]);
            assert_eq!(driver.table(), [row(1, "*")]);
        }
        assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
        assert_eq!(driver.modes(), [listen]);
        assert_eq!(driver.table(), []);

        // At exit, a pass-all rule that is already gone is not an error.
        let (mut state, _) = session(&driver, &[1]);
        driver.rules.borrow_mut().clear();
        driver.modes.borrow_mut().insert(1, listen);
        assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
    }

    #[test]
    fn adapters_keep_their_index() {
        let mut known = Adapters::default();
        let first = vec![adapter("a", 1), adapter("b", 2), adapter("c", 3)];
        assert_eq!(known.update(first), changes(&[], &[]));
        assert_eq!(handles(0, &known), [1, 2, 3]);

        // "a" is gone, "b" has a new handle, and "d" is new.
        let second = vec![adapter("d", 5), adapter("c", 3), adapter("b", 4)];
        assert_eq!(known.update(second), changes(&[2], &[]));
        assert_eq!(handles(0, &known), [4, 3, 5]);
        assert_eq!(handles(1, &known), []);
        assert_eq!(handles(2, &known), [4]);
        assert!(resolve_adapter_handle(1, &known).is_err());
        assert_eq!(resolve_adapter_handle(2, &known), Ok(4));
        assert_eq!(resolve_adapter_handle(3, &known), Ok(3));
        assert_eq!(resolve_adapter_handle(4, &known), Ok(5));
        assert!(resolve_adapter_handle(5, &known).is_err());
        assert_eq!(resolve_adapter_handle(0, &known), Ok(0));
        assert_eq!(format_adapter(4, &known), "#2");
        assert_eq!(format_adapter(2, &known), "#2 (old handle)");
        assert_eq!(format_adapter(1, &known), "#1 (removed)");
        assert_eq!(format_adapter(9, &known), "0x9");

        // "a" returns with the same handle.
        let third = vec![adapter("a", 1)];
        assert_eq!(known.update(third), changes(&[], &[]));
        assert_eq!(handles(0, &known), [1]);
    }

    #[test]
    fn removed_adapters_do_not_block_new_rules() {
        let driver = FakeDriver::new(&[(1, FilterFlags::empty()), (2, FilterFlags::empty())]);
        let (mut state, mut adapters) = session(&driver, &[0]);

        // The first adapter reconnects with another handle.
        driver.disconnect(1);
        driver.connect("a", 3);
        let update = refresh(&driver, &mut state, &mut adapters);
        assert_eq!((update.started, update.removed), (vec![3], true));
        assert_eq!(driver.modes(), [TUNNEL, TUNNEL]);
        add_rule(&driver, &mut state, &rule("block tcp --dport 80", 0), true).unwrap();
        assert_eq!(driver.table(), [row(0, "80"), row(2, "*"), row(3, "*")]);

        // An adapter that is missing from the list, but still in tunnel mode, keeps its rule.
        adapters.update(vec![adapter("a", 3)]);
        update_filtering(&driver, &mut state, &adapters);
        assert_eq!(state.filtered.len(), 2);
        assert_eq!(driver.table(), [row(0, "80"), row(2, "*"), row(3, "*")]);
    }

    #[test]
    fn reconnected_and_new_adapters_are_filtered_again() {
        let none = FilterFlags::empty();
        let driver = FakeDriver::new(&[(1, none), (2, none), (3, none)]);
        let (mut state, mut adapters) = session(&driver, &[1]);
        assert_eq!(driver.modes(), [TUNNEL, none, none]);
        assert_eq!(
            refresh(&driver, &mut state, &mut adapters),
            FilteringUpdate::default()
        );

        // "a" reconnects with the same handle, which resets its mode.
        driver.connect("a", 1);
        let update = refresh(&driver, &mut state, &mut adapters);
        assert_eq!((update.started, update.removed), (vec![1], false));
        assert_eq!(driver.table(), [row(1, "*")]);

        // "a" reconnects with a new handle. "b" and "c" are outside the scope.
        driver.disconnect(1);
        driver.connect("a", 4);
        let update = refresh(&driver, &mut state, &mut adapters);
        assert_eq!((update.started, update.removed), (vec![4], true));
        assert_eq!(driver.table(), [row(4, "*")]);
        assert_eq!(driver.modes(), [none, none, TUNNEL]);

        // With all adapters in the scope, one that cannot be filtered does not stop the others.
        state.scope.insert(0);
        driver.disconnect(2);
        let update = update_filtering(&driver, &mut state, &adapters);
        assert_eq!((update.started, update.failed), (vec![3], 1));
        assert_eq!(update.new_failures.len(), 1);
        assert_eq!(driver.modes(), [TUNNEL, TUNNEL]);

        // The failure is reported only once.
        let update = update_filtering(&driver, &mut state, &adapters);
        assert_eq!((update.failed, update.new_failures), (1, vec![]));
    }

    fn unknown_handles(state: &SessionState) -> BTreeSet<u64> {
        let unknown = state
            .filtered
            .iter()
            .filter(|a| a.tunnel == Tunnel::Unknown);
        unknown.map(|a| a.id.handle).collect()
    }

    /// Runs random commands while adapters come and go, another program works on the driver, and every
    /// driver call can fail. `FakeDriver` checks every change, and this test what is left.
    #[test]
    fn random_sessions_end_cleanly() {
        const NAMES: [&str; 4] = ["a", "b", "c", "d"];
        let mut random = Random(1);
        for round in 0..10_000 {
            let driver = FakeDriver::new(&[(1, FilterFlags::empty()), (2, FilterFlags::empty())]);
            let scope = random.below(3) as usize;
            let (mut state, mut adapters) = session(&driver, &[scope]);
            state.keep_rules = random.below(2) == 0;
            // In some sessions, the table is almost full.
            if random.below(4) == 0 {
                (0..random.below(5) + 5).for_each(|i| driver.add_foreign_rule(1000 + u64::from(i)));
            }
            for _ in 0..random.below(16) {
                // Half of the commands run without failures.
                let faults = (random.below(2) == 0).then(|| Random(random.below(1 << 16)));
                let faultless = faults.is_none();
                driver
                    .fails_for_good
                    .set(!faultless && random.below(2) == 0);
                driver.failed.set(false);
                driver.faults.replace(faults);

                // Adapters whose mode is uncertain are rare, so they are preferred.
                let owned = driver.owned.borrow().clone();
                let uncertain = state.filtered.iter().find(|a| !owned.contains(&a.id));
                let uncertain = uncertain.map(|a| a.id.handle);
                let handle = match uncertain.filter(|_| random.below(2) == 0) {
                    Some(handle) => handle,
                    None => u64::from(random.below(5)) + 1,
                };
                let connected = driver.modes.borrow().contains_key(&handle);
                let tunnel = driver.filtered_handles();
                let (pass_all, others) = driver.ids();
                match random.below(13) {
                    0 => driver.disconnect(handle),
                    1 => {
                        let name = NAMES[random.below(4) as usize];
                        // A name is unique, so an adapter that is there reconnects.
                        if let Some(old) = driver.list().iter().find(|a| a.get_name() == name) {
                            driver.disconnect(AdapterId::from(old).handle);
                        }
                        driver.connect(name, handle);
                    }
                    // Another program uses an adapter. This session cannot see that if it has set the
                    // same mode before.
                    2 | 9 if connected => {
                        let seen = driver.owned.borrow().contains(&driver.id(handle));
                        let mode = match random.below(2) {
                            0 if !seen => TUNNEL,
                            _ => FilterFlags::MSTCP_FLAG_RECV_TUNNEL,
                        };
                        driver.take_over(handle, mode);
                    }
                    // Another program ends its work on an adapter, or the one of this session.
                    10 if connected => {
                        driver.modes.borrow_mut().insert(handle, LISTEN);
                        driver.foreign.borrow_mut().remove(&handle);
                    }
                    // Another program adds a rule. Its ID is one that this session has used, or one
                    // of the next that it would use.
                    11 if driver.rules.borrow().len() < FakeDriver::MAX_READABLE_RULES => {
                        let id = driver.last_id.get() + u64::from(random.below(6));
                        driver.add_foreign_rule(id.saturating_sub(2));
                    }
                    3 => driver.rules.borrow_mut().clear(),
                    4 => {
                        let index = random.below(4);
                        let before = driver.table();
                        let mut expected = before.clone();
                        if (index as usize) < before.len() {
                            expected.remove(index as usize);
                        }
                        let result = delete_rule(&driver, &mut state, index);
                        check_result(&result, &before, &driver.table(), &expected);
                    }
                    5 => {
                        let result = flush_rules(&driver, &mut state);
                        let ids = state.filtered.iter().filter_map(|a| a.pass_all.id);
                        let expected = (ids.collect(), vec![]);
                        check_result(&result, &(pass_all, others), &driver.ids(), &expected);
                    }
                    12 => {
                        let _ = switch_cache(&driver, &mut state, random.below(2) == 0);
                        assert!(state.cache_disabled || !driver.cache_disabled.get());
                    }
                    6 | 7 => {
                        let _ = refresh_adapters(&driver, &mut state, &mut adapters);
                        let index = random.below(5) as usize;
                        let (scope, modified) = (state.scope.clone(), state.modified);
                        let tunnel = driver.filtered_handles();
                        let (pass_all, others) = driver.ids();
                        let (update, result) = add(&driver, &mut state, &adapters, index);
                        check_update(&driver, &state, &update, &tunnel, &pass_all);
                        assert!(result.is_ok() || state.scope == scope);
                        let done = !matches!(result, Err(Failure::NotDone(_)));
                        assert_eq!(state.modified, modified || done);
                        // The rule has one of the last IDs, and is in front of all others.
                        let others_now = driver.ids().1;
                        let mut expected = others.clone();
                        expected.insert(0, others_now.first().copied().unwrap_or(0));
                        check_result(&result, &others, &others_now, &expected);
                    }
                    _ => {
                        let result = refresh_adapters(&driver, &mut state, &mut adapters);
                        assert!(!faultless || result.is_ok());
                        if let Ok((_, update)) = &result {
                            check_update(&driver, &state, update, &tunnel, &pass_all);
                        }
                        if faultless {
                            assert!(driver.adapters_without_pass_all().is_empty());
                        }
                        // Without room for the pass-all rules, adapters cannot be filtered.
                        if faultless && pass_all.len() + others.len() + 4 <= FakeDriver::MAX_RULES {
                            // Exactly the adapters in the scope are filtered, and nothing is stuck.
                            let mut expected: BTreeSet<u64> = BTreeSet::new();
                            for &index in &state.scope {
                                expected.extend(handles(index, &adapters));
                            }
                            expected.retain(|h| !driver.foreign.borrow().contains(h));
                            // An adapter whose tunnel mode could be another program's stays as it is.
                            let mut filtered = driver.filtered_handles();
                            for handle in unknown_handles(&state) {
                                filtered.remove(&handle);
                                expected.remove(&handle);
                            }
                            assert_eq!(filtered, expected, "round {round}");
                        }
                    }
                }
                // Whatever has failed, everything that has to be undone is known.
                for handle in driver.filtered_handles() {
                    let id = driver.id(handle);
                    assert!(state.filtered.iter().any(|a| a.id == id), "round {round}");
                }
            }

            // At exit, a failure is reported, and the traffic of the adapter still flows.
            let foreign_rules = driver.foreign_rules();
            let tunnel = driver.filtered_handles();
            let report = stop_filtering(&driver, &mut state);
            let ended = tunnel.difference(&driver.filtered_handles()).count();
            assert!(report.restored <= ended);
            assert!(ended - report.restored <= report.mode_errors.len());
            if report.rules.is_ok() {
                let ids = state.filtered.iter().filter_map(|a| a.pass_all.id);
                let kept: Vec<_> = ids.collect();
                let (pass_all, others) = driver.ids();
                assert!(pass_all.iter().all(|id| kept.contains(id)), "{round}");
                let flushed = others.is_empty() && pass_all == kept;
                assert!(flushed || !state.should_auto_flush(), "{round}");
            }
            let result = (report.mode_errors, report.rules);
            let clean = result == (vec![], Ok(()));
            assert!(result.0.len() >= state.filtered.len());
            assert!(driver.filtered_handles().is_empty() || !result.0.is_empty());
            driver.faults.replace(None);
            driver.fails_for_good.set(false);
            driver.failed.set(false);
            let (errors, _) = stop(&driver, &mut state);
            let unknown = unknown_handles(&state);
            assert_eq!(errors, vec![UNKNOWN_TUNNEL_MODE; state.filtered.len()]);
            assert_eq!(unknown.len(), state.filtered.len());
            assert!(driver.filtered_handles().is_subset(&unknown), "{round}");
            assert!(driver.adapters_without_pass_all().is_empty(), "{round}");
            if !state.should_auto_flush() {
                assert_eq!(driver.foreign_rules(), foreign_rules, "round {round}");
            }
            if clean {
                let rules = driver.rules.borrow();
                assert_eq!(driver.ids().0, [], "round {round}");
                assert!(state.keep_rules || !state.modified || rules.is_empty());
            }
        }
    }

    #[test]
    fn exit_restores_modes_and_rules() {
        let listen = FilterFlags::MSTCP_FLAG_SENT_RECEIVE_LISTEN;
        // (started non-empty, --allow-existing, --keep-rules, modified), rules left behind
        for ((existing, allow, keep, modified), left) in [
            ((false, false, false, true), 0),
            ((false, false, false, false), 1),
            ((false, false, true, true), 1),
            ((true, true, false, true), 1),
        ] {
            let driver = FakeDriver::new(&[(1, listen), (2, FilterFlags::empty())]);
            let mut state = SessionState::new(existing, allow, keep);
            start_all(&driver, &mut state, &[1, 2]);
            add_rule(&driver, &mut state, &rule("block udp --dport 53", 0), false).unwrap();
            state.modified = modified;

            assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
            assert_eq!(driver.modes(), [listen, FilterFlags::empty()]);
            assert_eq!(driver.table(), vec![row(0, "53"); left]);
            assert!(state.filtered.is_empty());
        }
    }

    #[test]
    fn failed_start_is_undone() {
        // Two changes for each adapter.
        for changes in 0..4 {
            let driver = FakeDriver::new(&[(1, FilterFlags::empty()), (2, FilterFlags::empty())]);
            let mut state = SessionState::new(false, false, false);
            driver.changes_left.set(Some(changes));
            assert!(start(&driver, &mut state, &[1, 2]).failed > 0);

            driver.changes_left.set(None);
            assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
            assert_eq!(driver.modes(), [FilterFlags::empty(); 2], "{changes}");
            assert_eq!(driver.table(), [], "{changes}");
        }
    }

    #[test]
    fn adapter_of_another_program_is_left_alone() {
        let driver = FakeDriver::new(&[(1, TUNNEL), (2, FilterFlags::empty())]);
        let mut state = SessionState::new(false, false, false);
        let update = start(&driver, &mut state, &[1, 2]);
        assert_eq!((update.left_alone, update.started), (vec![1], vec![2]));
        assert_eq!(driver.table(), [row(2, "*")]);
        assert_eq!(stop(&driver, &mut state), (vec![], Ok(())));
        assert_eq!(driver.modes(), [TUNNEL, FilterFlags::empty()]);
        assert_eq!(driver.table(), []);
    }

    #[test]
    fn adapter_that_cannot_be_restored_keeps_its_pass_all_rule() {
        let driver = FakeDriver::new(&[(1, FilterFlags::empty()), (2, FilterFlags::empty())]);
        let mut state = SessionState::new(false, false, false);
        start_all(&driver, &mut state, &[1, 2]);
        state.modified = true;

        // The first adapter has been removed, and no change succeeds for the second one.
        driver.modes.borrow_mut().remove(&1);
        driver.changes_left.set(Some(0));
        let (errors, result) = stop(&driver, &mut state);
        assert_eq!(errors.len(), 1);
        assert!(result.is_err());
        assert_eq!(state.filtered.len(), 1);

        driver.changes_left.set(None);
        flush_rules(&driver, &mut state).unwrap();
        assert_eq!(driver.table(), [row(2, "*")]);
    }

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
