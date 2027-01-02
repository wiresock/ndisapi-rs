# NDISAPI

[![Build](https://github.com/wiresock/ndisapi-rs/actions/workflows/build.yml/badge.svg)](https://github.com/wiresock/ndisapi-rs/actions/workflows/build.yml)
[![Crates.io](https://img.shields.io/crates/v/ndisapi.svg)](https://crates.io/crates/ndisapi)
[![Documentation](https://docs.rs/ndisapi/badge.svg)](https://docs.rs/ndisapi)
[![License](https://img.shields.io/crates/l/ndisapi)](https://github.com/wiresock/ndisapi-rs/blob/main/LICENSE)

NDISAPI is a Rust crate for interacting with the [Windows Packet Filter](https://www.ntkernel.com/windows-packet-filter/) driver. It provides an easy-to-use, safe, and efficient interface to efficiently filter (inspect and modify) raw network packets at the NDIS level of the network stack with minimal impact on network activity.

Windows Packet Filter (WinpkFilter) is a high-performance, lightweight packet filtering framework for Windows, enabling developers to efficiently inspect, modify, and control raw network packets at the NDIS level. With user-friendly APIs and support for various Windows versions, WinpkFilter simplifies network packet manipulation without requiring kernel-mode programming expertise.

## Features

- Enumerate network adapters
- Query and set network adapter properties
- Capture and analyze packets
- Filter and modify packets
- Send raw packets

## Dependencies

- Rust 1.89 or later for the library (Rust 1.91 or later to build examples)
- Windows 10 or 11
- [Windows Packet Filter](https://github.com/wiresock/ndisapi/releases) driver installed. This release targets driver 3.8.4. Static filters require 3.7.1 or later, because that version extended the filter structure. On earlier versions, the functions that read, set, add or insert filters fail with `ERROR_NOT_SUPPORTED`; use `ndisapi` 0.8 with 3.6.x drivers
- A build that matches the bitness of Windows: 32-bit processes on 64-bit Windows are not supported

## Installation

Add the following to your `Cargo.toml` file:

```toml
[dependencies]
ndisapi = "0.9.0"
```

## Upgrading from 0.8

- `StaticFilter` has the layout used by driver 3.7.1 and later. Code that builds it with a struct literal needs the new `process_id`, `unique_filter_id` and `reserved` fields; `StaticFilter::new` is unchanged.
- `set_hw_packet_filter_event` takes the adapter handle as its first argument.
- `read_packets_unsorted` takes `&mut` to the array of buffers, because the driver writes to them. For the same reason, `UnsortedReadRequest` holds a mutable reference, has a second lifetime parameter and is no longer `Copy` or `Clone`.
- `AsyncNdisapiAdapter::read_packet` and `read_packets` keep waiting while the queue is empty and return other errors at once. A loop that retries on every error has to stop or pause instead.
- `initialize_fast_io` and `add_secondary_fast_io` are `unsafe` and take a raw pointer, because the driver uses the section until the `Ndisapi` instance is dropped. The section must be aligned to four bytes, which `FastIoSection` does not guarantee because it is packed; other pointers fail with `ERROR_INVALID_PARAMETER`.
- Requests that announce more packets or filters than they contain fail with `ERROR_INVALID_PARAMETER`, and so do empty `EthMRequest` and `EthMRequestMut` batches.
- The `IphlpNetworkAdapterInfo` methods that add addresses, routes, default gateways and neighbor entries no longer report an object that already exists as added. They return `None`, and `add_routes_ipv4` and `add_routes_ipv6` leave it out of the result.
- `add_ndp_entry_ipv4` and `add_ndp_entry_ipv6` now work; in 0.8 they always panicked. New entries are permanent and are marked neither as a router nor as unreachable.
- Queries fail with `ERROR_INVALID_DATA` when the driver's reply is incomplete or contradicts itself, instead of returning zeros for the missing part. This includes adapter lists with a null handle or too many adapters.
- Drivers since 3.8.2 report specific error codes where earlier ones returned `ERROR_INVALID_PARAMETER` for every failure. For example, reading from an empty queue now yields `ERROR_GEN_FAILURE`.

## Usage

Here's an example of how to enumerate network adapters and print their information:

```rust
use ndisapi::{MacAddress, Ndisapi};

fn main() {
    let ndis = Ndisapi::new("NDISRD").expect("Failed to create NdisApi instance");

    let adapters = ndis
        .get_tcpip_bound_adapters_info()
        .expect("Failed to enumerate adapters");

    for adapter in adapters {
        println!("Adapter: {:?}", adapter.get_name());
        println!(
            "Description: {:?}",
            Ndisapi::get_friendly_adapter_name(adapter.get_name()).unwrap_or("Unknown".to_string())
        );
        println!(
            "MAC Address: {:?}",
            MacAddress::from_slice(adapter.get_hw_address()).unwrap_or_default()
        );
        println!("-------------------------------");
    }
}
```

For more examples and in-depth usage, check out the [documentation](https://docs.rs/ndisapi).

## Examples

Run any example from the repository root with `cargo run --example <name>`:

- `listadapters` — Enumerate TCP/IP-bound network adapters, MAC addresses, MTU, filter flags, and driver parameters.
- `passthru` — Single-packet synchronous pass-through with packet inspection.
- `async-passthru` — Asynchronous single-packet pass-through using Tokio.
- `packthru` — Batched synchronous packet pass-through using `read_packets` / `send_packets_*`.
- `async-packthru` — Asynchronous batched packet pass-through with live statistics table.
- `unsorted-packthru` — Unsorted multi-adapter packet pass-through.
- `filter` — Preconfigured static kernel filter scenarios (DNS, HTTP, ICMP, ARP, host blocking).
- `firewall` — Interactive console firewall built on the kernel static filter API (requires WinpkFilter 3.7.1+; switches the adapters to tunnel mode while it runs, dynamic `block`/`allow` rules for IPv4/IPv6 CIDR and port ranges, live per-rule hit counters, filter cache control, and safe cleanup on exit).

### Interactive Firewall Example

```bash
cargo run --example firewall
```

```text
firewall> adapters
firewall> block tcp out --dport 443 --dst 93.184.216.34
firewall> allow udp both --dport 53
firewall> block icmp in --src 10.0.0.0/8
firewall> list
firewall> stats
firewall> del 0
firewall> quit
```

`tcp`, `udp` and `icmp` rules match IPv4 only unless `--ipv6` or an IPv6 address is given; add the rule a second time with `--ipv6` to cover both. If the session modified the filter table, exiting clears the whole table, not only the rules added in that session, unless `--keep-rules` or `--allow-existing` was passed. Even then, the rules stay only while another program has the driver open, because the driver clears the table when the last program closes it. The adapters return to their previous mode on exit, unless another program has changed it since. The driver does not tell who has set a mode, so if another program sets the same tunnel mode on an adapter that the example filters, exiting switches it off. Rules apply only to adapters in tunnel mode.

## Demo

Here is an example of how to run the `listadapters` example:

```bash
S D:\github.com\ndisapi-rs> cargo run --example listadapters
    Finished dev [unoptimized + debuginfo] target(s) in 0.12s
     Running `target\debug\examples\listadapters.exe`
Detected Windows Packet Filter version 3.4.8
1. Local Area Connection* 10
        \DEVICE\{EDEE8C42-F604-4A7B-BFAA-6B110923217E}
         Medium: 0
         MAC: 9A:47:3D:60:26:9D
         MTU: 1500
         FilterFlags: FilterFlags(0x0)
Getting OID_GEN_CURRENT_PACKET_FILTER Error: Data error (cyclic redundancy check).
         OID_802_3_CURRENT_ADDRESS: 9A:47:3D:60:26:9D
2. vEthernet (Default Switch)
        \DEVICE\{BD64DB34-23DF-45C4-909E-780272A98BAE}
         Medium: 0
         MAC: 00:15:5D:01:8C:00
         MTU: 1500
         FilterFlags: FilterFlags(0x0)
         OID_GEN_CURRENT_PACKET_FILTER: 0x0000000B
         OID_802_3_CURRENT_ADDRESS: 00:15:5D:01:8C:00
...
11. vEthernet (WLAN Virtual Switch)
        \DEVICE\{05F9267C-C548-4822-8535-9A57F1A99DB7}
         Medium: 0
         MAC: 18:47:3D:60:26:9D
         MTU: 1500
         FilterFlags: FilterFlags(0x0)
         OID_GEN_CURRENT_PACKET_FILTER: 0x0000000B
         OID_802_3_CURRENT_ADDRESS: 18:47:3D:60:26:9D

System wide MTU decrement: 0

System wide network adapter startup filter mode: 0

Driver intermediate buffer pool size multiplier: 0

Effective intermediate buffer pool size: 2048

```

Following is the demonstration of the async-packthru example. For this scenario, we will assume that `vEthernet (WLAN Virtual Switch)` is the default internet connection

```bash
PS D:\github.com\ndisapi-rs> cargo run --example async-packthru -- --interface-index 11
    Finished dev [unoptimized + debuginfo] target(s) in 0.11s
     Running `target\debug\examples\async-packthru.exe --interface-index 11`
Detected Windows Packet Filter version 3.4.8
Using interface \DEVICE\{05F9267C-C548-4822-8535-9A57F1A99DB7}
Press ENTER to exit
```
![image](https://github.com/wiresock/ndisapi-rs/assets/20592735/ae6c66fc-70b2-4de2-bd6c-3ecd09b8f123)

## License

This project is licensed under the Apache License 2.0. See [LICENSE](https://github.com/wiresock/ndisapi-rs/blob/main/LICENSE) for details.
