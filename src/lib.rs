//! The NDISAPI crate is a Rust library that provides functionality for capturing and filtering network packets
//! on Windows operating systems. The crate contains the following main modules: driver, ndisapi, async_api, and main.
//!
//! ## driver
//! The driver module provides low-level functionality for interacting with Windows Packet Filter driver, and is used
//! by the ndisapi module to capture and filter network packets.
//!
//! ## ndisapi
//! The ndisapi module contains the main functionality for capturing and filtering network packets.
//! This includes various structs and enums for representing packet data and filter settings, as well as an Ndisapi
//! struct for interacting with the driver and performing packet capture and filtering operations.
//!
//! ## async_io
//! The async_io module provides asynchronous methods for managing and interacting with the network adapter. This includes
//! reading and writing Ethernet packets, and adjusting adapter settings. This is achieved through the use of `async` functions,
//! which allow these operations to be performed without blocking the rest of your application.
//!
//! ## netlib
//! The netlib module provides functionality for interacting with the Windows IP Helper API. This includes structs and enums
//! for representing network adapter information, IP addresses, and other network-related data.

mod async_api;
mod driver;
mod ndisapi;
mod netlib;

pub use crate::ndisapi::{
    ByteRange, DataLinkLayerFilter, DataLinkLayerFilterUnion, DirectionFlags, Eth8023Filter,
    Eth802_3FilterFlags, EthMRequest, EthMRequestMut, EthPacket, EthPacketMut, EthRequest,
    EthRequestMut, FastIoSection, FastIoSectionHeader, FilterFlags, FilterLayerFlags, IcmpFilter,
    IcmpFilterFlags, IntermediateBuffer, IntermediateBufferArray, IntermediateBufferArrayMut,
    IpAddressV4, IpAddressV4Union, IpAddressV6, IpAddressV6Union, IpRangeV4, IpRangeV6, IpSubnetV4,
    IpSubnetV6, IpV4Filter, IpV4FilterFlags, IpV6Filter, IpV6FilterFlags, Ndisapi,
    NetworkAdapterInfo, NetworkLayerFilter, NetworkLayerFilterUnion, PacketOidData, PortRange,
    RasLinks, StaticFilter, StaticFilterTable, StaticFilterWithPosition, TcpUdpFilter,
    TcpUdpFilterFlags, TransportLayerFilter, TransportLayerFilterUnion, UnsortedReadRequest,
    UnsortedSendRequest, Version, ETHER_ADDR_LENGTH, ETH_802_3, FILTER_PACKET_DROP,
    FILTER_PACKET_DROP_RDR, FILTER_PACKET_PASS, FILTER_PACKET_PASS_RDR, FILTER_PACKET_REDIRECT,
    ICMP, IPV4, IPV6, IP_RANGE_V4_TYPE, IP_RANGE_V6_TYPE, IP_SUBNET_V4_TYPE, IP_SUBNET_V6_TYPE,
    STATIC_FILTER_ADAPTER_UNMAPPED, TCPUDP,
};

pub use crate::async_api::AsyncNdisapiAdapter;

pub use crate::netlib::ip_helper::{
    guid_wrapper::GuidWrapper, if_luid::IfLuid, ip_gateway_info::IpGatewayInfo,
    network_adapter_info::IphlpNetworkAdapterInfo, sockaddr_storage::SockAddrStorage,
};

pub use netlib::net::MacAddress;
