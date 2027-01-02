//! The IP Helper functions that initialize and create addresses, routes and neighbor entries.
//!
//! The helpers of `IphlpNetworkAdapterInfo` call them through this module, so that unit tests can
//! simulate the responses of Windows without changing its network configuration.

#[cfg(not(test))]
pub(super) use windows::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateIpNetEntry2, CreateUnicastIpAddressEntry,
    InitializeIpForwardEntry, InitializeUnicastIpAddressEntry,
};

#[cfg(test)]
pub(super) use simulated::{
    CreateIpForwardEntry2, CreateIpNetEntry2, CreateUnicastIpAddressEntry,
    InitializeIpForwardEntry, InitializeUnicastIpAddressEntry,
};

#[cfg(test)]
#[allow(non_snake_case)]
mod simulated {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use windows::Win32::Foundation::WIN32_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        MIB_IPFORWARD_ROW2, MIB_IPNET_ROW2, MIB_UNICASTIPADDRESS_ROW,
    };

    thread_local! {
        /// The results of the next create calls on this thread.
        static RESPONSES: RefCell<VecDeque<WIN32_ERROR>> = const { RefCell::new(VecDeque::new()) };
    }

    /// Runs `call` while the create functions return `responses` in turn, and checks that it makes
    /// exactly that many create calls.
    pub(super) fn with_responses<T>(responses: &[WIN32_ERROR], call: impl FnOnce() -> T) -> T {
        RESPONSES.set(responses.iter().copied().collect());
        let result = call();
        let unused = RESPONSES.take();
        assert!(unused.is_empty(), "{} responses not used", unused.len());
        result
    }

    fn next_response() -> WIN32_ERROR {
        RESPONSES
            .with_borrow_mut(VecDeque::pop_front)
            .expect("create call without a simulated response")
    }

    pub(in super::super) unsafe fn CreateIpForwardEntry2(
        _row: *const MIB_IPFORWARD_ROW2,
    ) -> WIN32_ERROR {
        next_response()
    }

    pub(in super::super) unsafe fn CreateIpNetEntry2(_row: *const MIB_IPNET_ROW2) -> WIN32_ERROR {
        next_response()
    }

    pub(in super::super) unsafe fn CreateUnicastIpAddressEntry(
        _row: *const MIB_UNICASTIPADDRESS_ROW,
    ) -> WIN32_ERROR {
        next_response()
    }

    pub(in super::super) unsafe fn InitializeIpForwardEntry(_row: *mut MIB_IPFORWARD_ROW2) {}

    pub(in super::super) unsafe fn InitializeUnicastIpAddressEntry(
        _row: *mut MIB_UNICASTIPADDRESS_ROW,
    ) {
    }
}

#[cfg(test)]
mod tests {
    use super::simulated::with_responses;
    use crate::{GuidWrapper, IfLuid, IphlpNetworkAdapterInfo, MacAddress};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows::Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS, WIN32_ERROR,
        },
        NetworkManagement::Ndis::{NDIS_MEDIUM, NDIS_PHYSICAL_MEDIUM},
        Networking::WinSock::NlnsPermanent,
    };

    const IPV4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];

    fn adapter() -> IphlpNetworkAdapterInfo {
        IphlpNetworkAdapterInfo {
            if_index: 4,
            ipv6_if_index: 6,
            adapter_name: String::new(),
            true_adapter_name: GuidWrapper::default(),
            description: String::new(),
            friendly_name: String::new(),
            unicast_address_list: Vec::new(),
            dns_server_address_list: Vec::new(),
            gateway_address_list: Vec::new(),
            physical_address: MacAddress::default(),
            mtu: 1500,
            if_type: 0,
            transmit_link_speed: 0,
            receive_link_speed: 0,
            luid: IfLuid::from(1),
            media_type: NDIS_MEDIUM::default(),
            physical_medium_type: NDIS_PHYSICAL_MEDIUM::default(),
            true_medium_type: NDIS_PHYSICAL_MEDIUM::default(),
            ndis_wan_ip_link: MacAddress::default(),
            ndis_wan_ipv6_link: MacAddress::default(),
        }
    }

    /// Calls each helper that creates one object while Windows answers with `response`, and returns
    /// the interface index of the row that the helper reports as created.
    fn created_by_each_helper(response: WIN32_ERROR) -> [(&'static str, Option<u32>); 8] {
        let adapter = adapter();
        macro_rules! call {
            ($helper:ident($($argument:expr),*)) => {
                (
                    stringify!($helper),
                    with_responses(&[response], || adapter.$helper($($argument),*))
                        .map(|row| row.InterfaceIndex),
                )
            };
        }
        [
            call!(add_ndp_entry_ipv4(IPV4, MAC)),
            call!(add_unicast_address_ipv4(IPV4, 24)),
            call!(add_default_gateway_ipv4(IPV4)),
            call!(assign_default_gateway_ipv4(0)),
            call!(add_ndp_entry_ipv6(IPV6, MAC)),
            call!(add_unicast_address_ipv6(IPV6, 64)),
            call!(add_default_gateway_ipv6(IPV6)),
            call!(assign_default_gateway_ipv6(0)),
        ]
    }

    #[test]
    fn created_objects_are_reported() {
        for (position, (helper, index)) in created_by_each_helper(ERROR_SUCCESS)
            .into_iter()
            .enumerate()
        {
            let expected = if position < 4 { 4 } else { 6 };
            assert_eq!(index, Some(expected), "{helper}");
        }
    }

    #[test]
    fn neighbor_entries_are_reachable_hosts() {
        let adapter = adapter();
        let rows = with_responses(&[ERROR_SUCCESS; 2], || {
            [
                adapter.add_ndp_entry_ipv4(IPV4, MAC),
                adapter.add_ndp_entry_ipv6(IPV6, MAC),
            ]
        });
        for row in rows.map(Option::unwrap) {
            // Neither `IsRouter` nor `IsUnreachable` is set.
            assert_eq!(unsafe { row.Anonymous.Flags }, 0);
            assert_eq!(row.State, NlnsPermanent);
            assert_eq!(row.PhysicalAddressLength, 6);
            assert_eq!(row.PhysicalAddress[..6], MAC);
        }
    }

    #[test]
    fn existing_objects_are_not_reported_as_created() {
        for (helper, index) in created_by_each_helper(ERROR_OBJECT_ALREADY_EXISTS) {
            assert_eq!(index, None, "{helper}");
        }
    }

    #[test]
    fn failures_are_not_reported_as_created() {
        for (helper, index) in created_by_each_helper(ERROR_ACCESS_DENIED) {
            assert_eq!(index, None, "{helper}");
        }
    }

    /// One route is created, one exists, one fails, and another one is created.
    const MIXED_RESPONSES: [WIN32_ERROR; 4] = [
        ERROR_SUCCESS,
        ERROR_OBJECT_ALREADY_EXISTS,
        ERROR_ACCESS_DENIED,
        ERROR_SUCCESS,
    ];

    #[test]
    fn only_created_ipv4_routes_are_returned() {
        // The IPv6 network is not a request for this helper.
        let networks = [
            "10.1.0.0/16",
            "10.2.0.0/16",
            "2001:db8::/32",
            "10.3.0.0/16",
            "10.4.0.0/16",
        ]
        .map(|network| network.parse().unwrap())
        .to_vec();

        let routes = with_responses(&MIXED_RESPONSES, || adapter().add_routes_ipv4(networks));

        let prefixes: Vec<_> = routes
            .iter()
            .map(|row| unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr })
            .map(|address| Ipv4Addr::from(address.to_ne_bytes()))
            .collect();
        assert_eq!(
            prefixes,
            [Ipv4Addr::new(10, 1, 0, 0), Ipv4Addr::new(10, 4, 0, 0)]
        );
    }

    #[test]
    fn only_created_ipv6_routes_are_returned() {
        // The IPv4 network is not a request for this helper.
        let networks = [
            "2001:db8:1::/48",
            "2001:db8:2::/48",
            "10.0.0.0/8",
            "2001:db8:3::/48",
            "2001:db8:4::/48",
        ]
        .map(|network| network.parse().unwrap())
        .to_vec();

        let routes = with_responses(&MIXED_RESPONSES, || adapter().add_routes_ipv6(networks));

        let prefixes: Vec<_> = routes
            .iter()
            .map(|row| unsafe { row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte })
            .map(|address| Ipv6Addr::from(address).to_string())
            .collect();
        assert_eq!(prefixes, ["2001:db8:1::", "2001:db8:4::"]);
    }
}
