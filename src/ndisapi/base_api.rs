//! # Submodule: Basic NDISAPI functions
//!
//! This submodule provides a comprehensive set of functionalities for interacting with the Windows Packet Filter Kit,
//! allowing users to perform various actions on network adapters within Windows operating systems.
//! It includes methods for setting various adapter parameters, configuring packet filter modes,
//! handling hardware packet filters, and managing events related to adapter list changes
//! and WAN connections.

use std::mem::{offset_of, size_of, MaybeUninit};

use windows::{core::Result, Win32::Foundation::HANDLE};

use super::io_control::{expect_bytes, invalid_data, invalid_parameter};
use super::Ndisapi;
use crate::driver::*;
use crate::ndisapi::defs::*;

pub const OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001010E;

impl Ndisapi {
    /// This method takes an adapter handle as an argument and returns a Result containing
    /// the FilterFlags enum for the selected network interface. If an error occurs, the
    /// GetLastError function is called to retrieve the error and is then converted into
    /// a Result::Err variant.
    ///
    /// # Arguments
    ///
    /// * `adapter_handle` - A HANDLE representing the network interface for which the
    ///   packet filter mode should be queried.
    ///
    /// # Returns
    ///
    /// * `Result<FilterFlags>` - A Result containing the FilterFlags enum for the selected
    ///   network interface if the query was successful, or an error if it failed.
    pub fn get_adapter_mode(&self, adapter_handle: HANDLE) -> Result<FilterFlags> {
        let mut adapter_mode = AdapterMode {
            adapter_handle,
            ..Default::default()
        };

        // SAFETY: every byte pattern is a valid `AdapterMode`.
        let bytes_returned =
            unsafe { self.control_inout(IOCTL_NDISRD_GET_ADAPTER_MODE, &mut adapter_mode)? };
        expect_bytes(bytes_returned, size_of::<AdapterMode>())?;

        Ok(adapter_mode.flags)
    }

    /// This method takes an adapter handle as an argument and returns a Result containing
    /// a u32 value representing the hardware packet filter for the specified network interface.
    /// If an error occurs, it will be propagated as a Result::Err variant.
    ///
    /// # Arguments
    ///
    /// * `adapter_handle` - A HANDLE representing the network interface for which the
    ///   hardware packet filter should be queried.
    ///
    /// # Returns
    ///
    /// * `Result<u32>` - A Result containing a u32 value representing the hardware packet
    ///   filter for the specified network interface if the query was successful, or an error
    ///   if it failed.
    pub fn get_hw_packet_filter(&self, adapter_handle: HANDLE) -> Result<u32> {
        let mut oid = PacketOidData::new(adapter_handle, OID_GEN_CURRENT_PACKET_FILTER, 0u32);

        // SAFETY: `T` is `u32`, a plain-old-data type for which every byte pattern is valid.
        unsafe { self.ndis_get_request::<_>(&mut oid)? };
        // A shorter reply is valid for the request in general, but leaves the filter incomplete.
        expect_bytes(oid.length as usize, size_of::<u32>())?;

        Ok(oid.data)
    }

    /// This method takes an adapter handle and a mutable reference to a RasLinks struct
    /// as arguments. It queries the active WAN connections from the NDIS filter driver
    /// and updates the `ras_links` argument with the received information. If an error
    /// occurs, it will be propagated as a Result::Err variant.
    ///
    /// # Arguments
    ///
    /// * `adapter_handle` - A HANDLE representing the network interface for which the
    ///   active WAN connections should be queried.
    /// * `ras_links` - A mutable reference to a RasLinks struct that will be updated
    ///   with the information about active WAN connections.
    ///
    /// # Returns
    ///
    /// * `Result<()>` - A Result containing an empty tuple if the query was successful,
    ///   or an error if it failed.
    pub fn get_ras_links(&self, adapter_handle: HANDLE, ras_links: &mut RasLinks) -> Result<()> {
        // SAFETY: every byte pattern is a valid `RasLinks`.
        let bytes_returned =
            unsafe { self.control_in_out(IOCTL_NDISRD_GET_RAS_LINKS, &adapter_handle, ras_links)? };

        if ras_links.is_reply_valid(bytes_returned) {
            Ok(())
        } else {
            Err(invalid_data())
        }
    }

    /// This method retrieves information about network interfaces that available to NDIS filter driver.
    /// It returns a Result containing a vector of NetworkAdapterInfo
    /// structs, which contain detailed information about each network interface.
    ///
    /// # Returns
    ///
    /// * `Result<Vec<NetworkAdapterInfo>>` - A Result containing a vector of NetworkAdapterInfo
    ///   structs representing the available network interfaces if the query was successful,
    ///   or an error if it failed.
    ///
    /// # Errors
    ///
    /// Fails with `ERROR_INVALID_DATA` if the reply is incomplete, announces more adapters than the list
    /// can hold, or contains a null adapter handle, which a static filter would apply to all adapters.
    pub fn get_tcpip_bound_adapters_info(&self) -> Result<Vec<NetworkAdapterInfo>> {
        // SAFETY: `TcpAdapterList` holds only integers and handles, for which zero is valid.
        let mut adapters: TcpAdapterList = unsafe { std::mem::zeroed() };

        // SAFETY: every byte pattern is a valid `TcpAdapterList`.
        let bytes_returned =
            unsafe { self.control_inout(IOCTL_NDISRD_GET_TCPIP_INTERFACES, &mut adapters)? };
        expect_bytes(bytes_returned, size_of::<TcpAdapterList>())?;

        let adapter_count = adapters.adapter_count as usize;
        if adapter_count > ADAPTER_LIST_SIZE
            || (0..adapter_count).any(|i| adapters.adapter_handle[i].0.is_null())
        {
            return Err(invalid_data());
        }

        let mut result = Vec::with_capacity(adapter_count);
        for i in 0..adapter_count {
            // Adapter names are NUL-terminated C strings inside a fixed-size buffer.
            // Convert only the bytes up to the first NUL so any garbage following the
            // terminator is ignored, and use a lossy conversion so a non-UTF-8 name from
            // the driver cannot panic the enumeration.
            let name_bytes = &adapters.adapter_name_list[i];
            let name_len = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            let adapter_name = String::from_utf8_lossy(&name_bytes[..name_len]).into_owned();
            result.push(NetworkAdapterInfo::new(
                adapter_name,
                adapters.adapter_handle[i],
                adapters.adapter_medium_list[i],
                adapters.current_address[i],
                adapters.mtu[i],
            ));
        }
        Ok(result)
    }

    /// This method retrieves the version of the NDIS filter driver currently running on the
    /// system. It returns a Result containing a Version struct with the major, minor, and
    /// revision numbers of the driver version.
    ///
    /// # Returns
    ///
    /// * `Result<Version>` - A Result containing a Version struct representing the NDIS
    ///   filter driver version if the query was successful, or an error if it failed.
    pub fn get_version(&self) -> Result<Version> {
        let mut version = u32::MAX;

        // SAFETY: every byte pattern is a valid `u32`.
        let bytes_returned = unsafe { self.control_inout(IOCTL_NDISRD_GET_VERSION, &mut version)? };
        // Without this check, the initial value would pass for a very recent driver.
        expect_bytes(bytes_returned, size_of::<u32>())?;

        Ok(Version {
            major: (version & (0xF000)) >> 12,
            minor: (version & (0xFF000000)) >> 24,
            revision: (version & (0xFF0000)) >> 16,
        })
    }

    /// This function is used to obtain various parameters of the network adapter, such as the
    /// dimension of the internal buffers, the link speed, or the counter of corrupted packets.
    /// The constants that define the operations are declared in the file `ntddndis.h`.
    ///
    /// # Type Parameters
    ///
    /// * `T`: The type of data to be queried from the network adapter.
    ///
    /// # Arguments
    ///
    /// * `oid_request`: A mutable reference to a `PacketOidData<T>` struct that specifies
    ///   the adapter handle and the operation to perform.
    ///
    /// # Returns
    ///
    /// * `Result<()>` - A Result indicating whether the query operation was successful or not.
    ///   On success, returns `Ok(())`. On failure, returns an error.
    ///
    /// # Safety
    ///
    /// The driver overwrites the first `length` bytes of the `data: T` field with arbitrary bytes. The caller must
    /// guarantee that `T` is a "plain old data" type for which **every** byte pattern is a valid
    /// value — for example integers or `#[repr(C)]` structs/arrays composed solely of such
    /// types. Using a `T` that has validity invariants (`bool`, `char`, enums, references,
    /// `NonZero*`, …) or that owns resources / implements `Drop` (`String`, `Vec`, `Box`, …) is
    /// undefined behavior.
    pub unsafe fn ndis_get_request<T>(&self, oid_request: &mut PacketOidData<T>) -> Result<()> {
        let size = oid_request.request_size().ok_or_else(invalid_parameter)?;
        let requested = oid_request.length;

        // SAFETY: the caller guarantees that every byte pattern is a valid `T`.
        let bytes_returned =
            unsafe { self.control_inout_sized(IOCTL_NDISRD_NDIS_GET_REQUEST, oid_request, size)? };

        // The reply can be shorter than requested, but not longer, and it must contain all the data
        // that it announces.
        let length = oid_request.length;
        let data_size = bytes_returned.checked_sub(offset_of!(PacketOidData<T>, data));
        if length > requested || data_size.is_none_or(|size| size < length as usize) {
            return Err(invalid_data());
        }
        Ok(())
    }

    /// This function is used to set various parameters of the network adapter, such as the
    /// dimension of the internal buffers, the link speed, or the counter of corrupted packets.
    /// The constants that define the operations are declared in the file `ntddndis.h`.
    ///
    /// # Type Parameters
    ///
    /// * `T`: The type of data to be set for the network adapter.
    ///
    /// # Arguments
    ///
    /// * `oid_request`: A reference to a `PacketOidData<T>` struct that specifies
    ///   the adapter handle and the operation to perform.
    ///
    /// # Returns
    ///
    /// * `Result<()>` - A Result indicating whether the set operation was successful or not.
    ///   On success, returns `Ok(())`. On failure, returns an error.
    ///
    /// # Safety
    ///
    /// The first `length` bytes of the `data: T` field are copied to the driver as raw bytes. The caller must ensure `T` is a "plain old data" type so that no uninitialized
    /// padding or values with validity invariants are exposed. Passing a type that owns
    /// resources or implements `Drop` (`String`, `Vec`, `Box`, …) is undefined behavior.
    pub unsafe fn ndis_set_request<T>(&self, oid_request: &PacketOidData<T>) -> Result<()> {
        let size = oid_request.request_size().ok_or_else(invalid_parameter)?;

        // The driver uses the request as the output buffer too, so hand it a private copy instead
        // of letting it write through a shared reference. `MaybeUninit` keeps `T` from being
        // dropped or interpreted once the driver has written to it.
        let mut request = MaybeUninit::<PacketOidData<T>>::uninit();

        // SAFETY: both pointers are valid for one `PacketOidData<T>`, `MaybeUninit` accepts whatever
        // the driver writes back, and `length` is initialized by the copy.
        let length = unsafe {
            std::ptr::copy_nonoverlapping(oid_request, request.as_mut_ptr(), 1);
            self.control_inout_sized(IOCTL_NDISRD_NDIS_SET_REQUEST, &mut request, size)?;
            (&raw const (*request.as_ptr()).length).read_unaligned()
        };

        if length > oid_request.length {
            return Err(invalid_data());
        }
        Ok(())
    }

    /// The user application should create a Win32 event (with the `CreateEvent` API call) and pass
    /// the event handle to this function. The helper driver will signal this event when the
    /// NDIS filter adapter's list changes, for example, when a network card is plugged/unplugged,
    /// a network connection is disabled/enabled, or other similar events.
    ///
    /// # Arguments
    ///
    /// * `event_handle`: A `HANDLE` to a Win32 event created by the user application.
    ///
    /// # Returns
    ///
    /// * `Result<()>` - A Result indicating whether setting the event was successful or not.
    ///   On success, returns `Ok(())`. On failure, returns an error.
    ///
    /// A non-null handle must grant `EVENT_MODIFY_STATE` access. If it does not, the call fails and the
    /// previously registered event stays in effect.
    pub fn set_adapter_list_change_event(&self, event_handle: HANDLE) -> Result<()> {
        // SAFETY: the request carries a plain handle value.
        unsafe { self.control_in(IOCTL_NDISRD_SET_ADAPTER_EVENT, &event_handle) }
    }

    /// Sets the packet filter mode for the selected network interface.
    ///
    /// # Arguments
    ///
    /// * `adapter_handle`: A `HANDLE` to the network interface (obtained via call to `get_tcpip_bound_adapters_info`).
    /// * `flags`: A `FilterFlags` value representing the combination of packet filter mode flags.
    /// * `MSTCP_FLAG_SENT_TUNNEL` – Queue all packets sent from MSTCP to the network interface. Original packet dropped.
    /// * `MSTCP_FLAG_RECV_TUNNEL` – Queue all packets indicated by the network interface to MSTCP. Original packet dropped.
    /// * `MSTCP_FLAG_SENT_LISTEN` – Queue all packets sent from MSTCP to the network interface. Original packet goes ahead.
    /// * `MSTCP_FLAG_RECV_LISTEN` – Queue all packets indicated by the network interface to MSTCP. Original packet goes ahead.
    /// * `MSTCP_FLAG_FILTER_DIRECT` – In promiscuous mode, the TCP/IP stack receives all packets in the Ethernet segment and replies
    ///   with various ICMP packets. To prevent this, set this flag. All packets with destination MAC different from
    ///   FF-FF-FF-FF-FF-FF and the network interface's current MAC will never reach MSTCP.
    ///
    /// # Returns
    ///
    /// * `Result<()>` - A Result indicating whether setting the adapter mode was successful or not.
    ///   On success, returns `Ok(())`. On failure, returns an error.
    pub fn set_adapter_mode(&self, adapter_handle: HANDLE, flags: FilterFlags) -> Result<()> {
        let adapter_mode = AdapterMode {
            adapter_handle,
            flags,
        };

        // SAFETY: the request contains no pointers.
        unsafe { self.control_in(IOCTL_NDISRD_SET_ADAPTER_MODE, &adapter_mode) }
    }

    /// This method allows setting the hardware packet filter mode for the specified network interface by calling
    /// the `ndis_set_request` function.
    ///
    /// # Arguments
    ///
    /// * `adapter_handle`: A `HANDLE` to the network interface.
    /// * `filter`: A `u32` value representing the packet filter mode.
    ///
    /// # Returns
    ///
    /// * `Result<()>` - A Result indicating whether setting the hardware packet filter was successful or not.
    ///   On success, returns `Ok(())`. On failure, returns an error.
    pub fn set_hw_packet_filter(&self, adapter_handle: HANDLE, filter: u32) -> Result<()> {
        let oid = PacketOidData::new(adapter_handle, OID_GEN_CURRENT_PACKET_FILTER, filter);

        // SAFETY: `T` is `u32`, a plain-old-data type safe to copy to the driver.
        unsafe { self.ndis_set_request::<_>(&oid)? };

        Ok(())
    }

    /// This method allows setting a Win32 event that will be signaled by the filter driver when the hardware packet
    /// filter for the network interface changes.
    ///
    /// # Arguments
    ///
    /// * `adapter_handle`: A `HANDLE` to the network interface to watch.
    /// * `event_handle`: A `HANDLE` to the Win32 event created by the user application.
    ///
    /// # Returns
    ///
    /// * `Result<()>` - A Result indicating whether setting the hardware packet filter event was successful or not.
    ///   On success, returns `Ok(())`. On failure, returns an error.
    ///
    /// A non-null handle must grant `EVENT_MODIFY_STATE` access. If it does not, the call fails and the
    /// previously registered event stays in effect.
    pub fn set_hw_packet_filter_event(
        &self,
        adapter_handle: HANDLE,
        event_handle: HANDLE,
    ) -> Result<()> {
        let adapter_event = AdapterEvent {
            adapter_handle,
            event_handle,
        };

        // SAFETY: the request contains no pointers.
        unsafe { self.control_in(IOCTL_NDISRD_SET_ADAPTER_HWFILTER_EVENT, &adapter_event) }
    }

    /// This method allows setting a Win32 event that will be signaled by the filter driver when a WAN connection
    /// (such as dial-up, DSL, ADSL, etc.) is established or terminated.
    ///
    /// # Arguments
    ///
    /// * `event_handle`: A `HANDLE` to the Win32 event created by the user application.
    ///
    /// # Returns
    ///
    /// * `Result<()>` - A Result indicating whether setting the WAN event was successful or not. On success,
    ///   returns `Ok(())`. On failure, returns an error.
    ///
    /// A non-null handle must grant `EVENT_MODIFY_STATE` access. If it does not, the call fails and the
    /// previously registered event stays in effect.
    pub fn set_wan_event(&self, event_handle: HANDLE) -> Result<()> {
        // SAFETY: the request carries a plain handle value.
        unsafe { self.control_in(IOCTL_NDISRD_SET_WAN_EVENT, &event_handle) }
    }

    /// Retrieves the effective size of the Windows Packet Filter internal intermediate buffer pool.
    ///
    /// # Returns
    ///
    /// * `Result<u32>` - If the operation is successful, returns `Ok(pool_size)` where `pool_size`
    ///   is the size of the intermediate buffer pool. Otherwise, returns an `Err` with the error code.
    ///
    /// This function retrieves the size of the intermediate buffer pool used by the driver.
    pub fn get_intermediate_buffer_pool_size(&self) -> Result<u32> {
        let mut pool_size: u32 = 0;

        // SAFETY: every byte pattern is a valid `u32`.
        let bytes_returned =
            unsafe { self.control_inout(IOCTL_NDISRD_QUERY_IB_POOL_SIZE, &mut pool_size)? };
        expect_bytes(bytes_returned, size_of::<u32>())?;

        Ok(pool_size)
    }
}
