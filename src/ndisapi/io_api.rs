//! # Submodule: I/O functions
//!
//! This submodule defines a set of functions that interact with the NDIS filter driver.
//! These functions include clearing the packet queue associated with a network adapter,
//! retrieving the number of packets currently queued in the packet queue, reading single
//! or multiple network packets from the NDIS filter driver, and sending single or multiple
//! network packets to the NDIS filter driver to be passed down or up the network stack.
//! This submodule also provides a function to set a Win32 event to be signaled by the
//! NDIS filter when packets are available for read on a network adapter.
//!

use std::mem::size_of;

use windows::{core::Result, Win32::Foundation::HANDLE};

use super::io_control::{expect_bytes, invalid_data, invalid_parameter};
use super::Ndisapi;
use crate::driver::*;

impl Ndisapi {
    /// This function clears the packet queue associated with the specified network adapter
    /// handle in the NDIS filter driver.
    ///
    /// # Arguments
    ///
    /// * `adapter_handle: HANDLE`: The handle of the network adapter whose packet queue
    ///   should be flushed.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn flush_adapter_packet_queue(&self, adapter_handle: HANDLE) -> Result<()> {
        // SAFETY: the request carries a plain handle value.
        unsafe { self.control_in(IOCTL_NDISRD_FLUSH_ADAPTER_QUEUE, &adapter_handle) }
    }

    /// This function retrieves the number of packets currently queued in the packet queue associated with the
    /// specified network adapter handle in the NDIS filter driver.
    ///
    /// # Arguments
    ///
    /// * `adapter_handle: HANDLE`: The handle of the network adapter whose packet queue size should be queried.
    ///
    /// # Returns
    ///
    /// * `Result<u32>`: If successful, returns `Ok(queue_size)` where `queue_size` is the number of packets in the
    ///   adapter's packet queue. Otherwise, returns an error.
    pub fn get_adapter_packet_queue_size(&self, adapter_handle: HANDLE) -> Result<u32> {
        let mut queue_size = 0u32;

        // SAFETY: every byte pattern is a valid `u32`.
        let bytes_returned = unsafe {
            self.control_in_out(
                IOCTL_NDISRD_ADAPTER_QUEUE_SIZE,
                &adapter_handle,
                &mut queue_size,
            )?
        };
        expect_bytes(bytes_returned, size_of::<u32>())?;

        Ok(queue_size)
    }

    /// This function retrieves a single network packet from the NDIS filter driver associated with
    /// the specified `EthRequestMut`.
    ///
    /// # Arguments
    ///
    /// * `packet: &mut EthRequestMut`: A mutable reference to the `EthRequestMut` structure that will be filled with
    ///   the retrieved packet data.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    ///
    /// Reading from an empty queue is an error, for which drivers since 3.8.2 report `ERROR_GEN_FAILURE`
    /// where earlier versions reported `ERROR_INVALID_PARAMETER`.
    pub fn read_packet(&self, packet: &mut EthRequestMut) -> Result<()> {
        if packet.packet.buffer.is_none() {
            return Err(invalid_parameter());
        }

        // SAFETY: the request refers to a live, exclusively borrowed buffer. The driver returns the
        // request itself unchanged.
        let bytes_returned = unsafe { self.control_inout(IOCTL_NDISRD_READ_PACKET, packet)? };
        expect_bytes(bytes_returned, size_of::<EthRequestMut>())
    }

    /// This function retrieves a block of network packets from the NDIS filter driver associated with
    /// the specified `EthMRequestMut<N>`.
    ///
    /// # Arguments
    ///
    /// * `packets: &mut EthMRequestMut<N>`: A mutable reference to the `EthMRequestMut<N>` structure that will be filled with
    ///   the retrieved packet data.
    ///
    /// # Returns
    ///
    /// * `Result<usize>`: If successful, returns `Ok(packet_count)` where `packet_count` is the number of packets read
    ///   into `EthMRequestMut<N>`. Otherwise, returns an error.
    ///
    /// Reading from an empty queue is an error, for which drivers since 3.8.2 report `ERROR_GEN_FAILURE`
    /// where earlier versions reported `ERROR_INVALID_PARAMETER`.
    pub fn read_packets<const N: usize>(&self, packets: &mut EthMRequestMut<N>) -> Result<usize> {
        // Clear the counter of an earlier read first, so that no failure can leave it behind.
        packets.clear_packet_success();
        let size = packets.request_size().ok_or_else(invalid_parameter)?;
        // The reply overwrites the request, so remember how many packets were asked for.
        let requested = packets.get_packet_number();

        // SAFETY: `request_size` covers only slots that refer to live, exclusively borrowed
        // buffers. The driver changes nothing in the request but the success counter.
        let result = unsafe { self.control_inout_sized(IOCTL_NDISRD_READ_PACKETS, packets, size) }
            .and_then(|bytes_returned| {
                packets
                    .checked_success(bytes_returned, size, requested)
                    .ok_or_else(invalid_data)
            });

        // Do not leave counters behind that are not trustworthy. Draining relies on them.
        if result.is_err() {
            packets.restore_counters(requested);
        }
        result
    }

    /// This function sends a single network packet to the NDIS filter driver associated with
    /// the specified `EthRequest`, which will then be passed down the network stack.
    ///
    /// # Arguments
    ///
    /// * `packet: &EthRequest`: A reference to the `EthRequest` structure containing the packet data to be sent.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn send_packet_to_adapter(&self, packet: &EthRequest) -> Result<()> {
        if packet.packet.buffer.is_none() {
            return Err(invalid_parameter());
        }

        // SAFETY: the request refers to a live buffer that the driver only reads.
        unsafe { self.control_in(IOCTL_NDISRD_SEND_PACKET_TO_ADAPTER, packet) }
    }

    /// This function sends a single network packet to the NDIS filter driver associated with
    /// the specified `EthRequest`, which will then be passed down the network stack to the Microsoft TCP/IP stack.
    ///
    /// # Arguments
    ///
    /// * `packet: &EthRequest`: A reference to the `EthRequest` structure containing the packet data to be sent.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn send_packet_to_mstcp(&self, packet: &EthRequest) -> Result<()> {
        if packet.packet.buffer.is_none() {
            return Err(invalid_parameter());
        }

        // SAFETY: the request refers to a live buffer that the driver only reads.
        unsafe { self.control_in(IOCTL_NDISRD_SEND_PACKET_TO_MSTCP, packet) }
    }

    /// This function sends a block of network packets to the NDIS filter driver associated with
    /// the specified `EthMRequest<N>`, which will then be passed down the network stack.
    ///
    /// # Arguments
    ///
    /// * `packets: &EthMRequest<N>`: A reference to the `EthMRequest<N>` structure containing the packet data to be sent.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn send_packets_to_adapter<const N: usize>(&self, packets: &EthMRequest<N>) -> Result<()> {
        let size = packets.request_size().ok_or_else(invalid_parameter)?;

        // SAFETY: `request_size` covers only slots that refer to live buffers, and the driver only
        // reads them.
        unsafe { self.control_in_sized(IOCTL_NDISRD_SEND_PACKETS_TO_ADAPTER, packets, size) }
    }

    /// This function sends a block of network packets to the NDIS filter driver associated with
    /// the specified `EthMRequest<N>`, which will then be passed up the network stack to the Microsoft TCP/IP stack.
    ///
    /// # Arguments
    ///
    /// * `packets: &EthMRequest<N>`: A reference to the `EthMRequest<N>` structure containing the packet data to be sent.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn send_packets_to_mstcp<const N: usize>(&self, packets: &EthMRequest<N>) -> Result<()> {
        let size = packets.request_size().ok_or_else(invalid_parameter)?;

        // SAFETY: `request_size` covers only slots that refer to live buffers, and the driver only
        // reads them.
        unsafe { self.control_in_sized(IOCTL_NDISRD_SEND_PACKETS_TO_MSTCP, packets, size) }
    }

    /// This function sets a Win32 event to be signaled by the NDIS filter when it has queued packets available for read
    /// on the specified network adapter.
    ///
    /// # Arguments
    ///
    /// * `adapter_handle: HANDLE`: The handle of the network adapter to associate the event with.
    /// * `event_handle: HANDLE`: The handle of the Win32 event to be signaled when queued packets are available.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    ///
    /// A non-null handle must grant `EVENT_MODIFY_STATE` access. If it does not, the call fails and the
    /// previously registered event stays in effect.
    pub fn set_packet_event(&self, adapter_handle: HANDLE, event_handle: HANDLE) -> Result<()> {
        let adapter_event = AdapterEvent {
            adapter_handle,
            event_handle,
        };

        // SAFETY: the request contains no pointers.
        unsafe { self.control_in(IOCTL_NDISRD_SET_EVENT, &adapter_event) }
    }
}
