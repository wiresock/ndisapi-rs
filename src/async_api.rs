//! # Module: ASYNC NDISAPI
//!
//! This module contains the `AsyncNdisapiAdapter` struct, an abstraction for a network adapter that is controlled via the
//! Windows Packet Filter NDISAPI interface.
//!
//! `AsyncNdisapiAdapter` provides asynchronous methods for managing and interacting with the network adapter. This includes
//! reading and writing Ethernet packets, and adjusting adapter settings. This is achieved through the use of `async` functions,
//! which allow these operations to be performed without blocking the rest of your application.
//!
//! With the help of the NDISAPI, `AsyncNdisapiAdapter` can directly interact with the network adapter at a low level, offering finer
//! control and efficiency compared to the traditional sockets-based networking. This makes it particularly suited to tasks such as
//! packet sniffing and injection, implementing custom protocols, or interacting with the adapter in unusual ways that may not be
//! supported by the standard networking stack.
use crate::{
    ndisapi::{self, FilterFlags},
    IntermediateBuffer,
};
use futures::{Stream, StreamExt};
use std::sync::Arc;
use windows::{
    core::{Error, Result},
    Win32::{
        Foundation::{
            CloseHandle, ERROR_GEN_FAILURE, ERROR_INVALID_PARAMETER, HANDLE, WIN32_ERROR,
        },
        System::Threading::CreateEventW,
    },
};

use self::win32_event_stream::Win32EventStream;

// Submodules
mod win32_event_stream;

/// Tells whether a failed read may only mean that the adapter queue is empty.
///
/// Drivers since 3.8.2 report `ERROR_GEN_FAILURE` in that case, and earlier ones reported
/// `ERROR_INVALID_PARAMETER`. Both codes have other causes too, so the queue size has to confirm it.
fn may_mean_empty_queue(error: &Error) -> bool {
    [ERROR_GEN_FAILURE, ERROR_INVALID_PARAMETER]
        .iter()
        .any(|empty| error.code() == empty.to_hresult())
}

/// Calls `read` until it succeeds, waiting for `events` while the adapter queue is empty.
///
/// An event only says that packets were queued at some point. An earlier read may already have taken
/// them, and a read from an empty queue fails, so such a failure is a reason to wait again and not an
/// error. The error code and `queue_size` tell it apart from a failure that waiting would not cure.
async fn read_when_available<T>(
    events: &mut (impl Stream<Item = Result<()>> + Unpin),
    mut read: impl FnMut() -> Result<T>,
    queue_size: impl Fn() -> Result<u32>,
) -> Result<T> {
    let mut retried = false;

    loop {
        let error = match read() {
            Ok(value) => return Ok(value),
            Err(error) if may_mean_empty_queue(&error) => error,
            Err(error) => return Err(error),
        };

        match queue_size() {
            Ok(0) => {
                retried = false;
                match events.next().await {
                    Some(result) => result?,
                    // The stream is exhausted. This should never happen in our case.
                    None => return Err(WIN32_ERROR(0u32).into()),
                }
            }
            // A packet may have been queued right after the read, so give the read another chance.
            Ok(_) if !retried => retried = true,
            _ => return Err(error),
        }
    }
}

/// The struct AsyncNdisapiAdapter represents a network adapter with its associated driver and relevant handles.
pub struct AsyncNdisapiAdapter {
    /// The network driver for the adapter.
    driver: Arc<ndisapi::Ndisapi>,
    /// The handle of the network adapter.
    adapter_handle: HANDLE,
    /// A stream that resolves when a Win32 event is signaled.
    notif: Win32EventStream,
}

impl AsyncNdisapiAdapter {
    /// Constructs a new `AsyncNdisapiAdapter`.
    ///
    /// This function takes a network driver and the handle of the network adapter as arguments.
    /// It then creates a Win32 event and sets it for packet capture for the specified adapter.
    /// Finally, it creates a new `AsyncNdisapiAdapter` with the driver, adapter handle, and a
    /// `Win32EventStream` created with the event handle.
    ///
    /// # Arguments
    ///
    /// * `driver` - An `Arc<ndisapi::Ndisapi>` that represents the network driver for the adapter.
    /// * `adapter_handle` - A `HANDLE` that represents the handle of the network adapter.
    ///
    /// # Safety
    ///
    /// This function contains unsafe code blocks due to the FFI call to `CreateEventW`
    /// and the potential for a null or invalid adapter handle. The caller should ensure that
    /// the passed network driver and the adapter handle are properly initialized and safe
    /// to use in this context.
    ///
    /// # Errors
    ///
    /// Returns an error if the Win32 event creation fails, or if setting the packet capture event for
    /// the adapter fails, or if creating the `Win32EventStream` fails.
    ///
    /// # Returns
    ///
    /// Returns an `Ok(Self)` if the `AsyncNdisapiAdapter` is successfully created, where `Self` is
    /// the newly created `AsyncNdisapiAdapter`.
    pub fn new(
        driver: Arc<ndisapi::Ndisapi>, // The network driver for the adapter.
        adapter_handle: HANDLE,        // The handle of the network adapter.
    ) -> Result<Self> {
        let event_handle = unsafe {
            // Creating a Win32 event without a name. The event is manual-reset and initially non-signaled.
            CreateEventW(None, true, false, None)?
        };

        // Hand the event to the `Win32EventStream` first. On success the stream owns the handle
        // (and its wait registration) and closes it in its own `Drop`. If the stream cannot be
        // created the handle is not yet owned by anything, so close it here to avoid leaking it.
        let notif = match Win32EventStream::new(event_handle) {
            Ok(notif) => notif,
            Err(e) => {
                let _ = unsafe { CloseHandle(event_handle) };
                return Err(e);
            }
        };

        // Register the event with the driver for packet-capture notifications. If this fails,
        // `notif` is dropped, which unregisters the wait and closes the event handle — so the
        // handle does not leak on this path either.
        driver.set_packet_event(adapter_handle, event_handle)?;

        Ok(Self {
            adapter_handle,
            driver,
            notif,
        })
    }

    /// Sets the operating mode for the network adapter.
    ///
    /// This function takes a set of `FilterFlags` as an argument which represent the desired
    /// operating mode, and applies them to the network adapter.
    ///
    /// # Arguments
    ///
    /// * `flags` - `FilterFlags` that represent the desired operating mode for the network adapter.
    ///
    /// # Errors
    ///
    /// Returns an error if the driver fails to set the operating mode for the network adapter.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the operating mode was successfully set for the network adapter.
    pub fn set_adapter_mode(&self, flags: FilterFlags) -> Result<()> {
        self.driver.set_adapter_mode(self.adapter_handle, flags)?;
        Ok(())
    }

    /// Asynchronously reads a packet from the network adapter, filling the provided `IntermediateBuffer`.
    ///
    /// This function initializes an `EthRequestMut` with the handle to the adapter and the provided `IntermediateBuffer`.
    /// Then it tries to read a packet from the network adapter. If the adapter has no packets queued,
    /// the function awaits events from the `Win32EventStream` until a packet can be read.
    ///
    /// # Arguments
    ///
    /// * `packet` - An `IntermediateBuffer` which will be filled with the data from the network adapter if a packet is successfully read.
    ///
    /// # Safety
    ///
    /// This function contains unsafe code blocks due to the FFI call to `GetLastError()`.
    ///
    /// # Errors
    ///
    /// Returns an error if the driver fails to read a packet from the network adapter, or if the
    /// await operation on the event stream fails. In case of driver failure, the specific error returned is the
    /// last occurred error, retrieved via a call to `GetLastError()`.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the packet is successfully read from the network adapter.
    pub async fn read_packet(&mut self, packet: &mut IntermediateBuffer) -> Result<()> {
        let driver = self.driver.clone();
        let adapter_handle = self.adapter_handle;

        // Initialize EthPacketMut to pass to driver API
        let mut request = ndisapi::EthRequestMut::new(adapter_handle);
        request.set_packet(packet);

        read_when_available(
            &mut self.notif,
            || driver.read_packet(&mut request),
            || driver.get_adapter_packet_queue_size(adapter_handle),
        )
        .await
    }

    /// Asynchronously reads a number of packets from the network adapter and returns the number of packets successfully read.
    ///
    /// This function creates an `EthMRequestMut` with the provided `IntermediateBuffer`s and the handle to the adapter.
    /// It then attempts to read packets from the network adapter. If the adapter has no packets queued,
    /// the function waits for packet events until packets can be read.
    ///
    /// # Arguments
    ///
    /// * `packets` - An iterator over `&mut IntermediateBuffer` which will be filled with the data from the network adapter if packets are successfully read.
    ///
    /// # Safety
    ///
    /// This function contains unsafe code blocks due to the FFI call to `GetLastError()`.
    ///
    /// # Type Parameters
    ///
    /// * `N`: A compile-time constant representing the maximum size of the `EthMRequest`.
    ///
    /// # Errors
    ///
    /// Returns an error if the driver fails to read packets from the network adapter, or if the await operation on the packet event fails.
    /// In case of driver failure, the specific error returned is the last occurred error, obtained via a call to `GetLastError()`.
    ///
    /// # Returns
    ///
    /// Returns `Ok(usize)` if packets are successfully read from the network adapter, where `usize` is the number of packets read.
    pub async fn read_packets<'a, const N: usize>(
        &mut self,
        packets: impl IntoIterator<Item = &'a mut IntermediateBuffer>,
    ) -> Result<usize> {
        let driver = self.driver.clone();
        let adapter_handle = self.adapter_handle;

        // Initialize EthMPacket to pass to driver API.
        let mut request =
            ndisapi::EthMRequestMut::<N>::from_iter(adapter_handle, packets.into_iter());

        // Nothing can be read into an empty request, so do not wait for packets either.
        if request.get_packet_number() == 0 {
            return Err(ERROR_INVALID_PARAMETER.into());
        }

        read_when_available(
            &mut self.notif,
            || driver.read_packets(&mut request),
            || driver.get_adapter_packet_queue_size(adapter_handle),
        )
        .await
    }

    /// Sends an Ethernet packet to the network adapter.
    ///
    /// This function takes an `IntermediateBuffer` as an argument, wraps it into an `EthPacket`,
    /// and sends it to the network adapter. This is accomplished by creating an `EthRequest`
    /// structure, which includes the `EthPacket` and the handle to the adapter. This request
    /// is then passed to the driver API for transmission.
    ///
    /// # Arguments
    ///
    /// * `packet` - An `IntermediateBuffer` that will be encapsulated in an `EthPacket`
    ///   representing the Ethernet packet to be sent.
    ///
    /// # Safety
    ///
    /// This function contains unsafe code blocks due to the FFI call to `GetLastError()`.
    /// Ensure that the `IntermediateBuffer` passed as argument is properly initialized
    /// and safe to use in this context.
    ///
    /// # Errors
    ///
    /// Returns an error if the driver fails to send the packet to the network adapter.
    /// The specific error returned is the last occurred error, obtained via a call to `GetLastError()`.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the packet is successfully sent to the network adapter.
    pub fn send_packet_to_adapter(&self, packet: &mut IntermediateBuffer) -> Result<()> {
        // Initialize EthPacket to pass to driver API.
        let mut request = ndisapi::EthRequest::new(self.adapter_handle);
        request.set_packet(packet);

        // Try to send packet to the network adapter.
        self.driver.send_packet_to_adapter(&request)
    }

    /// Sends a specified number of Ethernet packets to the network adapter synchronously.
    ///
    /// This function initializes an `EthMRequest` object using an iterator over `IntermediateBuffer` objects and the handle to the network adapter.
    /// It then attempts to send these packets to the network adapter. If the sending process fails, an error is returned.
    ///
    /// # Arguments
    ///
    /// * `packets` - An iterator over references to `IntermediateBuffer` objects that contain the Ethernet packets to be sent to the network adapter.
    ///
    /// # Safety
    ///
    /// This function contains unsafe code blocks due to the Foreign Function Interface (FFI) call to `GetLastError()`. Ensure that the input `IntermediateBuffer` objects are properly initialized and safe to use in this context.
    ///
    /// # Type Parameters
    ///
    /// * `N`: A compile-time constant that determines the maximum size of the `EthMRequest` object.
    /// * `I`: The type of the iterator over `IntermediateBuffer` objects.
    ///
    /// # Errors
    ///
    /// This function returns an error if the driver fails to send packets to the network adapter.
    /// The specific error returned is the last error occurred, obtained via a call to `GetLastError()`.
    ///
    /// # Returns
    ///
    /// On successful operation, this function returns an `Ok(usize)` with the number of packets that were submitted to the driver for sending. If the operation fails, an error is returned.
    pub fn send_packets_to_adapter<'a, const N: usize>(
        &mut self,
        packets: impl IntoIterator<Item = &'a IntermediateBuffer>,
    ) -> Result<usize> {
        // Initialize EthMPacket to pass to driver API.
        let request =
            ndisapi::EthMRequest::<N>::from_iter(self.adapter_handle, packets.into_iter());

        // Try to send packets to the network adapter.
        //
        // The send IOCTL takes no output buffer, so the driver never writes back the
        // `packet_success` counter (unlike the read path); it would always read as 0 here.
        // Report the number of packets submitted in the request instead, which is the
        // meaningful value on the success path.
        self.driver
            .send_packets_to_adapter(&request)
            .map(|_| request.get_packet_number() as usize)
    }

    /// Sends an Ethernet packet upwards through the network stack to the Microsoft TCP/IP protocol driver.
    ///
    /// This function creates an `EthRequest` object with the `EthPacket` to be sent and the handle to the network adapter.
    /// This `EthRequest` is then passed to the driver API to send the packet upwards through the network stack.
    ///
    /// # Arguments
    ///
    /// * `packet` - A reference to an `IntermediateBuffer` that represents the Ethernet packet to be sent.
    ///
    /// # Safety
    ///
    /// This function is marked unsafe due to the Foreign Function Interface (FFI) call to `GetLastError()`. Ensure that the input `IntermediateBuffer` is properly initialized and safe to use in this context.
    ///
    /// # Errors
    ///
    /// This function returns an error if the driver fails to send the packet upwards through the network stack. The specific error returned is the last error that occurred, obtained via a call to `GetLastError()`.
    ///
    /// # Returns
    ///
    /// On successful operation, this function returns `Ok(())`. If the operation fails, an error is returned.
    pub fn send_packet_to_mstcp(&self, packet: &IntermediateBuffer) -> Result<()> {
        // Initialize EthPacket to pass to driver API.
        let mut request = ndisapi::EthRequest::new(self.adapter_handle);
        request.set_packet(packet);

        // Try to send packet upwards the network stack.
        self.driver.send_packet_to_mstcp(&request)
    }

    /// Sends a sequence of Ethernet packets upwards through the network stack to the Microsoft TCP/IP protocol driver synchronously.
    ///
    /// This function creates an `EthMRequest` object with the provided iterator over `IntermediateBuffer`s and the handle to the network adapter.
    /// It then tries to send these packets upwards through the network stack.
    ///
    /// # Arguments
    ///
    /// * `packets` - An iterator over references to `IntermediateBuffer`s representing the Ethernet packets to be sent.
    ///
    /// # Safety
    ///
    /// This function is marked unsafe due to the Foreign Function Interface (FFI) call to `GetLastError()`. Ensure that the input `IntermediateBuffer`s are properly initialized and safe to use in this context.
    ///
    /// # Type Parameters
    ///
    /// * `N`: The compile-time constant specifying the maximum size of the `EthMRequest`.
    /// * `I`: The type of the iterator over `IntermediateBuffer` objects.
    ///
    /// # Errors
    ///
    /// This function returns an error if the driver fails to send the packets upwards through the network stack. The specific error returned is the last error that occurred, obtained via a call to `GetLastError()`.
    ///
    /// # Returns
    ///
    /// On successful operation, this function returns `Ok(usize)`, where `usize` is the number of packets submitted to the driver for sending. If the operation fails, an error is returned.
    pub fn send_packets_to_mstcp<'a, const N: usize>(
        &mut self,
        packets: impl IntoIterator<Item = &'a IntermediateBuffer>,
    ) -> Result<usize> {
        // Initialize EthMPacket to pass to driver API.
        let request =
            ndisapi::EthMRequest::<N>::from_iter(self.adapter_handle, packets.into_iter());

        // Try to send packets upwards the network stack.
        //
        // As with `send_packets_to_adapter`, the send IOCTL has no output buffer, so
        // `packet_success` is never populated by the driver. Return the number of packets
        // submitted in the request rather than the always-zero success counter.
        self.driver
            .send_packets_to_mstcp(&request)
            .map(|_| request.get_packet_number() as usize)
    }
}

// Implementing the Drop trait for the AsyncNdisapiAdapter struct.
impl Drop for AsyncNdisapiAdapter {
    /// The drop method will be called automatically when the AsyncNdisapiAdapter object goes out of scope.
    fn drop(&mut self) {
        // Setting the operating mode for the specified adapter to default.
        _ = self
            .driver
            .set_adapter_mode(self.adapter_handle, FilterFlags::from_bits_truncate(0));

        // Setting the packet event for the specified adapter to NULL.
        _ = self
            .driver
            .set_packet_event(self.adapter_handle, HANDLE(std::ptr::null_mut()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{executor::block_on, stream};
    use std::cell::Cell;
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_DATA, ERROR_INVALID_HANDLE,
    };

    /// Runs `read_when_available` against scripted read results and queue sizes, and returns the
    /// outcome with the number of events left unconsumed out of `events`.
    fn run(
        reads: Vec<Result<u32>>,
        sizes: Vec<Result<u32>>,
        events: usize,
    ) -> (Result<u32>, usize) {
        let consumed = Cell::new(0);
        let mut events_stream =
            stream::iter((0..events).map(|_| Ok(()))).inspect(|_| consumed.set(consumed.get() + 1));
        let mut reads = reads.into_iter();
        let sizes = std::cell::RefCell::new(sizes.into_iter());

        let result = block_on(read_when_available(
            &mut events_stream,
            || reads.next().expect("unexpected read"),
            || {
                sizes
                    .borrow_mut()
                    .next()
                    .expect("unexpected queue size query")
            },
        ));
        (result, events - consumed.get())
    }

    fn empty() -> Result<u32> {
        Err(ERROR_GEN_FAILURE.into())
    }

    #[test]
    fn stale_event_does_not_surface_as_an_error() {
        // The first event was left over from packets that an earlier read has taken.
        let (result, left) = run(vec![empty(), empty(), Ok(3)], vec![Ok(0), Ok(0)], 3);
        assert_eq!(result, Ok(3));
        assert_eq!(left, 1);
    }

    #[test]
    fn packet_queued_after_the_read_is_not_waited_for() {
        let (result, left) = run(vec![empty(), Ok(1)], vec![Ok(1)], 1);
        assert_eq!(result, Ok(1));
        assert_eq!(left, 1);
    }

    #[test]
    fn persistent_failures_are_reported() {
        let (result, _) = run(vec![empty(), empty()], vec![Ok(1), Ok(1)], 1);
        assert_eq!(result, empty());

        let (result, left) = run(vec![empty()], vec![Err(ERROR_INVALID_HANDLE.into())], 1);
        assert_eq!(result, empty());
        assert_eq!(left, 1);
    }

    #[test]
    fn unrelated_errors_are_reported_at_once() {
        for code in [
            ERROR_ACCESS_DENIED,
            ERROR_INVALID_DATA,
            ERROR_INVALID_HANDLE,
        ] {
            // Neither the queue size nor an event is asked for.
            let (result, left) = run(vec![Err(code.into())], vec![], 1);
            assert_eq!(result, Err(code.into()));
            assert_eq!(left, 1);
        }
    }

    #[test]
    fn older_drivers_report_an_empty_queue_as_an_invalid_parameter() {
        let (result, left) = run(
            vec![Err(ERROR_INVALID_PARAMETER.into()), Ok(1)],
            vec![Ok(0)],
            1,
        );
        assert_eq!(result, Ok(1));
        assert_eq!(left, 0);
    }
}
