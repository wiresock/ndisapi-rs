//! # Submodule: Synchronous device I/O control
//!
//! The driver handle is opened with `FILE_FLAG_OVERLAPPED`, and for such a handle Windows requires
//! every `DeviceIoControl` call to supply an `OVERLAPPED` structure; without one the call may
//! report completion before the request has finished. This submodule provides the single place
//! that issues a request and waits for its terminal status, so that the buffers a caller lends
//! to the driver are never released while the driver is still using them.

use std::cell::OnceCell;
use std::ffi::c_void;
use std::mem::size_of;

use windows::{
    core::{Error, Owned, Result},
    Win32::{
        Foundation::{ERROR_INVALID_DATA, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING, HANDLE},
        System::{
            Threading::CreateEventW,
            IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED},
        },
    },
};

use super::Ndisapi;

thread_local! {
    /// Completion event reused by all requests of a thread. A thread has at most one request
    /// outstanding, because `device_io_control` returns only after terminal completion.
    static COMPLETION_EVENT: OnceCell<Owned<HANDLE>> = const { OnceCell::new() };
}

fn create_event() -> Result<Owned<HANDLE>> {
    // SAFETY: the handle returned by `CreateEventW` is not owned by anything else.
    unsafe { CreateEventW(None, true, false, None).map(|event| Owned::new(event)) }
}

/// Returns the event stored in `cell`, creating it first if there is none.
///
/// A failure is not stored, so that the next request tries again.
fn cached_event(
    cell: &OnceCell<Owned<HANDLE>>,
    create: impl FnOnce() -> Result<Owned<HANDLE>>,
) -> Result<HANDLE> {
    if let Some(event) = cell.get() {
        return Ok(**event);
    }
    let event = create()?;
    Ok(**cell.get_or_init(|| event))
}

/// Error for a request that is rejected before it reaches the driver.
pub(super) fn invalid_parameter() -> Error {
    ERROR_INVALID_PARAMETER.into()
}

/// Error for a driver reply that contradicts the request it answers.
pub(super) fn invalid_data() -> Error {
    ERROR_INVALID_DATA.into()
}

/// Fails with `ERROR_INVALID_DATA` unless the reply has exactly the `expected` size.
pub(super) fn expect_bytes(bytes_returned: usize, expected: usize) -> Result<()> {
    if bytes_returned == expected {
        Ok(())
    } else {
        Err(invalid_data())
    }
}

/// Issues a device I/O control request and waits for its terminal status.
///
/// Returns the number of bytes written to the output buffer.
///
/// # Safety
///
/// `input` must be valid for reads of `input_size` bytes and `output` must be valid for writes of
/// `output_size` bytes (both may be null when the size is zero). Everything the request refers to
/// indirectly must satisfy the contract of the control code.
unsafe fn device_io_control(
    device: HANDLE,
    code: u32,
    input: *const c_void,
    input_size: usize,
    output: *mut c_void,
    output_size: usize,
) -> Result<usize> {
    let input_size = u32::try_from(input_size).map_err(|_| invalid_parameter())?;
    let output_size = u32::try_from(output_size).map_err(|_| invalid_parameter())?;

    let issue = |event: HANDLE| {
        let mut overlapped = OVERLAPPED {
            hEvent: event,
            ..Default::default()
        };
        let mut bytes_returned = 0u32;

        // SAFETY: the buffers are valid per this function's contract, and `overlapped` and
        // `bytes_returned` outlive the request because a pending request is waited for below.
        let result = unsafe {
            DeviceIoControl(
                device,
                code,
                (!input.is_null()).then_some(input),
                input_size,
                (!output.is_null()).then_some(output),
                output_size,
                Some(&mut bytes_returned),
                Some(&mut overlapped),
            )
        };

        match result {
            Ok(()) => Ok(bytes_returned as usize),
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                // SAFETY: `overlapped` belongs to the request that has just been issued.
                unsafe { GetOverlappedResult(device, &overlapped, &mut bytes_returned, true)? };
                Ok(bytes_returned as usize)
            }
            Err(e) => Err(e),
        }
    };

    match COMPLETION_EVENT.try_with(|cell| cached_event(cell, create_event)) {
        Ok(event) => issue(event?),
        // The thread is exiting and its locals are gone, so use an event for this call only.
        Err(_) => {
            let event = create_event()?;
            issue(*event)
        }
    }
}

impl Ndisapi {
    /// Issues a request that carries no data in either direction.
    pub(super) fn control(&self, code: u32) -> Result<()> {
        // SAFETY: no buffers are passed.
        unsafe {
            device_io_control(
                self.driver_handle,
                code,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
            )
        }
        .map(|_| ())
    }

    /// Issues a request that only passes `input` to the driver.
    ///
    /// # Safety
    ///
    /// Everything `input` refers to must satisfy the contract of the control code.
    pub(super) unsafe fn control_in<I>(&self, code: u32, input: &I) -> Result<()> {
        // SAFETY: guaranteed by the caller.
        unsafe { self.control_in_sized(code, input, size_of::<I>()) }
    }

    /// Issues a request that only passes the leading `size` bytes of `input` to the driver.
    ///
    /// # Safety
    ///
    /// Everything that part of `input` refers to must satisfy the contract of the control code.
    pub(super) unsafe fn control_in_sized<I>(
        &self,
        code: u32,
        input: &I,
        size: usize,
    ) -> Result<()> {
        assert!(size <= size_of::<I>());
        // SAFETY: `input` is valid for reads of `size` bytes.
        unsafe {
            device_io_control(
                self.driver_handle,
                code,
                std::ptr::from_ref(input).cast(),
                size,
                std::ptr::null_mut(),
                0,
            )
        }
        .map(|_| ())
    }

    /// Issues a request that only receives `output`, and returns the number of bytes written.
    ///
    /// # Safety
    ///
    /// Every byte pattern must be a valid `O`.
    pub(super) unsafe fn control_out<O>(&self, code: u32, output: &mut O) -> Result<usize> {
        // SAFETY: `output` is valid for writes of its own size.
        unsafe {
            device_io_control(
                self.driver_handle,
                code,
                std::ptr::null(),
                0,
                std::ptr::from_mut(output).cast(),
                size_of::<O>(),
            )
        }
    }

    /// Issues a request that passes `input` and receives `output`, and returns the number of bytes
    /// written.
    ///
    /// # Safety
    ///
    /// Every byte pattern must be a valid `O`.
    pub(super) unsafe fn control_in_out<I, O>(
        &self,
        code: u32,
        input: &I,
        output: &mut O,
    ) -> Result<usize> {
        // SAFETY: both references are valid for their own size.
        unsafe {
            device_io_control(
                self.driver_handle,
                code,
                std::ptr::from_ref(input).cast(),
                size_of::<I>(),
                std::ptr::from_mut(output).cast(),
                size_of::<O>(),
            )
        }
    }

    /// Issues a request that uses `buffer` as both input and output, and returns the number of
    /// bytes written.
    ///
    /// # Safety
    ///
    /// `buffer` must remain a valid `T` whatever the driver writes to it, and everything it refers
    /// to must satisfy the contract of the control code.
    pub(super) unsafe fn control_inout<T>(&self, code: u32, buffer: &mut T) -> Result<usize> {
        // SAFETY: guaranteed by the caller.
        unsafe { self.control_inout_sized(code, buffer, size_of::<T>()) }
    }

    /// Same as [`Self::control_inout`] for the leading `size` bytes of `buffer`.
    ///
    /// # Safety
    ///
    /// See [`Self::control_inout`].
    pub(super) unsafe fn control_inout_sized<T>(
        &self,
        code: u32,
        buffer: &mut T,
        size: usize,
    ) -> Result<usize> {
        assert!(size <= size_of::<T>());
        let buffer: *mut c_void = std::ptr::from_mut(buffer).cast();
        // SAFETY: `buffer` is valid for reads and writes of `size` bytes.
        unsafe { device_io_control(self.driver_handle, code, buffer, size, buffer, size) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        mem::ManuallyDrop,
        net::UdpSocket,
        os::windows::io::AsRawSocket,
        time::{Duration, Instant},
    };
    use windows::{
        core::{HRESULT, PCWSTR},
        Win32::{
            Foundation::{ERROR_INVALID_HANDLE, HANDLE},
            Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX},
            System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE},
        },
    };

    /// Asks the socket driver to report readiness, which stays pending until a socket is ready.
    ///
    /// Named pipes are no substitute here: `DeviceIoControl` sends their control codes as device
    /// requests, while Windows accepts them only as file system requests.
    const IOCTL_AFD_POLL: u32 = 0x0001_2024;
    const AFD_POLL_RECEIVE: u32 = 1;

    /// `AFD_POLL_INFO` for a single socket.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AfdPollInfo {
        timeout: i64,
        number_of_handles: u32,
        exclusive: u32,
        handle: HANDLE,
        events: u32,
        status: i32,
    }

    /// Creates an overlapped pipe, which stands in for the driver handle.
    fn pipe(name: &str) -> Ndisapi {
        let name: Vec<u16> = format!(r"\\.\pipe\ndisapi-rs-{}-{name}", std::process::id())
            .encode_utf16()
            .chain([0])
            .collect();
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(name.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE,
                1,
                0,
                0,
                0,
                None,
            )
        };
        assert!(!handle.is_invalid());
        Ndisapi {
            driver_handle: handle,
            registry_key: vec![0],
        }
    }

    fn code<T: std::fmt::Debug>(result: Result<T>) -> HRESULT {
        result.unwrap_err().code()
    }

    #[test]
    fn replies_of_another_size_are_rejected() {
        assert_eq!(expect_bytes(4, 4), Ok(()));
        for size in [0, 3, 5] {
            assert_eq!(code(expect_bytes(size, 4)), ERROR_INVALID_DATA.to_hresult());
        }
    }

    #[test]
    fn failed_event_creation_is_retried() {
        let cell = OnceCell::new();
        assert_eq!(
            code(cached_event(&cell, || Err(ERROR_INVALID_HANDLE.into()))),
            ERROR_INVALID_HANDLE.to_hresult()
        );

        let event = cached_event(&cell, create_event).unwrap();
        assert_eq!(cached_event(&cell, || unreachable!()), Ok(event));
    }

    #[test]
    fn pending_request_is_waited_for() {
        const DELAY: Duration = Duration::from_millis(200);

        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let handle = HANDLE(socket.as_raw_socket() as *mut c_void);
        // The socket owns the handle, so `Ndisapi` must not close it.
        let api = ManuallyDrop::new(Ndisapi {
            driver_handle: handle,
            registry_key: vec![0],
        });
        let request = AfdPollInfo {
            // Relative time in units of 100 ns. It only keeps a broken test from hanging.
            timeout: -10 * 10_000_000,
            number_of_handles: 1,
            exclusive: 0,
            handle,
            events: AFD_POLL_RECEIVE,
            status: 0,
        };

        let start = Instant::now();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(DELAY);
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            sender.send_to(&[1], address).unwrap();
        });

        // The first request stays pending until the datagram arrives, the second one completes at
        // once because the datagram is still there.
        for _ in 0..2 {
            let mut reply = request;
            let result = unsafe { api.control_inout(IOCTL_AFD_POLL, &mut reply) };
            let elapsed = start.elapsed();
            assert_eq!(result, Ok(size_of::<AfdPollInfo>()), "after {elapsed:?}");
            assert!(elapsed >= DELAY, "returned while pending: {elapsed:?}");
            assert_eq!(reply.number_of_handles, 1);
            assert_eq!(reply.events, AFD_POLL_RECEIVE);
        }
        sender.join().unwrap();
    }

    #[test]
    fn failed_batch_read_clears_the_previous_counter() {
        use crate::driver::*;
        let api = pipe("counter");
        let mut buffers = [IntermediateBuffer::default(); 3];
        let mut request = EthMRequestMut::<3>::from_iter(HANDLE::default(), buffers.iter_mut());

        // Rejected by the driver.
        request.set_packet_success(2);
        assert!(api.read_packets(&mut request).is_err());
        assert_eq!(request.get_packet_success(), 0);

        // Rejected before it reaches the driver, because draining has left empty slots in front.
        request.set_packet_success(2);
        assert_eq!(request.drain_success().count(), 2);
        assert_eq!(
            code(api.read_packets(&mut request)),
            ERROR_INVALID_PARAMETER.to_hresult()
        );
        assert_eq!(request.get_packet_success(), 0);
    }

    #[test]
    fn invalid_requests_never_reach_the_driver() {
        use crate::driver::*;
        // The pipe rejects every driver request with a different error, which shows that these
        // calls fail before anything is issued.
        let api = pipe("invalid");
        let invalid = ERROR_INVALID_PARAMETER.to_hresult();
        let adapter = HANDLE::default();
        assert_ne!(code(api.get_version()), invalid);

        let mut first = IntermediateBuffer::default();
        let second = IntermediateBuffer::default();

        assert_eq!(
            code(api.read_packet(&mut EthRequestMut::new(adapter))),
            invalid
        );
        assert_eq!(
            code(api.send_packet_to_adapter(&EthRequest::new(adapter))),
            invalid
        );
        assert_eq!(
            code(api.send_packets_to_mstcp(&EthMRequest::<2>::new(adapter))),
            invalid
        );
        assert_eq!(
            code(api.read_packets(&mut EthMRequestMut::<2>::new(adapter))),
            invalid
        );

        assert_eq!(
            code(api.read_packets_unsorted::<2>(&mut [None, None])),
            invalid
        );
        assert_ne!(
            code(api.read_packets_unsorted(&mut [Some(&mut first), None])),
            invalid
        );
        assert_eq!(
            code(api.send_packets_to_adapters_unsorted(&[Some(&second)], 2)),
            invalid
        );
        assert_eq!(
            code(api.send_packets_to_mstcp_unsorted(&[Some(&second), None], 2)),
            invalid
        );
        assert_ne!(
            code(api.send_packets_to_mstcp_unsorted(&[Some(&second), None], 1)),
            invalid
        );

        let mut table = StaticFilterTable::<2>::new();
        assert_ne!(code(api.set_packet_filter_table(&table)), invalid);
        for size in [0, 3] {
            table.table_size = size;
            assert_eq!(code(api.set_packet_filter_table(&table)), invalid);
        }

        // The marker is checked only in the rows that would be sent.
        let unmapped = StaticFilter {
            adapter_handle: STATIC_FILTER_ADAPTER_UNMAPPED,
            ..Default::default()
        };
        let invalid_handle = ERROR_INVALID_HANDLE.to_hresult();
        assert_eq!(code(api.add_packet_filter_front(&unmapped)), invalid_handle);
        assert_eq!(code(api.add_packet_filter_back(&unmapped)), invalid_handle);
        assert_eq!(code(api.insert_packet_filter(&unmapped, 0)), invalid_handle);
        table.static_filters[1] = unmapped;
        table.table_size = 2;
        assert_eq!(code(api.set_packet_filter_table(&table)), invalid_handle);
        table.table_size = 1;
        assert_ne!(code(api.set_packet_filter_table(&table)), invalid_handle);

        let null = std::ptr::null_mut::<FastIoSection<2>>();
        assert_eq!(code(unsafe { api.initialize_fast_io(null) }), invalid);

        let mut oid = PacketOidData::new(adapter, 0, 0u32);
        oid.length = 5;
        assert_eq!(code(unsafe { api.ndis_get_request(&mut oid) }), invalid);
        assert_eq!(code(unsafe { api.ndis_set_request(&oid) }), invalid);
    }
}
