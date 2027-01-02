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
    // SAFETY: `output` is valid for writes of `output_size` bytes.
    #[cfg(test)]
    if let Some(bytes_returned) = unsafe { simulated::reply(output, output_size) } {
        return Ok(bytes_returned);
    }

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

/// Driver replies for unit tests, which run without the driver.
#[cfg(test)]
mod simulated {
    use std::cell::RefCell;
    use std::ffi::c_void;

    thread_local! {
        /// The reply to the next request of this thread, if it is not to reach a device.
        static REPLY: RefCell<Option<(Vec<u8>, usize)>> = const { RefCell::new(None) };
    }

    /// Runs `call`, whose only request succeeds with the first `bytes_returned` bytes of `reply`.
    pub(super) fn with_reply<T>(
        reply: &[u8],
        bytes_returned: usize,
        call: impl FnOnce() -> T,
    ) -> T {
        REPLY.set(Some((reply.to_vec(), bytes_returned)));
        let result = call();
        assert!(REPLY.take().is_none(), "no request was issued");
        result
    }

    /// Writes the simulated reply, if there is one, and returns the number of bytes it reports.
    ///
    /// # Safety
    ///
    /// `output` must be valid for writes of `output_size` bytes.
    pub(super) unsafe fn reply(output: *mut c_void, output_size: usize) -> Option<usize> {
        let (reply, bytes_returned) = REPLY.take()?;
        let written = reply.len().min(bytes_returned).min(output_size);
        // SAFETY: both pointers are valid for `written` bytes, and the reply is a separate allocation.
        unsafe { std::ptr::copy_nonoverlapping(reply.as_ptr(), output.cast(), written) };
        Some(bytes_returned)
    }
}

#[cfg(test)]
mod tests {
    use super::simulated::with_reply;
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

    /// Returns the bytes of a plain value without padding.
    fn bytes_of<T>(value: &T) -> &[u8] {
        // SAFETY: the tests use it only for packed structures and integers, which have no padding.
        unsafe { std::slice::from_raw_parts(std::ptr::from_ref(value).cast(), size_of::<T>()) }
    }

    /// Checks that `query` accepts `reply` only if the driver returns all of it and nothing more.
    fn assert_exact_reply<R, T: PartialEq + std::fmt::Debug>(
        name: &str,
        reply: &R,
        expected: T,
        query: impl Fn() -> Result<T>,
    ) {
        let bytes = bytes_of(reply);
        let size = bytes.len();
        assert_eq!(with_reply(bytes, size, &query), Ok(expected), "{name}");
        for other in [0, 4, size - 1, size + 1] {
            if other != size {
                assert_eq!(
                    code(with_reply(bytes, other, &query)),
                    ERROR_INVALID_DATA.to_hresult(),
                    "{name}, {other} bytes"
                );
            }
        }
    }

    #[test]
    fn fixed_size_replies_must_be_complete() {
        use crate::driver::*;
        let api = pipe("fixed");
        let adapter = HANDLE(0x1000 as *mut c_void);

        assert_exact_reply("filter table size", &3u32, 3, || {
            api.get_packet_filter_table_size()
        });
        assert_exact_reply("queue size", &5u32, 5, || {
            api.get_adapter_packet_queue_size(adapter)
        });
        assert_exact_reply("buffer pool size", &7u32, 7, || {
            api.get_intermediate_buffer_pool_size()
        });

        let flags = FilterFlags::MSTCP_FLAG_SENT_RECEIVE_TUNNEL;
        let mode = AdapterMode {
            adapter_handle: adapter,
            flags,
        };
        assert_exact_reply("adapter mode", &mode, flags, || {
            api.get_adapter_mode(adapter)
        });
    }

    #[test]
    fn adapter_list_must_be_complete_and_valid() {
        use crate::driver::*;
        let api = pipe("adapters");
        let handles = || {
            api.get_tcpip_bound_adapters_info()
                .map(|adapters| adapters.iter().map(|a| a.get_handle().0 as usize).collect())
        };

        let mut list: TcpAdapterList = unsafe { std::mem::zeroed() };
        assert_exact_reply("no adapters", &list, Vec::new(), handles);

        list.adapter_count = 2;
        list.adapter_handle[0] = HANDLE(0x1000 as *mut c_void);
        list.adapter_handle[1] = HANDLE(0x2000 as *mut c_void);
        assert_exact_reply("two adapters", &list, vec![0x1000, 0x2000], handles);

        // The handle of the third adapter is null.
        for count in [3, ADAPTER_LIST_SIZE as u32 + 1, u32::MAX] {
            list.adapter_count = count;
            assert_eq!(
                code(with_reply(bytes_of(&list), size_of_val(&list), handles)),
                ERROR_INVALID_DATA.to_hresult(),
                "{count} adapters"
            );
        }

        list.adapter_handle = [HANDLE(0x1000 as *mut c_void); ADAPTER_LIST_SIZE];
        list.adapter_count = ADAPTER_LIST_SIZE as u32;
        let full = with_reply(bytes_of(&list), size_of_val(&list), handles);
        assert_eq!(
            full.map(|handles: Vec<_>| handles.len()),
            Ok(ADAPTER_LIST_SIZE)
        );
        list.adapter_count += 1;
        let overflow = with_reply(bytes_of(&list), size_of_val(&list), handles);
        assert_eq!(code(overflow), ERROR_INVALID_DATA.to_hresult());
    }

    #[test]
    fn oid_reply_must_contain_the_announced_data() {
        use crate::driver::*;
        let api = pipe("oid");
        let adapter = HANDLE(0x1000 as *mut c_void);
        let header = std::mem::offset_of!(PacketOidData<u32>, data);
        let mut reply = PacketOidData::new(adapter, 0, 0x0bu32);

        assert_hw_filter(&api, &reply, header + 4, Some(0x0b));
        for bytes_returned in [0, header, header + 3] {
            assert_hw_filter(&api, &reply, bytes_returned, None);
        }
        // Too short for the hardware filter, but valid for other requests.
        reply.length = 2;
        assert_hw_filter(&api, &reply, header + 4, None);
        let mut request = PacketOidData::new(adapter, 0, 0u32);
        let result = with_reply(bytes_of(&reply), header + 2, || unsafe {
            api.ndis_get_request(&mut request)
        });
        assert_eq!(result, Ok(()));
        assert_eq!({ request.length }, 2);
        // Longer than requested.
        reply.length = 5;
        assert_hw_filter(&api, &reply, header + 5, None);

        fn assert_hw_filter(
            api: &Ndisapi,
            reply: &PacketOidData<u32>,
            bytes_returned: usize,
            expected: Option<u32>,
        ) {
            let result = with_reply(bytes_of(reply), bytes_returned, || {
                api.get_hw_packet_filter(reply.adapter_handle)
            });
            let length = reply.length;
            match expected {
                Some(filter) => assert_eq!(result, Ok(filter)),
                None => assert_eq!(
                    code(result),
                    ERROR_INVALID_DATA.to_hresult(),
                    "{bytes_returned} bytes, length {length}"
                ),
            }
        }
    }

    #[test]
    fn ras_links_reply_must_contain_the_announced_links() {
        use crate::driver::*;
        const LINK: usize = size_of::<RasLinkInformation>();
        let api = pipe("ras");
        // `RasLinks` is too large for the stack.
        let mut buffer = vec![0u8; size_of::<RasLinks>()];
        // SAFETY: the buffer has the right size, and `RasLinks` is packed and holds only integers.
        let links = unsafe { &mut *buffer.as_mut_ptr().cast::<RasLinks>() };

        for (count, bytes_returned, valid) in [
            (0, 4, true),
            (0, 3, false),
            (0, 0, false),
            (2, 4 + 2 * LINK, true),
            (2, 4 + 2 * LINK - 1, false),
            (1, size_of::<RasLinks>(), true),
            (1, size_of::<RasLinks>() + 1, false),
            (RAS_LINKS_MAX as u32 + 1, size_of::<RasLinks>(), false),
        ] {
            let result = with_reply(bytes_of(&count), bytes_returned, || {
                api.get_ras_links(HANDLE::default(), links)
            });
            assert_eq!(
                result.is_ok(),
                valid,
                "{count} links, {bytes_returned} bytes"
            );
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
    fn batch_read_reply_must_not_contradict_the_request() {
        use crate::driver::*;
        let api = pipe("batch");
        let adapter = HANDLE(0x1000 as *mut c_void);
        let size = std::mem::offset_of!(EthMRequestHeader, end) + 2 * size_of::<usize>();
        let mut buffers = [IntermediateBuffer::default(); 2];
        let mut request = EthMRequestMut::<2>::from_iter(adapter, buffers.iter_mut());
        // The header is the part of the reply that the driver can change.
        let mut read = |packet_number, packet_success| {
            let header = EthMRequestHeader {
                adapter,
                packet_number,
                packet_success,
                end: [],
            };
            with_reply(bytes_of(&header), size, || api.read_packets(&mut request))
        };

        for (packet_number, packet_success) in [(0, 1), (1, 1), (3, 1), (2, 3), (u32::MAX, 0)] {
            assert_eq!(
                code(read(packet_number, packet_success)),
                ERROR_INVALID_DATA.to_hresult(),
                "{packet_number}, {packet_success}"
            );
        }
        // The failures have not changed the request, so it can be used again.
        assert_eq!(read(2, 1), Ok(1));
        assert_eq!(request.drain_success().count(), 1);
        assert_eq!(request.get_packet_number(), 1);

        /// The start of `EthMRequestMut`.
        #[repr(C)]
        struct EthMRequestHeader {
            adapter: HANDLE,
            packet_number: u32,
            packet_success: u32,
            end: [usize; 0],
        }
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
