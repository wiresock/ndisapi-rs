//! # Submodule: Fast I/O operations
//!
//! This submodule  offers methods to interact with the NDIS filter driver, allowing users to
//! initialize the fast I/O mechanism, add a secondary fast I/O shared memory sections, and forward
//! packets to the driver or to the target network interface or protocol layer. The methods in this
//! submodule are designed to be highly flexible, allowing for parameterization by the size of the shared
//! memory section or the number of packets to send. This submodule is part of the larger NDISAPI module,
//! which provides a high-level API for the Windows Packet Filter on Windows.
//!

use std::mem::size_of;

use windows::core::Result;

use super::io_control::{invalid_data, invalid_parameter};
use super::Ndisapi;
use crate::driver::*;

/// `IntermediateBufferArrayMut` is a struct that holds an array of mutable references to `IntermediateBuffer` objects.
/// It also keeps track of the number of initialized elements in the array.
pub struct IntermediateBufferArrayMut<'a, const N: usize> {
    pub array: [Option<&'a mut IntermediateBuffer>; N],
    pub initialized_count: usize,
}

impl<'a, const N: usize> IntermediateBufferArrayMut<'a, N> {
    /// Constructs a new `IntermediateBufferArrayMut` from an iterator over mutable references to `IntermediateBuffer` objects.
    /// The iterator is consumed up to `N` items and the number of initialized elements is tracked.
    pub fn new(iter: impl Iterator<Item = &'a mut IntermediateBuffer>) -> Self {
        const ARRAY_REPEAT_VALUE: Option<&mut IntermediateBuffer> = None;
        let mut array = [ARRAY_REPEAT_VALUE; N];
        let mut initialized_count = 0;
        for (i, item) in iter.enumerate().take(N) {
            array[i] = Some(item);
            initialized_count += 1;
        }
        Self {
            array,
            initialized_count,
        }
    }

    /// Returns the number of initialized elements in the array.
    pub fn get_packet_number(&self) -> usize {
        self.initialized_count
    }
}

/// Converts the `IntermediateBufferArrayMut` into an array of mutable references to `IntermediateBuffer` objects.
impl<'a, const N: usize> From<IntermediateBufferArrayMut<'a, N>>
    for [Option<&'a mut IntermediateBuffer>; N]
{
    fn from(val: IntermediateBufferArrayMut<'a, N>) -> Self {
        val.array
    }
}

/// Provides a default value for `IntermediateBufferArrayMut`.
/// The default value is an array of `None` with a size of `N` and an initialized count of 0.
impl<'a, const N: usize> Default for IntermediateBufferArrayMut<'a, N> {
    fn default() -> Self {
        const ARRAY_REPEAT_VALUE: Option<&mut IntermediateBuffer> = None;
        Self {
            array: [ARRAY_REPEAT_VALUE; N],
            initialized_count: 0,
        }
    }
}

/// Extends the `IntermediateBufferArrayMut` with an iterator over mutable references to `IntermediateBuffer` objects.
/// The iterator is consumed up to `N` items and the number of initialized elements is tracked.
impl<'a, const N: usize> Extend<&'a mut IntermediateBuffer> for IntermediateBufferArrayMut<'a, N> {
    fn extend<T: IntoIterator<Item = &'a mut IntermediateBuffer>>(&mut self, iter: T) {
        for item in iter {
            if self.initialized_count >= N {
                break;
            }
            self.array[self.initialized_count] = Some(item);
            self.initialized_count += 1;
        }
    }
}

/// `IntermediateBufferArray` is a struct that holds an array of references to `IntermediateBuffer` objects.
/// It also keeps track of the number of initialized elements in the array.
pub struct IntermediateBufferArray<'a, const N: usize> {
    pub array: [Option<&'a IntermediateBuffer>; N],
    pub initialized_count: usize,
}

impl<'a, const N: usize> IntermediateBufferArray<'a, N> {
    /// Constructs a new `IntermediateBufferArray` from an iterator over references to `IntermediateBuffer` objects.
    /// The iterator is consumed up to `N` items and the number of initialized elements is tracked.
    pub fn new(iter: impl Iterator<Item = &'a IntermediateBuffer>) -> Self {
        const ARRAY_REPEAT_VALUE: Option<&IntermediateBuffer> = None;
        let mut array = [ARRAY_REPEAT_VALUE; N];
        let mut initialized_count = 0;
        for (i, item) in iter.enumerate().take(N) {
            array[i] = Some(item);
            initialized_count += 1;
        }
        Self {
            array,
            initialized_count,
        }
    }

    /// Returns the number of initialized elements in the array.
    pub fn get_packet_number(&self) -> usize {
        self.initialized_count
    }
}

/// Converts the `IntermediateBufferArray` into an array of mutable references to `IntermediateBuffer` objects.
impl<'a, const N: usize> From<IntermediateBufferArray<'a, N>>
    for [Option<&'a IntermediateBuffer>; N]
{
    fn from(val: IntermediateBufferArray<'a, N>) -> Self {
        val.array
    }
}

/// Provides a default value for `IntermediateBufferArray`.
/// The default value is an array of `None` with a size of `N` and an initialized count of 0.
impl<'a, const N: usize> Default for IntermediateBufferArray<'a, N> {
    fn default() -> Self {
        const ARRAY_REPEAT_VALUE: Option<&IntermediateBuffer> = None;
        Self {
            array: [ARRAY_REPEAT_VALUE; N],
            initialized_count: 0,
        }
    }
}

/// Extends the `IntermediateBufferArray` with an iterator over references to `IntermediateBuffer` objects.
/// The iterator is consumed up to `N` items and the number of initialized elements is tracked.
impl<'a, const N: usize> Extend<&'a IntermediateBuffer> for IntermediateBufferArray<'a, N> {
    fn extend<T: IntoIterator<Item = &'a IntermediateBuffer>>(&mut self, iter: T) {
        for item in iter {
            if self.initialized_count >= N {
                break;
            }
            self.array[self.initialized_count] = Some(item);
            self.initialized_count += 1;
        }
    }
}

/// Returns the number of slots before the first empty one.
fn leading_packets<T>(packets: &[Option<T>]) -> usize {
    packets.iter().take_while(|packet| packet.is_some()).count()
}

/// Validates the packet counter returned for an unsorted request that offered `offered` packets.
fn checked_count(bytes_returned: usize, count: u32, offered: usize) -> Result<usize> {
    // Reads and sends share one layout, in which the counter is the last field.
    if bytes_returned == size_of::<UnsortedSendRequest<1>>() && count as usize <= offered {
        Ok(count as usize)
    } else {
        Err(invalid_data())
    }
}

impl Ndisapi {
    /// Issues one of the two unsorted send requests.
    fn send_packets_unsorted<const N: usize>(
        &self,
        code: u32,
        packets: &[Option<&IntermediateBuffer>; N],
        packets_num: usize,
    ) -> Result<usize> {
        // The driver dereferences the first `packets_num` slots without knowing where the array ends.
        if packets_num > leading_packets(packets) {
            return Err(invalid_parameter());
        }

        let mut request = UnsortedSendRequest::<N> {
            packets: Some(packets),
            packets_num: packets_num as u32,
        };

        // SAFETY: the first `packets_num` slots refer to live buffers that the driver only reads, and
        // it changes nothing in the request itself but the packet counter.
        let bytes_returned = unsafe { self.control_inout(code, &mut request)? };

        checked_count(bytes_returned, request.packets_num, packets_num)
    }

    /// This function adds a secondary Fast I/O shared memory section to the NDIS filter driver,
    /// allowing faster communication between user-mode applications and the driver.
    ///
    /// # Type Parameters
    ///
    /// * `N`: The size of the Fast I/O shared memory section.
    ///
    /// # Arguments
    ///
    /// * `fast_io_section`: A pointer to a `FastIoSection<N>` object representing
    ///   the shared memory section to be added.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error. A section that is
    ///   null, empty or not aligned to four bytes is rejected with `ERROR_INVALID_PARAMETER`.
    ///
    /// # Safety
    ///
    /// The driver maps the section and accesses it asynchronously, and there is no request that
    /// unregisters it. The caller must guarantee that:
    ///
    /// * `fast_io_section` points to a valid, writable `FastIoSection<N>` that is aligned to at least
    ///   four bytes. Both sides access the header with interlocked 32-bit operations, and the packed
    ///   type does not guarantee this alignment, so wrap it in a `#[repr(align(4))]` type or allocate
    ///   it with a suitable layout;
    /// * the memory stays allocated and is not moved until this `Ndisapi` instance is dropped;
    /// * all access to the section meanwhile goes through raw pointers and follows the
    ///   synchronization protocol of the section header, because the driver writes to it.
    pub unsafe fn add_secondary_fast_io<const N: usize>(
        &self,
        fast_io_section: *mut FastIoSection<N>,
    ) -> Result<()> {
        let params = InitializeFastIoParams::new(fast_io_section).ok_or_else(invalid_parameter)?;

        // SAFETY: the caller guarantees that the section is valid and stays so until the driver
        // handle is closed.
        unsafe { self.control_in(IOCTL_NDISRD_ADD_SECOND_FAST_IO_SECTION, &params) }
    }

    /// This function initializes the fast I/O mechanism for the NDIS filter driver and
    /// submits the initial shared memory section for faster communication between
    /// user-mode applications and the driver.
    ///
    /// # Type Parameters
    ///
    /// * `N`: The size of the Fast I/O shared memory section.
    ///
    /// # Arguments
    ///
    /// * `fast_io_section`: A pointer to a `FastIoSection<N>` object representing
    ///   the shared memory section to be submitted.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error. A section that is
    ///   null, empty or not aligned to four bytes is rejected with `ERROR_INVALID_PARAMETER`.
    ///
    /// # Safety
    ///
    /// The driver maps the section and accesses it asynchronously, and there is no request that
    /// unregisters it. The caller must guarantee that:
    ///
    /// * `fast_io_section` points to a valid, writable `FastIoSection<N>` that is aligned to at least
    ///   four bytes. Both sides access the header with interlocked 32-bit operations, and the packed
    ///   type does not guarantee this alignment, so wrap it in a `#[repr(align(4))]` type or allocate
    ///   it with a suitable layout;
    /// * the memory stays allocated and is not moved until this `Ndisapi` instance is dropped;
    /// * all access to the section meanwhile goes through raw pointers and follows the
    ///   synchronization protocol of the section header, because the driver writes to it.
    pub unsafe fn initialize_fast_io<const N: usize>(
        &self,
        fast_io_section: *mut FastIoSection<N>,
    ) -> Result<()> {
        let params = InitializeFastIoParams::new(fast_io_section).ok_or_else(invalid_parameter)?;

        // SAFETY: the caller guarantees that the section is valid and stays so until the driver
        // handle is closed.
        unsafe { self.control_in(IOCTL_NDISRD_INITIALIZE_FAST_IO, &params) }
    }

    /// This function is used to read packets from the NDIS filter driver. It does not consider
    /// the network interface and reads packets in an unsorted manner. The packets are stored
    /// in the provided buffer.
    ///
    /// # Type Parameters
    ///
    /// * `N`: The number of packets to read.
    ///
    /// # Arguments
    ///
    /// * `packets`: A mutable reference to an array of `Option<&mut IntermediateBuffer>` objects, where the
    ///   read packets will be stored. Each `Option<&mut IntermediateBuffer>` represents a slot for a packet.
    ///
    /// # Returns
    ///
    /// * `Result<usize>`: If successful, returns `Ok(usize)` with the number of packets read.
    ///   Otherwise, returns an error.
    ///
    /// # Errors
    ///
    /// Returns `ERROR_INVALID_PARAMETER` if the first slot is `None`. Only the slots before the first
    /// `None` are offered to the driver.
    pub fn read_packets_unsorted<const N: usize>(
        &self,
        packets: &mut [Option<&mut IntermediateBuffer>; N],
    ) -> Result<usize> {
        let packets_num = leading_packets(packets);
        if packets_num == 0 {
            return Err(invalid_parameter());
        }

        let mut request = UnsortedReadRequest::<N> {
            packets: Some(packets),
            packets_num: packets_num as u32,
        };

        // SAFETY: the leading `packets_num` slots refer to live, exclusively borrowed buffers, and
        // the driver changes nothing in the request itself but the packet counter.
        let bytes_returned =
            unsafe { self.control_inout(IOCTL_NDISRD_READ_PACKETS_UNSORTED, &mut request)? };

        checked_count(bytes_returned, request.packets_num, packets_num)
    }

    /// This function is used to send packets to the network adapters. It does not consider
    /// the order of the packets and sends them in an unsorted manner. The packets are taken
    /// from the provided buffer.
    ///
    /// # Type Parameters
    ///
    /// * `N`: The number of packets to send.
    ///
    /// # Arguments
    ///
    /// * `packets`: A reference to an array of `Option<&IntermediateBuffer>` objects, which contain
    ///   the packets to be sent. Each `Option<&IntermediateBuffer>` represents a slot for a packet.
    /// * `packets_num`: The number of packets to send from the array.
    ///
    /// # Returns
    ///
    /// * `Result<usize>`: If successful, returns `Ok(usize)` with the number of packets the driver
    ///   accepted. Otherwise, returns an error.
    ///
    /// A successful call can accept only part of the batch. The count is a tally: it is neither a
    /// completed prefix of `packets` nor an offset from which to retry, because rejected packets can
    /// be anywhere in the array.
    ///
    /// # Errors
    ///
    /// Returns `ERROR_INVALID_PARAMETER` if `packets_num` exceeds `N`, or if any of the first
    /// `packets_num` slots is `None`.
    pub fn send_packets_to_adapters_unsorted<const N: usize>(
        &self,
        packets: &[Option<&IntermediateBuffer>; N],
        packets_num: usize,
    ) -> Result<usize> {
        self.send_packets_unsorted(
            IOCTL_NDISRD_SEND_PACKET_TO_ADAPTER_UNSORTED,
            packets,
            packets_num,
        )
    }

    /// This function is used to send packets to the Microsoft TCP/IP protocol driver. It does not consider
    /// the order of the packets and sends them in an unsorted manner. The packets are taken
    /// from the provided buffer.
    ///
    /// # Type Parameters
    ///
    /// * `N`: The number of packets to send.
    ///
    /// # Arguments
    ///
    /// * `packets`: A reference to an array of `Option<&IntermediateBuffer>` objects, which contain
    ///   the packets to be sent. Each `Option<&IntermediateBuffer>` represents a slot for a packet.
    /// * `packets_num`: The number of packets to send from the array.
    ///
    /// # Returns
    ///
    /// * `Result<usize>`: If successful, returns `Ok(usize)` with the number of packets the driver
    ///   accepted. Otherwise, returns an error.
    ///
    /// A successful call can accept only part of the batch. The count is a tally: it is neither a
    /// completed prefix of `packets` nor an offset from which to retry, because rejected packets can
    /// be anywhere in the array.
    ///
    /// # Errors
    ///
    /// Returns `ERROR_INVALID_PARAMETER` if `packets_num` exceeds `N`, or if any of the first
    /// `packets_num` slots is `None`.
    pub fn send_packets_to_mstcp_unsorted<const N: usize>(
        &self,
        packets: &[Option<&IntermediateBuffer>; N],
        packets_num: usize,
    ) -> Result<usize> {
        self.send_packets_unsorted(
            IOCTL_NDISRD_SEND_PACKET_TO_MSTCP_UNSORTED,
            packets,
            packets_num,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsorted_reply_must_have_the_exact_request_size() {
        let size = size_of::<UnsortedSendRequest<1>>();
        assert_eq!(checked_count(size, 2, 2).unwrap(), 2);
        assert_eq!(checked_count(size, 0, 2).unwrap(), 0);
        assert!(checked_count(size - 1, 2, 2).is_err());
        assert!(checked_count(size + 1, 2, 2).is_err());
        assert!(checked_count(size, 3, 2).is_err());
    }
}
