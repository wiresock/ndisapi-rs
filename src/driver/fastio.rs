//! # Submodule: Fast I/O Structures
//!
//! This submodule provides Rust equivalents of several structures related to Fast I/O operations
//! for the NDISAPI Rust library used in communicating with the Windows Packet Filter driver.
//!
//! The structures in this submodule are related to Fast I/O sections, which include headers and packet data,
//! and are involved in read and write operations.
//!
//! For a detailed description of each structure, refer to their respective documentation within the
//! submodule.

use std::mem::size_of;

use super::base::*;

/// This structure contains the fields that make up the FastIoWriteUnion when accessed separately.
#[repr(C, packed)]
#[derive(Default, Copy, Clone)]
pub struct FastIoWriteUnionStruct {
    /// The number of packets
    pub number_of_packets: u16,
    /// Flag indicating whether a write operation is in progress
    pub write_in_progress_flag: u16,
}

/// This union represents a combined 32-bit field containing both the number of packets and a flag
/// indicating whether a write operation is in progress. It provides the option to access the fields individually
/// through the `split` field or the combined 32-bit value through the `join` field.
///
/// Rust equivalent for _FAST_IO_WRITE_UNION
#[repr(C, packed)]
#[derive(Copy, Clone)]
pub union FastIoWriteUnion {
    /// Separate access to the number of packets and write in progress flag
    pub split: FastIoWriteUnionStruct,
    /// Combined 32-bit representation of the number of packets and write in progress flag
    pub join: u32,
}

impl Default for FastIoWriteUnion {
    /// Initializes a new `FastIoWriteUnion` with default values for both the `join` field and the fields in the `split` structure.
    fn default() -> Self {
        FastIoWriteUnion { join: 0 }
    }
}

/// This structure is used as the header for the FastIoSection structure, containing the FastIoWriteUnion
/// and a flag indicating whether a read operation is in progress.
///
/// Rust equivalent for _FAST_IO_SECTION_HEADER
#[repr(C, packed)]
#[derive(Default, Copy, Clone)]
pub struct FastIoSectionHeader {
    /// Union containing the number of packets and write in progress flag
    pub fast_io_write_union: FastIoWriteUnion,
    /// Flag indicating whether a read operation is in progress
    pub read_in_progress_flag: u32,
}

/// This structure represents a Fast I/O section, which includes a FastIoSectionHeader and an array of IntermediateBuffer
/// structures. It is used to store information about packet data and the state of read and write operations.
///
/// Rust equivalent for _FAST_IO_SECTION
#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct FastIoSection<const N: usize> {
    /// Header containing the FastIoWriteUnion and read in progress flag
    pub fast_io_header: FastIoSectionHeader,
    /// Array of IntermediateBuffer structures for packet data
    pub fast_io_packets: [IntermediateBuffer; N],
}

impl<const N: usize> Default for FastIoSection<N> {
    // Initializes a new `FastIoSection<N>` with default values for its fields.
    // SAFETY: This structure is filled by information by NDIS filter driver.
    // Zero-initialized FastIoSection<N> is completely valid and ignored by the code.
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

/// A Rust struct that represents the parameters for fast I/O initialization.
///
/// Rust equivalent for _INITIALIZE_FAST_IO_PARAMS.
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct InitializeFastIoParams<const N: usize> {
    /// header_ptr: A mutable pointer to a FastIoSection of size N.
    pub header_ptr: *mut FastIoSection<N>,
    /// data_size: A u32 representing the size of the Fast I/O section in bytes, header included.
    pub data_size: u32,
}

impl<const N: usize> InitializeFastIoParams<N> {
    /// Describes `section` to the driver.
    ///
    /// Returns `None` if the pointer is null or not aligned to four bytes, the section holds no
    /// packets, or its size in bytes does not fit the request. The type is packed, so it does not
    /// guarantee the alignment that the interlocked operations on the section header need.
    pub(crate) fn new(section: *mut FastIoSection<N>) -> Option<Self> {
        if section.is_null() || !section.cast::<u32>().is_aligned() || N == 0 {
            return None;
        }
        Some(Self {
            header_ptr: section,
            data_size: u32::try_from(size_of::<FastIoSection<N>>()).ok()?,
        })
    }
}

/// A Rust struct that represents an unsorted read request.
///
/// Rust equivalent for _UNSORTED_READ_SEND_REQUEST.
#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct UnsortedSendRequest<'a, const N: usize> {
    /// packets: A pointer to an array of Option<&IntermediateBuffer> of size N.
    pub packets: Option<&'a [Option<&'a IntermediateBuffer>; N]>,
    /// packets_num: A u32 representing the number of packets in the request.
    pub packets_num: u32,
}

/// A Rust struct that represents an unsorted read/send request.
///
/// The request borrows the array exclusively, because the driver writes to the buffers.
///
/// Rust equivalent for _UNSORTED_READ_SEND_REQUEST.
#[repr(C, packed)]
pub struct UnsortedReadRequest<'a, 'b, const N: usize> {
    /// packets: A pointer to an array of Option<&mut IntermediateBuffer> of size N.
    pub packets: Option<&'a mut [Option<&'b mut IntermediateBuffer>; N]>,
    /// packets_num: A u32 representing the number of packets in the request.
    pub packets_num: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives the packed section the alignment that registration requires.
    #[repr(C, align(4))]
    struct Aligned<T>(T);

    #[test]
    fn fast_io_section_size_is_in_bytes() {
        assert_eq!(size_of::<FastIoSectionHeader>(), 8);

        let mut section = Aligned(FastIoSection::<2>::default());
        let params = InitializeFastIoParams::new(&raw mut section.0).unwrap();
        assert_eq!(
            { params.data_size } as usize,
            size_of::<FastIoSectionHeader>() + 2 * size_of::<IntermediateBuffer>()
        );
        assert!(InitializeFastIoParams::<2>::new(std::ptr::null_mut()).is_none());
    }

    #[test]
    fn fast_io_section_must_be_aligned_to_four_bytes() {
        let mut storage = Aligned([0u8; size_of::<FastIoSection<1>>() + 4]);
        let base = (&raw mut storage.0).cast::<u8>();

        for offset in 0..=4 {
            let section = base.wrapping_add(offset).cast::<FastIoSection<1>>();
            assert_eq!(
                InitializeFastIoParams::new(section).is_some(),
                offset % 4 == 0,
                "offset {offset}"
            );
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn layout_matches_driver_header() {
        assert_eq!(size_of::<FastIoSection<1>>(), 1574);
        assert_eq!(size_of::<InitializeFastIoParams<1>>(), 12);
        assert_eq!(size_of::<UnsortedReadRequest<1>>(), 12);
        assert_eq!(size_of::<UnsortedSendRequest<1>>(), 12);
    }
}
