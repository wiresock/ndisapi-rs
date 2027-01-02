//! # Submodule: Static filter functions
//!
//! This submodule provides methods for controlling the NDIS filter driver, including retrieving and setting
//! the static filter table, resetting the filter statistics, and resetting the static filter table. These
//! methods are parameterized by the size of the static filter table. The submodule is part of a larger module
//! (NDISAPI) that provides high-level API for the Windows packet Filter on Windows.
//!

use std::mem::size_of;

use windows::{
    core::Result,
    Win32::Foundation::{ERROR_INVALID_HANDLE, ERROR_NOT_SUPPORTED},
};

use super::defs::Version;
use super::io_control::{expect_bytes, invalid_data, invalid_parameter};
use super::Ndisapi;
use crate::driver::*;

/// The first driver version that uses the current layout of [`StaticFilter`].
///
/// Its rows are longer than those of earlier versions, which would read every row after the first
/// from the wrong offset and ignore the process ID and the unique filter ID.
const STATIC_FILTER_MIN_VERSION: Version = Version {
    major: 3,
    minor: 7,
    revision: 1,
};

/// Fails with `ERROR_NOT_SUPPORTED` if a driver of this version uses another [`StaticFilter`] layout.
fn check_static_filter_layout(version: &Version) -> Result<()> {
    if *version >= STATIC_FILTER_MIN_VERSION {
        Ok(())
    } else {
        Err(ERROR_NOT_SUPPORTED.into())
    }
}

impl Ndisapi {
    /// Checks that the running driver uses the same [`StaticFilter`] layout as this crate.
    fn require_static_filter_layout(&self) -> Result<()> {
        check_static_filter_layout(&self.get_version()?)
    }

    /// Reads the static filter table and checks that the reply describes only rows it contains.
    fn read_packet_filter_table<const N: usize>(
        &self,
        code: u32,
        filter_table: &mut StaticFilterTable<N>,
    ) -> Result<()> {
        self.require_static_filter_layout()?;

        // SAFETY: every byte pattern is a valid `StaticFilterTable`.
        let bytes_returned = unsafe { self.control_out(code, filter_table)? };

        if filter_table.is_reply_valid(bytes_returned) {
            Ok(())
        } else {
            Err(invalid_data())
        }
    }

    /// This function retrieves the static filter table from the NDIS filter driver and stores it in
    /// the provided `filter_table` argument.
    ///
    /// # Type Parameters
    ///
    /// * `N`: The size of the static filter table.
    ///
    /// # Arguments
    ///
    /// * `filter_table`: A mutable reference to a `StaticFilterTable<N>` object, which will store the
    ///   queried static filter table.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    ///
    /// # Errors
    ///
    /// Fails with `ERROR_NOT_SUPPORTED` if the driver is older than version 3.7.1.
    pub fn get_packet_filter_table<const N: usize>(
        &self,
        filter_table: &mut StaticFilterTable<N>,
    ) -> Result<()> {
        self.read_packet_filter_table(IOCTL_NDISRD_GET_PACKET_FILTERS, filter_table)
    }

    /// This function retrieves the static filter table from the NDIS filter driver, stores it in
    /// the provided `filter_table` argument, and resets the filter statistics.
    ///
    /// # Type Parameters
    ///
    /// * `N`: The size of the static filter table.
    ///
    /// # Arguments
    ///
    /// * `filter_table`: A mutable reference to a `StaticFilterTable<N>` object, which will store the
    ///   queried static filter table.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    ///
    /// # Errors
    ///
    /// Fails with `ERROR_NOT_SUPPORTED` if the driver is older than version 3.7.1.
    pub fn get_packet_filter_table_reset_stats<const N: usize>(
        &self,
        filter_table: &mut StaticFilterTable<N>,
    ) -> Result<()> {
        self.read_packet_filter_table(IOCTL_NDISRD_GET_PACKET_FILTERS_RESET_STATS, filter_table)
    }

    /// This function retrieves the size of the static filter table from the NDIS filter driver.
    ///
    /// # Returns
    ///
    /// * `Result<usize>`: If successful, returns the size of the static filter table as `Ok(usize)`.
    ///   Otherwise, returns an error.
    pub fn get_packet_filter_table_size(&self) -> Result<usize> {
        let mut size = 0u32;

        // SAFETY: every byte pattern is a valid `u32`.
        let bytes_returned =
            unsafe { self.control_out(IOCTL_NDISRD_GET_PACKET_FILTERS_TABLESIZE, &mut size)? };
        // Without this check, the initial value would pass for an empty table.
        expect_bytes(bytes_returned, size_of::<u32>())?;

        Ok(size as usize)
    }

    /// This function resets the static filter table in the NDIS filter driver, effectively
    /// removing all filters from the table.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn reset_packet_filter_table(&self) -> Result<()> {
        self.control(IOCTL_NDISRD_RESET_PACKET_FILTERS)
    }

    /// This function takes a static filter table and sets it as the current filter table
    /// in the NDIS filter driver.
    ///
    /// # Type Parameters
    ///
    /// * `N`: The number of filters in the static filter table.
    ///
    /// # Arguments
    ///
    /// * `filter_table: &StaticFilterTable<N>`: A reference to the static filter table to be loaded.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    ///
    /// # Errors
    ///
    /// Fails with `ERROR_NOT_SUPPORTED` if the driver is older than version 3.7.1.
    pub fn set_packet_filter_table<const N: usize>(
        &self,
        filter_table: &StaticFilterTable<N>,
    ) -> Result<()> {
        let size = filter_table.request_size().ok_or_else(invalid_parameter)?;

        // `request_size` has checked that the table holds that many rows.
        let rows = filter_table.table_size as usize;
        if !(0..rows).all(|row| filter_table.static_filters[row].is_adapter_valid()) {
            return Err(ERROR_INVALID_HANDLE.into());
        }

        self.require_static_filter_layout()?;

        // SAFETY: `request_size` never exceeds the size of the table, which contains no pointers.
        unsafe { self.control_in_sized(IOCTL_NDISRD_SET_PACKET_FILTERS, filter_table, size) }
    }

    /// Adds a single static filter to the front (highest priority) of the static packet filter
    /// list in the NDIS filter driver.
    ///
    /// # Arguments
    ///
    /// * `filter`: A reference to the [`StaticFilter`] to be added.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    ///
    /// # Errors
    ///
    /// Fails with `ERROR_NOT_SUPPORTED` if the driver is older than version 3.7.1.
    pub fn add_packet_filter_front(&self, filter: &StaticFilter) -> Result<()> {
        if !filter.is_adapter_valid() {
            return Err(ERROR_INVALID_HANDLE.into());
        }

        self.require_static_filter_layout()?;

        // SAFETY: the request contains no pointers.
        unsafe { self.control_in(IOCTL_NDISRD_ADD_PACKET_FILTER_FRONT, filter) }
    }

    /// Adds a single static filter to the back (lowest priority) of the static packet filter
    /// list in the NDIS filter driver.
    ///
    /// # Arguments
    ///
    /// * `filter`: A reference to the [`StaticFilter`] to be added.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    ///
    /// # Errors
    ///
    /// Fails with `ERROR_NOT_SUPPORTED` if the driver is older than version 3.7.1.
    pub fn add_packet_filter_back(&self, filter: &StaticFilter) -> Result<()> {
        if !filter.is_adapter_valid() {
            return Err(ERROR_INVALID_HANDLE.into());
        }

        self.require_static_filter_layout()?;

        // SAFETY: the request contains no pointers.
        unsafe { self.control_in(IOCTL_NDISRD_ADD_PACKET_FILTER_BACK, filter) }
    }

    /// Inserts a single static filter at the specified zero-based position in the static
    /// packet filter list in the NDIS filter driver.
    ///
    /// # Arguments
    ///
    /// * `filter`: A reference to the [`StaticFilter`] to be inserted.
    /// * `position`: The zero-based position at which to insert the filter. Lower positions have
    ///   higher priority because filters are processed in ascending order.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    ///
    /// # Errors
    ///
    /// Fails with `ERROR_NOT_SUPPORTED` if the driver is older than version 3.7.1.
    pub fn insert_packet_filter(&self, filter: &StaticFilter, position: u32) -> Result<()> {
        if !filter.is_adapter_valid() {
            return Err(ERROR_INVALID_HANDLE.into());
        }

        self.require_static_filter_layout()?;

        let driver_data = StaticFilterWithPosition::new(*filter, position);

        // SAFETY: the request contains no pointers.
        unsafe { self.control_in(IOCTL_NDISRD_INSERT_FILTER_BY_INDEX, &driver_data) }
    }

    /// Removes the static filter at the given zero-based index from the static packet filter
    /// list in the NDIS filter driver.
    ///
    /// # Arguments
    ///
    /// * `filter_index`: The zero-based index of the filter to remove.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn remove_packet_filter(&self, filter_index: u32) -> Result<()> {
        // SAFETY: the request contains no pointers.
        unsafe { self.control_in(IOCTL_NDISRD_REMOVE_FILTER_BY_INDEX, &filter_index) }
    }

    /// Deletes the static filter with the given unique ID from the static packet filter list in the
    /// NDIS filter driver.
    ///
    /// Unlike the index expected by [`Self::remove_packet_filter`], the ID does not change when other
    /// filters are inserted or removed.
    ///
    /// # Arguments
    ///
    /// * `filter_id`: The ID assigned to the filter with [`StaticFilter::with_unique_filter_id`].
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn delete_packet_filter_by_id(&self, filter_id: u64) -> Result<()> {
        // SAFETY: the request contains no pointers.
        unsafe { self.control_in(IOCTL_NDISRD_DELETE_FILTER_BY_ID, &filter_id) }
    }

    /// Sets the state of the packet filter cache in the NDIS filter driver.
    ///
    /// The packet filter cache is used to improve performance by caching packet filter lookups.
    /// Disabling it may be useful for debugging or when the most up-to-date filter information
    /// is required.
    ///
    /// # Arguments
    ///
    /// * `state`: `true` to enable the packet filter cache, `false` to disable it.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn set_packet_filter_cache_state(&self, state: bool) -> Result<()> {
        let state: u32 = state as u32;

        // SAFETY: the request contains no pointers.
        unsafe { self.control_in(IOCTL_NDISRD_SET_FILTER_CACHE_STATE, &state) }
    }

    /// Enables the packet filter cache in the NDIS filter driver.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn enable_packet_filter_cache(&self) -> Result<()> {
        self.set_packet_filter_cache_state(true)
    }

    /// Disables the packet filter cache in the NDIS filter driver.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn disable_packet_filter_cache(&self) -> Result<()> {
        self.set_packet_filter_cache_state(false)
    }

    /// Sets the state of the packet fragment cache in the NDIS filter driver.
    ///
    /// The packet fragment cache caches packet fragments to improve packet processing
    /// performance. Disabling it may be useful for debugging or in scenarios where caching
    /// is not desirable.
    ///
    /// # Arguments
    ///
    /// * `state`: `true` to enable the packet fragment cache, `false` to disable it.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn set_packet_fragment_cache_state(&self, state: bool) -> Result<()> {
        let state: u32 = state as u32;

        // SAFETY: the request contains no pointers.
        unsafe { self.control_in(IOCTL_NDISRD_SET_FRAGMENT_CACHE_STATE, &state) }
    }

    /// Enables the packet fragment cache in the NDIS filter driver.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn enable_packet_fragment_cache(&self) -> Result<()> {
        self.set_packet_fragment_cache_state(true)
    }

    /// Disables the packet fragment cache in the NDIS filter driver.
    ///
    /// # Returns
    ///
    /// * `Result<()>`: If successful, returns `Ok(())`. Otherwise, returns an error.
    pub fn disable_packet_fragment_cache(&self) -> Result<()> {
        self.set_packet_fragment_cache_state(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_filters_require_the_extended_layout() {
        let check = |major, minor, revision| {
            check_static_filter_layout(&Version {
                major,
                minor,
                revision,
            })
        };

        for (minor, revision) in [(4, 8), (6, 2), (7, 0)] {
            assert_eq!(check(3, minor, revision), Err(ERROR_NOT_SUPPORTED.into()));
        }
        for (minor, revision) in [(7, 1), (8, 0), (8, 4)] {
            assert_eq!(check(3, minor, revision), Ok(()));
        }
        assert_eq!(check(4, 0, 0), Ok(()));
    }
}
