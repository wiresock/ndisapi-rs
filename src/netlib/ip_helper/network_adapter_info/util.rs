use windows::Win32::NetworkManagement::IpHelper::MIB_IPNET_ROW2;

/// Sets the `IsRouter` bit of the `MIB_IPNET_ROW2` structure to the given value.
///
/// # Safety
///
/// This function modifies a raw bitfield, which could lead to undefined behavior
/// if used improperly. Ensure that the `mib_row` pointer is valid and not aliased.
///
/// # Arguments
///
/// * `mib_row` - A mutable reference to the `MIB_IPNET_ROW2` structure.
/// * `value` - A boolean value indicating whether the `IsRouter` bit should be set or not.
pub unsafe fn set_is_router(mib_row: &mut MIB_IPNET_ROW2, value: bool) {
    if value {
        mib_row.Anonymous.Anonymous._bitfield |= 1 << 0;
    } else {
        mib_row.Anonymous.Anonymous._bitfield &= !(1 << 0);
    }
}

/// Sets the `IsUnreachable` bit of the `MIB_IPNET_ROW2` structure to the given value.
///
/// # Safety
///
/// This function modifies a raw bitfield, which could lead to undefined behavior
/// if used improperly. Ensure that the `mib_row` pointer is valid and not aliased.
///
/// # Arguments
///
/// * `mib_row` - A mutable reference to the `MIB_IPNET_ROW2` structure.
/// * `value` - A boolean value indicating whether the `IsUnreachable` bit should be set or not.
pub unsafe fn set_is_unreachable(mib_row: &mut MIB_IPNET_ROW2, value: bool) {
    if value {
        mib_row.Anonymous.Anonymous._bitfield |= 1 << 1;
    } else {
        mib_row.Anonymous.Anonymous._bitfield &= !(1 << 1);
    }
}

/// Stores a MAC address in the `PhysicalAddress` field of the `MIB_IPNET_ROW2` structure.
///
/// The field is larger than a MAC address, so only its leading bytes are written.
pub fn set_physical_address(mib_row: &mut MIB_IPNET_ROW2, hw_address: [u8; 6]) {
    mib_row.PhysicalAddress[..hw_address.len()].copy_from_slice(&hw_address);
    mib_row.PhysicalAddressLength = hw_address.len() as u32;
}

/// Returns the rows of an IP Helper table.
///
/// The tables are declared with a one-element array that stands for `num_entries` consecutive rows,
/// so indexing the array itself panics on every row but the first.
///
/// # Safety
///
/// `first_row` must point to `num_entries` consecutive, initialized rows that stay valid and
/// unmodified for the lifetime of the returned slice, and it must have been derived from a pointer to
/// the whole table rather than from a reference to its one-element array.
pub unsafe fn table_rows<'a, T>(first_row: *const [T; 1], num_entries: u32) -> &'a [T] {
    // SAFETY: guaranteed by the caller.
    unsafe { std::slice::from_raw_parts(first_row.cast(), num_entries as usize) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_address_fills_leading_bytes() {
        let mut row = MIB_IPNET_ROW2::default();
        set_physical_address(&mut row, [1, 2, 3, 4, 5, 6]);

        assert_eq!(row.PhysicalAddressLength, 6);
        assert_eq!(row.PhysicalAddress[..6], [1, 2, 3, 4, 5, 6]);
        assert!(row.PhysicalAddress[6..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn table_rows_reach_past_the_declared_array() {
        #[repr(C)]
        struct Table<const N: usize> {
            num_entries: u32,
            rows: [u64; N],
        }

        let storage = Table::<3> {
            num_entries: 3,
            rows: [10, 20, 30],
        };
        let table = std::ptr::from_ref(&storage).cast::<Table<1>>();

        // SAFETY: `table` points to three initialized rows that outlive the slice.
        let rows = unsafe { table_rows(&raw const (*table).rows, (*table).num_entries) };
        assert_eq!(rows, [10, 20, 30]);
    }
}
