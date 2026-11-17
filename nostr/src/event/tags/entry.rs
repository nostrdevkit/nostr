use core::mem;
use core::num::{NonZeroU32, NonZeroUsize};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct TagEntry {
    // Position of the first field
    first_field: u32,
    n_fields: u32,
}

impl TagEntry {
    pub(super) const SIZE: usize = size_of::<Self>();

    #[inline]
    pub(super) fn new(first_field: u32, n_fields: NonZeroU32) -> Self {
        Self {
            first_field,
            n_fields: n_fields.get(),
        }
    }

    #[inline]
    pub(super) fn from_ne_bytes(bytes: [u8; Self::SIZE]) -> Self {
        unsafe { mem::transmute(bytes) }
    }

    #[inline]
    pub(super) fn first_field(&self) -> u32 {
        self.first_field
    }

    #[inline]
    pub(super) fn n_fields(&self) -> Option<NonZeroUsize> {
        let n: usize = self.n_fields.try_into().ok()?;
        NonZeroUsize::new(n)
    }
}
