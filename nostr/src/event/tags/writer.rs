use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::num::NonZeroU32;
use core::str;

use super::entry::TagEntry;
use super::field::TagField;
use super::mutable::TagsMut;

/// One decimal-pushing method per integer type, with native-width arithmetic
/// and a buffer sized for that type's worst case.
macro_rules! define_push_uint {
    ($($name:ident($t:ty) => $max_digits:literal;)*) => {
        $(
            #[doc = "Push a tag field with the decimal representation of `value`"]
            pub fn $name(&mut self, value: $t) {
                let mut buf: [u8; $max_digits] = [0; $max_digits];

                if value == 0 {
                    self.push_str("0");
                    return;
                }

                // Extracts digits least-significant first, filling the buffer backwards.
                let mut rest: $t = value;
                let mut start: usize = buf.len();
                while rest > 0 {
                    start -= 1;
                    buf[start] = b'0' + (rest % 10) as u8;
                    rest /= 10;
                }

                // SAFETY: the buffer contains only ASCII digits
                let field: &str = unsafe { str::from_utf8_unchecked(&buf[start..]) };
                self.push_str(field);
            }
        )*
    };
}

enum TagSink<'a> {
    /// Write into the [`TagsMut`] collection
    Tags {
        // The collection the tag is being staged into.
        tags: &'a mut TagsMut,
        // First field index of the tag being staged.
        first_field: u32,
        // How many fields staged so far for this tag.
        n_fields: u32,
    },
    /// Write into a single raw tag
    Raw(&'a mut Vec<String>),
}

/// The writer of the fields of a tag.
pub struct TagWriter<'a> {
    sink: TagSink<'a>,
}

impl<'a> TagWriter<'a> {
    #[inline]
    pub(crate) fn new_raw(raw: &'a mut Vec<String>) -> Self {
        Self {
            sink: TagSink::Raw(raw),
        }
    }

    #[inline]
    pub(crate) fn new_tags(tags: &'a mut TagsMut, first_field: u32) -> Self {
        Self {
            sink: TagSink::Tags {
                tags,
                first_field,
                n_fields: 0,
            },
        }
    }

    /// Reserves capacity for at least `additional` more fields to be inserted in the tag.
    ///
    /// Does nothing if capacity is already sufficient.
    pub fn reserve(&mut self, additional: usize) {
        match &mut self.sink {
            TagSink::Tags { tags, .. } => {
                tags.reserve_fields(additional);
            }
            TagSink::Raw(raw) => {
                raw.reserve(additional);
            }
        }
    }

    /// Push a tag field string
    pub fn push_str(&mut self, field: &str) {
        match &mut self.sink {
            TagSink::Tags { tags, n_fields, .. } => {
                let start: u32 = tags.text_len() as u32;
                let len: u32 = field.len() as u32;
                tags.push_field(TagField::new(start, len));
                tags.push_text(field);
                *n_fields += 1;
            }
            TagSink::Raw(raw) => raw.push(field.to_string()),
        }
    }

    /// Appends `bytes` as a new field, encoded as lowercase hex.
    pub fn push_hex(&mut self, bytes: &[u8]) {
        match &mut self.sink {
            TagSink::Tags { tags, n_fields, .. } => {
                let start: u32 = tags.text_len() as u32;
                let len: usize = bytes.len() * 2;

                tags.reserve_text(len);

                let mut buf: [u8; 64] = [0; 64];

                for chunk in bytes.chunks(32) {
                    let n: usize = chunk.len();
                    faster_hex::hex_encode(chunk, &mut buf[..n * 2])
                        .expect("buffer size is correct");
                    let value: &str = unsafe { str::from_utf8_unchecked(&buf[..n * 2]) };
                    tags.push_text(value);
                }

                tags.push_field(TagField::new(start, len as u32));
                *n_fields += 1;
            }
            TagSink::Raw(raw) => {
                let encoded: String = faster_hex::hex_string(bytes);
                raw.push(encoded);
            }
        }
    }

    define_push_uint! {
        push_u8(u8)     => 3;  // u8::MAX   = 255
        push_u16(u16)   => 5;  // u16::MAX  = 65_535
        push_u32(u32)   => 10; // u32::MAX  = 4_294_967_295
        push_u64(u64)   => 20; // u64::MAX  = 18_446_744_073_709_551_615
        push_u128(u128) => 39; // u128::MAX = 340_282_366_920_938_463_463_374_607_431_768_211_455
    }

    /// Close the tag being staged.
    ///
    /// Returns `false` if no field was staged (empty tag).
    pub(super) fn end(self) -> bool {
        match self.sink {
            TagSink::Tags {
                tags,
                first_field,
                n_fields,
                ..
            } => {
                let Some(n_fields) = NonZeroU32::new(n_fields) else {
                    return false;
                };

                let entry: TagEntry = TagEntry {
                    first_field,
                    n_fields,
                };

                tags.push_entry(entry);

                true
            }
            TagSink::Raw(raw) => !raw.is_empty(),
        }
    }
}

/// A tag that can be written into a [`TagsMut`].
pub trait WriteTag {
    /// Write the fields of the tag, in order, into the writer.
    fn write(self, tx: &mut TagWriter<'_>);
}

impl<I, S> WriteTag for I
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    #[inline]
    fn write(self, tx: &mut TagWriter<'_>) {
        let iter = self.into_iter();

        let (len, _) = iter.size_hint();

        tx.reserve(len);

        for field in iter {
            tx.push_str(field.as_ref());
        }
    }
}
