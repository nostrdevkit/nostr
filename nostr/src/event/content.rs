use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use core::cmp::Ordering;
use core::hash::{Hash, Hasher};
use core::{fmt, str};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

// Contents up to this length are stored inline (cloning them is a memcpy and doesn't allocate)
const INLINE_CAP: usize = 22;

// Contents above this length are shared behind Arc (cloning them costs a reference count bump instead of a full copy)
const ATOMIC_THRESHOLD: usize = 400;

#[derive(Clone, Default)]
enum Repr {
    #[default]
    Empty,
    Inline {
        len: u8,
        bytes: [u8; INLINE_CAP],
    },
    Boxed(Box<str>),
    Atomic(Arc<str>),
}

impl Repr {
    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Empty => "",
            Self::Inline { len, bytes } => unsafe {
                str::from_utf8_unchecked(&bytes[..*len as usize])
            },
            Self::Boxed(content) => content,
            Self::Atomic(content) => content,
        }
    }
}

impl PartialEq for Repr {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for Repr {}

impl PartialOrd for Repr {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Repr {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl Hash for Repr {
    fn hash<H>(&self, state: &mut H)
    where
        H: Hasher,
    {
        self.as_str().hash(state);
    }
}

impl From<&str> for Repr {
    fn from(value: &str) -> Self {
        if value.is_empty() {
            Self::Empty
        } else if value.len() <= INLINE_CAP {
            let mut bytes: [u8; INLINE_CAP] = [0; INLINE_CAP];
            bytes[..value.len()].copy_from_slice(value.as_bytes());
            Self::Inline {
                len: value.len() as u8,
                bytes,
            }
        } else if value.len() <= ATOMIC_THRESHOLD {
            Self::Boxed(Box::from(value))
        } else {
            Self::Atomic(Arc::from(value))
        }
    }
}

/// An immutable, cheaply cloneable event content
///
/// This allocates only if the content is bigger than 22 bytes.
///
/// Contents between 23 and 400 bytes (both included) allocate on clones, while
/// contents up to 22 bytes and above 400 bytes don't.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Content(Repr);

impl fmt::Debug for Content {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for Content {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Content {
    /// A new empty content
    ///
    /// This doesn't allocate.
    #[inline]
    pub const fn new() -> Self {
        Self(Repr::Empty)
    }

    /// Construct from a static string
    #[inline]
    pub fn from_static(content: &'static str) -> Self {
        Self(Repr::from(content))
    }

    /// Get content as `&str`
    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Get content as `&[u8]`
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        self.as_str().as_bytes()
    }

    /// Returns the length of the content
    #[inline]
    pub fn len(&self) -> usize {
        self.as_str().len()
    }

    /// Returns `true` if the content has a length of zero bytes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.as_str().is_empty()
    }
}

impl From<String> for Content {
    #[inline]
    fn from(value: String) -> Self {
        Self(Repr::from(value.as_str()))
    }
}

impl From<&str> for Content {
    #[inline]
    fn from(value: &str) -> Self {
        Self(Repr::from(value))
    }
}

impl From<Box<str>> for Content {
    #[inline]
    fn from(value: Box<str>) -> Self {
        Self(Repr::Boxed(value))
    }
}

impl From<Arc<str>> for Content {
    #[inline]
    fn from(value: Arc<str>) -> Self {
        Self(Repr::Atomic(value))
    }
}

impl AsRef<str> for Content {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for Content {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Serialize for Content {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.as_str().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Content {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let content: String = Deserialize::deserialize(deserializer)?;
        Ok(Self::from(content))
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::string::ToString;

    use super::*;
    #[cfg(feature = "std")]
    use crate::test_utils::allocation_delta;

    const SHORT: &str = "abcdefghijklmnopqrst";

    fn heap_string(len: usize) -> String {
        "x".repeat(len)
    }

    #[test]
    fn empty_is_normalized() {
        assert_eq!(Content::new(), Content::from(""));
        assert_eq!(Content::from(String::new()), Content::new());
        assert!(Content::new().is_empty());
        assert_eq!(Content::new().len(), 0);
        assert_eq!(Content::new().as_str(), "");
    }

    #[test]
    fn eq_is_value_based() {
        let s = "same content, long enough to be heap allocated";
        assert_eq!(Content::from(s), Content::from(s.to_string()));
        assert_eq!(Content::from(s), Content::from(Box::<str>::from(s)));
        assert_ne!(Content::from(s), Content::from("other"));
    }

    #[test]
    fn hash_is_consistent_with_eq() {
        let mut set = BTreeSet::new();
        set.insert(Content::from(SHORT));
        assert!(set.contains(&Content::from(SHORT.to_string())));
    }

    #[test]
    fn ord_follows_the_string_value_across_variants() {
        let a = Content::from(format!("a{}", heap_string(ATOMIC_THRESHOLD)));
        let z = Content::from("z".repeat(INLINE_CAP));
        assert!(a < z);
        assert!(z > a);
    }

    #[test]
    fn as_bytes_matches_as_str() {
        let content = Content::from(SHORT);
        assert_eq!(content.as_bytes(), SHORT.as_bytes());
    }

    #[test]
    fn display_and_debug_show_the_content() {
        let content = Content::from(SHORT);
        assert_eq!(content.to_string(), SHORT);
        assert_eq!(format!("{content:?}"), format!("{SHORT:?}"));
    }

    #[test]
    #[cfg(feature = "std")]
    fn cloning_empty_and_inline_does_not_allocate() {
        let empty = Content::new();
        let inline = Content::from(SHORT);
        let heap = Content::from(heap_string(50));

        assert_eq!(allocation_delta(|| empty.clone()).1, 0);
        assert_eq!(allocation_delta(|| inline.clone()).1, 0);
        assert_eq!(allocation_delta(|| heap.clone()).1, 1);
    }

    #[test]
    #[cfg(feature = "std")]
    fn clone_allocation_contract() {
        let empty = Content::new();
        let inline = Content::from(SHORT);
        let boxed = Content::from(heap_string(INLINE_CAP + 1));
        let atomic = Content::from(heap_string(ATOMIC_THRESHOLD + 1));

        assert_eq!(allocation_delta(|| empty.clone()).1, 0);
        assert_eq!(allocation_delta(|| inline.clone()).1, 0);
        assert_eq!(allocation_delta(|| boxed.clone()).1, 1);
        assert_eq!(allocation_delta(|| atomic.clone()).1, 0);
    }

    #[test]
    fn repr_is_chosen_by_length() {
        assert!(matches!(Content::new().0, Repr::Empty));
        assert!(matches!(Content::from("").0, Repr::Empty));
        assert!(matches!(Content::from("a").0, Repr::Inline { .. }));
        assert!(matches!(
            Content::from(heap_string(INLINE_CAP)).0,
            Repr::Inline { .. }
        ));
        assert!(matches!(
            Content::from(heap_string(INLINE_CAP + 1)).0,
            Repr::Boxed(_)
        ));
        assert!(matches!(
            Content::from(heap_string(ATOMIC_THRESHOLD)).0,
            Repr::Boxed(_)
        ));
        assert!(matches!(
            Content::from(heap_string(ATOMIC_THRESHOLD + 1)).0,
            Repr::Atomic(_)
        ));
        assert!(matches!(
            Content::from(heap_string(ATOMIC_THRESHOLD + 1).as_str()).0,
            Repr::Atomic(_)
        ));
    }

    #[test]
    fn serde_roundtrip_across_reprs() {
        for s in [
            "",
            "a",
            SHORT,
            &heap_string(INLINE_CAP + 1),
            &heap_string(ATOMIC_THRESHOLD + 1),
        ] {
            let content = Content::from(s);
            let json = serde_json::to_string(&content).unwrap();
            assert_eq!(json, serde_json::to_string(s).unwrap());
            assert_eq!(serde_json::from_str::<Content>(&json).unwrap(), content);
        }
    }

    #[test]
    #[cfg(feature = "std")]
    fn parse_allocation_contract() {
        let inline = serde_json::to_string(SHORT).unwrap();
        let boxed = serde_json::to_string(&heap_string(INLINE_CAP + 1)).unwrap();
        let atomic = serde_json::to_string(&heap_string(ATOMIC_THRESHOLD + 1)).unwrap();

        assert_eq!(
            allocation_delta(|| serde_json::from_str::<Content>(&inline)).1,
            0
        );
        assert_eq!(
            allocation_delta(|| serde_json::from_str::<Content>(&boxed)).1,
            1
        );
        assert_eq!(
            allocation_delta(|| serde_json::from_str::<Content>(&atomic)).1,
            1
        );
    }
}

#[cfg(bench)]
mod benches {
    use test::{Bencher, black_box};

    use super::*;

    fn content_of_len(len: usize) -> String {
        "y".repeat(len)
    }

    #[bench]
    pub fn clone_content_empty(bh: &mut Bencher) {
        let content = Content::new();
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_content_inline_16b(bh: &mut Bencher) {
        let content = Content::from(content_of_len(16));
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_content_heap_200b(bh: &mut Bencher) {
        let content = Content::from(content_of_len(200));
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_content_heap_4kb(bh: &mut Bencher) {
        let content = Content::from(content_of_len(4096));
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_string_16b(bh: &mut Bencher) {
        let content = content_of_len(16);
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_string_200b(bh: &mut Bencher) {
        let content = content_of_len(200);
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_string_4kb(bh: &mut Bencher) {
        let content = content_of_len(4096);
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_boxed_200b(bh: &mut Bencher) {
        let content: Box<str> = Box::from(content_of_len(200).as_str());
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_boxed_4kb(bh: &mut Bencher) {
        let content: Box<str> = Box::from(content_of_len(4096).as_str());
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_arc_str_16b(bh: &mut Bencher) {
        let content: alloc::sync::Arc<str> = alloc::sync::Arc::from(content_of_len(16).as_str());
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_arc_str_200b(bh: &mut Bencher) {
        let content: alloc::sync::Arc<str> = alloc::sync::Arc::from(content_of_len(200).as_str());
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn clone_arc_str_4kb(bh: &mut Bencher) {
        let content: alloc::sync::Arc<str> = alloc::sync::Arc::from(content_of_len(4096).as_str());
        bh.iter(|| black_box(content.clone()));
    }

    #[bench]
    pub fn parse_content_inline_16b(bh: &mut Bencher) {
        let json = serde_json::to_string(&content_of_len(16)).unwrap();
        bh.iter(|| black_box(serde_json::from_str::<Content>(&json).unwrap()));
    }

    #[bench]
    pub fn parse_content_heap_200b(bh: &mut Bencher) {
        let json = serde_json::to_string(&content_of_len(200)).unwrap();
        bh.iter(|| black_box(serde_json::from_str::<Content>(&json).unwrap()));
    }

    #[bench]
    pub fn parse_content_heap_4kb(bh: &mut Bencher) {
        let json = serde_json::to_string(&content_of_len(4096)).unwrap();
        bh.iter(|| black_box(serde_json::from_str::<Content>(&json).unwrap()));
    }
}
