use alloc::string::String;
use alloc::vec::Vec;

use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};

use super::entry::TagEntry;
use super::field::TagField;
use super::writer::{TagWriter, WriteTag};
use crate::event::Tags;

/// A mutable tags collection under construction.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TagsMut {
    entries: Vec<TagEntry>,
    fields: Vec<TagField>,
    text: String,
}

impl TagsMut {
    /// Construct a new empty collection.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a new empty collection with at least the specified capacity
    /// (as number of tags).
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            fields: Vec::new(),
            text: String::new(),
        }
    }

    #[inline]
    pub(super) fn from_parts(entries: Vec<TagEntry>, fields: Vec<TagField>, text: String) -> Self {
        Self {
            entries,
            fields,
            text,
        }
    }

    /// How many tags.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if the collection is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Reserves capacity for at least `additional` more tag to be inserted in the collection.
    ///
    /// Does nothing if capacity is already sufficient.
    #[inline]
    pub fn reserve(&mut self, additional: usize) {
        self.entries.reserve(additional);
    }

    #[inline]
    pub(super) fn reserve_fields(&mut self, additional: usize) {
        self.fields.reserve(additional);
    }

    #[inline]
    pub(super) fn reserve_text(&mut self, additional: usize) {
        self.text.reserve(additional);
    }

    #[inline]
    pub(super) fn push_entry(&mut self, entry: TagEntry) {
        self.entries.push(entry);
    }

    #[inline]
    pub(super) fn push_field(&mut self, field: TagField) {
        self.fields.push(field);
    }

    #[inline]
    pub(super) fn push_text(&mut self, text: &str) {
        self.text.push_str(text);
    }

    #[inline]
    pub(super) fn text_len(&self) -> usize {
        self.text.len()
    }

    /// Removes all the values.
    ///
    /// Note that this method has no effect on the allocated capacity.
    #[inline]
    pub fn clear(&mut self) {
        self.entries.clear();
        self.fields.clear();
        self.text.clear();
    }

    #[inline]
    pub(super) fn begin(&mut self) -> TagWriter<'_> {
        let first_field: u32 = self.fields.len() as u32;
        TagWriter::new_tags(self, first_field)
    }

    /// Write a tag.
    ///
    /// Returns `true` if the tag has been written, otherwise `false` (empty tag).
    #[inline]
    pub fn push<T>(&mut self, tag: T) -> bool
    where
        T: WriteTag,
    {
        let mut tx: TagWriter<'_> = self.begin();
        tag.write(&mut tx);
        tx.end()
    }

    /// Removes the last added tag.
    pub fn pop(&mut self) {
        let Some(entry) = self.entries.pop() else {
            return;
        };

        let Some(first_field) = self.fields.drain(entry.first_field() as usize..).next() else {
            return;
        };

        self.text.truncate(first_field.start());
    }

    /// Freeze the collection into an immutable, cheaply cloneable [`Tags`].
    ///
    /// The collection is not consumed, so it can be efficiently reused for
    /// building other tags, after clearing it with [`TagsMut::clear`].
    #[inline]
    pub fn freeze(&self) -> Tags {
        Tags::from_parts(&self.entries, &self.fields, &self.text)
    }
}

impl<T> From<T> for TagsMut
where
    T: WriteTag,
{
    fn from(tag: T) -> Self {
        let mut tags: TagsMut = TagsMut::with_capacity(1);
        tags.push(tag);
        tags
    }
}

impl<T> Extend<T> for TagsMut
where
    T: WriteTag,
{
    fn extend<I>(&mut self, iter: I)
    where
        I: IntoIterator<Item = T>,
    {
        for tag in iter {
            self.push(tag);
        }
    }
}

impl<T> FromIterator<T> for TagsMut
where
    T: WriteTag,
{
    fn from_iter<I>(iter: I) -> Self
    where
        I: IntoIterator<Item = T>,
    {
        let mut tags: Self = Self::new();
        tags.extend(iter);
        tags
    }
}

impl Serialize for TagsMut {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        // TODO: remove this freeze
        for tag in self.freeze().iter() {
            seq.serialize_element(&tag)?;
        }
        seq.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_push_and_pop() {
        let mut tags: TagsMut = TagsMut::new();

        assert!(tags.entries.is_empty());
        assert!(tags.fields.is_empty());
        assert!(tags.text.is_empty());

        tags.push(["t", "nostrdevkit"]);

        assert_eq!(tags.entries.len(), 1);
        assert_eq!(tags.fields.len(), 2);
        assert_eq!(tags.text, "tnostrdevkit");

        tags.push(["t", "rust"]);

        assert_eq!(tags.entries.len(), 2);
        assert_eq!(tags.fields.len(), 4);
        assert_eq!(tags.text, "tnostrdevkittrust");

        tags.pop();

        assert_eq!(tags.entries.len(), 1);
        assert_eq!(tags.fields.len(), 2);
        assert_eq!(tags.text, "tnostrdevkit");

        tags.pop();

        assert!(tags.entries.is_empty());
        assert!(tags.fields.is_empty());
        assert!(tags.text.is_empty());
    }
}
