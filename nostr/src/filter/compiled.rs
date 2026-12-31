use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{Filter, MatchEventOptions, SingleLetterTag};

const LINEAR_MAX: usize = 16;

/// Matchable event against a [`CompiledFilter`]
pub trait MatchableEvent {
    /// Event ID
    fn id(&self) -> &[u8; 32];

    /// Event public key author
    fn author(&self) -> &[u8; 32];

    /// Event kind
    fn kind(&self) -> u16;

    /// Event creation timestamp (seconds)
    fn created_at(&self) -> u64;

    /// Event content as bytes
    fn content(&self) -> &[u8];

    /// Whether the tags are empty
    fn empty_tags(&self) -> bool;

    /// An iterator of single-letters and content (indexes 0 and 1 of each tag)
    fn tags_iter(&self) -> impl Iterator<Item = (SingleLetterTag, &str)>;
}

#[derive(Debug, PartialEq, Eq, Hash)]
enum State<T> {
    All,
    /// A SORTED vector, used for binary search.
    Set(Vec<T>),
}

impl<T> State<T>
where
    T: PartialEq + Ord,
{
    fn new<I>(keys: I) -> Self
    where
        I: IntoIterator<Item = T>,
    {
        let mut v: Vec<T> = keys.into_iter().collect();
        v.sort_unstable();
        v.dedup();
        Self::Set(v)
    }

    #[inline]
    fn is_all(&self) -> bool {
        matches!(self, Self::All)
    }

    #[inline]
    fn test(&self, key: &T) -> bool {
        match self {
            Self::All => true,
            Self::Set(v) => {
                if v.len() <= LINEAR_MAX {
                    v.iter().any(|k| k == key)
                } else {
                    v.binary_search(key).is_ok()
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct TagValues(Box<[Box<str>]>);

impl TagValues {
    #[inline]
    fn test(&self, val: &str) -> bool {
        self.0.iter().any(|v| v.as_ref() == val)
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
enum Search {
    MatchAll,
    Needle(Box<[u8]>),
}

impl Search {
    #[inline]
    fn is_match_all(&self) -> bool {
        matches!(self, Self::MatchAll)
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
enum Repr {
    AlwaysMatch,
    Conditions {
        ids: State<[u8; 32]>,
        authors: State<[u8; 32]>,
        kinds: State<u16>,
        since: Option<u64>,
        until: Option<u64>,
        /// Bitmask of required letters
        letters: u64,
        /// Query sorted per bit
        tag_queries: Vec<(u32, TagValues)>,
        search: Search,
    },
}

/// A compiled [`Filter`] for faster event matching.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct CompiledFilter(Repr);

impl CompiledFilter {
    pub(super) fn new(filter: &Filter, opts: MatchEventOptions) -> Self {
        if filter.is_empty() {
            return Self(Repr::AlwaysMatch);
        }

        let ids: State<[u8; 32]> = match (&filter.ids, opts.id) {
            (Some(ids), true) if !ids.is_empty() => State::new(ids.iter().map(|id| id.to_bytes())),
            _ => State::All,
        };

        let authors: State<[u8; 32]> = match (&filter.authors, opts.author) {
            (Some(a), true) if !a.is_empty() => State::new(a.iter().map(|pk| pk.to_bytes())),
            _ => State::All,
        };

        let kinds: State<u16> = match (&filter.kinds, opts.kind) {
            (Some(k), true) if !k.is_empty() => State::new(k.iter().map(|k| k.as_u16())),
            _ => State::All,
        };

        let mut letters: u64 = 0;
        let mut tag_queries: Vec<(u32, TagValues)> = Vec::with_capacity(filter.generic_tags.len());

        if opts.tags {
            for (letter, values) in &filter.generic_tags {
                let bit: u32 = letter_bit(*letter);

                let vals: Box<[Box<str>]> = values.iter().map(|v| v.as_str().into()).collect();

                tag_queries.push((bit, TagValues(vals)));

                letters |= 1u64 << bit;
            }
            tag_queries.sort_unstable_by_key(|(bit, _)| *bit);
        }

        let search: Search = match (&filter.search, opts.nip50) {
            (Some(q), true) if q.trim().is_empty() => Search::MatchAll,
            (Some(q), true) => Search::Needle(q.as_bytes().into()),
            // search is off, so match all
            _ => Search::MatchAll,
        };

        let since: Option<u64> = if opts.since {
            filter.since.map(|t| t.as_secs())
        } else {
            None
        };

        let until: Option<u64> = if opts.until {
            filter.until.map(|t| t.as_secs())
        } else {
            None
        };

        if ids.is_all()
            && authors.is_all()
            && kinds.is_all()
            && since.is_none()
            && until.is_none()
            && letters == 0
            && tag_queries.is_empty()
            && search.is_match_all()
        {
            return Self(Repr::AlwaysMatch);
        }

        Self(Repr::Conditions {
            ids,
            authors,
            kinds,
            since,
            until,
            letters,
            tag_queries,
            search,
        })
    }

    /// Check whether the event matches the filter
    #[inline]
    pub fn matches<T>(&self, event: &T) -> bool
    where
        T: MatchableEvent,
    {
        match &self.0 {
            Repr::AlwaysMatch => true,
            Repr::Conditions {
                ids,
                authors,
                kinds,
                since,
                until,
                letters,
                tag_queries,
                search,
            } => {
                if !ids.test(event.id()) {
                    return false;
                }

                if !authors.test(event.author()) {
                    return false;
                }

                if !kinds.test(&event.kind()) {
                    return false;
                }

                if let Some(since) = &since {
                    if event.created_at() < *since {
                        return false;
                    }
                }

                if let Some(until) = &until {
                    if event.created_at() > *until {
                        return false;
                    }
                }

                if !tags_match(*letters, tag_queries, event) {
                    return false;
                }

                match &search {
                    Search::MatchAll => true,
                    Search::Needle(q) => event
                        .content()
                        .windows(q.len())
                        .any(|w| w.eq_ignore_ascii_case(q)),
                }
            }
        }
    }
}

#[inline]
fn tags_match<T>(letters: u64, tag_queries: &[(u32, TagValues)], event: &T) -> bool
where
    T: MatchableEvent,
{
    if letters == 0 {
        return true;
    }

    if event.empty_tags() {
        return false;
    }

    let mut pending: u64 = letters;

    for (letter, val) in event.tags_iter() {
        let bit: u32 = letter_bit(letter);

        if pending & (1u64 << bit) == 0 {
            continue;
        }

        for (qbit, values) in tag_queries {
            if *qbit == bit && values.test(val) {
                pending &= !(1u64 << bit);
                if pending == 0 {
                    return true;
                }
                break;
            }
        }
    }

    pending == 0
}

/// 'a'..'z' -> 0..25, 'A'..'Z' -> 26..51
#[inline]
pub(super) fn letter_bit(letter: SingleLetterTag) -> u32 {
    let c: char = letter.as_char();
    let base: u32 = (c.to_ascii_lowercase() as u32) - ('a' as u32);
    if c.is_ascii_lowercase() {
        base
    } else {
        base + 26
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::string::String;
    use core::str::FromStr;

    use super::*;
    use crate::event::{Event, EventId, Kind, Signature, Tags};
    use crate::key::PublicKey;
    use crate::prelude::{Nip01Tag, Timestamp};

    #[test]
    fn test_always_match() {
        let filter = Filter::new();
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(matches!(compiled.0, Repr::AlwaysMatch));

        let filter = Filter {
            ids: Some(BTreeSet::new()),
            authors: Some(BTreeSet::new()),
            kinds: Some(BTreeSet::new()),
            search: Some(String::new()),
            since: None,
            until: None,
            limit: None,
            generic_tags: Default::default(),
        };
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(matches!(compiled.0, Repr::AlwaysMatch));
    }

    #[test]
    fn test_match_event() {
        let event_id =
            EventId::from_hex("70b10f70c1318967eddf12527799411b1a9780ad9c43858f5e5fcd45486a13a5")
                .unwrap();
        let pubkey =
            PublicKey::from_str("379e863e8357163b5bce5d2688dc4f1dcc2d505222fb8d74db600f30535dfdfe")
                .unwrap();
        let event =
            Event::new(
                event_id,
                pubkey,
                Timestamp::from(1612809991),
                Kind::TextNote,
                [
                    Nip01Tag::public_key(PublicKey::from_str("b2d670de53b27691c0c3400225b65c35a26d06093bcc41f48ffc71e0907f9d4a").unwrap()),
                    Nip01Tag::event(EventId::from_hex("7469af3be8c8e06e1b50ef1caceba30392ddc0b6614507398b7d7daa4c218e96").unwrap()),
                ],
                "test",
                Signature::from_str("273a9cd5d11455590f4359500bccb7a89428262b96b3ea87a756b770964472f8c3e87f5d5e64d8d2e859a71462a3f477b554565c4f2f326cb01dd7620db71502").unwrap(),
            );
        let event_with_empty_tags: Event = Event::new(
            event_id,
            pubkey,
            Timestamp::from(1612809992),
            Kind::TextNote,
            Tags::new(),
            "test",
            Signature::from_str("273a9cd5d11455590f4359500bccb7a89428262b96b3ea87a756b770964472f8c3e87f5d5e64d8d2e859a71462a3f477b554565c4f2f326cb01dd7620db71502").unwrap(),
        );

        // ID match
        let filter: Filter = Filter::new().id(event_id);
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(compiled.matches(&event));

        // Not match (kind)
        let filter: Filter = Filter::new().id(event_id).kind(Kind::Metadata);
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(!compiled.matches(&event));

        // Match (author, kind and since)
        let filter: Filter = Filter::new()
            .author(pubkey)
            .kind(Kind::TextNote)
            .since(Timestamp::from(1612808000));
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(compiled.matches(&event));

        // Not match (since)
        let filter: Filter = Filter::new()
            .author(pubkey)
            .kind(Kind::TextNote)
            .since(Timestamp::from(1700000000));
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(!compiled.matches(&event));

        // Match (#p tag and kind)
        let filter: Filter = Filter::new()
            .pubkey(
                PublicKey::from_str(
                    "b2d670de53b27691c0c3400225b65c35a26d06093bcc41f48ffc71e0907f9d4a",
                )
                .unwrap(),
            )
            .kind(Kind::TextNote);
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(compiled.matches(&event));

        // Match (tags)
        let filter: Filter = Filter::new()
            .pubkey(
                PublicKey::from_str(
                    "b2d670de53b27691c0c3400225b65c35a26d06093bcc41f48ffc71e0907f9d4a",
                )
                .unwrap(),
            )
            .event(
                EventId::from_hex(
                    "7469af3be8c8e06e1b50ef1caceba30392ddc0b6614507398b7d7daa4c218e96",
                )
                .unwrap(),
            );
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(compiled.matches(&event));

        // Match (tags)
        let filter: Filter = Filter::new().events(vec![
            EventId::from_hex("7469af3be8c8e06e1b50ef1caceba30392ddc0b6614507398b7d7daa4c218e96")
                .unwrap(),
            EventId::from_hex("70b10f70c1318967eddf12527799411b1a9780ad9c43858f5e5fcd45486a13a5")
                .unwrap(),
        ]);
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(compiled.matches(&event));

        // Not match (tags)
        let filter: Filter = Filter::new().events(vec![
            EventId::from_hex("70b10f70c1318967eddf12527799411b1a9780ad9c43858f5e5fcd45486a13a5")
                .unwrap(),
        ]);
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(!compiled.matches(&event));

        // Not match (tags filter for events with empty tags)
        let filter: Filter = Filter::new().hashtag("this-should-not-match");
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(!compiled.matches(&event));
        assert!(!compiled.matches(&event_with_empty_tags));

        // Test match search
        let filter: Filter = Filter::new().search("test");
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(compiled.matches(&event));
    }

    #[test]
    fn test_filter_search_match_event() {
        let json: &str = r#"{
              "id": "3d1e30c357eba92568ba67138f9a508d29b306e5254952ee4d7c8039bd4a48fa",
              "pubkey": "68d81165918100b7da43fc28f7d1fc12554466e1115886b9e7bb326f65ec4272",
              "created_at": 1711027680,
              "kind": 0,
              "tags": [
                [
                  "alt",
                  "User profile for Yuki Kishimoto"
                ],
                [
                  "i",
                  "github:yukibtc",
                  "69d9980b6e6b5d77a3e1e369ccaca9ba"
                ]
              ],
              "content": "{\"banner\":\"https://i.imgur.com/f1h1GgJ.jpg\",\"website\":\"https://yukikishimoto.com\",\"nip05\":\"_@yukikishimoto.com\",\"picture\":\"https://yukikishimoto.com/images/avatar.jpg\",\"lud16\":\"pay@yukikishimoto.com\",\"display_name\":\"Yuki Kishimoto\",\"about\":\"GitHub: https://github.com/yukibtc\\nPGP: 86F3 105A DFA8 AB58 7268  DCD7 8D3D CD04 2496 19D1\",\"name\":\"Yuki Kishimoto\",\"displayName\":\"Yuki Kishimoto\"}",
              "sig": "27dddf90036cb7ea893eb13827342c49cbb72c442b3ac7b1f09081868b752d4c6e85882a881599e02a1374d4825e492e81703d44bce9728adccf66bb49f14220"
            }
        "#;
        let event = Event::from_json(json).unwrap();

        let filter = Filter::new().search("Yuki kishi");
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(compiled.matches(&event));

        let filter = Filter::new().search("yuki kishimoto");
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(compiled.matches(&event));

        let filter = Filter::new().search("");
        let compiled = filter.compile(MatchEventOptions::new());
        assert!(compiled.matches(&event));
    }
}
