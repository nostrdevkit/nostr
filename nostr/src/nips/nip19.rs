// Copyright (c) 2022-2023 Yuki Kishimoto
// Copyright (c) 2023-2025 Rust Nostr Developers
// Distributed under the MIT software license

//! NIP-19: bech32-encoded entities
//!
//! <https://github.com/nostr-protocol/nips/blob/master/19.md>

#![allow(missing_docs)]

use alloc::borrow::Cow;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::convert::Infallible;
use core::ops::Deref;
use core::str::FromStr;

use bech32::{self, Bech32, Hrp};

use super::nip01::{Coordinate, CoordinateBorrow};
use super::nip05::Nip05Profile;
#[cfg(feature = "nip49")]
use super::nip49::EncryptedSecretKey;
use crate::error::{Error, ErrorKind};
use crate::event::{Event, EventId, Kind};
use crate::key::{PublicKey, SecretKey};
use crate::types::url::RelayUrl;

pub const PREFIX_BECH32_SECRET_KEY: &str = "nsec";
pub const PREFIX_BECH32_SECRET_KEY_ENCRYPTED: &str = "ncryptsec";
pub const PREFIX_BECH32_PUBLIC_KEY: &str = "npub";
pub const PREFIX_BECH32_NOTE_ID: &str = "note";
pub const PREFIX_BECH32_PROFILE: &str = "nprofile";
pub const PREFIX_BECH32_EVENT: &str = "nevent";
pub const PREFIX_BECH32_COORDINATE: &str = "naddr";

const HRP_SECRET_KEY: Hrp = Hrp::parse_unchecked(PREFIX_BECH32_SECRET_KEY);
#[cfg(feature = "nip49")]
const HRP_SECRET_KEY_ENCRYPTED: Hrp = Hrp::parse_unchecked(PREFIX_BECH32_SECRET_KEY_ENCRYPTED);
const HRP_PUBLIC_KEY: Hrp = Hrp::parse_unchecked(PREFIX_BECH32_PUBLIC_KEY);
const HRP_NOTE_ID: Hrp = Hrp::parse_unchecked(PREFIX_BECH32_NOTE_ID);
const HRP_PROFILE: Hrp = Hrp::parse_unchecked(PREFIX_BECH32_PROFILE);
const HRP_EVENT: Hrp = Hrp::parse_unchecked(PREFIX_BECH32_EVENT);
const HRP_COORDINATE: Hrp = Hrp::parse_unchecked(PREFIX_BECH32_COORDINATE);

pub const SPECIAL: u8 = 0;
pub const RELAY: u8 = 1;
pub const AUTHOR: u8 = 2;
pub const KIND: u8 = 3;

/// 1 (type) + 1 (len) + 32 (value)
const FIXED_1_1_32_BYTES_TVL: usize = 1 + 1 + 32;

/// 1 (type) + 1 (len) + 4 (value - 32-bit unsigned number)
const FIXED_KIND_BYTES_TVL: usize = 1 + 1 + 4;

#[inline]
fn wrong_prefix() -> Error {
    Error::with_static_message(ErrorKind::Invalid, "wrong prefix")
}

#[inline]
fn invalid_tlv() -> Error {
    Error::with_static_message(ErrorKind::Malformed, "invalid TLV")
}

#[inline]
fn push_tlv(bytes: &mut Vec<u8>, typ: u8, value: &[u8]) -> Result<(), Error> {
    // NIP-19 stores the value length in one byte; never truncate a larger value.
    let len: u8 = value
        .len()
        .try_into()
        .map_err(|_| Error::with_static_message(ErrorKind::Invalid, "TLV value too long"))?;

    bytes.push(typ);
    bytes.push(len);
    bytes.extend(value);
    Ok(())
}

fn field_missing(field: &'static str) -> Error {
    Error::with_static_message(ErrorKind::Missing, field)
}

#[inline]
fn bech32_decode(s: &str) -> Result<(Hrp, Vec<u8>), Error> {
    bech32::decode(s).map_err(|e| Error::new(ErrorKind::Malformed, e.to_string()))
}

#[inline]
fn bech32_encode(hrp: Hrp, data: &[u8]) -> Result<String, Error> {
    bech32::encode::<Bech32>(hrp, data).map_err(|e| Error::new(ErrorKind::Invalid, e.to_string()))
}

/// To ensure total matching on prefixes when decoding a [`Nip19`] object
pub(crate) enum Nip19Prefix {
    /// Secret Key
    NSec,
    /// Encrypted Secret Key
    #[cfg(feature = "nip49")]
    NCryptSec,
    /// Public key
    NPub,
    /// note
    Note,
    /// nprofile
    NProfile,
    /// nevent
    NEvent,
    /// naddr
    NAddr,
}

impl Nip19Prefix {
    pub fn from_hrp(hrp: &str) -> Result<Self, Error> {
        match hrp {
            PREFIX_BECH32_SECRET_KEY => Ok(Nip19Prefix::NSec),
            #[cfg(feature = "nip49")]
            PREFIX_BECH32_SECRET_KEY_ENCRYPTED => Ok(Nip19Prefix::NCryptSec),
            PREFIX_BECH32_PUBLIC_KEY => Ok(Nip19Prefix::NPub),
            PREFIX_BECH32_NOTE_ID => Ok(Nip19Prefix::Note),
            PREFIX_BECH32_PROFILE => Ok(Nip19Prefix::NProfile),
            PREFIX_BECH32_EVENT => Ok(Nip19Prefix::NEvent),
            PREFIX_BECH32_COORDINATE => Ok(Nip19Prefix::NAddr),
            _ => Err(wrong_prefix()),
        }
    }

    /// Get prefix len
    pub fn len(&self) -> usize {
        match self {
            Self::NSec => PREFIX_BECH32_SECRET_KEY.len(),
            #[cfg(feature = "nip49")]
            Self::NCryptSec => PREFIX_BECH32_SECRET_KEY_ENCRYPTED.len(),
            Self::NPub => PREFIX_BECH32_PUBLIC_KEY.len(),
            Self::Note => PREFIX_BECH32_NOTE_ID.len(),
            Self::NProfile => PREFIX_BECH32_PROFILE.len(),
            Self::NEvent => PREFIX_BECH32_EVENT.len(),
            Self::NAddr => PREFIX_BECH32_COORDINATE.len(),
        }
    }
}

impl FromStr for Nip19Prefix {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            m if m.starts_with(PREFIX_BECH32_SECRET_KEY) => Ok(Nip19Prefix::NSec),
            #[cfg(feature = "nip49")]
            m if m.starts_with(PREFIX_BECH32_SECRET_KEY_ENCRYPTED) => Ok(Nip19Prefix::NCryptSec),
            m if m.starts_with(PREFIX_BECH32_PUBLIC_KEY) => Ok(Nip19Prefix::NPub),
            m if m.starts_with(PREFIX_BECH32_NOTE_ID) => Ok(Nip19Prefix::Note),
            m if m.starts_with(PREFIX_BECH32_PROFILE) => Ok(Nip19Prefix::NProfile),
            m if m.starts_with(PREFIX_BECH32_EVENT) => Ok(Nip19Prefix::NEvent),
            m if m.starts_with(PREFIX_BECH32_COORDINATE) => Ok(Nip19Prefix::NAddr),
            _ => Err(wrong_prefix()),
        }
    }
}

/// A representation any `NIP19` bech32 nostr object. Useful for decoding
/// `NIP19` bech32 strings without necessarily knowing what you're decoding
/// ahead of time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nip19 {
    /// nsec
    Secret(SecretKey),
    /// Encrypted Secret Key (ncryptsec)
    #[cfg(feature = "nip49")]
    EncryptedSecret(EncryptedSecretKey),
    /// npub
    Pubkey(PublicKey),
    /// nprofile
    Profile(Nip19Profile),
    /// note
    EventId(EventId),
    /// nevent
    Event(Nip19Event),
    /// naddr
    Coordinate(Nip19Coordinate),
}

pub trait FromBech32: Sized {
    type Err;
    fn from_bech32(bech32: &str) -> Result<Self, Self::Err>;
}

pub trait ToBech32 {
    type Err;
    fn to_bech32(&self) -> Result<String, Self::Err>;
}

impl FromBech32 for Nip19 {
    type Err = Error;

    fn from_bech32(hash: &str) -> Result<Self, Self::Err> {
        let (hrp, data) = bech32_decode(hash)?;
        let prefix: Nip19Prefix = Nip19Prefix::from_hrp(hrp.as_str())?;

        match prefix {
            Nip19Prefix::NSec => Ok(Self::Secret(SecretKey::from_slice(data.as_slice())?)),
            #[cfg(feature = "nip49")]
            Nip19Prefix::NCryptSec => Ok(Self::EncryptedSecret(EncryptedSecretKey::from_slice(
                data.as_slice(),
            )?)),
            Nip19Prefix::NPub => Ok(Self::Pubkey(PublicKey::from_slice(data.as_slice())?)),
            Nip19Prefix::NProfile => Ok(Self::Profile(Nip19Profile::from_bech32_data(data)?)),
            Nip19Prefix::NEvent => Ok(Self::Event(Nip19Event::from_bech32_data(data)?)),
            Nip19Prefix::Note => Ok(Self::EventId(EventId::from_slice(data.as_slice())?)),
            Nip19Prefix::NAddr => Ok(Self::Coordinate(Nip19Coordinate::from_bech32_data(data)?)),
        }
    }
}

impl ToBech32 for Nip19 {
    type Err = Error;

    fn to_bech32(&self) -> Result<String, Self::Err> {
        match self {
            Nip19::Secret(sec) => Ok(sec.to_bech32()?),
            #[cfg(feature = "nip49")]
            Nip19::EncryptedSecret(cryptsec) => cryptsec.to_bech32(),
            Nip19::Pubkey(pubkey) => Ok(pubkey.to_bech32()?),
            Nip19::Event(event) => event.to_bech32(),
            Nip19::Profile(profile) => profile.to_bech32(),
            Nip19::EventId(event_id) => Ok(event_id.to_bech32()?),
            Nip19::Coordinate(coordinate) => coordinate.to_bech32(),
        }
    }
}

impl FromBech32 for SecretKey {
    type Err = Error;

    fn from_bech32(secret_key: &str) -> Result<Self, Self::Err> {
        let (hrp, data) = bech32_decode(secret_key)?;

        if hrp != HRP_SECRET_KEY {
            return Err(wrong_prefix());
        }

        Self::from_slice(data.as_slice())
    }
}

impl ToBech32 for SecretKey {
    type Err = Infallible;

    fn to_bech32(&self) -> Result<String, Self::Err> {
        Ok(
            bech32::encode::<Bech32>(HRP_SECRET_KEY, self.as_secret_bytes())
                .expect("Less than 1023"),
        )
    }
}

#[cfg(feature = "nip49")]
impl FromBech32 for EncryptedSecretKey {
    type Err = Error;

    fn from_bech32(secret_key: &str) -> Result<Self, Self::Err> {
        let (hrp, data) = bech32_decode(secret_key)?;

        if hrp != HRP_SECRET_KEY_ENCRYPTED {
            return Err(wrong_prefix());
        }

        Self::from_slice(data.as_slice())
    }
}

#[cfg(feature = "nip49")]
impl ToBech32 for EncryptedSecretKey {
    type Err = Error;

    fn to_bech32(&self) -> Result<String, Self::Err> {
        bech32_encode(HRP_SECRET_KEY_ENCRYPTED, &self.as_vec())
    }
}

impl FromBech32 for PublicKey {
    type Err = Error;

    fn from_bech32(public_key: &str) -> Result<Self, Self::Err> {
        let (hrp, data) = bech32_decode(public_key)?;

        // Parse npub
        if hrp == HRP_PUBLIC_KEY {
            return Self::from_slice(data.as_slice());
        }

        // Parse nprofile
        if hrp == HRP_PROFILE {
            let profile: Nip19Profile = Nip19Profile::from_bech32_data(data)?;
            return Ok(profile.public_key);
        }

        Err(wrong_prefix())
    }
}

impl ToBech32 for PublicKey {
    type Err = Infallible;

    fn to_bech32(&self) -> Result<String, Self::Err> {
        Ok(bech32::encode::<Bech32>(HRP_PUBLIC_KEY, self.as_bytes()).expect("Less than 1023"))
    }
}

impl FromBech32 for EventId {
    type Err = Error;

    fn from_bech32(id: &str) -> Result<Self, Self::Err> {
        let (hrp, data) = bech32_decode(id)?;

        // Parse note
        if hrp == HRP_NOTE_ID {
            return Self::from_slice(data.as_slice());
        }

        // Parse nevent
        if hrp == HRP_EVENT {
            let event: Nip19Event = Nip19Event::from_bech32_data(data)?;
            return Ok(event.event_id);
        }

        Err(wrong_prefix())
    }
}

impl ToBech32 for EventId {
    type Err = Infallible;

    fn to_bech32(&self) -> Result<String, Self::Err> {
        Ok(bech32::encode::<Bech32>(HRP_NOTE_ID, self.as_bytes()).expect("Less than 1023"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Nip19Event {
    pub event_id: EventId,
    pub author: Option<PublicKey>,
    pub kind: Option<Kind>,
    pub relays: Vec<RelayUrl>,
}

impl Nip19Event {
    pub fn new(event_id: EventId) -> Self {
        Self {
            event_id,
            author: None,
            kind: None,
            relays: Vec::new(),
        }
    }

    /// Add author
    #[inline]
    pub fn author(mut self, author: PublicKey) -> Self {
        self.author = Some(author);
        self
    }

    /// Add kind
    #[inline]
    pub fn kind(mut self, kind: Kind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// Add kind
    #[inline]
    pub fn relays<I>(mut self, relays: I) -> Self
    where
        I: IntoIterator<Item = RelayUrl>,
    {
        self.relays = relays.into_iter().collect();
        self
    }

    fn from_bech32_data(mut data: Vec<u8>) -> Result<Self, Error> {
        let mut event_id: Option<EventId> = None;
        let mut author: Option<PublicKey> = None;
        let mut kind: Option<Kind> = None;
        let mut relays: Vec<RelayUrl> = Vec::new();

        while !data.is_empty() {
            let t = data.first().ok_or(invalid_tlv())?;
            let l = data.get(1).ok_or(invalid_tlv())?;
            let l = *l as usize;

            let bytes = data.get(2..l + 2).ok_or(invalid_tlv())?;

            match *t {
                SPECIAL if event_id.is_none() => {
                    event_id = Some(EventId::from_slice(bytes)?);
                }
                // from nip19: "for nevent, *optionally*, the 32 bytes of
                // the pubkey of the event"
                AUTHOR if author.is_none() => {
                    author = PublicKey::from_slice(bytes).ok(); // NOT propagate error if public key is invalid
                }
                RELAY => {
                    let url: Cow<str> = String::from_utf8_lossy(bytes);
                    let url: RelayUrl = RelayUrl::parse(&url)?;
                    relays.push(url);
                }
                KIND if kind.is_none() => {
                    // The kind value must be a 32-bit unsigned number according to
                    // https://github.com/nostr-protocol/nips/blob/37f6cbb775126b386414220f783ca0f5f85e7614/19.md#shareable-identifiers-with-extra-metadata
                    let k: u32 = u32::from_be_bytes(bytes.try_into().map_err(Error::malformed)?);
                    let k: u16 = k.try_into().map_err(|_| invalid_tlv())?;
                    kind = Some(Kind::from(k));
                }
                _ => (),
            };

            data.drain(..l + 2);
        }

        Ok(Self {
            event_id: event_id.ok_or_else(|| field_missing("event id"))?,
            author,
            kind,
            relays,
        })
    }
}

impl From<&Event> for Nip19Event {
    fn from(event: &Event) -> Self {
        Self::new(event.id).author(event.pubkey).kind(event.kind)
    }
}

impl FromBech32 for Nip19Event {
    type Err = Error;

    fn from_bech32(event: &str) -> Result<Self, Self::Err> {
        let (hrp, data) = bech32_decode(event)?;

        if hrp != HRP_EVENT {
            return Err(wrong_prefix());
        }

        Self::from_bech32_data(data)
    }
}

impl ToBech32 for Nip19Event {
    type Err = Error;

    fn to_bech32(&self) -> Result<String, Self::Err> {
        // Allocate capacity
        let relays_len: usize = self.relays.iter().map(|u| 2 + u.as_str().len()).sum();
        let author_len: usize = if self.author.is_some() {
            FIXED_1_1_32_BYTES_TVL
        } else {
            0
        };
        let mut bytes: Vec<u8> =
            Vec::with_capacity(FIXED_1_1_32_BYTES_TVL + author_len + relays_len);

        push_tlv(&mut bytes, SPECIAL, self.event_id.as_bytes())?;

        for relay in self.relays.iter() {
            push_tlv(&mut bytes, RELAY, relay.as_str().as_bytes())?;
        }

        if let Some(author) = &self.author {
            push_tlv(&mut bytes, AUTHOR, author.as_bytes())?;
        }

        if let Some(kind) = &self.kind {
            push_tlv(&mut bytes, KIND, &(kind.as_u16() as u32).to_be_bytes())?;
        }

        bech32_encode(HRP_EVENT, &bytes)
    }
}

impl ToBech32 for Nip05Profile {
    type Err = Error;

    fn to_bech32(&self) -> Result<String, Self::Err> {
        // Convert to NIP19 profile
        let profile: Nip19Profile = Nip19Profile {
            public_key: self.public_key,
            relays: self.relays.clone(),
        };
        // Encode
        profile.to_bech32()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Nip19Profile {
    pub public_key: PublicKey,
    pub relays: Vec<RelayUrl>,
}

impl Nip19Profile {
    pub fn new<I>(public_key: PublicKey, relays: I) -> Self
    where
        I: IntoIterator<Item = RelayUrl>,
    {
        Self {
            public_key,
            relays: relays.into_iter().collect(),
        }
    }

    fn from_bech32_data(mut data: Vec<u8>) -> Result<Self, Error> {
        let mut public_key: Option<PublicKey> = None;
        let mut relays: Vec<RelayUrl> = Vec::new();

        while !data.is_empty() {
            let t = data.first().ok_or(invalid_tlv())?;
            let l = data.get(1).ok_or(invalid_tlv())?;
            let l = *l as usize;

            let bytes = data.get(2..l + 2).ok_or(invalid_tlv())?;

            match *t {
                SPECIAL if public_key.is_none() => {
                    public_key = Some(PublicKey::from_slice(bytes)?);
                }
                RELAY => {
                    let url: Cow<str> = String::from_utf8_lossy(bytes);
                    if let Ok(url) = RelayUrl::parse(&url) {
                        relays.push(url);
                    }
                }
                _ => (),
            };

            data.drain(..l + 2);
        }

        Ok(Self {
            public_key: public_key.ok_or_else(|| field_missing("public key"))?,
            relays,
        })
    }
}

impl ToBech32 for Nip19Profile {
    type Err = Error;

    fn to_bech32(&self) -> Result<String, Self::Err> {
        // Allocate capacity
        let relays_len: usize = self.relays.iter().map(|u| 2 + u.as_str().len()).sum();
        let mut bytes: Vec<u8> = Vec::with_capacity(FIXED_1_1_32_BYTES_TVL + relays_len);

        push_tlv(&mut bytes, SPECIAL, self.public_key.as_bytes())?;

        for relay in self.relays.iter() {
            push_tlv(&mut bytes, RELAY, relay.as_str().as_bytes())?;
        }

        bech32_encode(HRP_PROFILE, &bytes)
    }
}

impl FromBech32 for Nip19Profile {
    type Err = Error;

    fn from_bech32(profile: &str) -> Result<Self, Self::Err> {
        let (hrp, data) = bech32_decode(profile)?;

        if hrp != HRP_PROFILE {
            return Err(wrong_prefix());
        }

        Self::from_bech32_data(data)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Nip19Coordinate {
    pub coordinate: Coordinate,
    pub relays: Vec<RelayUrl>,
}

impl Deref for Nip19Coordinate {
    type Target = Coordinate;

    fn deref(&self) -> &Self::Target {
        &self.coordinate
    }
}

impl Nip19Coordinate {
    pub fn new<I>(coordinate: Coordinate, relays: I) -> Self
    where
        I: IntoIterator<Item = RelayUrl>,
    {
        Self {
            coordinate,
            relays: relays.into_iter().collect(),
        }
    }

    fn from_bech32_data(mut data: Vec<u8>) -> Result<Self, Error> {
        let mut identifier: Option<String> = None;
        let mut pubkey: Option<PublicKey> = None;
        let mut kind: Option<Kind> = None;
        let mut relays: Vec<RelayUrl> = Vec::new();

        while !data.is_empty() {
            let t = data.first().ok_or(invalid_tlv())?;
            let l = data.get(1).ok_or(invalid_tlv())?;
            let l = *l as usize;

            let bytes: &[u8] = data.get(2..l + 2).ok_or(invalid_tlv())?;

            match *t {
                SPECIAL if identifier.is_none() => {
                    identifier = Some(String::from_utf8_lossy(bytes).to_string());
                }
                RELAY => {
                    let url: Cow<str> = String::from_utf8_lossy(bytes);
                    if let Ok(url) = RelayUrl::parse(&url) {
                        relays.push(url);
                    }
                }
                AUTHOR if pubkey.is_none() => {
                    pubkey = Some(PublicKey::from_slice(bytes)?);
                }
                KIND if kind.is_none() => {
                    // The kind value must be a 32-bit unsigned number according to
                    // https://github.com/nostr-protocol/nips/blob/37f6cbb775126b386414220f783ca0f5f85e7614/19.md#shareable-identifiers-with-extra-metadata
                    let k: u32 = u32::from_be_bytes(bytes.try_into().map_err(Error::malformed)?);
                    let k: u16 = k.try_into().map_err(|_| invalid_tlv())?;
                    kind = Some(Kind::from(k));
                }
                _ => (),
            };

            data.drain(..l + 2);
        }

        let coordinate = Coordinate {
            kind: kind.ok_or_else(|| field_missing("kind"))?,
            public_key: pubkey.ok_or_else(|| field_missing("public key"))?,
            identifier: identifier.ok_or_else(|| field_missing("identifier"))?,
        };

        Ok(Self { coordinate, relays })
    }
}

impl FromBech32 for Nip19Coordinate {
    type Err = Error;

    fn from_bech32(addr: &str) -> Result<Self, Self::Err> {
        let (hrp, data) = bech32_decode(addr)?;

        if hrp != HRP_COORDINATE {
            return Err(wrong_prefix());
        }

        Self::from_bech32_data(data)
    }
}

impl ToBech32 for Nip19Coordinate {
    type Err = Error;

    #[inline]
    fn to_bech32(&self) -> Result<String, Self::Err> {
        coordinate_to_bech32(self.coordinate.borrow(), &self.relays)
    }
}

pub(super) fn coordinate_to_bech32<'a>(
    coordinate: CoordinateBorrow<'a>,
    relays: &[RelayUrl],
) -> Result<String, Error> {
    let identifier: &'a str = coordinate.identifier.unwrap_or_default();

    // Allocate capacity
    let identifier_len: usize = 2 + identifier.len();
    let relays_len: usize = relays.iter().map(|u| 2 + u.as_str().len()).sum();
    let mut bytes: Vec<u8> = Vec::with_capacity(
        identifier_len + FIXED_1_1_32_BYTES_TVL + FIXED_KIND_BYTES_TVL + relays_len,
    );

    // Identifier
    push_tlv(&mut bytes, SPECIAL, identifier.as_bytes())?;

    for relay in relays.iter() {
        push_tlv(&mut bytes, RELAY, relay.as_str().as_bytes())?;
    }

    // Author
    push_tlv(&mut bytes, AUTHOR, coordinate.public_key.as_bytes())?;

    // Kind
    push_tlv(
        &mut bytes,
        KIND,
        &(coordinate.kind.as_u16() as u32).to_be_bytes(),
    )?;

    bech32_encode(HRP_COORDINATE, &bytes)
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use super::*;

    #[test]
    fn to_bech32_public_key() {
        let public_key =
            PublicKey::from_str("aa4fc8665f5696e33db7e1a572e3b0f5b3d615837b0f362dcb1c8068b098c7b4")
                .unwrap();
        assert_eq!(
            "npub14f8usejl26twx0dhuxjh9cas7keav9vr0v8nvtwtrjqx3vycc76qqh9nsy".to_string(),
            public_key.to_bech32().unwrap()
        );
    }

    #[test]
    fn to_bech32_secret_key() {
        let secret_key =
            SecretKey::from_str("9571a568a42b9e05646a349c783159b906b498119390df9a5a02667155128028")
                .unwrap();
        assert_eq!(
            "nsec1j4c6269y9w0q2er2xjw8sv2ehyrtfxq3jwgdlxj6qfn8z4gjsq5qfvfk99".to_string(),
            secret_key.to_bech32().unwrap()
        );
    }

    #[test]
    fn parse_public_key_from_nprofile() {
        let nprofile = "nprofile1qqsrhuxx8l9ex335q7he0f09aej04zpazpl0ne2cgukyawd24mayt8gppemhxue69uhhytnc9e3k7mf0qyt8wumn8ghj7er2vfshxtnnv9jxkc3wvdhk6tclr7lsh";
        let public_key = PublicKey::from_bech32(nprofile).unwrap();
        assert_eq!(
            public_key.to_hex(),
            "3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d"
        );
    }

    #[test]
    fn to_bech32_note() {
        let event_id =
            EventId::from_hex("d94a3f4dd87b9a3b0bed183b32e916fa29c8020107845d1752d72697fe5309a5")
                .unwrap();
        assert_eq!(
            "note1m99r7nwc0wdrkzldrqan96gklg5usqspq7z9696j6unf0ljnpxjspqfw99".to_string(),
            event_id.to_bech32().unwrap()
        );
    }

    #[test]
    fn from_bech32_nip19_event() {
        let expected_event_id =
            EventId::from_hex("d94a3f4dd87b9a3b0bed183b32e916fa29c8020107845d1752d72697fe5309a5")
                .unwrap();

        let nip19 =
            Nip19::from_bech32("note1m99r7nwc0wdrkzldrqan96gklg5usqspq7z9696j6unf0ljnpxjspqfw99")
                .unwrap();

        assert_eq!(Nip19::EventId(expected_event_id), nip19);
    }

    #[test]
    fn parse_event_id_from_nevent() {
        let nevent = "nevent1qqsdhet4232flykq3048jzc9msmaa3hnxuesxy3lnc33vd0wt9xwk6szyqewrqnkx4zsaweutf739s0cu7et29zrntqs5elw70vlm8zudr3y24sqsgy";
        let event_id = EventId::from_bech32(nevent).unwrap();
        assert_eq!(
            event_id.to_hex(),
            "dbe57554549f92c08bea790b05dc37dec6f3373303123f9e231635ee594ceb6a"
        );
    }

    #[test]
    fn from_bech32_nip19_profile() {
        let nprofile = "nprofile1qqsrhuxx8l9ex335q7he0f09aej04zpazpl0ne2cgukyawd24mayt8gppemhxue69uhhytnc9e3k7mf0qyt8wumn8ghj7er2vfshxtnnv9jxkc3wvdhk6tclr7lsh";
        let nip19 = Nip19::from_bech32(nprofile).unwrap();

        let expected_pubkey =
            PublicKey::from_str("3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d")
                .unwrap();

        assert_eq!(
            Nip19::Profile(Nip19Profile::new(
                expected_pubkey,
                [
                    RelayUrl::parse("wss://r.x.com/").unwrap(),
                    RelayUrl::parse("wss://djbas.sadkb.com/").unwrap()
                ],
            )),
            nip19
        );

        assert_eq!(nip19.to_bech32().unwrap(), nprofile);
    }

    #[test]
    fn test_bech32_nevent() {
        let nevent = "nevent1qqsdhet4232flykq3048jzc9msmaa3hnxuesxy3lnc33vd0wt9xwk6szyqewrqnkx4zsaweutf739s0cu7et29zrntqs5elw70vlm8zudr3y24sqsgy";
        let nip19_event = Nip19Event::from_bech32(nevent).unwrap();

        let expected_pubkey =
            PublicKey::from_str("32e1827635450ebb3c5a7d12c1f8e7b2b514439ac10a67eef3d9fd9c5c68e245")
                .unwrap();

        assert_eq!(nip19_event.author, Some(expected_pubkey));
        assert_eq!(nip19_event.kind, None);
        assert_eq!(nip19_event.to_bech32().unwrap(), nevent);

        // Test serialization and deserialization
        let event = Nip19Event {
            event_id: EventId::from_hex(
                "d94a3f4dd87b9a3b0bed183b32e916fa29c8020107845d1752d72697fe5309a5",
            )
            .unwrap(),
            author: None,
            kind: Some(Kind::TextNote),
            relays: Vec::new(),
        };
        let serialized = event.to_bech32().unwrap();
        assert_eq!(event, Nip19Event::from_bech32(&serialized).unwrap());
    }

    #[test]
    fn test_bech32_nevent_tlv_order() {
        let event = Nip19Event::new(
            EventId::from_hex("47a103e826382c92930c4e4d70f72f1ec7fb667722cd0ffb02aac6d0e46fdadd")
                .unwrap(),
        )
        .author(
            PublicKey::from_hex("3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d")
                .unwrap(),
        )
        .kind(Kind::TextNote)
        .relays([RelayUrl::parse("wss://nos.lol").unwrap()]);

        assert_eq!(
            event.to_bech32().unwrap(),
            "nevent1qqsy0ggraqnrstyjjvxyunts7uh3a3lmvemj9ng0lvp243ksu3ha4hgpp4mhxue69uhkummn9ekx7mqzyqalp33lewf5vdq847t6te0wvnags0gs0mu72kz8938tn24wlfze6qcyqqqqqqgkt35c8"
        );
    }

    #[test]
    fn from_bech32_naddr() {
        let coordinate: &str = "naddr1qqxnzd3exgersv33xymnsve3qgs8suecw4luyht9ekff89x4uacneapk8r5dyk0gmn6uwwurf6u9rusrqsqqqa282m3gxt";
        let coordinate = Nip19Coordinate::from_bech32(coordinate).unwrap();

        let expected_pubkey: PublicKey =
            PublicKey::from_hex("787338757fc25d65cd929394d5e7713cf43638e8d259e8dcf5c73b834eb851f2")
                .unwrap();
        let expected_kind: Kind = Kind::LongFormTextNote;
        let exected_identifier: &str = "1692282117831";

        assert_eq!(coordinate.public_key, expected_pubkey);
        assert_eq!(coordinate.kind, expected_kind);
        assert_eq!(coordinate.identifier, exected_identifier);
    }

    #[test]
    fn test_parse_nevent_with_malformed_public_key() {
        let event = Nip19Event::from_bech32("nevent1qqsqye53g5jg5pzw87q6a3nstkf2wu7jph87nala2nvfyw5u3ewlhfspr9mhxue69uhkymmnw3ezumr9vd682unfveujumn9wspyqve5xasnyvehxqunqvryxyukydr9xsmn2d3jxgcn2wf5v5uxyerpxucrvct9x43nwwp4v3jnqwt9x5uk2dpkxq6kvwf3vycrxe35893ska2ytu").unwrap();
        assert!(event.author.is_none());
    }

    #[test]
    fn test_oversized_tlv_values_are_rejected() {
        let public_key =
            PublicKey::from_str("32e1827635450ebb3c5a7d12c1f8e7b2b514439ac10a67eef3d9fd9c5c68e245")
                .unwrap();
        let coordinate = Coordinate::new(Kind::LongFormTextNote, public_key)
            .identifier("a".repeat(u8::MAX as usize + 1));
        assert_eq!(
            coordinate.to_bech32().unwrap_err().to_string(),
            "TLV value too long"
        );

        let relay = format!("wss://relay.example.com/{}", "a".repeat(u8::MAX as usize));
        let relay = RelayUrl::parse(&relay).unwrap();
        let event = Nip19Event::new(EventId::from_slice(&[1; 32]).unwrap()).relays([relay]);
        assert_eq!(
            event.to_bech32().unwrap_err().to_string(),
            "TLV value too long"
        );
    }

    #[test]
    fn test_out_of_range_kind_is_rejected() {
        let public_key =
            PublicKey::from_str("32e1827635450ebb3c5a7d12c1f8e7b2b514439ac10a67eef3d9fd9c5c68e245")
                .unwrap();
        let mut bytes = Vec::new();
        push_tlv(&mut bytes, SPECIAL, b"").unwrap();
        push_tlv(&mut bytes, AUTHOR, public_key.as_bytes()).unwrap();
        push_tlv(&mut bytes, KIND, &65_536u32.to_be_bytes()).unwrap();
        let encoded = bech32_encode(HRP_COORDINATE, &bytes).unwrap();

        assert!(Nip19Coordinate::from_bech32(&encoded).is_err());
    }
}

#[cfg(bench)]
mod benches {
    use super::*;
    use crate::test::{Bencher, black_box};

    #[bench]
    pub fn to_bech32_nevent(bh: &mut Bencher) {
        let event_id =
            EventId::from_hex("d94a3f4dd87b9a3b0bed183b32e916fa29c8020107845d1752d72697fe5309a5")
                .unwrap();
        let public_key =
            PublicKey::from_str("32e1827635450ebb3c5a7d12c1f8e7b2b514439ac10a67eef3d9fd9c5c68e245")
                .unwrap();
        let relays = [
            RelayUrl::parse("wss://r.x.com").unwrap(),
            RelayUrl::parse("wss://djbas.sadkb.com").unwrap(),
        ];
        let nip19_event = Nip19Event::new(event_id).author(public_key).relays(relays);

        bh.iter(|| {
            black_box(nip19_event.to_bech32()).unwrap();
        });
    }
}
