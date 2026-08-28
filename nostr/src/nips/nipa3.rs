// Copyright (c) 2022-2023 Yuki Kishimoto
// Copyright (c) 2023-2025 Rust Nostr Developers
// Distributed under the MIT software license

//! NIP-A3: payto: Payment Targets
//!
//! <https://github.com/nostr-protocol/nips/blob/master/A3.md>

use alloc::string::String;

use crate::error::Error;
use crate::event::impl_tag_codec_conversions;
use crate::nips::util::{invalid_value, missing_tag_kind, take_and_parse_from_str, unknown_tag};

const PAYTO: &str = "payto";

/// Payto tag
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaytoTag {
    /// payment `type` (e.g., `"bitcoin"`, `"lightning"`), always lowercase.
    payment_type: String,
    /// `address` (e.g., address, username)
    payment_address: String,
}

impl PaytoTag {
    /// Constructs a `PaytoTag`, rejecting empty payment type or address
    pub fn try_new<PT, PA>(payment_type: PT, payment_address: PA) -> Result<Self, Error>
    where
        PT: Into<String>,
        PA: Into<String>,
    {
        let mut payment_type = payment_type.into();
        let payment_address = payment_address.into();

        if payment_type.is_empty() {
            return Err(invalid_value("empty payment type"));
        }

        if payment_address.is_empty() {
            return Err(invalid_value("empty payment address"));
        }

        payment_type.make_ascii_lowercase();
        Ok(Self {
            payment_type,
            payment_address,
        })
    }

    /// Returns the payment type
    pub fn payment_type(&self) -> &str {
        &self.payment_type
    }

    /// Returns the payment address
    pub fn payment_address(&self) -> &str {
        &self.payment_address
    }

    /// Returns the payment URI for the `payto` tag when the payment type is
    /// known to use a `<type>:<address>` format. For unrecognized types, a
    /// standard `payto` URI is produced per RFC 8905.
    ///
    /// Types known to use the `<type>:<address>` format: bitcoin, monero,
    /// lightning, litecoin, ethereum, nano, bitcoincash. For these, the URI is
    /// formatted as `<type>:<address>`. For any other type, the URI is formatted
    /// as `payto://<type>/<address>`.
    pub fn to_uri(&self) -> String {
        let payment_type = self.payment_type();
        let payment_address = self.payment_address();

        match payment_type {
            "bitcoin" | "monero" | "lightning" | "litecoin" | "ethereum" | "nano"
            | "bitcoincash" => format!("{payment_type}:{payment_address}"),
            _ => format!("payto://{payment_type}/{payment_address}"),
        }
    }
}

/// Standardized NIP-A3 tags
///
/// <https://github.com/nostr-protocol/nips/blob/master/A3.md>
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NipA3Tag {
    /// `payto` tag
    Payto(PaytoTag),
}

impl NipA3Tag {}

impl_tag_codec_conversions! {
    NipA3Tag,
    fn parse(tag) {
        let mut iter = tag.into_iter();

        let kind: S = iter.next().ok_or(missing_tag_kind())?;

        match kind.as_ref() {
            PAYTO => {
                let (payment_type, payment_address) = parse_payto_tag(iter)?;
                Ok(Self::Payto(PaytoTag::try_new(payment_type, payment_address)?))
            }
            _ => Err(unknown_tag()),
        }
    }

    fn write(self, tx) {
        let Self::Payto(payto_tag) = self;

        tx.reserve(3);
        tx.push_str(PAYTO);
        tx.push_str(payto_tag.payment_type());
        tx.push_str(payto_tag.payment_address());
    }
}

/// Parse `payto` tag
#[inline]
fn parse_payto_tag<T, S>(mut iter: T) -> Result<(String, String), Error>
where
    T: Iterator<Item = S>,
    S: AsRef<str>,
{
    let payment_type = take_and_parse_from_str(&mut iter, "payment type")?;
    let payment_address = take_and_parse_from_str(&mut iter, "payment address")?;

    Ok((payment_type, payment_address))
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::error::ErrorKind;

    #[test]
    fn test_parse_payto_tag_missing_type() {
        let tag = vec!["payto"];
        assert_eq!(NipA3Tag::parse(tag).unwrap_err().kind(), ErrorKind::Missing);
    }

    #[test]
    fn test_parse_payto_tag_missing_address() {
        let tag = vec!["payto", "monero"];
        assert_eq!(NipA3Tag::parse(tag).unwrap_err().kind(), ErrorKind::Missing);
    }

    #[test]
    fn test_parse_payto_tag() {
        let tag = vec!["payto", "bitcoin", "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S"];
        let parsed = NipA3Tag::parse(&tag).unwrap();
        assert_eq!(
            parsed,
            NipA3Tag::Payto(PaytoTag::try_new(tag[1], tag[2]).unwrap())
        );
        assert_eq!(parsed.into_raw(), tag);
    }

    #[test]
    fn test_parse_payto_tag_lowercase_type() {
        let tag = vec![
            "payto",
            "MoneRo", // invalid per NIP; parser normalizes to lowercase
            "4AcQxuMBUfJM7uAWpZP1Vs1BzQLC1QR6zZL3sMYdBuayWmpZHmaVYo7EQ3cSneyHYf2LRKJnRtrGz5ogZzjmmGygAyusEcJ",
        ];
        let NipA3Tag::Payto(payto_tag) = NipA3Tag::parse(&tag).unwrap();
        assert_eq!(payto_tag.payment_type(), "monero");
        let payto_tag = PaytoTag::try_new("MoneRo", "0").unwrap();
        assert_eq!(payto_tag.payment_type(), "monero");
    }

    #[test]
    fn test_parse_payto_tag_address_preserved_case() {
        let tag = vec!["payto", "bitcoin", "BC1QAbCdEfGh"];
        let NipA3Tag::Payto(payto_tag) = NipA3Tag::parse(&tag).unwrap();
        assert_eq!(payto_tag.payment_address(), "BC1QAbCdEfGh");
        let tag = NipA3Tag::Payto(PaytoTag::try_new("bitcoin", "BC1QAbCdEfGh").unwrap());
        assert_eq!(tag.into_raw()[2], "BC1QAbCdEfGh");
    }

    #[test]
    fn test_parse_payto_tag_empty_type_value() {
        let tag = vec!["payto", "", "addr"];
        assert_eq!(
            NipA3Tag::parse(&tag).unwrap_err().kind(),
            ErrorKind::Invalid
        );
    }

    #[test]
    fn test_parse_payto_tag_empty_address_value() {
        let tag = vec!["payto", "bitcoin", ""];
        assert_eq!(
            NipA3Tag::parse(&tag).unwrap_err().kind(),
            ErrorKind::Invalid
        );
    }

    #[test]
    fn test_known_types_uri() {
        assert_eq!(
            PaytoTag::try_new("bitcoin", "0").unwrap().to_uri(),
            "bitcoin:0"
        );
        assert_eq!(
            PaytoTag::try_new("monero", "0").unwrap().to_uri(),
            "monero:0"
        );
        assert_eq!(
            PaytoTag::try_new("lightning", "0").unwrap().to_uri(),
            "lightning:0"
        );
        assert_eq!(
            PaytoTag::try_new("litecoin", "0").unwrap().to_uri(),
            "litecoin:0"
        );
        assert_eq!(
            PaytoTag::try_new("ethereum", "0").unwrap().to_uri(),
            "ethereum:0"
        );
        assert_eq!(PaytoTag::try_new("nano", "0").unwrap().to_uri(), "nano:0");
        assert_eq!(
            PaytoTag::try_new("bitcoincash", "0").unwrap().to_uri(),
            "bitcoincash:0"
        );
    }

    #[test]
    fn test_unknown_type_uri() {
        assert_eq!(
            PaytoTag::try_new("unknowntype", "0").unwrap().to_uri(),
            "payto://unknowntype/0"
        );
    }
}
