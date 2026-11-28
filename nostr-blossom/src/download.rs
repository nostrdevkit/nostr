//! Streaming and verified blob downloads.

use bitcoin_hashes::HashEngine;
use bitcoin_hashes::sha256::Hash as Sha256Hash;
use reqwest::header::CONTENT_TYPE;
use reqwest::{Response, StatusCode};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::error::{Error, ErrorKind};

/// Limits and expected metadata for a complete blob download.
#[derive(Debug, Clone, Copy)]
pub struct DownloadOptions {
    /// Maximum accepted bytes, whether or not Content-Length is supplied.
    pub max_bytes: u64,
    /// Size declared by the caller, if known.
    pub expected_size: Option<u64>,
    /// SHA256 declared by the caller, if known.
    pub expected_hash: Option<Sha256Hash>,
    /// Maximum number of same-hash BUD-01 redirects to follow.
    pub max_redirects: usize,
}

/// Metadata computed while streaming a complete blob.
#[derive(Debug, Clone)]
pub struct DownloadedBlob {
    /// Actual byte length.
    pub size: u64,
    /// SHA256 computed over the full body.
    pub sha256: Sha256Hash,
    /// Content type from the response, if present.
    pub content_type: Option<String>,
}

pub(crate) async fn write_blob<W>(
    mut response: Response,
    mut writer: W,
    options: DownloadOptions,
) -> Result<DownloadedBlob, Error>
where
    W: AsyncWrite + Unpin,
{
    if response.status() != StatusCode::OK {
        return Err(Error::response("Failed to download blob", response));
    }
    let declared = response.content_length();
    if let Some(size) = declared {
        check_size(size, 0, options.max_bytes, options.expected_size)?;
        if options
            .expected_size
            .is_some_and(|expected| size != expected)
        {
            return Err(integrity_error());
        }
    }
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut size = 0;
    let mut digest = Sha256Hash::engine();
    let expected_size = options.expected_size.or(declared);
    while let Some(chunk) = response.chunk().await? {
        size = check_size(size, chunk.len(), options.max_bytes, expected_size)?;
        digest.input(&chunk);
        writer
            .write_all(&chunk)
            .await
            .map_err(|err| Error::new(ErrorKind::Other, err))?;
    }
    let sha256 = Sha256Hash::from_engine(digest);
    if expected_size.is_some_and(|expected| expected != size)
        || options
            .expected_hash
            .is_some_and(|expected| expected != sha256)
    {
        return Err(integrity_error());
    }
    writer
        .flush()
        .await
        .map_err(|err| Error::new(ErrorKind::Other, err))?;
    Ok(DownloadedBlob {
        size,
        sha256,
        content_type,
    })
}

pub(crate) fn limit_error() -> Error {
    Error::with_static_message(ErrorKind::TransferLimit, "Blob exceeds byte limit")
}

fn check_size(total: u64, chunk: usize, limit: u64, expected: Option<u64>) -> Result<u64, Error> {
    let total = total
        .checked_add(chunk as u64)
        .filter(|total| *total <= limit)
        .ok_or_else(limit_error)?;
    if expected.is_some_and(|size| total > size) {
        return Err(integrity_error());
    }
    Ok(total)
}

fn integrity_error() -> Error {
    Error::with_static_message(
        ErrorKind::Integrity,
        "Blob does not match expected size or SHA256",
    )
}
