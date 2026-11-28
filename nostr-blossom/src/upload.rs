//! Streaming and verified blob uploads.

use std::io::SeekFrom;

use bitcoin_hashes::HashEngine;
use bitcoin_hashes::sha256::Hash as Sha256Hash;
use nostr::types::Url;
use reqwest::header::{ACCESS_CONTROL_ALLOW_METHODS, ALLOW};
use reqwest::{Client, Method, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt};

use crate::bud02::BlobDescriptor;
use crate::bud03::extract_sha256;
use crate::client::{BlossomAuthorizationOptions, BlossomPaymentProof};
use crate::error::{Error, ErrorKind};

/// Limits and metadata for a streaming upload.
#[derive(Debug, Clone)]
pub struct UploadOptions {
    /// Maximum accepted source size in bytes.
    pub max_bytes: u64,
    /// MIME type of the blob, if known.
    pub content_type: Option<String>,
    /// Overrides for the default BUD-11 content and expiration.
    pub authorization: Option<BlossomAuthorizationOptions>,
    /// Optional BUD-07 payment proof.
    pub payment: Option<BlossomPaymentProof>,
}

pub(crate) async fn hash_source<R>(
    reader: &mut R,
    max_bytes: u64,
) -> Result<(Sha256Hash, u64), Error>
where
    R: AsyncRead + AsyncSeek + Unpin,
{
    reader.seek(SeekFrom::Start(0)).await.map_err(io_error)?;

    let mut digest = Sha256Hash::engine();
    let mut buffer = vec![0; 64 * 1024];
    let mut size = 0_u64;
    loop {
        let count = reader.read(&mut buffer).await.map_err(io_error)?;
        if count == 0 {
            break;
        }
        size = size
            .checked_add(count as u64)
            .filter(|size| *size <= max_bytes)
            .ok_or_else(|| {
                Error::with_static_message(ErrorKind::Invalid, "Blob exceeds byte limit")
            })?;
        digest.input(&buffer[..count]);
    }

    reader.seek(SeekFrom::Start(0)).await.map_err(io_error)?;
    Ok((Sha256Hash::from_engine(digest), size))
}

fn io_error(error: std::io::Error) -> Error {
    Error::new(ErrorKind::Other, error)
}

pub(crate) async fn supports_direct_upload(client: &Client, url: Url) -> bool {
    let Ok(response) = client.request(Method::OPTIONS, url).send().await else {
        return false;
    };
    response.status().is_success()
        && [ALLOW, ACCESS_CONTROL_ALLOW_METHODS]
            .into_iter()
            .all(|name| {
                response
                    .headers()
                    .get_all(name)
                    .iter()
                    .filter_map(|value| value.to_str().ok())
                    .flat_map(|list| list.split(','))
                    .any(|method| method.trim() == Method::PUT.as_str())
            })
}

pub(crate) async fn verify_response(
    mut response: Response,
    hash: Sha256Hash,
    size: u64,
) -> Result<BlobDescriptor, Error> {
    match response.status() {
        StatusCode::OK | StatusCode::CREATED => {}
        StatusCode::BAD_REQUEST
        | StatusCode::UNAUTHORIZED
        | StatusCode::PAYMENT_REQUIRED
        | StatusCode::FORBIDDEN
        | StatusCode::NOT_FOUND
        | StatusCode::METHOD_NOT_ALLOWED
        | StatusCode::CONFLICT
        | StatusCode::LENGTH_REQUIRED
        | StatusCode::PAYLOAD_TOO_LARGE
        | StatusCode::UNSUPPORTED_MEDIA_TYPE
        | StatusCode::TOO_MANY_REQUESTS => {
            return Err(Error::new(
                ErrorKind::UploadRejected,
                Error::response("Upload rejected", response),
            ));
        }
        _ => {
            return Err(Error::new(
                ErrorKind::UploadUncertain,
                Error::response("Upload unconfirmed", response),
            ));
        }
    }

    const MAX_DESCRIPTOR_BYTES: usize = 64 * 1024;
    let mut data = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| Error::new(ErrorKind::UploadUncertain, error))?
    {
        if chunk.len() > MAX_DESCRIPTOR_BYTES - data.len() {
            return Err(Error::with_static_message(
                ErrorKind::UploadUncertain,
                "Upload descriptor exceeds byte limit",
            ));
        }
        data.extend_from_slice(&chunk);
    }
    let descriptor: BlobDescriptor = serde_json::from_slice(&data)
        .map_err(|error| Error::new(ErrorKind::UploadUncertain, error))?;
    if descriptor.sha256 != hash
        || descriptor.size != size
        || extract_sha256(descriptor.url.path()) != Some(hash)
    {
        return Err(Error::with_static_message(
            ErrorKind::UploadUncertain,
            "Upload descriptor does not match blob",
        ));
    }
    Ok(descriptor)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::Duration;

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use nostr::prelude::{Event, Keys};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    use super::*;
    use crate::client::BlossomClient;

    const CONTENT: &[u8] = b"content";

    async fn upload_server(
        discovery: &'static str,
        response: String,
    ) -> (Url, tokio::task::JoinHandle<(String, String, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            timeout(Duration::from_secs(5), async {
                let mut requests = Vec::new();
                for response in [discovery, &response] {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut stream = BufReader::new(stream);
                    let mut headers = String::new();
                    loop {
                        assert_ne!(stream.read_line(&mut headers).await.unwrap(), 0);
                        if headers.ends_with("\r\n\r\n") {
                            break;
                        }
                    }
                    let length: usize = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    let mut body = vec![0; length];
                    stream.read_exact(&mut body).await.unwrap();
                    stream.write_all(response.as_bytes()).await.unwrap();
                    requests.push((headers, body));
                }
                let (upload, body) = requests.pop().unwrap();
                (requests.pop().unwrap().0, upload, body)
            })
            .await
            .unwrap()
        });
        (
            Url::parse(&format!("http://localhost:{port}")).unwrap(),
            server,
        )
    }

    fn options(max_bytes: u64) -> UploadOptions {
        UploadOptions {
            max_bytes,
            content_type: Some("application/octet-stream".to_owned()),
            authorization: None,
            payment: None,
        }
    }

    #[tokio::test]
    async fn streams_uploads_to_advertised_endpoint_with_scoped_authorization() {
        let hash = Sha256Hash::hash(CONTENT);
        let descriptor = format!(
            r#"{{"url":"https://cdn.example/{hash}.bin","sha256":"{hash}","size":7,"type":"application/octet-stream","uploaded":1}}"#
        );
        let keys = Keys::generate();

        for (discovery, endpoint) in [
            (
                "HTTP/1.1 204 No Content\r\nAllow: PUT, OPTIONS\r\nAccess-Control-Allow-Methods: PUT, OPTIONS\r\nConnection: close\r\n\r\n",
                format!("/{hash}"),
            ),
            (
                "HTTP/1.1 204 No Content\r\nAllow: PUT\r\nAccess-Control-Allow-Methods: GET\r\nConnection: close\r\n\r\n",
                "/upload".to_owned(),
            ),
        ] {
            let response = format!(
                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{descriptor}",
                descriptor.len()
            );
            let (url, server) = upload_server(discovery, response).await;
            let mut dispatched = false;

            let result = BlossomClient::new(url)
                .upload_seekable(Cursor::new(CONTENT), options(7), Some(&keys), || {
                    dispatched = true;
                    Ok(())
                })
                .await
                .unwrap();

            assert!(dispatched);
            assert_eq!(result.sha256, hash);
            let (probe, upload, body) = server.await.unwrap();
            assert!(probe.starts_with(&format!("OPTIONS /{hash} ")));
            assert!(upload.starts_with(&format!("PUT {endpoint} ")));
            assert_eq!(body, CONTENT);
            let token = upload
                .lines()
                .find_map(|line| line.strip_prefix("authorization: Nostr "))
                .unwrap();
            let event = Event::from_json(URL_SAFE_NO_PAD.decode(token).unwrap()).unwrap();
            event.verify().unwrap();
            let tags: Vec<_> = event.tags.iter().map(|tag| tag.as_slice()).collect();
            assert!(tags.contains(&&["t".to_owned(), "upload".to_owned()][..]));
            assert!(tags.contains(&&["server".to_owned(), "localhost".to_owned()][..]));
            assert!(tags.contains(&&["x".to_owned(), hash.to_string()][..]));
        }
    }

    #[tokio::test]
    async fn distinguishes_rejected_and_unconfirmed_uploads() {
        for (response, expected) in [
            (
                "HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n",
                ErrorKind::UploadRejected,
            ),
            (
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                ErrorKind::UploadUncertain,
            ),
            (
                "HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}",
                ErrorKind::UploadUncertain,
            ),
        ] {
            let (url, server) = upload_server(
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                response.to_owned(),
            )
            .await;
            let error = BlossomClient::new(url)
                .upload_seekable(Cursor::new(CONTENT), options(7), None::<&Keys>, || Ok(()))
                .await
                .unwrap_err();

            assert_eq!(error.kind(), expected);
            assert!(server.await.unwrap().1.starts_with("PUT /upload "));
        }
    }

    #[tokio::test]
    async fn applies_size_limit_before_dispatch() {
        let url = Url::parse("http://127.0.0.1:1").unwrap();
        let error = BlossomClient::new(url)
            .upload_seekable(Cursor::new(CONTENT), options(6), None::<&Keys>, || {
                panic!("an oversized source must never dispatch")
            })
            .await
            .unwrap_err();

        assert!(error.to_string().contains("Blob exceeds byte limit"));
    }
}
