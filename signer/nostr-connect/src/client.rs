// Copyright (c) 2022-2023 Yuki Kishimoto
// Copyright (c) 2023-2025 Rust Nostr Developers
// Distributed under the MIT software license

//! Nostr Connect client

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_utility::time;
use nostr::nips::nip04::AsyncNip04;
use nostr::nips::nip44::{self, AsyncNip44};
use nostr::nips::nip46::{
    NostrConnectEventBuilder, NostrConnectMessage, NostrConnectMetadata, NostrConnectMethod,
    NostrConnectRequest, NostrConnectResponse, NostrConnectUri, ResponseResult,
};
use nostr::types::Url;
use nostr_sdk::prelude::*;
use tokio::sync::OnceCell;

use crate::builder::NostrConnectBuilder;
use crate::error::Error;

/// Nostr Connect client
///
/// <https://github.com/nostr-protocol/nips/blob/master/46.md>
#[derive(Debug, Clone)]
pub struct NostrConnect {
    uri: NostrConnectUri,
    client_keys: Keys,
    remote_signer_public_key: OnceCell<PublicKey>,
    user_public_key: OnceCell<PublicKey>,
    client: Client,
    timeout: Option<Duration>,
    auth_url_handler: Option<Arc<dyn AuthUrlHandler>>,
    metadata: Option<NostrConnectMetadata>,
}

impl NostrConnect {
    /// Construct a Nostr Connect client with default configs.
    ///
    /// Use [`NostrConnect::builder`] for more advanced configurations.
    pub fn new(uri: NostrConnectUri, client_keys: Keys) -> Result<Self, Error> {
        Self::builder(uri, client_keys).build()
    }

    /// Construct a Nostr Connect client builder.
    #[inline]
    pub fn builder(uri: NostrConnectUri, client_keys: Keys) -> NostrConnectBuilder {
        NostrConnectBuilder::new(uri, client_keys)
    }

    pub(crate) fn from_builder(builder: NostrConnectBuilder) -> Result<Self, Error> {
        // Check app keys
        if let NostrConnectUri::Client { public_key, .. } = &builder.uri {
            if public_key != &builder.client_keys.public_key() {
                return Err(Error::public_key_not_match_app_keys());
            }
        }

        Ok(Self {
            uri: builder.uri,
            client_keys: builder.client_keys,
            client: builder.client.unwrap_or_default(),
            timeout: builder.timeout,
            auth_url_handler: builder.auth_url_handler,
            // NOT set the remote_signer_public_key, also if bunker URI!
            // If you already set remote_signer_public_key, you'll need another field to know if boostrap was already done.
            // If the URI is bunker, the remote_signer_public_key is set in the bootstrap method.
            remote_signer_public_key: OnceCell::new(),
            user_public_key: OnceCell::new(),
            metadata: builder.metadata,
        })
    }

    /// Get the inner nostr client
    #[inline]
    pub fn client(&self) -> &Client {
        &self.client
    }

    async fn bootstrap(&self) -> Result<PublicKey, Error> {
        // Add relays
        for url in self.uri.relays().iter() {
            self.client.add_relay(url).await?;
        }

        // Connect to relays
        self.client.connect().await;

        // Subscribe
        let notifications = self.subscribe().await?;

        // Get remote signer public key
        let remote_signer_public_key: PublicKey = match &self.uri {
            NostrConnectUri::Bunker {
                remote_signer_public_key,
                ..
            } => *remote_signer_public_key,
            NostrConnectUri::Client { secret, .. } => {
                // For nostrconnect:// (client-initiated), the secret is required by NIP-46.
                get_remote_signer_public_key(&self.client_keys, secret, notifications, self.timeout)
                    .await?
            }
        };

        // Send `connect` command if bunker URI
        if let NostrConnectUri::Bunker { secret, .. } = &self.uri {
            self.connect_bunker(remote_signer_public_key, secret, self.metadata.clone())
                .await?;
        }

        Ok(remote_signer_public_key)
    }

    async fn subscribe(&self) -> Result<NotificationStream<ClientNotification>, Error> {
        let public_key: PublicKey = self.client_keys.public_key();

        let filter = Filter::new()
            .pubkey(public_key)
            .kind(Kind::NostrConnect)
            .limit(0);

        let notifications: NotificationStream<ClientNotification> = self.client.notifications();

        // Subscribe
        self.client.subscribe(filter).await?;

        Ok(notifications)
    }

    /// Get client keys, used for communicating with the remote signer
    #[inline]
    pub fn local_keys(&self) -> &Keys {
        &self.client_keys
    }

    /// Get signer relays
    #[inline]
    pub fn relays(&self) -> &[RelayUrl] {
        self.uri.relays()
    }

    /// Get `bunker` URI
    pub async fn bunker_uri(&self) -> Result<NostrConnectUri, Error> {
        Ok(NostrConnectUri::Bunker {
            remote_signer_public_key: *self.remote_signer_public_key().await?,
            relays: self.relays().to_vec(),
            // Not use the secret. The secret is used only for the first connection.
            secret: None,
        })
    }

    /// Manually set the user public key
    ///
    /// Be cautious when using this method, as providing an incorrect [`PublicKey`] can lead to potential issues.
    ///
    /// According to [`NIP46`](https://github.com/nostr-protocol/nips/blob/926a51e72206dfa71b9950a0ce58b54a7422aad2/46.md) the user public key must be requested from the signer.
    /// Once you set the user public key with this method, it can't be longer changed ans you'll have to create a new client.
    /// This method is intended to be used only if you are certain that public key stored by the signer match your (stored) one.
    #[inline]
    pub fn non_secure_set_user_public_key(&self, user_public_key: PublicKey) -> Result<(), Error> {
        Ok(self.user_public_key.set(user_public_key)?)
    }

    #[inline]
    async fn remote_signer_public_key(&self) -> Result<&PublicKey, Error> {
        self.remote_signer_public_key
            .get_or_try_init(|| async { self.bootstrap().await })
            .await
    }

    #[inline]
    async fn send_request(&self, req: NostrConnectRequest) -> Result<ResponseResult, Error> {
        // Get remote signer public key
        let remote_signer_public_key: PublicKey = *self.remote_signer_public_key().await?;

        // Send request
        self.send_request_with_pk(req, remote_signer_public_key)
            .await
    }

    async fn send_request_with_pk(
        &self,
        req: NostrConnectRequest,
        remote_signer_public_key: PublicKey,
    ) -> Result<ResponseResult, Error> {
        let secret_key: &SecretKey = self.client_keys.secret_key();

        // Convert request to event
        let msg = NostrConnectMessage::request(&req);
        tracing::debug!("Sending '{msg}' NIP46 message");

        let req_id = msg.id().to_string();
        let event: Event = NostrConnectEventBuilder::new(remote_signer_public_key, msg)
            .finalize(&self.client_keys)?;

        let mut notifications = self.client.notifications();

        // Send request
        self.client.send_event(&event).await?;

        time::timeout(self.timeout, async {
            while let Some(notification) = notifications.next().await {
                if let ClientNotification::Event { event, .. } = notification {
                    if event.kind != Kind::NostrConnect {
                        continue;
                    }

                    if event.pubkey != remote_signer_public_key {
                        tracing::warn!("Received a response from another signer; skipping...");
                        continue;
                    }

                    let msg: String =
                        nip44::decrypt(secret_key, &event.pubkey, event.content.as_str())?;
                    let msg: NostrConnectMessage = NostrConnectMessage::from_json(msg)?;

                    tracing::debug!("Received NIP46 message: '{msg}'");

                    if req_id == msg.id() && msg.is_response() {
                        let response: NostrConnectResponse = msg.to_response(req.method())?;

                        if response.is_auth_url() {
                            match (response.error, &self.auth_url_handler) {
                                (Some(auth_url), Some(handler)) => {
                                    let url: Url = Url::parse(&auth_url)?;

                                    let scheme: &str = url.scheme();

                                    if scheme != "http" && scheme != "https" {
                                        return Err(Error::invalid_response(format!(
                                            "Received `auth_url` with unsupported scheme: {scheme}"
                                        )));
                                    }

                                    handler.on_auth_url(url).await?;
                                }
                                (Some(_), None) => {
                                    tracing::warn!(
                                        "Received `auth_url` but no auth URL handler is configured"
                                    );
                                }
                                (None, _) => {
                                    tracing::warn!("Received invalid `auth_url` response");
                                }
                            }
                        } else {
                            if let Some(error) = response.error {
                                return Err(Error::response(error));
                            }

                            if let Some(result) = response.result {
                                return Ok(result);
                            }

                            break;
                        }
                    }
                }
            }

            Err(Error::timeout())
        })
        .await
        .ok_or_else(Error::timeout)?
    }

    /// Connect bunker
    async fn connect_bunker(
        &self,
        remote_signer_public_key: PublicKey,
        secret: &Option<String>,
        metadata: Option<NostrConnectMetadata>,
    ) -> Result<(), Error> {
        let req = NostrConnectRequest::Connect {
            remote_signer_public_key,
            secret: secret.clone(),
            metadata,
        };
        let res: ResponseResult = self
            .send_request_with_pk(req, remote_signer_public_key)
            .await?;

        if is_valid_connect_response(&res, secret.as_deref()) {
            return Ok(());
        }

        Err(Error::invalid_response(res.to_string()))
    }

    async fn _get_public_key(&self) -> Result<&PublicKey, Error> {
        self.user_public_key
            .get_or_try_init(|| async {
                let res = self.send_request(NostrConnectRequest::GetPublicKey).await?;
                Ok(res.to_get_public_key()?)
            })
            .await
    }

    async fn _sign_event(&self, mut unsigned: UnsignedEvent) -> Result<Event, Error> {
        // Ensure the event has na ID
        let unsigned_id: EventId = unsigned.id();

        let req = NostrConnectRequest::SignEvent(unsigned);
        let res = self.send_request(req).await?;

        let event: Event = res.to_sign_event()?;

        if event.id != unsigned_id {
            return Err(Error::invalid_response(
                "Received an event that mismatch the sent one",
            ));
        }

        event.verify()?;

        Ok(event)
    }

    async fn _nip04_encrypt(
        &self,
        public_key: PublicKey,
        content: String,
    ) -> Result<String, Error> {
        let req = NostrConnectRequest::Nip04Encrypt {
            public_key,
            text: content,
        };
        let res = self.send_request(req).await?;
        Ok(res.to_nip04_encrypt()?)
    }

    async fn _nip04_decrypt(
        &self,
        public_key: PublicKey,
        ciphertext: String,
    ) -> Result<String, Error> {
        let req = NostrConnectRequest::Nip04Decrypt {
            public_key,
            ciphertext,
        };
        let res = self.send_request(req).await?;
        Ok(res.to_nip04_decrypt()?)
    }

    async fn _nip44_encrypt(
        &self,
        public_key: PublicKey,
        content: String,
    ) -> Result<String, Error> {
        let req = NostrConnectRequest::Nip44Encrypt {
            public_key,
            text: content,
        };
        let res = self.send_request(req).await?;
        Ok(res.to_nip44_encrypt()?)
    }

    async fn _nip44_decrypt(
        &self,
        public_key: PublicKey,
        payload: String,
    ) -> Result<String, Error> {
        let req = NostrConnectRequest::Nip44Decrypt {
            public_key,
            ciphertext: payload,
        };
        let res = self.send_request(req).await?;
        Ok(res.to_nip44_decrypt()?)
    }

    /// Completely shutdown
    pub async fn shutdown(self) {
        self.client.shutdown().await
    }
}

async fn get_remote_signer_public_key(
    client_keys: &Keys,
    expected_secret: &str,
    mut notifications: NotificationStream<ClientNotification>,
    timeout: Option<Duration>,
) -> Result<PublicKey, Error> {
    time::timeout(timeout, async {
        while let Some(notification) = notifications.next().await {
            if let ClientNotification::Event { event, .. } = notification {
                if event.kind == Kind::NostrConnect {
                    // Decrypt content
                    let msg: String = match nip44::decrypt(
                        client_keys.secret_key(),
                        &event.pubkey,
                        event.content.as_str(),
                    ) {
                        Ok(m) => m,
                        Err(_) => continue,
                    };

                    // Parse message
                    let msg: NostrConnectMessage = match NostrConnectMessage::from_json(msg) {
                        Ok(m) => m,
                        Err(_) => continue,
                    };

                    // The Debug and Display implementations of NostrConnectMessage redact the sensitive data.
                    tracing::debug!("Received Nostr Connect message: '{msg}'");

                    // Check if it's a `connect` response.
                    //
                    // For nostrconnect:// the signer key is NOT known in advance, so the
                    // response MUST echo the secret from the URI (NIP-46): an `ack` result
                    // would allow any relay participant to be pinned as the remote signer.
                    if let Ok(NostrConnectResponse {
                        result: Some(result),
                        error: None,
                    }) = msg.to_response(NostrConnectMethod::Connect)
                    {
                        if is_valid_nostrconnect_response(&result, expected_secret) {
                            return Ok(event.pubkey);
                        } else {
                            tracing::warn!(
                                "Received connect response with unexpected result; ignoring"
                            );
                        }
                    }
                }
            }
        }

        Err(Error::signer_public_key_not_found())
    })
    .await
    .ok_or_else(Error::timeout)?
}

fn is_valid_connect_response(response: &ResponseResult, expected_secret: Option<&str>) -> bool {
    match &response {
        // Some signers (e.g. those following older interpretations) return "ack"
        ResponseResult::Ack => true,
        // Per current NIP-46 spec the signer returns the secret value
        ResponseResult::ConnectSecret(s) => match expected_secret {
            Some(expected_secret) => s == expected_secret,
            None => false,
        },
        _ => false,
    }
}

/// Check that a `connect` response is valid for the client-initiated
/// (`nostrconnect://`) flow.
///
/// Here the signer key is not known in advance, so the response MUST echo the
/// secret from the URI: an `ack` result is not accepted, otherwise any relay
/// participant could be pinned as the remote signer (connection spoofing).
/// An `ack` reply is only valid for `bunker://` connections.
fn is_valid_nostrconnect_response(response: &ResponseResult, expected_secret: &str) -> bool {
    match &response {
        ResponseResult::ConnectSecret(s) => s == expected_secret,
        _ => false,
    }
}

/// Nostr Connect auth_url handler
pub trait AuthUrlHandler: fmt::Debug + Send + Sync {
    /// Handle `auth_url` message
    fn on_auth_url(
        &self,
        auth_url: Url,
    ) -> Pin<Box<dyn Future<Output = Result<(), Error>> + Send + '_>>;
}

#[doc(hidden)]
pub trait IntoAuthUrlHandler {
    fn into_auth_url_handler(self) -> Arc<dyn AuthUrlHandler>;
}

impl<T> IntoAuthUrlHandler for T
where
    T: AuthUrlHandler + 'static,
{
    fn into_auth_url_handler(self) -> Arc<dyn AuthUrlHandler> {
        Arc::new(self)
    }
}

impl AsyncGetPublicKey for NostrConnect {
    type Error = Error;

    #[inline]
    fn get_public_key_async(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<PublicKey, Self::Error>> + Send + '_>> {
        Box::pin(async move { self._get_public_key().await.copied() })
    }
}

impl AsyncSignEvent for NostrConnect {
    type Error = Error;

    #[inline]
    fn sign_event_async(
        &self,
        unsigned: UnsignedEvent,
    ) -> Pin<Box<dyn Future<Output = Result<Event, Self::Error>> + Send + '_>> {
        Box::pin(async move { self._sign_event(unsigned).await })
    }
}

impl AsyncNip04 for NostrConnect {
    type Error = Error;

    fn nip04_encrypt_async<'a>(
        &'a self,
        public_key: &'a PublicKey,
        content: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, Self::Error>> + Send + 'a>> {
        Box::pin(async move { self._nip04_encrypt(*public_key, content.to_string()).await })
    }

    fn nip04_decrypt_async<'a>(
        &'a self,
        public_key: &'a PublicKey,
        encrypted_content: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, Self::Error>> + Send + 'a>> {
        Box::pin(async move {
            self._nip04_decrypt(*public_key, encrypted_content.to_string())
                .await
        })
    }
}

impl AsyncNip44 for NostrConnect {
    type Error = Error;

    fn nip44_encrypt_async<'a>(
        &'a self,
        public_key: &'a PublicKey,
        content: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, Self::Error>> + Send + 'a>> {
        Box::pin(async move { self._nip44_encrypt(*public_key, content.to_string()).await })
    }

    fn nip44_decrypt_async<'a>(
        &'a self,
        public_key: &'a PublicKey,
        payload: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, Self::Error>> + Send + 'a>> {
        Box::pin(async move { self._nip44_decrypt(*public_key, payload.to_string()).await })
    }
}

#[cfg(test)]
mod tests {
    use nostr_sdk::local_relay::MockRelay;
    use tokio::sync::oneshot;

    use super::*;

    #[test]
    fn test_is_valid_connect_response() {
        assert!(is_valid_connect_response(&ResponseResult::Ack, None));
        assert!(is_valid_connect_response(
            &ResponseResult::ConnectSecret("secret".to_string()),
            Some("secret")
        ));
        assert!(!is_valid_connect_response(
            &ResponseResult::ConnectSecret("secret".to_string()),
            Some("other_secret")
        ));
        assert!(!is_valid_connect_response(
            &ResponseResult::ConnectSecret("secret".to_string()),
            None
        ));
    }

    #[test]
    fn test_is_valid_nostrconnect_response() {
        // Only a response echoing the URI secret is valid.
        assert!(is_valid_nostrconnect_response(
            &ResponseResult::ConnectSecret("secret".to_string()),
            "secret"
        ));
        assert!(!is_valid_nostrconnect_response(
            &ResponseResult::ConnectSecret("other_secret".to_string()),
            "secret"
        ));

        // An `ack` result must be rejected in the nostrconnect:// flow, otherwise
        // any relay participant could be pinned as the remote signer.
        assert!(!is_valid_nostrconnect_response(
            &ResponseResult::Ack,
            "secret"
        ));
        assert!(!is_valid_nostrconnect_response(
            &ResponseResult::Error,
            "secret"
        ));
    }

    #[test]
    fn test_builder_metadata_is_carried() {
        let keys = Keys::generate();
        // Client URI: the URI public key must match the app keys
        let uri = NostrConnectUri::Client {
            public_key: keys.public_key(),
            relays: Vec::new(),
            metadata: NostrConnectMetadata::new("Example"),
            secret: String::from("secret"),
        };

        let metadata = NostrConnectMetadata::new("Satori");
        let connect = NostrConnect::builder(uri, keys)
            .client_metadata(metadata.clone())
            .build()
            .unwrap();

        assert_eq!(connect.metadata, Some(metadata));
    }

    #[test]
    fn test_builder_timeout() {
        let keys = Keys::generate();
        let uri = NostrConnectUri::Bunker {
            remote_signer_public_key: keys.public_key(),
            relays: Vec::new(),
            secret: None,
        };
        let builder = NostrConnect::builder(uri, keys);
        assert_eq!(
            builder.clone().build().unwrap().timeout,
            Some(Duration::from_secs(60))
        );
        for timeout in [Some(Duration::from_secs(3)), None] {
            assert_eq!(
                builder.clone().timeout(timeout).build().unwrap().timeout,
                timeout
            );
        }
    }

    #[tokio::test]
    async fn test_wait_for_signer_reply() {
        tokio::time::timeout(Duration::from_secs(20), async {
            let interval = Duration::from_millis(500);
            for timeout in [Some(interval), None] {
                let relay = MockRelay::run().await.unwrap();
                let relay_url = relay.url().await;
                let keys = Keys::generate();
                let public_key = keys.public_key();
                let metadata = NostrConnectMetadata::new("Example");
                let uri = NostrConnectUri::Bunker {
                    remote_signer_public_key: public_key,
                    relays: vec![relay_url.clone()],
                    secret: None,
                };
                let (received, pending) = oneshot::channel();
                let (release, withheld) = oneshot::channel();
                let signer = spawn_mock_signer(
                    keys, relay_url, metadata.clone(), Some((received, withheld)),
                ).await;
                let connect = NostrConnect::builder(uri, Keys::generate())
                    .timeout(timeout)
                    .client_metadata(metadata)
                    .build()
                    .unwrap();
                let request = connect.get_public_key_async();
                tokio::pin!(request);
                tokio::select! {
                    result = &mut request => panic!("request finished before signer received it: {result:?}"),
                    result = pending => result.unwrap(),
                }
                if timeout.is_some() {
                    assert_eq!(request.await.unwrap_err().kind(), crate::error::ErrorKind::Timeout);
                } else {
                    assert!(tokio::time::timeout(interval * 2, &mut request).await.is_err());
                    release.send(()).unwrap();
                    assert_eq!(request.await.unwrap(), public_key);
                }
                signer.abort();
            }
        })
        .await
        .expect("signer reply test timed out");
    }

    #[tokio::test]
    async fn test_connect_bunker_sends_client_metadata() {
        let relay = MockRelay::run().await.unwrap();
        let relay_url = relay.url().await;

        let signer_keys = Keys::generate();
        let client_keys = Keys::generate();

        let metadata =
            NostrConnectMetadata::new("Satori").url(Url::parse("https://satori.example").unwrap());

        let uri = NostrConnectUri::Bunker {
            remote_signer_public_key: signer_keys.public_key(),
            relays: vec![relay_url.clone()],
            secret: None,
        };

        let signer =
            spawn_mock_signer(signer_keys.clone(), relay_url, metadata.clone(), None).await;

        let connect = NostrConnect::builder(uri, client_keys)
            .client_metadata(metadata)
            .timeout(Some(Duration::from_secs(10)))
            .build()
            .unwrap();

        // Bootstrap: the `connect` request rides through the mock signer, then
        // the `get_public_key` request
        let pk = connect.get_public_key_async().await.unwrap();
        assert_eq!(pk, signer_keys.public_key());

        signer.abort();
    }

    async fn spawn_mock_signer(
        signer_keys: Keys,
        relay_url: RelayUrl,
        expected_metadata: NostrConnectMetadata,
        mut reply_gate: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
    ) -> tokio::task::JoinHandle<()> {
        let client = Client::new();
        client.add_relay(relay_url).and_connect().await.unwrap();

        let filter = Filter::new()
            .pubkey(signer_keys.public_key())
            .kind(Kind::NostrConnect)
            .limit(0);
        let mut notifications = client.notifications();
        let signer_subscription = client.subscribe(filter).await.unwrap().value;

        // A live-only subscription must be active before the client sends its request.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let notification = notifications
                    .next()
                    .await
                    .expect("notification stream closed");
                if let ClientNotification::Message { message, .. } = notification {
                    if matches!(*message, RelayMessage::EndOfStoredEvents { subscription_id, .. }
                        if subscription_id.as_ref() == &signer_subscription)
                    {
                        break;
                    }
                }
            }
        })
        .await
        .expect("mock signer subscription timed out");

        tokio::spawn(async move {
            while let Some(notification) = notifications.next().await {
                if let ClientNotification::Event { event, .. } = notification {
                    if event.kind != Kind::NostrConnect {
                        continue;
                    }

                    let msg: String =
                        nip44::decrypt(signer_keys.secret_key(), &event.pubkey, &event.content)
                            .unwrap();
                    let msg = NostrConnectMessage::from_json(msg).unwrap();
                    let req_id = msg.id().to_string();

                    let result = match msg.to_request().unwrap() {
                        NostrConnectRequest::Connect {
                            remote_signer_public_key,
                            secret,
                            metadata,
                        } => {
                            // The `connect` request carries the client metadata as
                            // its 4th param
                            assert_eq!(remote_signer_public_key, signer_keys.public_key());
                            assert_eq!(secret, None);
                            assert_eq!(metadata, Some(expected_metadata.clone()));
                            ResponseResult::Ack
                        }
                        NostrConnectRequest::GetPublicKey => {
                            if let Some((received, release)) = reply_gate.take() {
                                received.send(()).unwrap();
                                release.await.unwrap();
                            }
                            ResponseResult::GetPublicKey(signer_keys.public_key())
                        }
                        req => panic!("unexpected request: {req:?}"),
                    };

                    let response = NostrConnectMessage::response(
                        req_id,
                        NostrConnectResponse::new(Some(result), None),
                    );
                    let event = NostrConnectEventBuilder::new(event.pubkey, response)
                        .finalize(&signer_keys)
                        .unwrap();
                    client.send_event(&event).await.unwrap();
                }
            }
        })
    }
}
