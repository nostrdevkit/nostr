use nostr::types::Url;
use reqwest::ClientBuilder;

use super::BlossomClient;
use crate::error::Error;

/// [`BlossomClient`] builder
#[derive(Debug)]
pub struct BlossomClientBuilder {
    pub(super) base_url: Url,
    pub(super) http_client_builder: Option<ClientBuilder>,
}

impl BlossomClientBuilder {
    /// Construct a new client builder
    pub fn new(base_url: Url) -> Self {
        Self {
            base_url,
            http_client_builder: None,
        }
    }

    /// Set a custom `reqwest` [`ClientBuilder`]
    #[inline]
    pub fn http_client_builder(mut self, builder: ClientBuilder) -> Self {
        self.http_client_builder = Some(builder);
        self
    }

    /// Builds the [`BlossomClient`]
    #[inline]
    pub fn build(self) -> Result<BlossomClient, Error> {
        BlossomClient::from_builder(self)
    }
}
