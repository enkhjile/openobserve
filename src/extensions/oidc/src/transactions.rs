use std::time::Duration;

use openidconnect::{Nonce, PkceCodeVerifier};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::Error;

pub const TRANSACTION_TTL: Duration = Duration::from_secs(300);

/// The one-time secrets a login needs at its callback. The caller stores them, so the callback
/// may reach any node.
pub struct PendingLogin {
    pub(crate) nonce: Nonce,
    pub(crate) pkce: PkceCodeVerifier,
}

impl PendingLogin {
    /// Text to keep server-side until the callback, bound to the browser that started the login.
    pub fn to_stored(&self, browser_binding: &str) -> String {
        format!(
            "{}.{}.{}",
            digest(browser_binding),
            self.nonce.secret(),
            self.pkce.secret()
        )
    }

    /// Refuses text that another browser's login stored.
    pub fn from_stored(stored: &str, browser_binding: &str) -> Result<Self, Error> {
        let mut parts = stored.splitn(3, '.');
        let (Some(bound), Some(nonce), Some(pkce)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::TransactionRejected);
        };
        if nonce.is_empty()
            || pkce.is_empty()
            || !bool::from(bound.as_bytes().ct_eq(digest(browser_binding).as_bytes()))
        {
            return Err(Error::TransactionRejected);
        }
        Ok(Self {
            nonce: Nonce::new(nonce.to_owned()),
            pkce: PkceCodeVerifier::new(pkce.to_owned()),
        })
    }
}

fn digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_form_round_trips_only_for_the_starting_browser() {
        let pending = PendingLogin {
            nonce: Nonce::new_random(),
            pkce: PkceCodeVerifier::new("verifier-value".into()),
        };
        let stored = pending.to_stored("browser");
        let restored = PendingLogin::from_stored(&stored, "browser").unwrap();
        assert_eq!(restored.nonce.secret(), pending.nonce.secret());
        assert_eq!(restored.pkce.secret(), "verifier-value");
        assert!(PendingLogin::from_stored(&stored, "another-browser").is_err());
        let bound = digest("browser");
        for broken in [
            String::new(),
            bound.clone(),
            format!("{bound}.nonce"),
            format!("{bound}..verifier"),
            format!("{bound}.nonce."),
        ] {
            assert!(
                PendingLogin::from_stored(&broken, "browser").is_err(),
                "{broken}"
            );
        }
    }
}
