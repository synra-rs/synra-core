use synra_plugin_api::publisher::{Fingerprint, PublisherTrustStore, SignatureFile, VerifyOutcome};

use super::SignedPublisher;

impl SignedPublisher {
    pub(crate) fn as_signer(&self) -> synra_store::PluginSigner<'_> {
        synra_store::PluginSigner {
            publisher_id: &self.publisher_id,
            fingerprint: &self.fingerprint,
            pubkey: &self.pubkey,
        }
    }
}

/// The publisher decisions this device has made, in the shape the verifier takes.
///
/// Do not turn a read failure into a first install with no revocations.
pub(crate) fn trust_store(db: &synra_store::SynraDb) -> Result<PublisherTrustStore, String> {
    let mut store = PublisherTrustStore::new();
    for row in db.publishers().map_err(|error| error.to_string())? {
        let fingerprint =
            Fingerprint::parse(&row.fingerprint).map_err(|error| error.to_string())?;
        match row.trust.as_str() {
            synra_store::TRUST_TRUSTED => store.trust(row.publisher_id, fingerprint),
            synra_store::TRUST_REVOKED => store.revoke(fingerprint, "the user revoked this key"),
            _ => {}
        }
    }
    Ok(store)
}

/// The publisher of a signature this build verified, if it is one.
pub(crate) fn signed_publisher(signature: &str) -> Option<SignedPublisher> {
    let document = SignatureFile::parse(signature).ok()?;
    let VerifyOutcome::Good { fingerprint } = document.verify().ok()? else {
        return None;
    };
    Some(SignedPublisher {
        publisher_id: document.publisher.id.clone(),
        fingerprint: fingerprint.as_str().to_owned(),
        pubkey: document.pubkey,
    })
}
