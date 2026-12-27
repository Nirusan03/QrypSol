// INTENTIONALLY VULNERABLE. Test data for QrypSol.
use hmac::{Hmac, Mac};
use native_tls::{Protocol, TlsConnector};
use ring::signature::{EcdsaKeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING};
use sha1::{Digest, Sha1};
use sha2::Sha256;

/* Nested /* block */ comments: rsa::RsaPrivateKey::new(&mut rng, 512) is not a finding. */
pub fn ledger_key<R: rand::CryptoRng + rand::RngCore>(rng: &mut R) -> rsa::Result<rsa::RsaPrivateKey> {
    rsa::RsaPrivateKey::new(rng, 2048)
}

pub fn entry_id<'a>(entry: &'a [u8]) -> md5::Digest {
    md5::compute(entry)
}

pub fn chain_hash(previous: &[u8], entry: &[u8]) -> Vec<u8> {
    let mut hasher = Sha1::new();
    hasher.update(previous);
    hasher.update(entry);
    hasher.finalize().to_vec()
}

pub fn node_key(rng: &dyn ring::rand::SecureRandom) -> ring::pkcs8::Document {
    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng).expect("key generation failed")
}

pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key).verify(message, signature).is_ok()
}

pub fn tag(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any key length works");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

pub fn connector() -> native_tls::Result<TlsConnector> {
    TlsConnector::builder()
        .min_protocol_version(Some(Protocol::Tlsv10))
        .max_protocol_version(Some(Protocol::Tlsv12))
        .danger_accept_invalid_certs(true)
        .build()
}
