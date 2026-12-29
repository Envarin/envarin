//! Experimental profile. Only the fixture harness can call these primitives.
use crate::{Error, Result};
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable,
    aead::{AesGcm256, ChaCha20Poly1305},
    kdf::HkdfSha256,
    kem::XWing,
};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub type Secret = Zeroizing<Vec<u8>>;
type Public = <XWing as Kem>::PublicKey;
type Encapsulation = <XWing as Kem>::EncappedKey;
const INFO: &[u8] = b"envarin/experimental/1/recipient";
pub fn encode(v: impl AsRef<[u8]>) -> String {
    STANDARD.encode(v)
}
pub(crate) fn decode(s: &str) -> Result<Vec<u8>> {
    STANDARD.decode(s).map_err(|_| Error::Invalid)
}

pub fn bytes(v: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::Invalid)
}
pub fn fingerprint(v: &impl Serialize) -> Result<String> {
    Ok(encode(Sha256::digest(bytes(v)?)))
}
#[cfg(test)]
thread_local! {
    static FAIL_ENTROPY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
pub(crate) fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    #[cfg(test)]
    if FAIL_ENTROPY.get() {
        return Err(Error::Entropy);
    }
    let mut result = Zeroizing::new([0; N]);
    getrandom::fill(result.as_mut()).map_err(|_| Error::Entropy)?;
    Ok(result)
}
pub(crate) fn rng() -> Result<ChaCha20Rng> {
    Ok(ChaCha20Rng::from_seed(*random()?))
}

pub struct Author(SigningKey);
impl Author {
    #[cfg(unix)]
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }
    pub fn new() -> Result<Self> {
        Ok(Self(SigningKey::from_bytes(&*random()?)))
    }
    pub fn public(&self) -> String {
        encode(self.0.verifying_key().as_bytes())
    }
    pub fn sign(&self, data: &impl Serialize) -> Result<String> {
        Ok(encode(self.0.sign(&bytes(data)?).to_bytes()))
    }
}
pub fn verify(pk: &str, data: &impl Serialize, sig: &str) -> Result<()> {
    let key = VerifyingKey::try_from(decode(pk)?.as_slice()).map_err(|_| Error::Signature)?;
    let signature = Signature::from_slice(&decode(sig)?).map_err(|_| Error::Signature)?;
    key.verify_strict(&bytes(data)?, &signature)
        .map_err(|_| Error::Signature)
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub(crate) encapsulation: String,
    pub(crate) ciphertext: String,
}
pub fn wrap(recipient: &str, context: &impl Serialize, plaintext: &[u8]) -> Result<Envelope> {
    wrap_suite(recipient, context, plaintext, false)
}

pub(crate) fn wrap_suite(
    recipient: &str,
    context: &impl Serialize,
    plaintext: &[u8],
    chacha: bool,
) -> Result<Envelope> {
    if chacha {
        seal_hpke::<ChaCha20Poly1305>(recipient, context, plaintext)
    } else {
        seal_hpke::<AesGcm256>(recipient, context, plaintext)
    }
}

fn seal_hpke<A: hpke::aead::Aead>(
    recipient: &str,
    context: &impl Serialize,
    plaintext: &[u8],
) -> Result<Envelope> {
    let pk = Public::from_bytes(&decode(recipient)?).map_err(|_| Error::Recipient)?;
    let (enc, ct) = hpke::single_shot_seal_with_rng::<A, HkdfSha256, XWing>(
        &OpModeS::Base,
        &pk,
        INFO,
        plaintext,
        &bytes(context)?,
        &mut rng()?,
    )
    .map_err(|_| Error::Recipient)?;
    Ok(Envelope {
        encapsulation: encode(enc.to_bytes()),
        ciphertext: encode(ct),
    })
}
pub struct Device(<XWing as Kem>::PrivateKey);
impl Device {
    #[cfg(unix)]
    pub(crate) fn from_seed(seed: &[u8]) -> Result<Self> {
        <XWing as Kem>::PrivateKey::from_bytes(seed)
            .map(Self)
            .map_err(|_| Error::Invalid)
    }
    pub fn new() -> Result<Self> {
        Ok(Self(XWing::gen_keypair_with_rng(&mut rng()?).0))
    }
    pub fn public(&self) -> String {
        encode(XWing::sk_to_pk(&self.0).to_bytes())
    }
    pub fn open(&self, envelope: &Envelope, context: &impl Serialize) -> Result<Secret> {
        self.open_suite(envelope, context, false)
    }
    pub(crate) fn open_suite(
        &self,
        envelope: &Envelope,
        context: &impl Serialize,
        chacha: bool,
    ) -> Result<Secret> {
        if chacha {
            self.open_hpke::<ChaCha20Poly1305>(envelope, context)
        } else {
            self.open_hpke::<AesGcm256>(envelope, context)
        }
    }
    fn open_hpke<A: hpke::aead::Aead>(
        &self,
        envelope: &Envelope,
        context: &impl Serialize,
    ) -> Result<Secret> {
        let enc = Encapsulation::from_bytes(&decode(&envelope.encapsulation)?)
            .map_err(|_| Error::Invalid)?;
        hpke::single_shot_open::<A, HkdfSha256, XWing>(
            &OpModeR::Base,
            &self.0,
            &enc,
            INFO,
            &decode(&envelope.ciphertext)?,
            &bytes(context)?,
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Denied)
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Content {
    nonce: [u8; 12],
    ciphertext: String,
}

impl Content {
    pub fn seal(context: &impl Serialize, msg: &[u8]) -> Result<(Self, Secret)> {
        let key = random::<32>()?;
        let nonce = *random::<12>()?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Invalid)?;
        let ct = cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg,
                    aad: &bytes(context)?,
                },
            )
            .map_err(|_| Error::Invalid)?;
        Ok((
            Self {
                nonce,
                ciphertext: encode(ct),
            },
            Zeroizing::new(key.to_vec()),
        ))
    }
    pub fn open(&self, context: &impl Serialize, key: &[u8]) -> Result<Secret> {
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Invalid)?;
        cipher
            .decrypt(
                &self.nonce.into(),
                Payload {
                    msg: &decode(&self.ciphertext)?,
                    aad: &bytes(context)?,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::Denied)
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Field {
    pub encrypted: Content,
    pub owner: Envelope,
    pub recovery: Envelope,
}
pub(crate) struct WriteTargets {
    pub owner: String,
    pub recovery: String,
}
impl WriteTargets {
    // Writers receive public inputs only. They never unwrap the previous revision.
    pub fn encrypt(&self, context: &str, plaintext: &str) -> Result<Field> {
        let (encrypted, key) = Content::seal(&context, plaintext.as_bytes())?;
        let owner = wrap(&self.owner, &(context, "owner"), &key)?;
        let recovery = wrap(&self.recovery, &(context, "recovery"), &key)?;
        Ok(Field {
            encrypted,
            owner,
            recovery,
        })
    }
}

#[cfg(test)]
mod lifecycle;
