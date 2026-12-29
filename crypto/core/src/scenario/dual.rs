//! Two mandatory signatures over the same typed evidence in the native lab.
//! A versioned application policy, with no fallback or negotiation.
use super::*;
use ml_dsa::{KeyInit, Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub(super) struct DualAuthor {
    classical: Author,
    pq: SigningKey<MlDsa65>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PublicKeys {
    pub ed25519: String,
    pub ml_dsa_65: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Signatures {
    pub(super) ed25519: String,
    pub(super) ml_dsa_65: String,
}

impl DualAuthor {
    #[cfg(unix)]
    pub fn from_seeds(seed: &[u8]) -> Result<Self> {
        if seed.len() != 64 {
            return Err(Error::Invalid);
        }
        let classical = Author::from_seed(seed[..32].try_into().map_err(|_| Error::Invalid)?);
        let pq = SigningKey::new_from_slice(&seed[32..]).map_err(|_| Error::Invalid)?;
        Ok(Self { classical, pq })
    }
    pub fn new() -> Result<Self> {
        let seed = random::<32>()?;
        let pq = SigningKey::new_from_slice(seed.as_slice()).map_err(|_| Error::Invalid)?;
        Ok(Self {
            classical: Author::new()?,
            pq,
        })
    }
    pub fn public(&self) -> PublicKeys {
        PublicKeys {
            ed25519: self.classical.public(),
            ml_dsa_65: encode(self.pq.verifying_key().encode()),
        }
    }
    pub fn sign(&self, evidence: &impl Serialize) -> Result<Signatures> {
        let signature: Signature<MlDsa65> = self
            .pq
            .try_sign(&bytes(evidence)?)
            .map_err(|_| Error::Signature)?;
        Ok(Signatures {
            ed25519: self.classical.sign(evidence)?,
            ml_dsa_65: encode(signature.encode()),
        })
    }
}

pub(super) fn check_both(
    keys: &PublicKeys,
    evidence: &impl Serialize,
    signatures: &Signatures,
) -> Result<()> {
    verify(&keys.ed25519, evidence, &signatures.ed25519)?;
    let pq = VerifyingKey::<MlDsa65>::new_from_slice(&decode(&keys.ml_dsa_65)?)
        .map_err(|_| Error::Signature)?;
    let sig = Signature::<MlDsa65>::try_from(decode(&signatures.ml_dsa_65)?.as_slice())
        .map_err(|_| Error::Signature)?;
    pq.verify(&bytes(evidence)?, &sig)
        .map_err(|_| Error::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_algorithms_must_verify_the_same_evidence() -> Result<()> {
        let author = DualAuthor::new()?;
        let keys = author.public();
        let data = (PROFILE, "activate", "revision-2");
        let signed = author.sign(&data)?;
        let other = author.sign(&(PROFILE, "activate", "revision-1"))?;
        check_both(&keys, &data, &signed)?;
        for mixed in [
            Signatures {
                ed25519: other.ed25519,
                ..signed.clone()
            },
            Signatures {
                ml_dsa_65: other.ml_dsa_65,
                ..signed.clone()
            },
        ] {
            assert_eq!(check_both(&keys, &data, &mixed), Err(Error::Signature));
        }
        for field in ["ed25519", "ml_dsa_65"] {
            let mut stripped = json!(signed);
            stripped.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<Signatures>(stripped).is_err());
        }
        Ok(())
    }
}
