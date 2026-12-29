//! A relationship root certifies a device. Pinning the exact enrollment is a
//! separate decision made by the test controller on the direct local channel.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Owner,
    Writer,
    Approver,
    Developer,
    Deployment,
    Recovery,
    Member,
}
use Role::*;
pub(super) const ROLES: [Role; 6] = [Owner, Writer, Approver, Developer, Deployment, Recovery];

impl Role {
    // The writer and developer model the same person through different relationships.
    pub(super) fn binding(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Member => ("interactive", "explicit", "personal"),
            Owner => ("person-1", "project-owner", "managed"),
            Writer => ("person-2", "supplier", "managed"),
            Approver => ("person-3", "project-owner", "managed"),
            Developer => ("person-2", "direct", "temporary"),
            Deployment => ("service-1", "supplier", "workload"),
            Recovery => ("custodian-1", "project-owner", "managed"),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Keys {
    pub role: Role,
    pub signing: PublicKeys,
    pub encryption: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    pub keys: Keys,
    signature: Signatures,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Certificate {
    root: PublicKeys,
    proof: Proof,
    signature: Signatures,
}
pub(super) type Directory = BTreeMap<Role, Certificate>;
pub(super) type Pins = BTreeMap<Role, String>;

impl Proof {
    fn check(&self, role: Role, root: &PublicKeys) -> Result<()> {
        if self.keys.role != role {
            return Err(Error::Recipient);
        }
        check_both(
            &self.keys.signing,
            &(PROFILE, "device", role.binding(), root, &self.keys),
            &self.signature,
        )
    }
}

struct Pending {
    proof: Proof,
    nonce: zeroize::Zeroizing<[u8; 32]>,
}

pub(super) struct Identity {
    pending: Option<Pending>,
    key: DualAuthor,
    role: Role,
}
impl Identity {
    #[cfg(unix)]
    pub fn resume(role: Role, key: DualAuthor) -> Self {
        Self {
            role,
            key,
            pending: None,
        }
    }
    pub fn new(role: Role) -> Result<Self> {
        Ok(Self {
            key: DualAuthor::new()?,
            pending: None,
            role,
        })
    }
    pub fn public(&self) -> PublicKeys {
        self.key.public()
    }
    pub fn challenge(&mut self, proof: Proof) -> Result<Envelope> {
        let root = self.public();
        proof.check(self.role, &root)?;
        if self.pending.is_some() {
            return Err(Error::Denied);
        }
        let nonce = random::<32>()?;
        let envelope = wrap(
            &proof.keys.encryption,
            &(PROFILE, "challenge", &root, &proof.keys),
            nonce.as_slice(),
        )?;
        self.pending = Some(Pending { proof, nonce });
        Ok(envelope)
    }
    pub fn certify(&mut self, answer: Signatures) -> Result<Value> {
        let Pending { proof, nonce } = self.pending.take().ok_or(Error::Stale)?;
        let root = self.public();
        check_both(
            &proof.keys.signing,
            &(PROFILE, "response", &root, &proof.keys, nonce.as_slice()),
            &answer,
        )?;
        let signature = self
            .key
            .sign(&(PROFILE, "certify", self.role.binding(), &root, &proof))?;
        let certificate = Certificate {
            root,
            proof,
            signature,
        };
        Ok(json!({"certificate":certificate, "pin":fingerprint(&certificate)?}))
    }
}

pub(super) struct Endpoint {
    pub role: Role,
    pub signer: DualAuthor,
    pub device: Device,
    root: Option<PublicKeys>,
    expected_root: Option<PublicKeys>,
    roster: Option<Roster>,
}
impl Endpoint {
    #[cfg(unix)]
    pub fn resume(role: Role, signer: DualAuthor, device: Device, root: PublicKeys) -> Self {
        Self {
            role,
            signer,
            device,
            root: None,
            expected_root: Some(root),
            roster: None,
        }
    }
    pub fn new(role: Role) -> Result<Self> {
        Ok(Self {
            role,
            signer: DualAuthor::new()?,
            device: Device::new()?,
            root: None,
            expected_root: None,
            roster: None,
        })
    }
    fn keys(&self) -> Keys {
        Keys {
            role: self.role,
            signing: self.signer.public(),
            encryption: self.device.public(),
        }
    }
    pub fn answer(&self, envelope: Envelope) -> Result<Signatures> {
        if self.roster.is_some() {
            return Err(Error::Denied);
        }
        let root = self.root.as_ref().ok_or(Error::Denied)?;
        let keys = self.keys();
        let nonce = self
            .device
            .open(&envelope, &(PROFILE, "challenge", root, &keys))?;
        if nonce.len() != 32 {
            return Err(Error::Invalid);
        }
        self.signer
            .sign(&(PROFILE, "response", root, &keys, nonce.as_slice()))
    }
    pub fn prove(&mut self, root: PublicKeys) -> Result<Proof> {
        if self.root.is_some()
            || self
                .expected_root
                .as_ref()
                .is_some_and(|expected| *expected != root)
        {
            return Err(Error::Denied);
        }
        let keys = self.keys();
        let signature =
            self.signer
                .sign(&(PROFILE, "device", self.role.binding(), &root, &keys))?;
        self.root = Some(root);
        Ok(Proof { keys, signature })
    }
    pub fn bind(&mut self, directory: Directory, pins: Pins) -> Result<()> {
        if self.roster.is_some() {
            return Err(Error::Denied);
        }
        let roster = Roster::check(directory, pins)?;
        let own = &roster.directory[&self.role];
        if self.root.as_ref() != Some(&own.root)
            || own.proof.keys.signing != self.signer.public()
            || own.proof.keys.encryption != self.device.public()
        {
            return Err(Error::Recipient);
        }
        self.roster = Some(roster);
        Ok(())
    }
    pub fn roster(&self) -> Result<&Roster> {
        self.roster.as_ref().ok_or(Error::Denied)
    }
}

pub(super) struct Roster {
    directory: Directory,
    pub id: String,
}
impl Roster {
    fn check(directory: Directory, pins: Pins) -> Result<Self> {
        let mut used = BTreeSet::new();
        for role in ROLES {
            let cert = directory.get(&role).ok_or(Error::Recipient)?;
            let keys = &cert.proof.keys;
            if pins.get(&role) != Some(&fingerprint(cert)?)
                || !used.insert(&cert.root.ed25519)
                || !used.insert(&cert.root.ml_dsa_65)
                || !used.insert(&keys.signing.ed25519)
                || !used.insert(&keys.signing.ml_dsa_65)
                || !used.insert(&keys.encryption)
            {
                return Err(Error::Recipient);
            }
            cert.proof.check(role, &cert.root)?;
            check_both(
                &cert.root,
                &(PROFILE, "certify", role.binding(), &cert.root, &cert.proof),
                &cert.signature,
            )?;
        }
        Ok(Self {
            id: fingerprint(&(PROFILE, &directory))?,
            directory,
        })
    }
    pub fn keys(&self, role: Role) -> &Keys {
        &self.directory[&role].proof.keys
    }
    pub fn verify(&self, role: Role, evidence: &impl Serialize, sig: &Signatures) -> Result<()> {
        check_both(&self.keys(role).signing, evidence, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enrollment_requires_both_device_keys_and_a_fresh_challenge() -> Result<()> {
        let mut identity = Identity::new(Deployment)?;
        let mut first = Endpoint::new(Deployment)?;
        let mut second = Endpoint::new(Deployment)?;
        let first_proof = first.prove(identity.public())?;
        let second_proof = second.prove(identity.public())?;
        let challenge = identity.challenge(first_proof.clone())?;
        assert!(second.answer(challenge.clone()).is_err());
        assert!(identity.challenge(second_proof).is_err());
        let answer = first.answer(challenge)?;
        identity.certify(answer.clone())?;
        assert_eq!(identity.certify(answer.clone()), Err(Error::Stale));
        identity.challenge(first_proof)?;
        assert_eq!(identity.certify(answer), Err(Error::Signature));
        Ok(())
    }

    #[test]
    fn wrong_relationship_and_changed_encryption_key_are_rejected() -> Result<()> {
        let mut identity = Identity::new(Writer)?;
        let mut writer = Endpoint::new(Writer)?;
        let mut developer = Endpoint::new(Developer)?;
        let mut proof = writer.prove(identity.public())?;
        let wrong = developer.prove(identity.public())?;
        assert!(matches!(identity.challenge(wrong), Err(Error::Recipient)));
        proof.keys.encryption = developer.device.public();
        assert!(matches!(identity.challenge(proof), Err(Error::Signature)));
        Ok(())
    }
}
