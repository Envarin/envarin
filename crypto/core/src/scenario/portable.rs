//! Shared vault records and membership proofs for file and in-memory clients.
use super::*;
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use std::collections::BTreeMap;
use zeroize::Zeroizing;
pub(super) const FORMAT: &str = "envarin.poc/vault-v1/argon2id-19-m65536-t3-p4/aes256gcm";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Locked {
    pub(super) format: String,
    salt: [u8; 16],
    pub(super) nonce: [u8; 12],
    ciphertext: String,
}

fn derive(unlock: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if !(16..=1024).contains(&unlock.len()) {
        return Err(Error::Denied);
    }
    let params = Params::new(65536, 3, 4, Some(32)).map_err(|_| Error::Invalid)?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(unlock, salt, key.as_mut())
        .map_err(|_| Error::Denied)?;
    Ok(key)
}
impl Locked {
    pub(super) fn encrypt(unlock: &[u8], scope: &impl Serialize, plaintext: &[u8]) -> Result<Self> {
        let salt = *random()?;
        let nonce = *random::<12>()?;
        let key = derive(unlock, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Invalid)?;
        let aad = bytes(&(FORMAT, scope, salt))?;
        let sealed = cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Denied)?;
        Ok(Self {
            format: FORMAT.into(),
            salt,
            nonce,
            ciphertext: encode(sealed),
        })
    }
    pub(super) fn decrypt(&self, unlock: &[u8], scope: &impl Serialize) -> Result<Secret> {
        if self.format != FORMAT {
            return Err(Error::Invalid);
        }
        let key = derive(unlock, &self.salt)?;
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| Error::Invalid)?;
        let aad = bytes(&(FORMAT, scope, self.salt))?;
        cipher
            .decrypt(
                &self.nonce.into(),
                Payload {
                    msg: &decode(&self.ciphertext)?,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::Denied)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub(super) signing: PublicKeys,
    pub(super) encryption: String,
    pub(super) added: u64,
    pub(super) revoked: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DirectoryState {
    pub(super) root: PublicKeys,
    pub(super) role: Role,
    pub(super) revision: u64,
    pub(super) devices: BTreeMap<String, Entry>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DirectoryFile {
    pub(super) body: DirectoryState,
    pub(super) signature: Signatures,
}
// This profile cannot sign arbitrary payloads or process-v2 operations.
const MEMBER_PROFILE: &str = "envarin.poc/member-v1";

pub(super) struct Member {
    pub(super) signer: DualAuthor,
    pub(super) root: Option<DualAuthor>,
    pub(super) encryption: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    op: String,
    relationship: String,
    pub(super) nonce: String,
}

impl Member {
    pub(super) fn respond(self, state: &DirectoryState, input: &[u8]) -> Result<Value> {
        let Selection {
            op,
            relationship,
            nonce,
        } = crate::wire::parse(input)?;
        if op != "select"
            || decode(&nonce)?.len() != 32
            || relationship.len() != 36
            || !relationship.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
                }
            })
        {
            return Err(Error::Invalid);
        }
        let action = if self.root.is_some() {
            "enroll"
        } else {
            "activate"
        };
        let signing = self.signer.public();
        let data = (
            MEMBER_PROFILE,
            action,
            &relationship,
            &nonce,
            &state.root,
            &signing,
            &self.encryption,
        );
        let proof = self.signer.sign(&data)?;
        let certificate = self
            .root
            .map(|key| key.sign(&(MEMBER_PROFILE, "certify", &data)))
            .transpose()?;
        Ok(
            json!({"nonce":nonce,"root":state.root,"signing":signing,"encryption":self.encryption,
                  "proof":proof,"certificate":certificate}),
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    directory: DirectoryFile,
    label: String,
    device: Locked,
    root: Option<Locked>,
}

#[derive(Default)]
pub(crate) struct Account(Option<(project::Holder, PublicKeys)>, Vec<u8>);

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Continuity {
        request: Value,
    },
    PrepareRecovery {
        root: Box<Locked>,
        root_password: String,
        password: String,
        snapshot: Value,
        threshold: usize,
        count: usize,
    },
    OpenRecovery {
        archive: Box<Archive>,
        parts: Vec<Part>,
    },
    AccessReview {
        request: access_review::Request,
    },
    Audit {
        request: audit::review::Request,
    },
    Create {
        password: String,
        root_password: String,
    },
    Select {
        bundle: String,
        pin: String,
        password: String,
        root_password: Option<String>,
        relationship: String,
        nonce: String,
    },
    Project {
        request: Value,
    },
    Config {
        operation: Value,
        reveal_entry: Option<String>,
    },
}

pub(super) fn root_scope() -> impl Serialize {
    (FORMAT, PROFILE, Role::Member, "root")
}
fn device_scope(pin: &str, label: &str) -> impl Serialize {
    (FORMAT, PROFILE, Role::Member, "device", pin, label)
}

impl Account {
    pub(crate) fn call(&mut self, input: Value) -> Result<Value> {
        match serde_json::from_value(input).map_err(|_| Error::Invalid)? {
            Action::Continuity { request } => project::continuity(self.0.as_ref(), request),
            Action::PrepareRecovery {
                root,
                root_password,
                password,
                snapshot,
                threshold,
                count,
            } => {
                let (old, public) = self.0.as_ref().ok_or(Error::Denied)?;
                let password = Zeroizing::new(password);
                let root_password = Zeroizing::new(root_password);
                if password == root_password {
                    return Err(Error::Denied);
                }
                let identity = DualAuthor::from_seeds(
                    &root.decrypt(root_password.as_bytes(), &root_scope())?,
                )?;
                if identity.public() != *public {
                    return Err(Error::Denied);
                }
                let (new, bundle) = member_bundle(&identity, &root, password.as_bytes())?;
                let transfer = project::succession(old, &new, snapshot)?;
                protect(
                    &json!({"bundle":bundle,"pin":fingerprint(public)?,"transfer":transfer}),
                    threshold,
                    count,
                )
            }
            Action::OpenRecovery { archive, parts } => archive.open(parts),
            Action::Create {
                password,
                root_password,
            } => {
                self.1.clear();
                self.0 = None;
                let password = Zeroizing::new(password);
                let root_password = Zeroizing::new(root_password);
                if password == root_password {
                    return Err(Error::Denied);
                }
                let seed = random::<64>()?;
                let key = DualAuthor::from_seeds(seed.as_slice())?;
                let root =
                    Locked::encrypt(root_password.as_bytes(), &root_scope(), seed.as_slice())?;
                let (_, bundle) = member_bundle(&key, &root, password.as_bytes())?;
                Ok(json!({"pin":fingerprint(&key.public())?,"bundle":bundle}))
            }
            Action::Select {
                bundle,
                pin,
                password,
                root_password,
                relationship,
                nonce,
            } => {
                self.1.clear();
                self.0 = None;
                let password = Zeroizing::new(password);
                let root_password = root_password.map(Zeroizing::new);
                let Bundle {
                    directory,
                    label,
                    device,
                    root,
                } = crate::wire::parse(bundle.as_bytes())?;
                let state = directory.body;
                if state.role != Role::Member || fingerprint(&state.root)? != pin {
                    return Err(Error::Recipient);
                }
                check_both(
                    &state.root,
                    &(FORMAT, "directory", &state),
                    &directory.signature,
                )?;
                let entry = state
                    .devices
                    .get(&label)
                    .filter(|e| e.revoked.is_none())
                    .ok_or(Error::Denied)?;
                let seeds = device.decrypt(password.as_bytes(), &device_scope(&pin, &label))?;
                if seeds.len() != 96 {
                    return Err(Error::Denied);
                }
                let holder = project::Holder(
                    DualAuthor::from_seeds(&seeds[..64])?,
                    Device::from_seed(&seeds[64..])?,
                );
                if entry.signing != holder.0.public() || entry.encryption != holder.1.public() {
                    return Err(Error::Recipient);
                }
                let root = if let Some(password) = root_password {
                    let signer = DualAuthor::from_seeds(
                        &root
                            .ok_or(Error::Denied)?
                            .decrypt(password.as_bytes(), &root_scope())?,
                    )?;
                    if signer.public() != state.root {
                        return Err(Error::Recipient);
                    }
                    Some(signer)
                } else {
                    None
                };
                let member = Member {
                    signer: DualAuthor::from_seeds(&seeds[..64])?,
                    root,
                    encryption: entry.encryption.clone(),
                };
                let proof = member.respond(
                    &state,
                    &bytes(&json!({"op":"select","relationship":relationship,"nonce":nonce}))?,
                )?;
                let fingerprint = fingerprint(&(&entry.signing, &entry.encryption))?;
                self.0 = Some((holder, state.root));
                Ok(json!({"proof":proof,"fingerprint":fingerprint}))
            }
            Action::AccessReview { request } => {
                let (holder, _) = self.0.as_ref().ok_or(Error::Denied)?;
                access_review::sign(holder, request)
            }
            Action::Audit { request } => {
                let (holder, _) = self.0.as_ref().ok_or(Error::Denied)?;
                audit::review::process(holder, &mut self.1, request)
            }
            Action::Project { request } => {
                let (holder, root) = self.0.as_ref().ok_or(Error::Denied)?;
                // Never route config through this path. Single-entry reveal is
                // enforced by the separate, restricted Config operation below.
                match request["op"].as_str() {
                    Some("seed" | "review" | "verify" | "approve" | "provision" | "receive") => {
                        holder.request(&bytes(&request)?, root)
                    }
                    _ => Err(Error::Denied),
                }
            }
            Action::Config {
                operation,
                reveal_entry,
            } => {
                let (holder, root) = self.0.as_ref().ok_or(Error::Denied)?;
                match operation["type"].as_str() {
                    // Keep the portable client on the owner side of rotation.
                    Some("rotation")
                        if reveal_entry.is_none()
                            && operation["request"].get("delegated").is_none()
                            && matches!(
                                operation["request"]["action"].as_str(),
                                Some("plan" | "open" | "seal")
                            ) => {}
                    // Only owner-side deployment operations. Never expose the
                    // bulk snapshot, fetch, or workload signing paths here.
                    Some("deploy")
                        if reveal_entry.is_none()
                            && matches!(
                                operation["request"]["action"].as_str(),
                                Some(
                                    "overview"
                                        | "enroll"
                                        | "open_profile"
                                        | "publish"
                                        | "evidence"
                                        | "sign_baseline"
                                        | "verify_baseline"
                                )
                            ) => {}
                    // Supplier reviews never return a secret value, even to
                    // the owner. Applying a review produces a sealed batch.
                    Some("review") if reveal_entry.is_none() && operation["reveal"] == false => {}
                    Some("propose") if reveal_entry.is_none() => {}
                    Some("show" | "read")
                        if operation["reveal"] == json!(reveal_entry.is_some()) => {}
                    Some(
                        "edit" | "new" | "governance" | "share" | "distribution" | "agent"
                        | "owner_export" | "export" | "confirm_deployment" | "compare_shared"
                        | "compare" | "revision_info" | "restore" | "reference_graph"
                        | "reference_entries" | "reference" | "schema" | "schema_view"
                        | "readiness",
                    ) if reveal_entry.is_none() => {}
                    _ => return Err(Error::Denied),
                }
                let view =
                    holder.request(&bytes(&json!({"op":"config","operation":operation}))?, root)?;
                if let Some(id) = reveal_entry {
                    let value = view["entries"]
                        .as_array()
                        .and_then(|rows| {
                            rows.iter().find(|r| r["id"] == id && r["kind"] == "secret")
                        })
                        .and_then(|r| r["value"].as_str())
                        .ok_or(Error::Denied)?;
                    return Ok(json!({"value":value}));
                }
                Ok(view)
            }
        }
    }
}

fn member_bundle(
    key: &DualAuthor,
    root: &Locked,
    password: &[u8],
) -> Result<(project::Holder, String)> {
    seeded_bundle(key, root, password, &random::<96>()?[..])
}
pub(super) fn seeded_bundle(
    key: &DualAuthor,
    root: &Locked,
    password: &[u8],
    seeds: &[u8],
) -> Result<(project::Holder, String)> {
    if seeds.len() != 96 {
        return Err(Error::Denied);
    }
    let pin = fingerprint(&key.public())?;
    let label = "flutter";
    let entry = Entry {
        signing: DualAuthor::from_seeds(&seeds[..64])?.public(),
        encryption: Device::from_seed(&seeds[64..])?.public(),
        added: 2,
        revoked: None,
    };
    let device = Locked::encrypt(password, &device_scope(&pin, label), seeds)?;
    let body = DirectoryState {
        role: Role::Member,
        root: key.public(),
        revision: 2,
        devices: BTreeMap::from([(label.to_owned(), entry)]),
    };
    let signature = key.sign(&(FORMAT, "directory", &body))?;
    let bundle = json!({"directory":DirectoryFile{body,signature},"label":label,"device":device,"root":root});

    let holder = project::Holder(
        DualAuthor::from_seeds(&seeds[..64])?,
        Device::from_seed(&seeds[64..])?,
    );
    Ok((holder, bundle.to_string()))
}

const OFFLINE: &str = "envarin.poc/owner-kit-v1";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive {
    format: String,
    threshold: usize,
    count: usize,
    content: Content,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    kit: String,
    share: String,
}

fn protect(data: &Value, threshold: usize, count: usize) -> Result<Value> {
    if !(1..=5).contains(&count)
        || !(1..=count).contains(&threshold)
        || (threshold == 1 && count != 1)
    {
        return Err(Error::Invalid);
    }
    let raw = Zeroizing::new(bytes(data)?);
    let (content, key) = Content::seal(&(OFFLINE, threshold, count), &raw)?;
    let archive = Archive {
        format: OFFLINE.into(),
        threshold,
        count,
        content,
    };
    if bytes(&archive)?.len() > 490 * 1024 {
        return Err(Error::Invalid);
    }
    let kit = fingerprint(&archive)?;
    let shares = Zeroizing::new(if threshold == 1 {
        vec![[&[1u8][..], key.as_slice()].concat()]
    } else {
        vsss_rs::Gf256::split_bytes(threshold, count, &key, rng()?).map_err(|_| Error::Recovery)?
    });
    let parts: Vec<_> = shares
        .iter()
        .map(|share| Part {
            kit: kit.clone(),
            share: encode(share),
        })
        .collect();
    Ok(json!({"kit":kit,"archive":archive,"parts":parts}))
}

impl Archive {
    fn open(&self, parts: Vec<Part>) -> Result<Value> {
        if self.format != OFFLINE
            || !(1..=5).contains(&self.count)
            || !(1..=self.count).contains(&self.threshold)
            || (self.threshold == 1 && self.count != 1)
            || parts.len() != self.threshold
        {
            return Err(Error::Recovery);
        }
        let kit = fingerprint(self)?;
        let mut seen = std::collections::BTreeSet::new();
        let mut shares = Zeroizing::new(Vec::new());
        for part in parts {
            let mut share = Zeroizing::new(decode(&part.share)?);
            if part.kit != kit
                || share.len() != 33
                || !(1..=self.count).contains(&usize::from(share[0]))
                || !seen.insert(share[0])
            {
                return Err(Error::Recovery);
            }
            shares.push(std::mem::take(&mut *share));
        }
        let key = Zeroizing::new(if self.threshold == 1 {
            shares[0][1..].to_vec()
        } else {
            vsss_rs::Gf256::combine_bytes(shares.as_slice()).map_err(|_| Error::Recovery)?
        });
        let raw = self
            .content
            .open(&(OFFLINE, self.threshold, self.count), &key)?;
        crate::wire::parse(&raw)
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    #[test]
    fn separate_parts_are_bound_to_one_kit() -> Result<()> {
        for (k, n) in [(1, 1), (2, 3), (3, 5)] {
            let value = json!({"test":"secret-marker"});
            let sealed = protect(&value, k, n)?;
            assert!(!sealed.to_string().contains("secret-marker"));
            let archive: Archive = serde_json::from_value(sealed["archive"].clone()).unwrap();
            let parts = sealed["parts"].as_array().unwrap();
            let open = |p: Value| archive.open(serde_json::from_value(p).unwrap());
            assert_eq!(open(json!(&parts[n - k..]))?, value);
            assert!(open(json!(&parts[..k - 1])).is_err());
            if k > 1 {
                assert!(open(json!(vec![parts[0].clone(); k])).is_err());
            }
            let mut swapped = parts[..k].to_vec();
            swapped[0] = protect(&value, k, n)?["parts"][0].clone();
            assert!(open(json!(swapped)).is_err());
        }
        Ok(())
    }
}
