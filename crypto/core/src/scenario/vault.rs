//! Unix-only local vault for synthetic identities. Root and device secrets are
//! independently encrypted. The signed directory contains public metadata.
pub mod backup;
pub mod incident;
mod review;
use super::*;
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use standby::Standby;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{BufRead, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const FORMAT: &str = "envarin.poc/vault-v1/argon2id-19-m65536-t3-p4/aes256gcm";
const LIMIT: u64 = 512 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Locked {
    format: String,
    salt: [u8; 16],
    nonce: [u8; 12],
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
    fn encrypt(unlock: &[u8], scope: &impl Serialize, plaintext: &[u8]) -> Result<Self> {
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
    fn decrypt(&self, unlock: &[u8], scope: &impl Serialize) -> Result<Secret> {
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
struct Entry {
    signing: PublicKeys,
    encryption: String,
    added: u64,
    revoked: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryState {
    root: PublicKeys,
    role: Role,
    revision: u64,
    devices: BTreeMap<String, Entry>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryFile {
    body: DirectoryState,
    signature: Signatures,
}
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Denied)
}
pub(super) fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let info = io(fs::symlink_metadata(path))?;
    if !info.is_file() || info.permissions().mode() & 0o077 != 0 || info.len() > LIMIT {
        return Err(Error::Denied);
    }
    let mut raw = Vec::new();
    io(io(File::open(path))?.take(LIMIT + 1).read_to_end(&mut raw))?;
    if raw.len() as u64 > LIMIT {
        return Err(Error::Invalid);
    }
    crate::wire::parse(&raw)
}
pub(super) fn save(dir: &Path, name: &str, data: &impl Serialize, replace: bool) -> Result<()> {
    let path = dir.join(name);
    let temp = dir.join(format!(".{:032x}.tmp", u128::from_le_bytes(*random()?)));
    let raw = bytes(data)?;
    if raw.len() as u64 > LIMIT {
        return Err(Error::Invalid);
    }
    let mut file = io(OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp))?;
    let result = (|| {
        io(file.write_all(&raw))?;
        io(file.sync_all())?;
        if replace {
            io(fs::rename(&temp, &path))?
        } else {
            io(fs::hard_link(&temp, &path))?
        }
        io(File::open(dir).and_then(|d| d.sync_all()))
    })();
    let _ = fs::remove_file(temp);
    result
}
fn password(reader: &mut impl BufRead) -> Result<Secret> {
    let mut raw = Zeroizing::new(Vec::with_capacity(1025));
    io(reader.take(1025).read_until(b'\n', &mut raw))?;
    if raw.pop() != Some(b'\n') || raw.len() < 16 {
        return Err(Error::Denied);
    }
    Ok(raw)
}
fn validate_label(s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 48
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn directory(dir: &Path, role: Role) -> Result<DirectoryState> {
    let signed: DirectoryFile = read(&dir.join("devices.json"))?;
    if signed.body.role != role {
        return Err(Error::Recipient);
    }
    check_both(
        &signed.body.root,
        &(FORMAT, "directory", &signed.body),
        &signed.signature,
    )?;
    Ok(signed.body)
}
fn update(dir: &Path, body: DirectoryState, root: &DualAuthor) -> Result<()> {
    let signature = root.sign(&(FORMAT, "directory", &body))?;
    save(
        dir,
        "devices.json",
        &DirectoryFile { body, signature },
        true,
    )
}
fn describe(body: &DirectoryState) -> Result<Value> {
    let mut devices = Vec::new();
    for (label, entry) in &body.devices {
        devices.push(
            json!({"label":label,"added":entry.added,"revoked":entry.revoked,
            "fingerprint":fingerprint(&(&entry.signing,&entry.encryption))?}),
        );
    }
    Ok(
        json!({"role":body.role,"identity":fingerprint(&body.root)?,"revision":body.revision,"devices":devices}),
    )
}

// This profile cannot sign arbitrary payloads or process-v2 operations.
const MEMBER_PROFILE: &str = "envarin.poc/member-v1";

struct Member {
    signer: DualAuthor,
    root: Option<DualAuthor>,
    encryption: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    op: String,
    relationship: String,
    nonce: String,
}

impl Member {
    fn respond(self, state: &DirectoryState, input: &[u8]) -> Result<Value> {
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

pub struct Session {
    project: Option<project::Holder>,
    member: Option<Member>,
    dir: PathBuf,
    role: Role,
    label: String,
    checkpoint: String,
    info: Value,
    workload: Option<Standby>,
    participant: Option<Participant>,
}
impl Session {
    pub fn open(role: &str, args: &[String], reader: &mut impl BufRead) -> Result<Self> {
        let [action, path, label] = args else {
            return Err(Error::Invalid);
        };
        // Consume the entire credential preamble before any rejection so it
        // can never be parsed as a JSON operation.
        let unlock = password(reader)?;
        let extra = if action == "add" || action == "enroll" {
            Some(password(reader)?)
        } else {
            None
        };
        let role: Role = serde_json::from_value(json!(role)).map_err(|_| Error::Invalid)?;
        if role.binding().2 == "temporary" {
            return Err(Error::Denied);
        }
        if matches!(action.as_str(), "enroll" | "activate" | "project") && role != Role::Member
            || role == Role::Member && matches!(action.as_str(), "device" | "identity" | "standby")
        {
            return Err(Error::Denied);
        }
        validate_label(label)?;
        let dir = PathBuf::from(path);
        if action == "init" {
            io(fs::DirBuilder::new().mode(0o700).create(&dir))?;
        }
        let info = io(fs::symlink_metadata(&dir))?;
        if !info.is_dir() || info.permissions().mode() & 0o077 != 0 {
            return Err(Error::Denied);
        }
        let guard = io(File::open(&dir))?;
        guard.try_lock().map_err(|_| Error::Denied)?;
        let root_scope = (FORMAT, PROFILE, role, "root");
        let mut member = None;
        let mut project = None;
        let mut participant = None;
        let mut workload = None;
        if action == "init" {
            let seed = random::<64>()?;
            let key = DualAuthor::from_seeds(seed.as_slice())?;
            let encrypted = Locked::encrypt(&unlock, &root_scope, seed.as_slice())?;
            save(&dir, "root.vault", &encrypted, false)?;
            update(
                &dir,
                DirectoryState {
                    role,
                    root: key.public(),
                    revision: 1,
                    devices: BTreeMap::new(),
                },
                &key,
            )?;
        } else {
            let mut state = directory(&dir, role)?;
            let device_scope = (
                FORMAT,
                PROFILE,
                role,
                "device",
                fingerprint(&state.root)?,
                label,
            );
            let name = format!("device-{label}.vault");
            match action.as_str() {
                "check" | "standby" | "device" | "enroll" | "activate" | "project" => {
                    let entry = state.devices.get(label).ok_or(Error::Recipient)?;
                    if entry.revoked.is_some() {
                        return Err(Error::Denied);
                    }
                    let vault: Locked = read(&dir.join(name))?;
                    let seeds = vault.decrypt(&unlock, &device_scope)?;
                    if seeds.len() != 96 {
                        return Err(Error::Invalid);
                    }
                    let signer = DualAuthor::from_seeds(&seeds[..64])?;
                    let device = Device::from_seed(&seeds[64..])?;
                    if entry.signing != signer.public() || entry.encryption != device.public() {
                        return Err(Error::Recipient);
                    }
                    if action == "project" {
                        project = Some(project::Holder(signer, device));
                    } else if action == "activate" || action == "enroll" {
                        let root = if let Some(password) = extra {
                            let file: Locked = read(&dir.join("root.vault"))?;
                            let key =
                                DualAuthor::from_seeds(&file.decrypt(&password, &root_scope)?)?;
                            if key.public() != state.root {
                                return Err(Error::Recipient);
                            }
                            Some(key)
                        } else {
                            None
                        };
                        member = Some(Member {
                            signer,
                            root,
                            encryption: device.public(),
                        });
                    } else if action == "standby" {
                        if role != Role::Deployment {
                            return Err(Error::Denied);
                        }
                        workload = Some(Standby::resume_workload(signer, device));
                    } else if action == "device" {
                        participant = Some(Participant {
                            private: Private::Device(Box::new(Endpoint::resume(
                                role,
                                signer,
                                device,
                                state.root.clone(),
                            ))),
                            checkpoint: None,
                        });
                    }
                }
                "add" | "revoke" | "list" | "identity" => {
                    let vault: Locked = read(&dir.join("root.vault"))?;
                    let key = DualAuthor::from_seeds(&vault.decrypt(&unlock, &root_scope)?)?;
                    if state.root != key.public() {
                        return Err(Error::Recipient);
                    }
                    if action == "identity" {
                        participant = Some(Participant {
                            private: Private::Root(Box::new(Identity::resume(role, key))),
                            checkpoint: None,
                        });
                    } else if action != "list" {
                        state.revision = state.revision.checked_add(1).ok_or(Error::Invalid)?;
                        if action == "add" {
                            if state.devices.contains_key(label) || state.devices.len() >= 64 {
                                return Err(Error::Denied);
                            }
                            let device_pass = extra.ok_or(Error::Invalid)?;
                            if device_pass == unlock {
                                return Err(Error::Denied);
                            }
                            let seeds = random::<96>()?;
                            let signer = DualAuthor::from_seeds(&seeds[..64])?;
                            let device = Device::from_seed(&seeds[64..])?;
                            let entry = Entry {
                                signing: signer.public(),
                                encryption: device.public(),
                                added: state.revision,
                                revoked: None,
                            };
                            let locked =
                                Locked::encrypt(&device_pass, &device_scope, seeds.as_slice())?;
                            save(&dir, &name, &locked, false)?;
                            state.devices.insert(label.clone(), entry);
                        } else {
                            let entry = state.devices.get_mut(label).ok_or(Error::Recipient)?;
                            if entry.revoked.is_some() {
                                return Err(Error::Denied);
                            }
                            entry.revoked = Some(state.revision);
                        }
                        update(&dir, state, &key)?;
                    }
                }
                _ => return Err(Error::Invalid),
            }
        }
        let state = directory(&dir, role)?;
        Ok(Self {
            member,
            project,
            dir,
            role,
            label: label.clone(),
            checkpoint: fingerprint(&state)?,
            info: describe(&state)?,
            workload,
            participant,
        })
    }
    pub fn request(&mut self, input: &[u8]) -> Result<Value> {
        let guard = io(File::open(&self.dir))?;
        let agent = self.project.is_some()
            && matches!(
                crate::wire::parse::<Value>(input)?["op"].as_str(),
                Some("agent_init" | "agent_check" | "witness_init" | "witness_scan")
            );
        if agent {
            guard.try_lock().map_err(|_| Error::Denied)?;
        } else {
            guard.try_lock_shared().map_err(|_| Error::Denied)?;
        }
        let state = directory(&self.dir, self.role)?;
        if fingerprint(&state)? != self.checkpoint {
            self.member = None;
            self.project = None;
            self.workload = None;
            self.participant = None;
            return Err(Error::Stale);
        }
        if let Some(project) = self.project.take() {
            let request = crate::wire::parse::<Value>(input)?;
            let op = request["op"].as_str();
            if agent {
                if matches!(op, Some("witness_init" | "witness_scan")) {
                    return audit::witness(&project, &self.dir, &self.label, input);
                }
                return project::agent_request(&project, &self.dir, &self.label, input);
            }
            match op {
                Some("access_review") => return review::sign(&project, input),
                Some("incident_sign") => return incident::sign(&project, input),
                Some("audit_decide") => return audit::authorize(&project, &self.dir, input),
                _ => {}
            }
            return project.request(input, &state.root);
        }
        if let Some(member) = self.member.take() {
            return member.respond(&state, input);
        }
        if let Some(peer) = self.participant.as_mut() {
            return peer.request(input);
        }
        if let Some(target) = self.workload.as_mut() {
            if state
                .devices
                .get(&self.label)
                .is_none_or(|entry| entry.revoked.is_some())
            {
                return Err(Error::Denied);
            }
            return target.request(input);
        }
        if crate::wire::parse::<Value>(input)? != json!({"op":"info"}) {
            return Err(Error::Denied);
        }
        Ok(self.info.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn register_reopen_revoke_and_preserve_other_devices() -> Result<()> {
        let dir = Temp(std::env::temp_dir().join(format!(
            "envarin-test-{:032x}",
            u128::from_le_bytes(*random()?)
        )));
        let path = dir.0.to_str().unwrap();
        let root = "synthetic-root-only\n";
        let device = "synthetic-device-only\n";
        let vault = |action: &str, label: &str, pass: &str| {
            Session::open(
                "writer",
                &[action.to_string(), path.to_string(), label.to_string()],
                &mut pass.as_bytes(),
            )
        };
        let first = vault("init", "root", root)?;
        assert!(vault("init", "root", root).is_err());
        assert!(vault("add", "../invalid", &format!("{root}{device}")).is_err());
        for label in ["laptop", "desktop"] {
            vault("add", label, &format!("{root}{device}"))?;
        }
        let mut identity = vault("identity", "root", root)?;
        let mut active = vault("device", "laptop", device)?;
        let keys = identity.request(br#"{"op":"public"}"#)?;
        assert_eq!(
            json!(fingerprint(
                &serde_json::from_value::<PublicKeys>(keys.clone()).unwrap()
            )?),
            first.info["identity"]
        );
        let proof = active.request(&bytes(&json!({"op":"prove","root":keys}))?)?;
        let envelope = identity.request(&bytes(&json!({"op":"challenge","proof":proof}))?)?;
        let answer = active.request(&bytes(&json!({"op":"answer","envelope":envelope}))?)?;
        identity.request(&bytes(&json!({"op":"certify","answer":answer}))?)?;
        let report = vault("list", "root", root)?.info;
        assert_ne!(
            report["devices"][0]["fingerprint"],
            report["devices"][1]["fingerprint"]
        );
        vault("revoke", "laptop", root)?;
        assert_eq!(active.request(b"{}"), Err(Error::Stale));
        assert!(vault("check", "laptop", device).is_err());
        assert!(vault("check", "desktop", device).is_ok());
        let registry = dir.0.join("devices.json");
        let mut signed: Value = read(&registry)?;
        signed["body"]["devices"]["laptop"]["revoked"] = Value::Null;
        io(fs::write(&registry, bytes(&signed)?))?;
        assert!(vault("check", "laptop", device).is_err());
        Ok(())
    }
    #[test]
    fn member_selection_is_scoped_single_use_and_checks_local_revocation() -> Result<()> {
        let dir = Temp(std::env::temp_dir().join(format!(
            "member-test-{:032x}",
            u128::from_le_bytes(*random()?)
        )));
        let vault = |action: &str, pass: &str| {
            Session::open(
                "member",
                &[
                    action.to_string(),
                    dir.0.to_str().unwrap().into(),
                    "laptop".into(),
                ],
                &mut pass.as_bytes(),
            )
        };
        let root = "synthetic-root-only\n";
        let device = "synthetic-device-only\n";
        vault("init", root)?;
        vault("add", &format!("{root}{device}"))?;
        let command = bytes(
            &json!({"op":"select","relationship":"deadbeef-0000-4000-8000-000000000001",
            "nonce":encode(random::<32>()?.as_slice())}),
        )?;
        assert!(vault("enroll", &format!("{device}{device}")).is_err());
        let mut enroll = vault("enroll", &format!("{device}{root}"))?;
        let evidence = enroll.request(&command)?;
        assert!(evidence["certificate"]["ml_dsa_65"].is_string());
        assert!(enroll.request(&command).is_err());
        let mut open = vault("activate", device)?;
        let proof = open.request(&command)?;
        assert_eq!(proof["signing"], evidence["signing"]);
        assert!(proof["certificate"].is_null());
        let mut stale = vault("activate", device)?;
        vault("revoke", root)?;
        assert_eq!(stale.request(&command), Err(Error::Stale));
        assert!(vault("activate", device).is_err());
        Ok(())
    }

    #[test]
    fn vault_contents_are_bound_to_device_and_version() -> Result<()> {
        let mut record = Locked::encrypt(b"synthetic-passphrase", &"a", b"sample synthetic key")?;
        assert!(record.decrypt(b"synthetic-passphrase", &"b").is_err());
        record.nonce[0] ^= 1;
        assert!(record.decrypt(b"synthetic-passphrase", &"a").is_err());
        record.format.push('2');
        assert!(matches!(
            record.decrypt(b"synthetic-passphrase", &"a"),
            Err(Error::Invalid)
        ));
        Ok(())
    }
}
