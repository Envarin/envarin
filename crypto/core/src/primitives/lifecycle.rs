//! Separate synthetic experiments. No share handling or alternate suite is
//! reachable from the shipped Dart bridge.
use super::*;
use hpke::aead::ChaCha20Poly1305;
use std::collections::BTreeSet;
use vsss_rs::Gf256;

#[test]
fn three_distinct_owners_can_recover_without_a_supplier() -> Result<()> {
    // The test process simulates both the dealer and an ordinary recovery
    // endpoint. It sees the key. This is NOT a non-disclosing protocol.
    let recovery = Device::new()?;
    let (content, key) = Content::seal(&"production/test", b"fixture")?;
    let envelope = wrap(&recovery.public(), &"recovery/v1", &key)?;
    let private = Zeroizing::new(recovery.0.to_bytes().to_vec());
    let shares = Zeroizing::new(
        Gf256::split_bytes(3, 5, private.as_slice(), rng()?).map_err(|_| Error::Recovery)?,
    );
    drop((private, recovery, key));

    // The trusted roster maps each person to one share slot. Multiple devices
    // or assignments for that person cannot occupy two slots.
    let restore = |people: &[usize], retired: &[usize]| -> Result<Secret> {
        let distinct: BTreeSet<_> = people.iter().copied().collect();
        if distinct.len() != people.len()
            || distinct.len() < 3
            || distinct
                .iter()
                .any(|id| retired.contains(id) || *id >= shares.len())
        {
            return Err(Error::Denied);
        }
        let selected = Zeroizing::new(
            distinct
                .iter()
                .map(|&i| shares[i].clone())
                .collect::<Vec<_>>(),
        );
        let bytes =
            Zeroizing::new(Gf256::combine_bytes(selected.as_slice()).map_err(|_| Error::Recovery)?);
        let sk = <XWing as Kem>::PrivateKey::from_bytes(&bytes).map_err(|_| Error::Recovery)?;
        let dek = Device(sk).open(&envelope, &"recovery/v1")?;
        content.open(&"production/test", &dek)
    };
    assert_eq!(&**restore(&[0, 2, 4], &[])?, b"fixture");
    for invalid in [&[0, 1][..], &[0, 1, 1], &[0, 1, 5]] {
        assert_eq!(restore(invalid, &[]), Err(Error::Denied));
    }
    assert_eq!(restore(&[0, 1, 2], &[1]), Err(Error::Denied));
    Ok(())
}

#[test]
fn revoke_and_rotate_for_future_writes() -> Result<()> {
    let removed = Device::new()?;
    let retained = Device::new()?;
    let (old, old_key) = Content::seal(&"a/epoch1", b"old")?;
    let old_grant = wrap(&removed.public(), &"a/epoch1", &old_key)?;
    let cached = removed.open(&old_grant, &"a/epoch1")?;
    let (new, new_key) = Content::seal(&"a/epoch2", b"new")?;
    let current = wrap(&retained.public(), &"a/epoch2", &new_key)?;
    assert_eq!(&**old.open(&"a/epoch1", &cached)?, b"old");
    assert!(new.open(&"a/epoch2", &cached).is_err());
    assert!(removed.open(&current, &"a/epoch2").is_err());
    assert!(retained.open(&current, &"a/epoch1").is_err());
    assert_eq!(
        &**new.open(&"a/epoch2", &retained.open(&current, &"a/epoch2")?)?,
        b"new"
    );
    Ok(())
}

#[test]
fn staged_recipient_suite_change_preserves_content_and_recovery() -> Result<()> {
    // Test a change to the HPKE AEAD only. Keep the payload suite unchanged.
    let recipient = Device::new()?;
    let recovery = Device::new()?;
    let (content, key) = Content::seal(&"payload/v1", b"unchanged")?;
    let previous = wrap(&recipient.public(), &"wrap/aes", &key)?;
    let backup = wrap(&recovery.public(), &"recovery/v1", &key)?;
    drop(key);
    let stage = |device: &Device, dek: &[u8]| {
        hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeS::Base,
            &XWing::sk_to_pk(&device.0),
            INFO,
            dek,
            b"wrap/chacha",
            &mut rng()?,
        )
        .map_err(|_| Error::Invalid)
    };
    let active = recipient.open(&previous, &"wrap/aes")?;
    let candidate = stage(&recipient, &active)?;
    let check = |device: &Device, pair: &(Encapsulation, Vec<u8>)| -> Result<()> {
        let key = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
                &OpModeR::Base,
                &device.0,
                &pair.0,
                INFO,
                &pair.1,
                b"wrap/chacha",
            )
            .map_err(|_| Error::Recovery)?,
        );
        content.open(&"payload/v1", &key)?;
        Ok(())
    };
    check(&recipient, &candidate)?;
    assert!(check(&recovery, &candidate).is_err());
    // Simulate interruption before the recovery envelope is ready.
    let restored = recovery.open(&backup, &"recovery/v1")?;
    assert_eq!(&**content.open(&"payload/v1", &restored)?, b"unchanged");
    let replacement = stage(&recovery, &restored)?;
    check(&recovery, &replacement)?;
    assert!(
        hpke::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
            &OpModeR::Base,
            &recipient.0,
            &candidate.0,
            INFO,
            &candidate.1,
            b"wrap/chacha"
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn unavailable_entropy_stops_new_sessions_and_writes() -> Result<()> {
    let device = Device::new()?;
    FAIL_ENTROPY.set(true);
    let session = crate::Peer::new();
    let content = Content::seal(&"synthetic", b"sample");
    let envelope = wrap(&device.public(), &"synthetic", b"sample");
    FAIL_ENTROPY.set(false);
    assert!(matches!(session, Err(Error::Entropy)));
    assert!(matches!(content, Err(Error::Entropy)));
    assert!(matches!(envelope, Err(Error::Entropy)));
    Ok(())
}

#[test]
fn any_test_custodian_can_restore_only_the_test_entry() -> Result<()> {
    // One-of-three uses individual envelopes. A production recovery identity
    // remains independent even for a custodian also assigned to test.
    let custodians = [Device::new()?, Device::new()?, Device::new()?];
    let (test, key) = Content::seal(&"test/a", b"sample")?;
    let (production, production_key) = Content::seal(&"production/a", b"other")?;
    let prod_identity = Device::new()?;
    let production_backup = wrap(&prod_identity.public(), &"production/a", &production_key)?;
    for custodian in custodians {
        let backup = wrap(&custodian.public(), &"test/a", &key)?;
        let restored = custodian.open(&backup, &"test/a")?;
        assert_eq!(&**test.open(&"test/a", &restored)?, b"sample");
        assert!(production.open(&"production/a", &restored).is_err());
        assert!(custodian.open(&production_backup, &"production/a").is_err());
    }
    Ok(())
}
