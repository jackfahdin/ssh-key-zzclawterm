#![cfg(feature = "sm2")]
use encoding::{Decode, Encode};
use signature::{Signer, Verifier};
use ssh_key::private::{KeypairData, Sm2Keypair};
use ssh_key::public::{KeyData, Sm2PublicKey};
use ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey, Signature};

fn key() -> PrivateKey {
    let mut scalar = [0u8; 32];
    scalar[31] = 1; // Public deterministic fixture, never a deployed credential.
    PrivateKey::new(
        KeypairData::Sm2(Sm2Keypair::from_bytes(&scalar).unwrap()),
        "fixture",
    )
    .unwrap()
}

#[test]
fn sm2_openssh_roundtrip_and_der_signature() {
    let key = key();
    let encoded = key.to_openssh(LineEnding::LF).unwrap();
    let parsed = PrivateKey::from_openssh(&encoded).unwrap();
    assert_eq!(parsed, key);
    let public = key.public_key().to_openssh().unwrap();
    assert!(public.starts_with("sm2 "));
    assert_eq!(PublicKey::from_openssh(&public).unwrap(), *key.public_key());
    let signature: Signature = key.try_sign(b"SSH exchange hash").unwrap();
    assert_eq!(signature.algorithm(), Algorithm::Sm2);
    sm2::dsa::Signature::from_der(signature.as_bytes()).unwrap();
    Verifier::verify(parsed.public_key(), b"SSH exchange hash", &signature).unwrap();
    assert!(Verifier::verify(parsed.public_key(), b"changed exchange", &signature).is_err());
    let KeyData::Sm2(pk) = parsed.public_key().key_data() else {
        panic!()
    };
    let wrong_id =
        sm2::dsa::VerifyingKey::from_sec1_bytes("wrong identity", pk.as_bytes()).unwrap();
    assert!(
        wrong_id
            .verify(
                b"SSH exchange hash",
                &sm2::dsa::Signature::from_der(signature.as_bytes()).unwrap()
            )
            .is_err()
    );
}

#[test]
fn rejects_invalid_points_scalars_der_and_mismatched_keypairs() {
    assert!(Sm2Keypair::from_bytes(&[0; 32]).is_err());
    assert!(Sm2Keypair::from_bytes(&[255; 32]).is_err());
    assert!(
        Sm2Keypair::from_bytes(&hex_literal::hex!(
            "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54122"
        ))
        .is_err()
    );
    assert!(Sm2PublicKey::from_sec1_bytes(&[4; 65]).is_err());
    assert!(Sm2PublicKey::from_sec1_bytes(&[0]).is_err());
    assert!(Signature::new(Algorithm::Sm2, vec![0; 64]).is_err());
    let key = key();
    let KeypairData::Sm2(kp) = key.key_data() else {
        panic!()
    };
    let mut blob = Vec::new();
    kp.encode(&mut blob).unwrap();
    *blob.last_mut().unwrap() = 2;
    assert!(Sm2Keypair::decode(&mut blob.as_slice()).is_err());
    let signature: Signature = key.try_sign(b"message").unwrap();
    let mut der = signature.as_bytes().to_vec();
    der.push(0);
    assert!(Signature::new(Algorithm::Sm2, der).is_err());
    assert!(Algorithm::new_certificate("sm2-cert").is_err());
}

#[cfg(feature = "encryption")]
#[test]
fn encrypted_openssh_roundtrip_wrong_password_and_public_copy() {
    use chacha20::ChaCha8Rng;
    use ssh_key::rand_core::SeedableRng;
    let key = key();
    let encrypted = key
        .encrypt(&mut ChaCha8Rng::from_seed([7; 32]), b"fixture password")
        .unwrap();
    let pem = encrypted.to_openssh(LineEnding::LF).unwrap();
    let decoded = PrivateKey::from_openssh(&pem).unwrap();
    assert!(decoded.is_encrypted());
    assert_eq!(decoded.public_key().key_data(), key.public_key().key_data());
    assert_eq!(
        decoded.decrypt(b"fixture password").unwrap().key_data(),
        key.key_data()
    );
    assert!(decoded.decrypt(b"incorrect").is_err());
    let mut corrupt = decoded.to_bytes().unwrap().to_vec();
    *corrupt.last_mut().unwrap() ^= 0x80;
    let corrupt = PrivateKey::from_bytes(&corrupt).unwrap();
    assert!(corrupt.decrypt(b"fixture password").is_err());
}

#[test]
fn sm2_private_mpints_are_canonical_and_certificates_are_rejected() {
    let key = key();
    let KeypairData::Sm2(kp) = key.key_data() else {
        panic!()
    };
    for scalar in [vec![], vec![0], vec![0, 1], vec![0x80], vec![0; 34]] {
        let mut blob = Vec::new();
        kp.public().encode(&mut blob).unwrap();
        scalar.encode(&mut blob).unwrap();
        assert!(Sm2Keypair::decode(&mut blob.as_slice()).is_err());
    }
    assert!(
        ssh_key::certificate::Builder::new(
            vec![0; 32],
            key.public_key().key_data().clone(),
            0,
            u64::MAX,
        )
        .unwrap()
        .sign(&key)
        .is_err()
    );
}
