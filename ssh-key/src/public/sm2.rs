//! openEuler SM2 public keys and DER-encoded SSH signatures.
use crate::{Algorithm, Error, Result, Signature};
use alloc::string::String;
use alloc::vec::Vec;
use encoding::{CheckedSum, Decode, Encode, Reader, Writer};
use signature::Verifier;

/// SM2 signing identity used by openEuler (distinct from its binary KAP identity).
pub(crate) const SIGNING_ID: &str = "1234567812345678";

/// Validated, uncompressed SM2 public point.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub struct Sm2PublicKey([u8; 65]);

impl Sm2PublicKey {
    /// Parse the uncompressed SEC1 point used on the SSH wire.
    ///
    /// # Errors
    /// Rejects invalid points, infinity and compressed encodings.
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 65 || bytes.first() != Some(&4) {
            return Err(Error::Crypto);
        }
        sm2::PublicKey::from_sec1_bytes(bytes).map_err(|_| Error::Crypto)?;
        Ok(Self(bytes.try_into().map_err(|_| Error::Crypto)?))
    }

    /// Return the validated uncompressed point.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 65] {
        &self.0
    }
}

impl Decode for Sm2PublicKey {
    type Error = Error;
    fn decode(reader: &mut impl Reader) -> Result<Self> {
        if String::decode(reader)? != "sm2" {
            return Err(Error::AlgorithmUnknown);
        }
        Self::from_sec1_bytes(&Vec::<u8>::decode(reader)?)
    }
}

impl Encode for Sm2PublicKey {
    fn encoded_len(&self) -> encoding::Result<usize> {
        ["sm2".encoded_len()?, self.0.as_slice().encoded_len()?].checked_sum()
    }
    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        "sm2".encode(writer)?;
        self.0.as_slice().encode(writer)
    }
}

impl Verifier<Signature> for Sm2PublicKey {
    fn verify(&self, message: &[u8], signature: &Signature) -> signature::Result<()> {
        if signature.algorithm() != Algorithm::Sm2 {
            return Err(signature::Error::new());
        }
        let key = sm2::dsa::VerifyingKey::from_sec1_bytes(SIGNING_ID, &self.0)?;
        let signature = sm2::dsa::Signature::from_der(signature.as_bytes())?;
        key.verify(message, &signature)
    }
}
