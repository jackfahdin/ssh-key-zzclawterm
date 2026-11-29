//! OpenSSH SM2 keypairs. Private scalars are validated and erased on drop.
use crate::{Algorithm, Error, Result, Signature, public::Sm2PublicKey};
use alloc::vec::Vec;
use core::fmt;
use ctutils::{Choice, CtEq};
use encoding::{CheckedSum, Decode, Encode, Reader, Writer};
use signature::Signer;
use zeroize::Zeroizing;

/// A validated SM2 keypair in openEuler's OpenSSH format.
#[derive(Clone)]
pub struct Sm2Keypair {
    public: Sm2PublicKey,
    private: Zeroizing<[u8; 32]>,
}

impl Sm2Keypair {
    /// Derive a keypair from a nonzero scalar below the SM2 curve order.
    ///
    /// # Errors
    /// Rejects zero, out-of-range scalars and the non-signing scalar n - 1.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let secret = sm2::SecretKey::from_slice(bytes).map_err(|_| Error::Crypto)?;
        // SM2 signing inverts (1 + d), so n - 1 is not a signing key.
        if secret.to_nonzero_scalar().as_ref() == &(-sm2::Scalar::ONE) {
            return Err(Error::Crypto);
        }
        let point = secret.public_key().to_sec1_bytes();
        Ok(Self {
            public: Sm2PublicKey::from_sec1_bytes(&point)?,
            private: Zeroizing::new(*bytes),
        })
    }

    /// Borrow the public key.
    #[must_use]
    pub fn public(&self) -> &Sm2PublicKey {
        &self.public
    }

    pub(crate) fn private_bytes(&self) -> &[u8] {
        self.private.as_slice()
    }

    fn scalar_encoding(&self) -> (&[u8], bool) {
        let first = self.private.iter().position(|b| *b != 0).unwrap_or(31);
        let bytes = &self.private[first..];
        (bytes, bytes[0] & 0x80 != 0)
    }
}

impl fmt::Debug for Sm2Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sm2Keypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl CtEq for Sm2Keypair {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.private.as_slice().ct_eq(other.private.as_slice())
    }
}

impl Decode for Sm2Keypair {
    type Error = Error;
    fn decode(reader: &mut impl Reader) -> Result<Self> {
        let public = Sm2PublicKey::decode(reader)?;
        let encoded = Zeroizing::new(Vec::<u8>::decode(reader)?);
        let bytes = encoded.as_slice();
        if bytes.is_empty() || bytes.len() > 33 || bytes[0] & 0x80 != 0 {
            return Err(Error::Crypto);
        }
        let bytes = if bytes[0] == 0 {
            if bytes.len() == 1 || bytes[1] & 0x80 == 0 {
                return Err(Error::Crypto);
            }
            &bytes[1..]
        } else {
            bytes
        };
        if bytes.len() > 32 {
            return Err(Error::Crypto);
        }
        let mut scalar = Zeroizing::new([0u8; 32]);
        scalar[32 - bytes.len()..].copy_from_slice(bytes);
        let key = Self::from_bytes(&scalar)?;
        if key.public != public {
            return Err(Error::Crypto);
        }
        Ok(key)
    }
}

impl Encode for Sm2Keypair {
    fn encoded_len(&self) -> encoding::Result<usize> {
        let (bytes, pad) = self.scalar_encoding();
        [self.public.encoded_len()?, 4, bytes.len(), usize::from(pad)].checked_sum()
    }
    fn encode(&self, writer: &mut impl Writer) -> encoding::Result<()> {
        self.public.encode(writer)?;
        let (bytes, pad) = self.scalar_encoding();
        (bytes.len() + usize::from(pad)).encode(writer)?;
        if pad {
            writer.write(&[0])?;
        }
        writer.write(bytes)
    }
}

impl Signer<Signature> for Sm2Keypair {
    fn try_sign(&self, message: &[u8]) -> signature::Result<Signature> {
        let key = sm2::dsa::SigningKey::from_slice(
            crate::public::sm2::SIGNING_ID,
            self.private.as_slice(),
        )?;
        let signature: sm2::dsa::Signature = key.try_sign(message)?;
        Signature::new(Algorithm::Sm2, signature.to_der().as_bytes()).map_err(Into::into)
    }
}
