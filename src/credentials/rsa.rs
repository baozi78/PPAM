//! RSA 盲签名方案实现
//!
//! 使用 blind-rsa-signatures 库实现真正的盲签名
//! tag = msg（随机消息）用于防重放
//!
//! 流程：
//! 1. keygen: 生成RSA密钥对
//! 2. issue_request: 生成L个随机msg并盲化
//! 3. issue_response: Issuer对盲化消息签名
//! 4. issue_update: 去盲化得到真实签名
//! 5. show_credentials: 返回(msg_i, sig_i)，tag=msg_i
//! 6. verify_credentials: 验证签名并检查msg重复

use crate::app::error::{ApiError, ApiResult};
use crate::credentials::num_padding::ToBytesPadded;
use crate::credentials::tag_pood::TagPool;
use crate::credentials::traits::{AnonymousCredentialScheme, PublicKey, SecretKey};
use derive_more::{AsRef, Deref, From, Into};
use derive_new::new;
use hmac_sha256::Hash as Sha256;
use hmac_sha512::Hash as Sha512;
use hmac_sha512::sha384::Hash as Sha384;
use num_integer::Integer;
use num_traits::One;
use rand::{Rng, thread_rng};
use rsa::algorithms::mgf1_xor;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rsa::rand_core::{CryptoRng, RngCore};
use rsa::signature::digest::DynDigest;
use rsa::signature::hazmat::PrehashVerifier;
use rsa::{BigUint, PublicKeyParts, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::Mutex;
use std::{fmt, mem};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, AsRef, Deref, From, Into, new)]
pub struct BlindPublicKey(pub RsaPublicKey);

#[derive(Clone, Debug, Serialize, Deserialize, AsRef, Deref, From, Into, new)]
pub struct BlindSecretKey(pub RsaPrivateKey);

#[derive(Clone, Debug, Serialize, Deserialize, From, Into, new)]
pub struct KeyPair {
    pub pk: BlindPublicKey,
    pub sk: BlindSecretKey,
}

/// A blinding secret factor
#[derive(Clone, Debug, AsRef, Deref, From, Into, new)]
pub struct Secret(pub Vec<u8>);

/// A blinded message
#[derive(Clone, Debug, AsRef, Deref, From, Into, new)]
pub struct BlindedMessage(pub Vec<u8>);

/// A blind signature
#[derive(Clone, Debug, AsRef, Deref, From, Into, new)]
pub struct BlindSignature(pub Vec<u8>);

/// A (non-blind) signature
#[derive(Clone, Debug, AsRef, Deref, From, Into, new)]
pub struct Signature(pub Vec<u8>);

/// A message randomizer (noise added as a prefix to the message)
#[derive(Clone, Copy, Debug, AsRef, Deref, From, Into, new)]
pub struct MessageRandomizer(pub [u8; 32]);

impl AsRef<[u8]> for Secret {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl AsRef<[u8]> for BlindedMessage {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl AsRef<[u8]> for BlindSignature {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl AsRef<[u8]> for MessageRandomizer {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

// ---------- 统一编码：字节包装类型 → base64 字符串 ----------
macro_rules! impl_bytes_b64_serde {
    ($t:ident) => {
        impl Serialize for $t {
            fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.serialize_str(&crate::credentials::wire::b64_encode(self.as_ref()))
            }
        }
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let s = String::deserialize(deserializer)?;
                let bytes = crate::credentials::wire::b64_decode(&s)
                    .map_err(serde::de::Error::custom)?;
                Ok($t(bytes))
            }
        }
    };
}

impl_bytes_b64_serde!(Secret);
impl_bytes_b64_serde!(BlindedMessage);
impl_bytes_b64_serde!(BlindSignature);
impl_bytes_b64_serde!(Signature);

impl Serialize for MessageRandomizer {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&crate::credentials::wire::b64_encode(self.as_ref()))
    }
}

impl<'de> Deserialize<'de> for MessageRandomizer {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let bytes = crate::credentials::wire::b64_decode(&s).map_err(serde::de::Error::custom)?;
        if bytes.len() != 32 {
            return Err(serde::de::Error::custom(format!(
                "MessageRandomizer must be 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(MessageRandomizer::new(arr))
    }
}

impl AsRef<[u8]> for Options {
    fn as_ref(&self) -> &[u8] {
        self.hash.as_ref()
    }
}

impl AsRef<[u8]> for Hash {
    fn as_ref(&self) -> &[u8] {
        match self {
            Hash::Sha256 => b"sha256",
            Hash::Sha384 => b"sha384",
            Hash::Sha512 => b"sha512",
        }
    }
}

impl KeyPair {
    /// Generate a new key pair
    pub fn generate<R: CryptoRng + RngCore>(
        rng: &mut R,
        modulus_bits: usize,
    ) -> Result<KeyPair, Error> {
        let mut sk =
            RsaPrivateKey::new(rng, modulus_bits).map_err(|_| Error::UnsupportedParameters)?;
        sk.precompute().map_err(|_| Error::InternalError)?;
        let sk = BlindSecretKey(sk);
        let pk = sk.public_key()?;
        Ok(KeyPair { sk, pk })
    }
}

impl Signature {
    pub fn verify(
        &self,
        pk: &BlindPublicKey,
        msg_randomizer: Option<MessageRandomizer>,
        msg: impl AsRef<[u8]>,
        options: &Options,
    ) -> Result<(), Error> {
        pk.verify(self, msg_randomizer, msg, options)
    }
}

fn emsa_pss_encode(
    m_hash: &[u8],
    em_bits: usize,
    salt: &[u8],
    hash: &mut dyn DynDigest,
) -> Result<Vec<u8>, Error> {
    let h_len = hash.output_size();
    let s_len = salt.len();
    let em_len = (em_bits + 7) / 8;
    if m_hash.len() != h_len {
        return Err(Error::InternalError);
    }
    if em_len < h_len + s_len + 2 {
        return Err(Error::InternalError);
    }
    let mut em = vec![0; em_len];
    let (db, h) = em.split_at_mut(em_len - h_len - 1);
    let h = &mut h[..(em_len - 1) - db.len()];
    let prefix = [0u8; 8];
    hash.update(&prefix);
    hash.update(m_hash);
    hash.update(salt);
    let hashed = hash.finalize_reset();
    h.copy_from_slice(&hashed);
    db[em_len - s_len - h_len - 2] = 0x01;
    db[em_len - s_len - h_len - 1..].copy_from_slice(salt);
    mgf1_xor(db, hash, h);
    db[0] &= 0xff >> (8 * em_len - em_bits);
    em[em_len - 1] = 0xbc;
    Ok(em)
}
#[derive(Clone, Debug)]
pub struct BlindingResult {
    pub blind_msg: BlindedMessage,
    pub secret: Secret,
    pub msg_randomizer: Option<MessageRandomizer>,
}

impl BlindPublicKey {
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        self.as_ref()
            .to_public_key_der()
            .map_err(|_| Error::EncodingError)
            .map(|x| x.as_ref().to_vec())
    }

    fn check_rsa_parameters(&self) -> Result<(), Error> {
        let pk = self.as_ref();
        let modulus_bits = pk.size() * 8;
        if !(2048..=4096).contains(&modulus_bits) {
            return Err(Error::UnsupportedParameters);
        }
        let e = pk.e();
        let e3 = BigUint::from(3u32);
        let ef4 = BigUint::from(65537u32);
        if ![e3, ef4].contains(e) {
            return Err(Error::UnsupportedParameters);
        }
        Ok(())
    }

    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        if der.len() > 800 {
            return Err(Error::EncodingError);
        }
        let pk = BlindPublicKey(
            rsa::RsaPublicKey::from_public_key_der(der)
                .or_else(|_| rsa::RsaPublicKey::from_pkcs1_der(der))
                .map_err(|_| Error::EncodingError)?,
        );
        pk.check_rsa_parameters()?;
        Ok(pk)
    }

    pub fn to_pem(&self) -> Result<String, Error> {
        self.as_ref()
            .to_public_key_pem(Default::default())
            .map_err(|_| Error::EncodingError)
    }

    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        if pem.len() > 1000 {
            return Err(Error::EncodingError);
        }
        let pem = pem.trim();
        Ok(rsa::RsaPublicKey::from_public_key_pem(pem)
            .or_else(|_| rsa::RsaPublicKey::from_pkcs1_pem(pem))
            .map_err(|_| Error::EncodingError)?
            .into())
    }

    const fn spki_tpl() -> &'static [u8] {
        const SEQ: u8 = 0x30;
        const EXT: u8 = 0x80;
        const CON: u8 = 0xa0;
        const INT: u8 = 0x02;
        const BIT: u8 = 0x03;
        const OBJ: u8 = 0x06;
        const TPL: &[u8] = &[
            SEQ,
            EXT | 2,
            0,
            0, // container length - offset 2
            SEQ,
            61, // Algorithm sequence
            OBJ,
            9,
            0x2a,
            0x86,
            0x48,
            0x86,
            0xf7,
            0x0d,
            0x01,
            0x01,
            0x0a, // Signature algorithm (RSASSA-PSS)
            SEQ,
            48, // RSASSA-PSS parameters sequence
            CON | 0,
            2 + 2 + 9,
            SEQ,
            2 + 9,
            OBJ,
            9,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0, // Hash function - offset 21
            CON | 1,
            2 + 24,
            SEQ,
            24,
            OBJ,
            9,
            0x2a,
            0x86,
            0x48,
            0x86,
            0xf7,
            0x0d,
            0x01,
            0x01,
            0x08, // Padding function (MGF1) and parameters
            SEQ,
            2 + 9,
            OBJ,
            9,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0, // MGF1 hash function - offset 49
            CON | 2,
            2 + 1,
            INT,
            1,
            0, // Salt length - offset 66
            BIT,
            EXT | 2,
            0,
            0, // Public key length - Bit string - offset 69
            0, // No partial bytes
        ];
        TPL
    }

    pub fn to_spki(&self, options: Option<&Options>) -> Result<Vec<u8>, Error> {
        let tpl = Self::spki_tpl();
        let default_options = Options::default();
        let options = options.unwrap_or(&default_options);
        let der = self.to_der()?;
        if der.len() <= 24 {
            return Err(Error::EncodingError);
        }
        let raw = &der[24..];
        let container_len = tpl.len() - 4 + raw.len();
        let out_len = tpl.len() + raw.len();
        let mut out = Vec::with_capacity(out_len);
        out.extend_from_slice(tpl);
        out.extend_from_slice(raw);
        out[2..4].copy_from_slice(&(container_len as u16).to_be_bytes());
        out[66] = options.salt_len() as u8;
        out[69..71].copy_from_slice(&(1 + raw.len() as u16).to_be_bytes());
        let mut mgf1_s: [u8; 13] = [48, 11, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 0];
        mgf1_s[12] = match options.hash {
            Hash::Sha256 => 1,
            Hash::Sha384 => 2,
            Hash::Sha512 => 3,
        };
        out[21..][..mgf1_s.len()].copy_from_slice(&mgf1_s);
        out[49..][..mgf1_s.len()].copy_from_slice(&mgf1_s);
        Ok(out)
    }

    pub fn from_spki(spki: &[u8], _options: Option<&Options>) -> Result<Self, Error> {
        if spki.len() > 800 {
            return Err(Error::EncodingError);
        }
        let tpl = Self::spki_tpl();
        if spki.len() <= tpl.len() {
            return Err(Error::EncodingError);
        }
        if spki[6..18] != tpl[6..18] {
            return Err(Error::EncodingError);
        }
        let alg_len = spki[5] as usize;
        if spki.len() <= alg_len + 10 {
            return Err(Error::EncodingError);
        }
        let raw = &spki[alg_len + 10..];
        let der_seq: &mut [u8] = &mut [
            0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
            0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f,
        ];
        der_seq[2..][..2].copy_from_slice(&(raw.len() as u16 + 19).to_be_bytes());
        der_seq[21..][..2].copy_from_slice(&(raw.len() as u16).to_be_bytes());
        let mut der = Vec::with_capacity(der_seq.len() + raw.len());
        der.extend_from_slice(der_seq);
        der.extend_from_slice(raw);
        Self::from_der(&der)
    }

    /// Blind a message (after optional randomization) to be signed
    pub fn blind<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        msg: impl AsRef<[u8]>,
        randomize_message: bool,
        options: &Options,
    ) -> Result<BlindingResult, Error> {
        let msg = msg.as_ref();
        let modulus_bytes = self.0.size();
        let modulus_bits = modulus_bytes * 8;
        let msg_randomizer = if randomize_message {
            let mut noise = [0u8; 32];
            rng.fill(&mut noise[..]);
            Some(MessageRandomizer(noise))
        } else {
            None
        };
        let msg_hash = match options.hash {
            Hash::Sha256 => {
                let mut h = Sha256::new();
                if let Some(p) = msg_randomizer.as_ref() {
                    h.update(p.0);
                }
                h.update(msg);
                h.finalize().to_vec()
            }
            Hash::Sha384 => {
                let mut h = Sha384::new();
                if let Some(p) = msg_randomizer.as_ref() {
                    h.update(p.0);
                }
                h.update(msg);
                h.finalize().to_vec()
            }
            Hash::Sha512 => {
                let mut h = Sha512::new();
                if let Some(p) = msg_randomizer.as_ref() {
                    h.update(p.0);
                }
                h.update(msg);
                h.finalize().to_vec()
            }
        };
        let salt_len = options.salt_len();
        let mut salt = vec![0u8; salt_len];
        rng.fill(&mut salt[..]);

        let padded = match options.hash {
            Hash::Sha256 => {
                emsa_pss_encode(&msg_hash, modulus_bits - 1, &salt, &mut Sha256::new())?
            }
            Hash::Sha384 => {
                emsa_pss_encode(&msg_hash, modulus_bits - 1, &salt, &mut Sha384::new())?
            }
            Hash::Sha512 => {
                emsa_pss_encode(&msg_hash, modulus_bits - 1, &salt, &mut Sha512::new())?
            }
        };
        let m = BigUint::from_bytes_be(&padded);
        if m.gcd(self.0.n()) != BigUint::one() {
            return Err(Error::UnsupportedParameters);
        }

        let (blind_msg, secret) = rsa::internals::blind(rng, self.as_ref(), &m);
        Ok(BlindingResult {
            blind_msg: BlindedMessage(blind_msg.to_bytes_be_padded(modulus_bytes)),
            secret: Secret(secret.to_bytes_be_padded(modulus_bytes)),
            msg_randomizer,
        })
    }

    /// Compute a valid signature for the original message given a blindly
    /// signed message
    pub fn finalize(
        &self,
        blind_sig: &BlindSignature,
        secret: &Secret,
        msg_randomizer: Option<MessageRandomizer>,
        msg: impl AsRef<[u8]>,
        options: &Options,
    ) -> Result<Signature, Error> {
        let modulus_bytes = self.0.size();
        if blind_sig.len() != modulus_bytes || secret.len() != modulus_bytes {
            return Err(Error::UnsupportedParameters);
        }
        let blind_sig = BigUint::from_bytes_be(blind_sig);
        let secret = BigUint::from_bytes_be(secret);
        let sig = Signature(
            rsa::internals::unblind(self.as_ref(), &blind_sig, &secret)
                .to_bytes_be_padded(modulus_bytes),
        );
        self.verify(&sig, msg_randomizer, msg, options)?;
        Ok(sig)
    }

    /// Verify a (non-blind) signature
    pub fn verify(
        &self,
        sig: &Signature,
        msg_randomizer: Option<MessageRandomizer>,
        msg: impl AsRef<[u8]>,
        options: &Options,
    ) -> Result<(), Error> {
        let msg = msg.as_ref();
        let modulus_bytes = self.0.size();
        if sig.len() != modulus_bytes {
            return Err(Error::UnsupportedParameters);
        }
        let sig_ =
            rsa::pss::Signature::try_from(sig.as_ref()).map_err(|_| Error::VerificationFailed)?;

        let verified = match options.hash {
            Hash::Sha256 => {
                let mut h = Sha256::new();
                if let Some(p) = msg_randomizer.as_ref() {
                    h.update(p.0);
                }
                h.update(msg);
                let h = h.finalize().to_vec();
                rsa::pss::VerifyingKey::<Sha256>::new(self.0.clone()).verify_prehash(&h, &sig_)
            }
            Hash::Sha384 => {
                let mut h = Sha384::new();
                if let Some(p) = msg_randomizer.as_ref() {
                    h.update(p.0);
                }
                h.update(msg);
                let h = h.finalize().to_vec();
                rsa::pss::VerifyingKey::<Sha384>::new(self.0.clone()).verify_prehash(&h, &sig_)
            }
            Hash::Sha512 => {
                let mut h = Sha512::new();
                if let Some(p) = msg_randomizer.as_ref() {
                    h.update(p.0);
                }
                h.update(msg);
                let h = h.finalize().to_vec();
                rsa::pss::VerifyingKey::<Sha512>::new(self.0.clone()).verify_prehash(&h, &sig_)
            }
        };
        verified.map_err(|_| Error::VerificationFailed)?;
        Ok(())
    }
}

impl BlindSecretKey {
    pub fn to_der(&self) -> Result<Vec<u8>, Error> {
        self.as_ref()
            .to_pkcs8_der()
            .map_err(|_| Error::EncodingError)
            .map(|x| mem::take(x.to_bytes().as_mut()))
    }

    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut sk = rsa::RsaPrivateKey::from_pkcs8_der(der)
            .or_else(|_| rsa::RsaPrivateKey::from_pkcs1_der(der))
            .map_err(|_| Error::EncodingError)?;
        sk.validate().map_err(|_| Error::InvalidKey)?;
        sk.precompute().map_err(|_| Error::InvalidKey)?;
        Ok(BlindSecretKey(sk))
    }

    pub fn to_pem(&self) -> Result<String, Error> {
        self.as_ref()
            .to_pkcs8_pem(Default::default())
            .map_err(|_| Error::EncodingError)
            .map(|x| x.to_string())
    }

    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        let mut sk = rsa::RsaPrivateKey::from_pkcs8_pem(pem)
            .or_else(|_| rsa::RsaPrivateKey::from_pkcs1_pem(pem))
            .map_err(|_| Error::EncodingError)?;
        sk.validate().map_err(|_| Error::InvalidKey)?;
        sk.precompute().map_err(|_| Error::InvalidKey)?;
        Ok(BlindSecretKey(sk))
    }

    pub fn public_key(&self) -> Result<BlindPublicKey, Error> {
        Ok(BlindPublicKey(RsaPublicKey::from(self.as_ref())))
    }

    /// Sign a blinded message
    pub fn blind_sign<R: CryptoRng + RngCore>(
        &self,
        rng: &mut R,
        blind_msg: impl AsRef<[u8]>,
        _options: &Options,
    ) -> Result<BlindSignature, Error> {
        let modulus_bytes = self.0.size();
        if blind_msg.as_ref().len() != modulus_bytes {
            return Err(Error::UnsupportedParameters);
        }
        let blind_msg = BigUint::from_bytes_be(blind_msg.as_ref());
        if &blind_msg >= self.0.n() {
            return Err(Error::UnsupportedParameters);
        }
        let blind_sig = rsa::internals::decrypt_and_check(Some(rng), self.as_ref(), &blind_msg)
            .map_err(|_| Error::InternalError)?;
        Ok(BlindSignature(blind_sig.to_bytes_be_padded(modulus_bytes)))
    }
}
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}
pub struct Options {
    /// Hash function to use for padding and for hashing the message
    hash: Hash,
    /// Use deterministic padding
    deterministic: bool,
    /// Salt length (ignored in deterministic mode)
    salt_len: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            hash: Hash::Sha384,
            deterministic: false,
            salt_len: hmac_sha512::sha384::Hash::new().output_size(),
        }
    }
}

impl Options {
    fn salt_len(&self) -> usize {
        if self.deterministic { 0 } else { self.salt_len }
    }
}
/// RSA公钥（3072位）
#[derive(Clone, Debug)]
pub struct RSAPublicKey {
    pub inner: BlindPublicKey,
}

impl Serialize for RSAPublicKey {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let der = self
            .inner
            .to_der()
            .map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&crate::credentials::wire::b64_encode(&der))
    }
}

impl<'de> Deserialize<'de> for RSAPublicKey {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let der = crate::credentials::wire::b64_decode(&s).map_err(serde::de::Error::custom)?;
        let inner =
            BlindPublicKey::from_der(&der).map_err(serde::de::Error::custom)?;
        Ok(RSAPublicKey { inner })
    }
}

impl PublicKey for RSAPublicKey {}

/// RSA私钥
#[derive(Clone, Debug)]
pub struct RSASecretKey {
    pub inner: BlindSecretKey,
}

// 自定义序列化
impl Serialize for RSASecretKey {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let der = self.inner.to_der().map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&crate::credentials::wire::b64_encode(&der))
    }
}

impl<'de> Deserialize<'de> for RSASecretKey {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let der = crate::credentials::wire::b64_decode(&s).map_err(serde::de::Error::custom)?;
        let inner =
            BlindSecretKey::from_der(&der).map_err(serde::de::Error::custom)?;
        Ok(RSASecretKey { inner })
    }
}

impl SecretKey for RSASecretKey {}

/// RSA用户私钥（RSA方案中用户没有真正的私钥，只是占位符）
#[derive(Clone, Debug)]
pub struct RSAUserSecretKey;

/// RSA凭证（包含L个(msg, sig)对）
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RSACredential {
    #[serde(with = "crate::credentials::wire::bytes_vec_b64")]
    pub messages: Vec<Vec<u8>>,     // L个随机消息（用作tag）
    pub signatures: Vec<Signature>, // L个签名（原始类型）
    pub msg_randomizers: Vec<Option<MessageRandomizer>>, // L个msg_randomizer（原始类型）
    pub usage_count: u32,
    pub usage_limit: u32,
}

/// RSA发行请求
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RSAIssueRequest {
    pub blind_messages: Vec<BlindedMessage>, // L个盲化消息（原始类型）
    pub blinding_infos: Vec<BlindingInfo>,   // L个盲化信息（用户保留）
    pub usage_limit: u32,
}

/// RSA发行响应

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RSAIssueResponse {
    pub blind_signatures: Vec<BlindSignature>, // L个盲签名（原始类型）
}

/// RSA凭证展示
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RSACredentialShow {
    #[serde(with = "crate::credentials::wire::bytes_b64")]
    pub tag: Vec<u8>,                              // msg_i（用作tag）
    pub signature: Signature,                      // sig_i（原始类型）
    pub msg_randomizer: Option<MessageRandomizer>, // msg_randomizer_i（原始类型）
}

/// 盲化数据（用户保存用于去盲化）
#[derive(Clone, Debug)]
pub struct BlindingInfo {
    pub msg: Vec<u8>,
    pub secret: Secret,                            // 原始类型
    pub msg_randomizer: Option<MessageRandomizer>, // 原始类型
}

// 自定义序列化

impl Serialize for BlindingInfo {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("BlindingInfo", 3)?;
        state.serialize_field("msg", &crate::credentials::wire::b64_encode(&self.msg))?;
        state.serialize_field("secret", &self.secret)?;
        state.serialize_field("msg_randomizer", &self.msg_randomizer)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for BlindingInfo {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Helper {
            msg: String,
            secret: String,
            msg_randomizer: Option<String>,
        }

        let helper = Helper::deserialize(deserializer)?;
        let msg = crate::credentials::wire::b64_decode(&helper.msg).map_err(serde::de::Error::custom)?;
        let secret = crate::credentials::wire::b64_decode(&helper.secret)
            .map_err(serde::de::Error::custom)?;
        let msg_randomizer = helper
            .msg_randomizer
            .map(|s| {
                let bytes = crate::credentials::wire::b64_decode(&s)
                    .map_err(serde::de::Error::custom)?;
                if bytes.len() != 32 {
                    return Err(serde::de::Error::custom(format!(
                        "MessageRandomizer must be 32 bytes, got {}",
                        bytes.len()
                    )));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Ok(MessageRandomizer::new(arr))
            })
            .transpose()?;

        Ok(BlindingInfo {
            msg,
            secret: Secret::new(secret),
            msg_randomizer,
        })
    }
}

/// 全局tag池（用于verify内部检查重复）
static TAG_POOLS: Mutex<Option<HashMap<Vec<u8>, TagPool>>> = Mutex::new(None);

pub fn reset_tag_pools() {
    let mut pools = TAG_POOLS.lock().unwrap();
    *pools = None;
}

pub fn export_tag_pools() -> HashMap<Vec<u8>, TagPool> {
    TAG_POOLS
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(HashMap::new)
}

pub fn import_tag_pools(pools: HashMap<Vec<u8>, TagPool>) {
    *TAG_POOLS.lock().unwrap() = Some(pools);
}

pub struct RSAScheme;

impl RSAScheme {
    /// 获取tag池
    fn get_tag_pool(pk: &RSAPublicKey) -> TagPool {
        let pk_bytes = serde_json::to_vec(&pk.inner).unwrap_or_default();
        let mut pools = TAG_POOLS.lock().unwrap();
        if pools.is_none() {
            *pools = Some(HashMap::new());
        }
        pools
            .as_mut()
            .unwrap()
            .entry(pk_bytes)
            .or_insert_with(TagPool::new)
            .clone()
    }

    /// 更新tag池
    fn update_tag_pool(pk: &RSAPublicKey, pool: TagPool) {
        let pk_bytes = serde_json::to_vec(&pk.inner).unwrap_or_default();
        let mut pools = TAG_POOLS.lock().unwrap();
        if let Some(pools_map) = pools.as_mut() {
            pools_map.insert(pk_bytes, pool);
        }
    }

    /// 生成指定模长(bit)的RSA密钥对，用于不同安全等级(2048/3072)的对比测试
    pub fn keygen_with_bits(bits: usize) -> ApiResult<(RSAPublicKey, RSASecretKey)> {
        let mut rng = thread_rng();
        let kp = KeyPair::generate(&mut rng, bits)
            .map_err(|e| ApiError::KeyGenError(e.to_string()))?;
        Ok((RSAPublicKey { inner: kp.pk }, RSASecretKey { inner: kp.sk }))
    }
}

impl AnonymousCredentialScheme for RSAScheme {
    type PublicKey = RSAPublicKey;
    type SecretKey = RSASecretKey;
    type UserSecretKey = RSAUserSecretKey;
    type Credential = RSACredential;
    type IssueRequest = RSAIssueRequest;
    type IssueResponse = RSAIssueResponse;
    type CredentialShow = RSACredentialShow;
    type IndexType = u32; // RSA使用u32作为索引
    type UsageLimitType = u32; // RSA使用u32作为使用次数上限

    fn keygen() -> ApiResult<(Self::PublicKey, Self::SecretKey)> {
        // 默认 RSA 3072 位密钥对（与 BLS12-381 ~126-128bit 同级）
        Self::keygen_with_bits(3072)
    }

    fn generate_user_sk() -> Self::UserSecretKey {
        RSAUserSecretKey // RSA方案中用户没有真正的私钥
    }

    fn issue_request(
        pk: &Self::PublicKey,
        _user_sk: &Self::UserSecretKey,
        usage_limit: Self::UsageLimitType,
    ) -> ApiResult<Self::IssueRequest> {
        let mut rng = thread_rng();
        let options = Options::default();

        // 生成L个随机消息并盲化
        let mut blind_messages = Vec::new();
        let mut blinding_infos = Vec::new();

        for _ in 0..usage_limit {
            // 生成随机消息（32字节）
            use rand::RngCore;
            let mut msg = vec![0u8; 32];
            rng.fill_bytes(&mut msg);

            // 盲化消息
            let blinding_result = pk
                .inner
                .blind(&mut rng, &msg, true, &options)
                .map_err(|e| ApiError::SignatureError(format!("盲化失败: {}", e)))?;

            blind_messages.push(blinding_result.blind_msg);

            blinding_infos.push(BlindingInfo {
                msg,
                secret: blinding_result.secret,
                msg_randomizer: blinding_result.msg_randomizer,
            });
        }

        Ok(RSAIssueRequest {
            blind_messages,
            blinding_infos,
            usage_limit,
        })
    }

    fn issue_response(
        _pk: &Self::PublicKey,
        issuer_sk: &Self::SecretKey,
        request: &Self::IssueRequest,
    ) -> ApiResult<Self::IssueResponse> {
        let mut rng = thread_rng();
        let options = Options::default();

        // 对每个盲化消息签名
        let mut blind_signatures = Vec::new();
        for blind_msg in &request.blind_messages {
            let blind_sig = issuer_sk
                .inner
                .blind_sign(&mut rng, blind_msg, &options)
                .map_err(|e| ApiError::SignatureError(format!("盲签名失败: {}", e)))?;

            blind_signatures.push(blind_sig);
        }

        Ok(RSAIssueResponse { blind_signatures })
    }

    fn issue_update(
        pk: &Self::PublicKey,
        request: &Self::IssueRequest,
        response: &Self::IssueResponse,
        _user_sk: &Self::UserSecretKey,
    ) -> ApiResult<Self::Credential> {
        // 去盲化得到真实签名
        let options = Options::default();

        let mut messages = Vec::new();
        let mut signatures = Vec::new();
        let mut msg_randomizers = Vec::new();

        for (i, blind_sig) in response.blind_signatures.iter().enumerate() {
            let info = &request.blinding_infos[i];

            // 去盲化
            let sig = pk
                .inner
                .finalize(
                    blind_sig,
                    &info.secret,
                    info.msg_randomizer,
                    &info.msg,
                    &options,
                )
                .map_err(|e| ApiError::SignatureError(format!("去盲化失败: {}", e)))?;

            messages.push(info.msg.clone());
            signatures.push(sig);
            msg_randomizers.push(info.msg_randomizer);
        }

        Ok(RSACredential {
            messages,
            signatures,
            msg_randomizers,
            usage_count: 0,
            usage_limit: request.usage_limit,
        })
    }

    fn show_credential(
        _pk: &Self::PublicKey,
        _user_sk: &Self::UserSecretKey,
        credential: &Self::Credential,
        index: Self::IndexType,
    ) -> ApiResult<Self::CredentialShow> {
        if index == 0 || index > credential.usage_limit {
            return Err(ApiError::InvalidParameter(format!(
                "index {} 超出范围 [1, {}]",
                index, credential.usage_limit
            )));
        }

        let idx = (index - 1) as usize;

        Ok(RSACredentialShow {
            tag: credential.messages[idx].clone(),
            signature: credential.signatures[idx].clone(),
            msg_randomizer: credential.msg_randomizers[idx].clone(),
        })
    }

    fn verify_credential(pk: &Self::PublicKey, show: &Self::CredentialShow) -> ApiResult<bool> {
        let options = Options::default();

        let msg = &show.tag;

        // 验证签名
        show.signature
            .verify(&pk.inner, show.msg_randomizer, msg, &options)
            .map_err(|e| ApiError::VerificationError(e.to_string()))?;

        // 检查tag（msg）是否重复
        let mut tag_pool = Self::get_tag_pool(pk);
        tag_pool.check_and_record_tag(msg)?;
        Self::update_tag_pool(pk, tag_pool);

        Ok(true)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Error {
    InternalError,
    UnsupportedParameters,
    VerificationFailed,
    EncodingError,
    InvalidKey,
    IncompatibleParameters,
}

impl std::error::Error for Error {}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InternalError => write!(f, "Internal Error"),
            Error::UnsupportedParameters => write!(f, "Unsupported parameters"),
            Error::VerificationFailed => write!(f, "Verification failed"),
            Error::EncodingError => write!(f, "Encoding error"),
            Error::InvalidKey => write!(f, "Invalid key"),
            Error::IncompatibleParameters => write!(f, "Incompatible parameters"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rsa_keygen() {
        let result = RSAScheme::keygen();
        assert!(result.is_ok());

        let (_pk, _sk) = result.unwrap();
        // 密钥生成成功即可
    }

    #[test]
    fn test_rsa_secret_key_serialization() {
        // 生成密钥对
        let (pk, sk) = RSAScheme::keygen().unwrap();

        // 序列化私钥
        let serialized = serde_json::to_string(&sk).unwrap();

        // 反序列化私钥
        let deserialized: RSASecretKey = serde_json::from_str(&serialized).unwrap();

        // 验证反序列化的私钥可以正常使用
        let user_sk = RSAScheme::generate_user_sk();
        let request = RSAScheme::issue_request(&pk, &user_sk, 2).unwrap();
        let response = RSAScheme::issue_response(&pk, &deserialized, &request).unwrap();
        let credential = RSAScheme::issue_update(&pk, &request, &response, &user_sk).unwrap();

        // 验证凭证可以正常展示和验证
        let show = RSAScheme::show_credential(&pk, &user_sk, &credential, 1).unwrap();
        let valid = RSAScheme::verify_credential(&pk, &show).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_rsa_basic_flow() {
        // 1. keygen
        let (issuer_pk, issuer_sk) = RSAScheme::keygen().unwrap();
        let user_sk = RSAScheme::generate_user_sk();

        // 2. issue_request
        let request = RSAScheme::issue_request(&issuer_pk, &user_sk, 3).unwrap();
        assert_eq!(request.usage_limit, 3);
        assert_eq!(request.blind_messages.len(), 3);
        assert_eq!(request.blinding_infos.len(), 3);

        // 3. issue_response
        let response = RSAScheme::issue_response(&issuer_pk, &issuer_sk, &request).unwrap();
        assert_eq!(response.blind_signatures.len(), 3);

        // 4. issue_update
        let credential =
            RSAScheme::issue_update(&issuer_pk, &request, &response, &user_sk).unwrap();
        assert_eq!(credential.messages.len(), 3);
        assert_eq!(credential.signatures.len(), 3);
        assert_eq!(credential.usage_limit, 3);

        // 5. show_credential
        let show = RSAScheme::show_credential(&issuer_pk, &user_sk, &credential, 1).unwrap();
        assert!(!show.tag.is_empty());
        assert!(!show.signature.is_empty());

        // 6. verify_credential
        let valid = RSAScheme::verify_credential(&issuer_pk, &show).unwrap();
        assert!(valid);
    }
}
