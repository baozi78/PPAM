//! BS1 盲 Schnorr 签名（移植自 blind-schnorr-signatures-main / BS1, Figure 5）
//! 真实 **P-256** 实现（RustCrypto p256 + elliptic-curve）。
//!
//! 协议阶段：KeyGen → S1(签名者) → U1(用户盲化) → S2(签名者) → U2(去盲) → Ver。
//! 序列化沿用统一口径：字节 → base64（wire.rs）；P-256 压缩点 33B、标量 32B。
//! BS1 需签名者两轮消息，不能拆成 3 段式匿名凭证 trait；bench 按约定折叠：
//! issue_request=BS1.U1、issue_response=BS1.S1+S2、issue_update=BS1.U2、
//! show=查表、verify=BS1.Ver。

use crate::app::error::{ApiError, ApiResult};
use p256::elliptic_curve::sec1::{EncodedPoint, FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::{Field, ScalarPrimitive};
use p256::{AffinePoint, ProjectivePoint, Scalar};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// P-256 压缩点字节
pub const POINT_BYTES: usize = 33;
/// 标量（域元素）字节
pub const SCALAR_BYTES: usize = 32;

#[derive(Clone, Debug)]
pub struct SchnorrPublicKey {
    pub point: ProjectivePoint,
}

#[derive(Clone, Debug)]
pub struct SchnorrSecretKey {
    pub x: Scalar,
}

impl Serialize for SchnorrPublicKey {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&crate::credentials::wire::b64_encode(&encode_point(
            &self.point,
        )))
    }
}

impl<'de> Deserialize<'de> for SchnorrPublicKey {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let bytes =
            crate::credentials::wire::b64_decode(&s).map_err(serde::de::Error::custom)?;
        let point = decode_point(&bytes).map_err(serde::de::Error::custom)?;
        Ok(SchnorrPublicKey { point })
    }
}

impl Serialize for SchnorrSecretKey {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&crate::credentials::wire::b64_encode(&encode_scalar(
            &self.x,
        )))
    }
}

impl<'de> Deserialize<'de> for SchnorrSecretKey {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let bytes =
            crate::credentials::wire::b64_decode(&s).map_err(serde::de::Error::custom)?;
        let x = decode_scalar(&bytes).map_err(serde::de::Error::custom)?;
        Ok(SchnorrSecretKey { x })
    }
}

/// S1 签名者内部状态（仅在 S1→S2 之间保留）
#[derive(Clone, Debug)]
pub struct SignerState {
    pub a: Scalar,
    pub y: Scalar,
    pub x: Scalar,
}

/// 签名者第一轮消息 (A, Y)
#[derive(Clone, Debug)]
pub struct Message1 {
    pub A: ProjectivePoint,
    pub Y: ProjectivePoint,
}

/// 用户盲化状态（U1→U2 之间保留）
#[derive(Clone, Debug)]
pub struct UserState {
    pub c_prime: Scalar,
    pub r1: Scalar,
    pub r2: Scalar,
    pub gamma: Scalar,
    pub X: ProjectivePoint,
    pub Y: ProjectivePoint,
    pub A: ProjectivePoint,
}

/// 签名者第二轮消息 (s, y)
#[derive(Clone, Debug)]
pub struct Message2 {
    pub s: Scalar,
    pub y: Scalar,
}

/// 最终签名 (c', s', y') —— wire 表示（三个标量各 base64）
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchnorrSignature {
    #[serde(with = "crate::credentials::wire::bytes_b64")]
    pub c_prime: Vec<u8>,
    #[serde(with = "crate::credentials::wire::bytes_b64")]
    pub s_prime: Vec<u8>,
    #[serde(with = "crate::credentials::wire::bytes_b64")]
    pub y_prime: Vec<u8>,
}

impl SchnorrSignature {
    pub fn from_scalars(c_prime: Scalar, s_prime: Scalar, y_prime: Scalar) -> Self {
        Self {
            c_prime: encode_scalar(&c_prime),
            s_prime: encode_scalar(&s_prime),
            y_prime: encode_scalar(&y_prime),
        }
    }

    pub fn to_scalars(&self) -> ApiResult<(Scalar, Scalar, Scalar)> {
        Ok((
            decode_scalar(&self.c_prime)?,
            decode_scalar(&self.s_prime)?,
            decode_scalar(&self.y_prime)?,
        ))
    }
}

/// 一次性凭证：L 个随机 token（消息 = tag），每个配一个 BS1 签名
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchnorrCredential {
    #[serde(with = "crate::credentials::wire::bytes_vec_b64")]
    pub messages: Vec<Vec<u8>>,
    pub signatures: Vec<SchnorrSignature>,
    pub usage_count: u32,
    pub usage_limit: u32,
}

/// 单次出示：(消息, 签名)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchnorrCredentialShow {
    #[serde(with = "crate::credentials::wire::bytes_b64")]
    pub tag: Vec<u8>,
    pub signature: SchnorrSignature,
}

fn encode_point(p: &ProjectivePoint) -> Vec<u8> {
    p.to_affine().to_encoded_point(true).as_bytes().to_vec()
}

fn decode_point(bytes: &[u8]) -> ApiResult<ProjectivePoint> {
    let enc = EncodedPoint::<p256::NistP256>::from_bytes(bytes)
        .map_err(|e| ApiError::SerializationError(e.to_string()))?;
    let affine = AffinePoint::from_encoded_point(&enc)
        .into_option()
        .ok_or_else(|| ApiError::SerializationError("invalid P-256 point".into()))?;
    Ok(ProjectivePoint::from(affine))
}

fn encode_scalar(s: &Scalar) -> Vec<u8> {
    s.to_bytes().to_vec()
}

fn decode_scalar(bytes: &[u8]) -> ApiResult<Scalar> {
    let prim = ScalarPrimitive::from_slice(bytes)
        .map_err(|e| ApiError::SerializationError(e.to_string()))?;
    Ok(Scalar::from(prim))
}

/// 便捷 RNG
fn rng() -> OsRng {
    OsRng
}

/// H(A || Y || m) → Scalar（SHA-256；点用本模块压缩 33B 编码，双侧一致）
fn hash_points_and_message(A: &ProjectivePoint, Y: &ProjectivePoint, message: &[u8]) -> Option<Scalar> {
    let mut hasher = Sha256::new();
    hasher.update(encode_point(A));
    hasher.update(encode_point(Y));
    hasher.update(message);
    let hash = hasher.finalize();
    scalar_from_bytes(&hash).ok()
}

/// 与原实现一致的“字节→标量”转换（右对齐 32B 后规约）
fn scalar_from_bytes(bytes: &[u8]) -> ApiResult<Scalar> {
    let mut scalar_bytes = [0u8; 32];
    let copy_len = bytes.len().min(32);
    scalar_bytes[32 - copy_len..].copy_from_slice(&bytes[..copy_len]);
    let prim = ScalarPrimitive::from_slice(&scalar_bytes)
        .map_err(|e| ApiError::SerializationError(e.to_string()))?;
    Ok(Scalar::from(prim))
}

/// KeyGen：x ← random, X = g^x
pub fn keygen() -> (SchnorrPublicKey, SchnorrSecretKey) {
    let mut r = rng();
    let x = Scalar::random(&mut r);
    let point = ProjectivePoint::GENERATOR * x;
    (SchnorrPublicKey { point }, SchnorrSecretKey { x })
}

/// S1：签名者首轮（随机 a,y；A=g^a, Y=X^y）
pub fn sign_phase1(sk: &SchnorrSecretKey, pk: &SchnorrPublicKey) -> (SignerState, Message1) {
    let mut r = rng();
    let a = Scalar::random(&mut r);
    let y = Scalar::random(&mut r);
    let A = ProjectivePoint::GENERATOR * a;
    let Y = pk.point * y;
    (
        SignerState { a, y, x: sk.x },
        Message1 { A, Y },
    )
}

/// U1：用户盲化
/// c' = H(A', Y', m)，A' = g^{r1} · A^{γ} · Y'^{r2}，Y' = Y^{γ}，c = c' + r2
pub fn blind(pk: &SchnorrPublicKey, message: &[u8], msg1: &Message1) -> ApiResult<(UserState, Scalar)> {
    let mut r = rng();
    let r1 = Scalar::random(&mut r);
    let r2 = Scalar::random(&mut r);
    let gamma = Scalar::random(&mut r);

    let Y_prime = msg1.Y * gamma;
    let A_prime = ProjectivePoint::GENERATOR * r1 + msg1.A * gamma + Y_prime * r2;

    let c_prime = hash_points_and_message(&A_prime, &Y_prime, message)
        .ok_or_else(|| ApiError::SignatureError("hash reduce failed".into()))?;
    let c = c_prime + r2;

    Ok((
        UserState {
            c_prime,
            r1,
            r2,
            gamma,
            X: pk.point,
            Y: msg1.Y,
            A: msg1.A,
        },
        c,
    ))
}

/// S2：签名者第二轮 s = a + c·y·x
pub fn sign_phase2(state: &SignerState, challenge: &Scalar) -> Message2 {
    let s = state.a + *challenge * state.y * state.x;
    Message2 { s, y: state.y }
}

/// U2：用户去盲（校验 Y == X^y 后计算 s' = γ·s + r1, y' = γ·y）
pub fn unblind(state: &UserState, msg2: &Message2) -> ApiResult<SchnorrSignature> {
    if msg2.y == Scalar::ZERO {
        return Err(ApiError::VerificationError("y == 0".into()));
    }
    let y_check = state.X * msg2.y;
    if y_check != state.Y {
        return Err(ApiError::VerificationError("Y != X^y".into()));
    }
    let s_prime = state.gamma * msg2.s + state.r1;
    let y_prime = state.gamma * msg2.y;
    Ok(SchnorrSignature::from_scalars(
        state.c_prime,
        s_prime,
        y_prime,
    ))
}

/// U2 纯合成版本：跳过 Y==X^y 点乘校验（该校验与 BBS/CL update 中的验签同属“验证”，
/// 基准测试为与其它阶段口径对齐而排除）；正常运行请使用带校验的 unblind。
pub(crate) fn unblind_assembly(state: &UserState, msg2: &Message2) -> SchnorrSignature {
    let s_prime = state.gamma * msg2.s + state.r1;
    let y_prime = state.gamma * msg2.y;
    SchnorrSignature::from_scalars(state.c_prime, s_prime, y_prime)
}

/// 完整单 token 盲签（供 fixture/测试直接使用）
pub fn issue_one(
    pk: &SchnorrPublicKey,
    sk: &SchnorrSecretKey,
    message: &[u8],
) -> ApiResult<SchnorrSignature> {
    let (state, msg1) = sign_phase1(sk, pk);
    let (us, ch) = blind(pk, message, &msg1)?;
    let msg2 = sign_phase2(&state, &ch);
    unblind(&us, &msg2)
}
/// Ver：验证 c' == H(g^{s'}·Y^{-c'} || X^{y'} || m)
pub fn verify(pk: &SchnorrPublicKey, message: &[u8], sig: &SchnorrSignature) -> bool {
    let (c_prime, s_prime, y_prime) = match sig.to_scalars() {
        Ok(v) => v,
        Err(_) => return false,
    };
    if y_prime == Scalar::ZERO {
        return false;
    }
    let Y = pk.point * y_prime;
    let A = ProjectivePoint::GENERATOR * s_prime + Y * (-c_prime);
    match hash_points_and_message(&A, &Y, message) {
        Some(computed_c) => computed_c == c_prime,
        None => false,
    }
}

// ---------- 一次性 token 的 show/verify 包装（与其他方案同语义） ----------
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

static TAG_POOL: LazyLock<Mutex<HashSet<Vec<u8>>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn reset_tag_pool() {
    TAG_POOL.lock().unwrap().clear();
}

pub fn get_tag_pool_bytes() -> Vec<Vec<u8>> {
    TAG_POOL.lock().unwrap().iter().cloned().collect()
}

pub fn set_tag_pool_bytes(tags: Vec<Vec<u8>>) {
    let mut pool = TAG_POOL.lock().unwrap();
    pool.clear();
    pool.extend(tags);
}

/// 出示第 index 次（1..=usage_limit），tag = 消息
pub fn show_index(credential: &SchnorrCredential, index: u32) -> ApiResult<SchnorrCredentialShow> {
    if index < 1 || index > credential.usage_limit {
        return Err(ApiError::InvalidParameter(format!(
            "index {} out of range [1, {}]",
            index, credential.usage_limit
        )));
    }
    let idx = (index - 1) as usize;
    Ok(SchnorrCredentialShow {
        tag: credential.messages[idx].clone(),
        signature: credential.signatures[idx].clone(),
    })
}

/// 验证 + tag（消息）防重放登记
pub fn verify_show(pk: &SchnorrPublicKey, show: &SchnorrCredentialShow) -> ApiResult<bool> {
    if !verify(pk, &show.tag, &show.signature) {
        return Ok(false);
    }
    let mut pool = TAG_POOL.lock().unwrap();
    if pool.contains(&show.tag) {
        return Err(ApiError::TagAlreadyUsed);
    }
    pool.insert(show.tag.clone());
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_msg(n: u8) -> Vec<u8> {
        vec![n; 32]
    }

    #[test]
    fn bs1_full_protocol_and_tamper() {
        let (pk, sk) = keygen();
        let m = token_msg(1);
        let sig = issue_one(&pk, &sk, &m).unwrap();
        assert!(verify(&pk, &m, &sig), "诚实验证应通过");

        let mut sig2 = sig.clone();
        let l = sig2.y_prime.len();
        sig2.y_prime[l - 1] ^= 1;
        assert!(!verify(&pk, &m, &sig2), "篡改 y' 必须失败");
        assert!(!verify(&pk, &token_msg(2), &sig), "错误消息必须失败");
    }

    #[test]
    fn wire_roundtrip() {
        let (pk, sk) = keygen();
        let pkb = serde_json::to_vec(&pk).unwrap();
        let pkr: SchnorrPublicKey = serde_json::from_slice(&pkb).unwrap();
        assert_eq!(pk.point, pkr.point);

        let skb = serde_json::to_vec(&sk).unwrap();
        let skr: SchnorrSecretKey = serde_json::from_slice(&skb).unwrap();
        assert_eq!(sk.x, skr.x);

        let m = token_msg(3);
        let sig = issue_one(&pk, &sk, &m).unwrap();
        let b = serde_json::to_vec(&sig).unwrap();
        let sig2: SchnorrSignature = serde_json::from_slice(&b).unwrap();
        assert!(verify(&pk, &m, &sig2));
    }
}
