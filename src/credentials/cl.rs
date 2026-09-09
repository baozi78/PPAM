use crate::app::error::{ApiError, ApiResult};
use crate::credentials::traits::{AnonymousCredentialScheme, PublicKey, SecretKey};
use num_bigint::{BigInt, RandBigInt};
use num_traits::{One, Zero};
use rand::thread_rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

use cl_signature_rust::{
    BlindedCredentialSecretsProof, BlindedSignatureRequest, CLSignatureScheme,
    Commitment as CLCommitment, LargeRangeProof, PublicKey as CLPubKey, SecretKey as CLSecKey,
    Signature as CLSig, mod_pow,
};

static TAG_POOL: LazyLock<Mutex<HashSet<Vec<u8>>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn reset_tag_pool() {
    let mut tag_pool = TAG_POOL.lock().unwrap();
    tag_pool.clear();
}

pub fn get_tag_pool_bytes() -> Vec<Vec<u8>> {
    TAG_POOL.lock().unwrap().iter().cloned().collect()
}

pub fn set_tag_pool_bytes(tags: Vec<Vec<u8>>) {
    let mut pool = TAG_POOL.lock().unwrap();
    pool.clear();
    pool.extend(tags);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CLPublicKey {
    pub n: String,
    pub a: String,
    pub b: String,
    pub c: String,
    pub g: String,
}

impl PublicKey for CLPublicKey {}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CLSecretKey {
    #[serde(
        serialize_with = "serialize_bigint",
        deserialize_with = "deserialize_bigint"
    )]
    pub p: BigInt,
    #[serde(
        serialize_with = "serialize_bigint",
        deserialize_with = "deserialize_bigint"
    )]
    pub q: BigInt,
}

impl SecretKey for CLSecretKey {}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CLUserSecretKey {
    #[serde(
        serialize_with = "serialize_bigint",
        deserialize_with = "deserialize_bigint"
    )]
    pub message: BigInt,
    #[serde(
        serialize_with = "serialize_bigint",
        deserialize_with = "deserialize_bigint"
    )]
    pub message_randomness: BigInt,
}

#[derive(Clone, Debug)]
pub struct CLCredential {
    pub signature: CLSig,
    pub usage_limit: u32,
}

impl Serialize for CLCredential {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("CLCredential", 4)?;
        state.serialize_field("signature_e", &bigint_to_string(&self.signature.e))?;
        state.serialize_field("signature_s", &bigint_to_string(&self.signature.s))?;
        state.serialize_field("signature_v", &bigint_to_string(&self.signature.v))?;
        state.serialize_field("usage_limit", &self.usage_limit)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for CLCredential {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Helper {
            signature_e: String,
            signature_s: String,
            signature_v: String,
            usage_limit: u32,
        }

        let helper = Helper::deserialize(deserializer)?;
        let e = super::wire::bigint_from_b64(&helper.signature_e).map_err(serde::de::Error::custom)?;
        let s = super::wire::bigint_from_b64(&helper.signature_s).map_err(serde::de::Error::custom)?;
        let v = super::wire::bigint_from_b64(&helper.signature_v).map_err(serde::de::Error::custom)?;
        Ok(CLCredential {
            signature: CLSig { e, s, v },
            usage_limit: helper.usage_limit,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CLIssueRequest {
    pub commitment: String,
    pub proof_c: String,
    pub proof_v_dash_cap: String,
    pub proof_m_cap: String,
    pub proof_r_cap: String,
    pub usage_limit: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CLIssueResponse {
    pub e: String,
    pub v: String,
    pub s_prime: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CLCredentialShow {
    pub tag: String,
    pub proof: CLProof,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CLProof {
    /// 签名指数 e（公开，不涉用户秘密）
    pub signature_e: String,
    /// 签名随机数 s（公开；最终 s = message_randomness + s_prime）
    pub signature_s: String,
    /// 随机化签名 v' = v·b^{r̃}，满足 v'^e = a^m·b^{s+e·r̃}·c (mod n)
    pub signature_v_randomized: String,
    /// Schnorr 承诺 t_sig = a^{α_m}·(b^e)^{α_r}
    pub t_sig: String,
    /// Schnorr 承诺 t_tag = g^{α_m+α_i}
    pub t_tag: String,
    /// 响应 z_m = α_m + ch·m
    pub z_m: String,
    /// 响应 z_i = α_i + ch·i
    pub z_i: String,
    /// 响应 z_r = α_r + ch·r̃
    pub z_r: String,
    /// Fiat-Shamir 挑战 ch
    pub challenge: String,
    pub usage_limit: u32,
}

pub struct CLScheme;

impl CLScheme {
    /// 生成真实随机 CL 密钥对。
    ///
    /// `bits` 为两个安全素数的位数，模长 n ≈ 2*bits（bits=1024 → n≈2048，bits=1536 → n≈3072）。
    /// 注意：底层 `setup_with_bits` 已修正为把 n = p·q 的真实因子 p/q 存入私钥，
    /// 因此公钥/私钥不再使用公开固定的测试参数。
    pub fn keygen_with_bits(bits: usize) -> ApiResult<(CLPublicKey, CLSecretKey)> {
        let (cl_pk, cl_sk) = CLSignatureScheme::setup_with_bits(bits);

        let mut rng = thread_rng();
        let g = {
            let g_val = rng.gen_bigint_range(&BigInt::one(), &cl_pk.n);
            let g_squared = (&g_val * &g_val) % &cl_pk.n;
            g_squared
        };

        let pk = CLPublicKey {
            n: bigint_to_string(&cl_pk.n),
            a: bigint_to_string(&cl_pk.a),
            b: bigint_to_string(&cl_pk.b),
            c: bigint_to_string(&cl_pk.c),
            g: bigint_to_string(&g),
        };

        let sk = CLSecretKey {
            p: cl_sk.p,
            q: cl_sk.q,
        };

        Ok((pk, sk))
    }
}

fn bigint_to_string(n: &BigInt) -> String {
    // 统一编码：大整数 = 无符号大端字节 → base64
    super::wire::bigint_to_b64(n)
}

fn string_to_bigint(s: &str) -> ApiResult<BigInt> {
    // 统一编码：大整数 = 无符号大端字节 → base64
    super::wire::bigint_from_b64(s)
        .map_err(|e| ApiError::SerializationError(format!("Failed to parse BigInt: {}", e)))
}

fn serialize_bigint<S>(value: &BigInt, serializer: S) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&bigint_to_string(value))
}

fn deserialize_bigint<'de, D>(deserializer: D) -> std::result::Result<BigInt, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    string_to_bigint(&s).map_err(serde::de::Error::custom)
}

fn hash_to_bigint(inputs: &[&BigInt]) -> BigInt {
    let mut hasher = Sha256::new();
    for input in inputs {
        hasher.update(input.to_bytes_be().1);
    }
    let hash = hasher.finalize();
    BigInt::from_bytes_be(num_bigint::Sign::Plus, &hash)
}

impl AnonymousCredentialScheme for CLScheme {
    type PublicKey = CLPublicKey;
    type SecretKey = CLSecretKey;
    type UserSecretKey = CLUserSecretKey;
    type Credential = CLCredential;
    type IssueRequest = CLIssueRequest;
    type IssueResponse = CLIssueResponse;
    type CredentialShow = CLCredentialShow;
    type IndexType = u32;
    type UsageLimitType = u32;

    fn keygen() -> ApiResult<(Self::PublicKey, Self::SecretKey)> {
        // 默认 n≈2048（两个 1024 位安全素数）；对比测试可用 keygen_with_bits(1536) 得 n≈3072
        Self::keygen_with_bits(1024)
    }

    fn generate_user_sk() -> Self::UserSecretKey {
        let mut rng = thread_rng();

        let message = rng.gen_bigint_range(&BigInt::one(), &(BigInt::one() << 256));

        let message_randomness = rng.gen_bigint_range(&BigInt::one(), &(BigInt::one() << 1024));

        CLUserSecretKey {
            message,
            message_randomness,
        }
    }

    fn issue_request(
        pk: &Self::PublicKey,
        user_sk: &Self::UserSecretKey,
        usage_limit: Self::UsageLimitType,
    ) -> ApiResult<Self::IssueRequest> {
        let cl_pk = CLPubKey {
            n: string_to_bigint(&pk.n)?,
            a: string_to_bigint(&pk.a)?,
            b: string_to_bigint(&pk.b)?,
            c: string_to_bigint(&pk.c)?,
        };

        let (_commitment, request) = CLSignatureScheme::issue_credential_step1(
            &cl_pk,
            &user_sk.message,
            &user_sk.message_randomness,
        );

        Ok(CLIssueRequest {
            commitment: bigint_to_string(&request.commitment),
            proof_c: bigint_to_string(&request.proof.c),
            proof_v_dash_cap: bigint_to_string(&request.proof.v_dash_cap),
            proof_m_cap: bigint_to_string(&request.proof.m_cap),
            proof_r_cap: bigint_to_string(&request.proof.r_cap),
            usage_limit,
        })
    }

    fn issue_response(
        pk: &Self::PublicKey,
        issuer_sk: &Self::SecretKey,
        request: &Self::IssueRequest,
    ) -> ApiResult<Self::IssueResponse> {
        let cl_pk = CLPubKey {
            n: string_to_bigint(&pk.n)?,
            a: string_to_bigint(&pk.a)?,
            b: string_to_bigint(&pk.b)?,
            c: string_to_bigint(&pk.c)?,
        };

        let cl_sk = CLSecKey {
            p: issuer_sk.p.clone(),
            q: issuer_sk.q.clone(),
        };

        let blinded_request = BlindedSignatureRequest {
            commitment: string_to_bigint(&request.commitment)?,
            proof: BlindedCredentialSecretsProof {
                c: string_to_bigint(&request.proof_c)?,
                v_dash_cap: string_to_bigint(&request.proof_v_dash_cap)?,
                m_cap: string_to_bigint(&request.proof_m_cap)?,
                r_cap: string_to_bigint(&request.proof_r_cap)?,
            },
            message_range_proof: LargeRangeProof {
                block_proofs: vec![],
                block_commitments: vec![],
                block_count: 0,
                total_bits: 0,
            },
            randomness_range_proof: LargeRangeProof {
                block_proofs: vec![],
                block_commitments: vec![],
                block_count: 0,
                total_bits: 0,
            },
        };

        let blind_signature =
            CLSignatureScheme::issue_credential_step2(&cl_pk, &cl_sk, &blinded_request)
                .map_err(|e| ApiError::SignatureError(e.to_string()))?;

        Ok(CLIssueResponse {
            e: bigint_to_string(&blind_signature.e),
            v: bigint_to_string(&blind_signature.v),
            s_prime: bigint_to_string(&blind_signature.s_prime),
        })
    }

    fn issue_update(
        pk: &Self::PublicKey,
        request: &Self::IssueRequest,
        response: &Self::IssueResponse,
        user_sk: &Self::UserSecretKey,
    ) -> ApiResult<Self::Credential> {
        let cl_pk = CLPubKey {
            n: string_to_bigint(&pk.n)?,
            a: string_to_bigint(&pk.a)?,
            b: string_to_bigint(&pk.b)?,
            c: string_to_bigint(&pk.c)?,
        };

        let commitment = CLCommitment {
            value: user_sk.message.clone(),
            randomness: user_sk.message_randomness.clone(),
        };

        let blind_sig = cl_signature_rust::BlindSignature {
            e: string_to_bigint(&response.e)?,
            v: string_to_bigint(&response.v)?,
            s_prime: string_to_bigint(&response.s_prime)?,
        };

        let signature = CLSignatureScheme::issue_credential_step3(&commitment, &blind_sig);

        let final_s = &user_sk.message_randomness + &blind_sig.s_prime;
        let final_signature = CLSig {
            e: signature.e.clone(),
            s: final_s,
            v: signature.v.clone(),
        };

        if !CLSignatureScheme::verify(&cl_pk, &final_signature, &user_sk.message) {
            return Err(ApiError::VerificationError(
                "Signature verification failed".to_string(),
            ));
        }

        Ok(CLCredential {
            signature: final_signature,
            usage_limit: request.usage_limit,
        })
    }

    fn show_credential(
        pk: &Self::PublicKey,
        user_sk: &Self::UserSecretKey,
        credential: &Self::Credential,
        index: Self::IndexType,
    ) -> ApiResult<Self::CredentialShow> {
        if index < 1 || index > credential.usage_limit {
            return Err(ApiError::InvalidParameter(format!(
                "index {} out of range [1, {}]",
                index, credential.usage_limit
            )));
        }

        let n = string_to_bigint(&pk.n)?;
        let g = string_to_bigint(&pk.g)?;
        let m = &user_sk.message;
        let i = BigInt::from(index);

        // tag = g^{m+i}（RSA 群内无需模逆；m 为 256 位用户秘密，i 为本次使用序号）
        let exponent = m + &i;
        let tag = mod_pow(&g, &exponent, &n);

        let proof = generate_cl_proof(pk, user_sk, credential, &tag, index)?;

        Ok(CLCredentialShow {
            tag: bigint_to_string(&tag),
            proof,
        })
    }

    fn verify_credential(pk: &Self::PublicKey, show: &Self::CredentialShow) -> ApiResult<bool> {
        {
            let mut tag_pool = TAG_POOL.lock().unwrap();
            let tag_bytes = show.tag.as_bytes().to_vec();
            if tag_pool.contains(&tag_bytes) {
                return Err(ApiError::TagAlreadyUsed);
            }
            tag_pool.insert(tag_bytes);
        }

        let tag = string_to_bigint(&show.tag)?;
        if tag == BigInt::zero() || tag == BigInt::one() {
            return Err(ApiError::InvalidParameter("Invalid tag value".to_string()));
        }

        verify_cl_proof(pk, &tag, &show.proof)
    }
}

/// CL 凭证纯合成（step3 + s = r + s'），跳过 CLSignatureScheme::verify 的模幂验签。
/// 仅供基准测试将 issue_update 与本方案其余阶段口径对齐（BBS/Schnorr 的 update
/// 计时同样不含验签）；正常运行流程请使用带验签的 trait 方法 issue_update。
pub(crate) fn issue_update_assembly(
    request: &CLIssueRequest,
    response: &CLIssueResponse,
    user_sk: &CLUserSecretKey,
) -> ApiResult<CLCredential> {
    let commitment = CLCommitment {
        value: user_sk.message.clone(),
        randomness: user_sk.message_randomness.clone(),
    };
    let blind_sig = cl_signature_rust::BlindSignature {
        e: string_to_bigint(&response.e)?,
        v: string_to_bigint(&response.v)?,
        s_prime: string_to_bigint(&response.s_prime)?,
    };
    let signature = cl_signature_rust::CLSignatureScheme::issue_credential_step3(&commitment, &blind_sig);
    let final_s = &user_sk.message_randomness + &blind_sig.s_prime;
    Ok(CLCredential {
        signature: CLSig {
            e: signature.e.clone(),
            s: final_s,
            v: signature.v.clone(),
        },
        usage_limit: request.usage_limit,
    })
}

fn mod_inverse(a: &BigInt, n: &BigInt) -> Option<BigInt> {
    use num_integer::Integer;
    let gcd_result = a.extended_gcd(n);
    if gcd_result.gcd == BigInt::one() {
        Some(((gcd_result.x % n) + n) % n)
    } else {
        None
    }
}

fn generate_cl_proof(
    pk: &CLPublicKey,
    user_sk: &CLUserSecretKey,
    credential: &CLCredential,
    tag: &BigInt,
    index: u32,
) -> ApiResult<CLProof> {
    let mut rng = thread_rng();

    let n = string_to_bigint(&pk.n)?;
    let a = string_to_bigint(&pk.a)?;
    let b = string_to_bigint(&pk.b)?;
    let c = string_to_bigint(&pk.c)?;
    let g = string_to_bigint(&pk.g)?;

    let m = &user_sk.message;
    let s = &credential.signature.s;
    let e = &credential.signature.e;
    let v = &credential.signature.v;
    let i = BigInt::from(index);

    // 1. 随机化签名：v' = v·b^{r̃}  =>  v'^e = a^m·b^{s+e·r̃}·c (mod n)
    let r_tilde = rng.gen_bigint_range(&BigInt::zero(), &(BigInt::one() << 256));
    let v_prime = (v * mod_pow(&b, &r_tilde, &n)) % &n;

    // 2. Schnorr 盲化因子（指数取足够大，保证统计隐藏）
    let alpha_m = rng.gen_bigint_range(&BigInt::zero(), &(BigInt::one() << 512));
    let alpha_i = rng.gen_bigint_range(&BigInt::zero(), &(BigInt::one() << 512));
    let alpha_r = rng.gen_bigint_range(&BigInt::zero(), &(BigInt::one() << 512));

    // 3. 承诺：
    //    t_sig = a^{α_m}·(b^e)^{α_r}（覆盖关系 a^m·(b^e)^{r̃} = v'^e·c^{-1}·b^{-s}）
    //    t_tag = g^{α_m+α_i}（覆盖关系 tag = g^{m+i}）
    let b_e = mod_pow(&b, e, &n);
    let t_sig = (mod_pow(&a, &alpha_m, &n) * mod_pow(&b_e, &alpha_r, &n)) % &n;
    let t_tag = mod_pow(&g, &(&alpha_m + &alpha_i), &n);

    // 4. Fiat-Shamir 挑战：绑定 e、s、v'、tag、两个承诺与模数 n
    let challenge = hash_to_bigint(&[e, s, &v_prime, tag, &t_sig, &t_tag, &n]);

    // 5. 响应
    let z_m = &alpha_m + &challenge * m;
    let z_i = &alpha_i + &challenge * &i;
    let z_r = &alpha_r + &challenge * &r_tilde;

    Ok(CLProof {
        signature_e: bigint_to_string(e),
        signature_s: bigint_to_string(s),
        signature_v_randomized: bigint_to_string(&v_prime),
        t_sig: bigint_to_string(&t_sig),
        t_tag: bigint_to_string(&t_tag),
        z_m: bigint_to_string(&z_m),
        z_i: bigint_to_string(&z_i),
        z_r: bigint_to_string(&z_r),
        challenge: bigint_to_string(&challenge),
        usage_limit: credential.usage_limit,
    })
}

fn verify_cl_proof(pk: &CLPublicKey, tag: &BigInt, proof: &CLProof) -> ApiResult<bool> {
    let n = string_to_bigint(&pk.n)?;
    let a = string_to_bigint(&pk.a)?;
    let b = string_to_bigint(&pk.b)?;
    let c = string_to_bigint(&pk.c)?;
    let g = string_to_bigint(&pk.g)?;

    let e = string_to_bigint(&proof.signature_e)?;
    let s = string_to_bigint(&proof.signature_s)?;
    let v_prime = string_to_bigint(&proof.signature_v_randomized)?;
    let t_sig = string_to_bigint(&proof.t_sig)?;
    let t_tag = string_to_bigint(&proof.t_tag)?;
    let z_m = string_to_bigint(&proof.z_m)?;
    let z_i = string_to_bigint(&proof.z_i)?;
    let z_r = string_to_bigint(&proof.z_r)?;
    let challenge = string_to_bigint(&proof.challenge)?;

    // 0. 重算挑战（须与证明中一致）
    let challenge_verify = hash_to_bigint(&[&e, &s, &v_prime, tag, &t_sig, &t_tag, &n]);
    if challenge != challenge_verify {
        return Err(ApiError::VerificationError(
            "Challenge mismatch".to_string(),
        ));
    }

    // 1. 签名关系：
    //    v'^e = a^m·b^{s+e·r̃}·c  =>  a^m·(b^e)^{r̃} = v'^e·c^{-1}·b^{-s} =: W
    //    Schnorr 验证：a^{z_m}·(b^e)^{z_r} == t_sig · W^{ch}
    let b_e = mod_pow(&b, &e, &n);
    let lhs1 = (mod_pow(&a, &z_m, &n) * mod_pow(&b_e, &z_r, &n)) % &n;
    let v_prime_e = mod_pow(&v_prime, &e, &n);
    let inv_c = mod_inverse(&c, &n).ok_or_else(|| {
        ApiError::VerificationError("c 不可逆（非法公钥）".to_string())
    })?;
    let inv_b_s = mod_inverse(&mod_pow(&b, &s, &n), &n).ok_or_else(|| {
        ApiError::VerificationError("b^s 不可逆（非法公钥）".to_string())
    })?;
    let w = (((v_prime_e * inv_c) % &n) * inv_b_s) % &n;
    let rhs1 = (t_sig * mod_pow(&w, &challenge, &n)) % &n;
    if lhs1 != rhs1 {
        return Err(ApiError::VerificationError("签名关系验证失败".to_string()));
    }

    // 2. tag 关系：tag = g^{m+i}
    //    Schnorr 验证：g^{z_m+z_i} == t_tag · tag^{ch}
    let lhs2 = mod_pow(&g, &(&z_m + &z_i), &n);
    let rhs2 = (t_tag * mod_pow(tag, &challenge, &n)) % &n;
    if lhs2 != rhs2 {
        return Err(ApiError::VerificationError("tag 关系验证失败".to_string()));
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cl_secret_key_serialization() {
        // 生成密钥对
        let (pk, sk) = CLScheme::keygen().unwrap();

        // 序列化私钥
        let serialized = serde_json::to_string(&sk).unwrap();

        // 反序列化私钥
        let deserialized: CLSecretKey = serde_json::from_str(&serialized).unwrap();

        // 验证反序列化的私钥与原私钥相等
        assert_eq!(sk.p, deserialized.p);
        assert_eq!(sk.q, deserialized.q);

        // 验证反序列化的私钥可以正常使用
        let user_sk = CLScheme::generate_user_sk();
        let request = CLScheme::issue_request(&pk, &user_sk, 3).unwrap();
        let response = CLScheme::issue_response(&pk, &deserialized, &request).unwrap();
        let credential = CLScheme::issue_update(&pk, &request, &response, &user_sk).unwrap();

        // 验证凭证可以正常展示和验证
        let show = CLScheme::show_credential(&pk, &user_sk, &credential, 1).unwrap();
        let valid = CLScheme::verify_credential(&pk, &show).unwrap();
        assert!(valid);
    }

    #[test]
    fn test_cl_tampered_show_rejected() {
        // 冒烟测试：篡改 challenge / z_m 后 verify 必须失败（防止“恒真验证”回归）
        crate::credentials::cl::reset_tag_pool();
        let (pk, sk) = CLScheme::keygen().unwrap();
        let user_sk = CLScheme::generate_user_sk();
        let request = CLScheme::issue_request(&pk, &user_sk, 5).unwrap();
        let response = CLScheme::issue_response(&pk, &sk, &request).unwrap();
        let credential = CLScheme::issue_update(&pk, &request, &response, &user_sk).unwrap();

        // 篡改 challenge
        let mut show = CLScheme::show_credential(&pk, &user_sk, &credential, 1).unwrap();
        show.proof.challenge = "0".to_string();
        assert!(
            CLScheme::verify_credential(&pk, &show).is_err(),
            "篡改 challenge 必须被拒绝"
        );

        // 篡改 z_m
        crate::credentials::cl::reset_tag_pool();
        let mut show2 = CLScheme::show_credential(&pk, &user_sk, &credential, 2).unwrap();
        show2.proof.z_m = "0".to_string();
        assert!(
            CLScheme::verify_credential(&pk, &show2).is_err(),
            "篡改 z_m 必须被拒绝"
        );

        // 篡改 tag
        crate::credentials::cl::reset_tag_pool();
        let mut show3 = CLScheme::show_credential(&pk, &user_sk, &credential, 3).unwrap();
        show3.tag = "2".to_string();
        assert!(
            CLScheme::verify_credential(&pk, &show3).is_err(),
            "篡改 tag 必须被拒绝"
        );
    }
}
