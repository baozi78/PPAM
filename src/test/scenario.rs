//! 场景累计测量（独立模块，不影响常规基准服务）
//!  E1: 批处理生命周期 = 注册 ℓ=25 一批 + 连续 25 次授权（show+verify）
//!  E2: 按需注册 = 25 次 “ℓ=1 注册 + 1 次授权”（服务端密钥只生成一次）
//!  Big-L: ℓ=1000 的一次注册 / 单次授权 / 凭证存储字节
use crate::app::error::{ApiError, ApiResult};
use crate::credentials::bbs::BBSScheme;
use crate::credentials::cl::CLScheme;
use crate::credentials::rsa::RSAScheme;
use crate::credentials::traits::AnonymousCredentialScheme;
use serde::Serialize;
use std::time::Instant;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ScenarioRow {
    pub id: String,
    pub e1_reg_ms: f64,
    pub e1_auth_ms: f64,
    pub e1_total_ms: f64,
    pub e2_total_ms: f64,
    pub bigl_reg_ms: f64,
    pub bigl_auth_ms: f64,
    pub bigl_cred_bytes: u64,
}

fn ms_since(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1000.0
}

fn sch_msg(i: u64) -> Vec<u8> {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"scn-token");
    h.update(i.to_be_bytes());
    h.finalize().to_vec()
}

// ================= BBS =================
fn scenario_bbs() -> ApiResult<ScenarioRow> {
    use crate::credentials::bbs::reset_tag_pool;
    let (pk, sk) = BBSScheme::keygen()?;
    let mut e1_reg = 0.0f64;
    let mut e1_auth = 0.0f64;
    for _ in 0..3 {
        if crate::test::bench::cancel_requested() {
            return Err(crate::test::bench::cancel_error());
        }
        reset_tag_pool();
        let us = BBSScheme::generate_user_sk();
        let t0 = Instant::now();
        let req = BBSScheme::issue_request(&pk, &us, 25)?;
        let resp = BBSScheme::issue_response(&pk, &sk, &req)?;
        crate::credentials::bbs::issue_update_assembly(&resp, &us, 25);
        e1_reg += ms_since(t0);
        let cred = BBSScheme::issue_update(&pk, &req, &resp, &us)?;
        let t1 = Instant::now();
        for i in 1..=25u32 {
            let show = BBSScheme::show_credential(&pk, &us, &cred, i)?;
            if !BBSScheme::verify_credential(&pk, &show)? {
                return Err(ApiError::VerificationError("BBS E1 verify failed".into()));
            }
        }
        e1_auth += ms_since(t1);
    }
    let mut e2 = 0.0f64;
    for _ in 0..25 {
        if crate::test::bench::cancel_requested() {
            return Err(crate::test::bench::cancel_error());
        }
        reset_tag_pool();
        let us = BBSScheme::generate_user_sk();
        let t0 = Instant::now();
        let req = BBSScheme::issue_request(&pk, &us, 1)?;
        let resp = BBSScheme::issue_response(&pk, &sk, &req)?;
        crate::credentials::bbs::issue_update_assembly(&resp, &us, 1);
        let cred = BBSScheme::issue_update(&pk, &req, &resp, &us)?;
        e2 += ms_since(t0);
        let t1 = Instant::now();
        let show = BBSScheme::show_credential(&pk, &us, &cred, 1)?;
        if !BBSScheme::verify_credential(&pk, &show)? {
            return Err(ApiError::VerificationError("BBS E2 verify failed".into()));
        }
        e2 += ms_since(t1);
    }
    reset_tag_pool();
    let us = BBSScheme::generate_user_sk();
    let t0 = Instant::now();
    let req = BBSScheme::issue_request(&pk, &us, 1000)?;
    let resp = BBSScheme::issue_response(&pk, &sk, &req)?;
    crate::credentials::bbs::issue_update_assembly(&resp, &us, 1000);
    let bigl_reg = ms_since(t0);
    let cred = BBSScheme::issue_update(&pk, &req, &resp, &us)?;
    let t1 = Instant::now();
    for i in 1..=3u32 {
        let show = BBSScheme::show_credential(&pk, &us, &cred, i)?;
        if !BBSScheme::verify_credential(&pk, &show)? {
            return Err(ApiError::VerificationError("BBS big verify failed".into()));
        }
    }
    Ok(ScenarioRow {
        id: "bbs-381".into(),
        e1_reg_ms: e1_reg / 3.0,
        e1_auth_ms: e1_auth / 3.0,
        e1_total_ms: (e1_reg + e1_auth) / 3.0,
        e2_total_ms: e2,
        bigl_reg_ms: bigl_reg,
        bigl_auth_ms: ms_since(t1) / 3.0,
        bigl_cred_bytes: serde_json::to_vec(&cred).map(|b| b.len() as u64).unwrap_or(0),
    })
}

// ================= RSA-3072 =================
fn scenario_rsa() -> ApiResult<ScenarioRow> {
    use crate::credentials::rsa::reset_tag_pools;
    let (pk, sk) = RSAScheme::keygen_with_bits(3072)?;
    let user_sk = RSAScheme::generate_user_sk();
    let mut e1_reg = 0.0f64;
    let mut e1_auth = 0.0f64;
    for _ in 0..3 {
        if crate::test::bench::cancel_requested() {
            return Err(crate::test::bench::cancel_error());
        }
        reset_tag_pools();
        let t0 = Instant::now();
        let req = RSAScheme::issue_request(&pk, &user_sk, 25)?;
        let resp = RSAScheme::issue_response(&pk, &sk, &req)?;
        let cred = RSAScheme::issue_update(&pk, &req, &resp, &user_sk)?;
        e1_reg += ms_since(t0);
        let t1 = Instant::now();
        for i in 1..=25u32 {
            let show = RSAScheme::show_credential(&pk, &user_sk, &cred, i)?;
            if !RSAScheme::verify_credential(&pk, &show)? {
                return Err(ApiError::VerificationError("RSA E1 verify failed".into()));
            }
        }
        e1_auth += ms_since(t1);
    }
    let mut e2 = 0.0f64;
    for _ in 0..25 {
        if crate::test::bench::cancel_requested() {
            return Err(crate::test::bench::cancel_error());
        }
        reset_tag_pools();
        let t0 = Instant::now();
        let req = RSAScheme::issue_request(&pk, &user_sk, 1)?;
        let resp = RSAScheme::issue_response(&pk, &sk, &req)?;
        let cred = RSAScheme::issue_update(&pk, &req, &resp, &user_sk)?;
        e2 += ms_since(t0);
        let t1 = Instant::now();
        let show = RSAScheme::show_credential(&pk, &user_sk, &cred, 1)?;
        if !RSAScheme::verify_credential(&pk, &show)? {
            return Err(ApiError::VerificationError("RSA E2 verify failed".into()));
        }
        e2 += ms_since(t1);
    }
    reset_tag_pools();
    let t0 = Instant::now();
    let req = RSAScheme::issue_request(&pk, &user_sk, 1000)?;
    let resp = RSAScheme::issue_response(&pk, &sk, &req)?;
    let cred = RSAScheme::issue_update(&pk, &req, &resp, &user_sk)?;
    let bigl_reg = ms_since(t0);
    let t1 = Instant::now();
    for i in 1..=3u32 {
        let show = RSAScheme::show_credential(&pk, &user_sk, &cred, i)?;
        if !RSAScheme::verify_credential(&pk, &show)? {
            return Err(ApiError::VerificationError("RSA big verify failed".into()));
        }
    }
    Ok(ScenarioRow {
        id: "rsa-3072".into(),
        e1_reg_ms: e1_reg / 3.0,
        e1_auth_ms: e1_auth / 3.0,
        e1_total_ms: (e1_reg + e1_auth) / 3.0,
        e2_total_ms: e2,
        bigl_reg_ms: bigl_reg,
        bigl_auth_ms: ms_since(t1) / 3.0,
        bigl_cred_bytes: serde_json::to_vec(&cred).map(|b| b.len() as u64).unwrap_or(0),
    })
}

// ================= CL n≈3072 =================
fn scenario_cl() -> ApiResult<ScenarioRow> {
    use crate::credentials::cl::reset_tag_pool;
    let (pk, sk) = CLScheme::keygen_with_bits(1536)?;
    let mut e1_reg = 0.0f64;
    let mut e1_auth = 0.0f64;
    for _ in 0..3 {
        if crate::test::bench::cancel_requested() {
            return Err(crate::test::bench::cancel_error());
        }
        reset_tag_pool();
        let us = CLScheme::generate_user_sk();
        let t0 = Instant::now();
        let req = CLScheme::issue_request(&pk, &us, 25)?;
        let resp = CLScheme::issue_response(&pk, &sk, &req)?;
        crate::credentials::cl::issue_update_assembly(&req, &resp, &us)?;
        e1_reg += ms_since(t0);
        let cred = CLScheme::issue_update(&pk, &req, &resp, &us)?;
        let t1 = Instant::now();
        for i in 1..=25u32 {
            let show = CLScheme::show_credential(&pk, &us, &cred, i)?;
            if !CLScheme::verify_credential(&pk, &show)? {
                return Err(ApiError::VerificationError("CL E1 verify failed".into()));
            }
        }
        e1_auth += ms_since(t1);
    }
    let mut e2 = 0.0f64;
    for _ in 0..25 {
        if crate::test::bench::cancel_requested() {
            return Err(crate::test::bench::cancel_error());
        }
        reset_tag_pool();
        let us = CLScheme::generate_user_sk();
        let t0 = Instant::now();
        let req = CLScheme::issue_request(&pk, &us, 1)?;
        let resp = CLScheme::issue_response(&pk, &sk, &req)?;
        crate::credentials::cl::issue_update_assembly(&req, &resp, &us)?;
        let cred = CLScheme::issue_update(&pk, &req, &resp, &us)?;
        e2 += ms_since(t0);
        let t1 = Instant::now();
        let show = CLScheme::show_credential(&pk, &us, &cred, 1)?;
        if !CLScheme::verify_credential(&pk, &show)? {
            return Err(ApiError::VerificationError("CL E2 verify failed".into()));
        }
        e2 += ms_since(t1);
    }
    reset_tag_pool();
    let us = CLScheme::generate_user_sk();
    let t0 = Instant::now();
    let req = CLScheme::issue_request(&pk, &us, 1000)?;
    let resp = CLScheme::issue_response(&pk, &sk, &req)?;
    crate::credentials::cl::issue_update_assembly(&req, &resp, &us)?;
    let bigl_reg = ms_since(t0);
    let cred = CLScheme::issue_update(&pk, &req, &resp, &us)?;
    let t1 = Instant::now();
    for i in 1..=3u32 {
        let show = CLScheme::show_credential(&pk, &us, &cred, i)?;
        if !CLScheme::verify_credential(&pk, &show)? {
            return Err(ApiError::VerificationError("CL big verify failed".into()));
        }
    }
    Ok(ScenarioRow {
        id: "cl-3072".into(),
        e1_reg_ms: e1_reg / 3.0,
        e1_auth_ms: e1_auth / 3.0,
        e1_total_ms: (e1_reg + e1_auth) / 3.0,
        e2_total_ms: e2,
        bigl_reg_ms: bigl_reg,
        bigl_auth_ms: ms_since(t1) / 3.0,
        bigl_cred_bytes: serde_json::to_vec(&cred).map(|b| b.len() as u64).unwrap_or(0),
    })
}

// ================= Schnorr (BS1, P-256) =================
fn scenario_schnorr() -> ApiResult<ScenarioRow> {
    use crate::credentials::schnorr::{
        blind, keygen as sch_keygen, reset_tag_pool, show_index, sign_phase1, sign_phase2,
        unblind_assembly, verify_show, SchnorrCredential, SchnorrPublicKey, SchnorrSecretKey,
    };
    fn build(L: u32, pk: &SchnorrPublicKey, sk: &SchnorrSecretKey) -> ApiResult<SchnorrCredential> {
        let msgs: Vec<Vec<u8>> = (0..L as u64).map(sch_msg).collect();
        let mut sigs = Vec::with_capacity(L as usize);
        for m in &msgs {
            let (st, m1) = sign_phase1(sk, pk);
            let (us, ch) = blind(pk, m, &m1)?;
            let m2 = sign_phase2(&st, &ch);
            sigs.push(unblind_assembly(&us, &m2));
        }
        Ok(SchnorrCredential { messages: msgs, signatures: sigs, usage_count: 0, usage_limit: L })
    }
    fn auth(cred: &SchnorrCredential, i: u32, pk: &SchnorrPublicKey) -> ApiResult<()> {
        let show = show_index(cred, i)?;
        if !verify_show(pk, &show)? {
            return Err(ApiError::VerificationError("Schnorr auth failed".into()));
        }
        Ok(())
    }

    let (pk, sk) = sch_keygen();
    let mut e1_reg = 0.0f64;
    let mut e1_auth = 0.0f64;
    for _ in 0..3 {
        if crate::test::bench::cancel_requested() {
            return Err(crate::test::bench::cancel_error());
        }
        reset_tag_pool();
        let t0 = Instant::now();
        let cred = build(25, &pk, &sk)?;
        e1_reg += ms_since(t0);
        let t1 = Instant::now();
        for i in 1..=25u32 {
            auth(&cred, i, &pk)?;
        }
        e1_auth += ms_since(t1);
    }
    let mut e2 = 0.0f64;
    for _ in 0..25 {
        if crate::test::bench::cancel_requested() {
            return Err(crate::test::bench::cancel_error());
        }
        reset_tag_pool();
        let t0 = Instant::now();
        let cred = build(1, &pk, &sk)?;
        e2 += ms_since(t0);
        let t1 = Instant::now();
        auth(&cred, 1, &pk)?;
        e2 += ms_since(t1);
    }
    reset_tag_pool();
    let t0 = Instant::now();
    let cred_big = build(1000, &pk, &sk)?;
    let bigl_reg = ms_since(t0);
    let t1 = Instant::now();
    for i in 1..=3u32 {
        auth(&cred_big, i, &pk)?;
    }
    Ok(ScenarioRow {
        id: "sch-p256".into(),
        e1_reg_ms: e1_reg / 3.0,
        e1_auth_ms: e1_auth / 3.0,
        e1_total_ms: (e1_reg + e1_auth) / 3.0,
        e2_total_ms: e2,
        bigl_reg_ms: bigl_reg,
        bigl_auth_ms: ms_since(t1) / 3.0,
        bigl_cred_bytes: serde_json::to_vec(&cred_big).map(|b| b.len() as u64).unwrap_or(0),
    })
}

/// 四协议场景主入口（独立端点后台运行）
pub(crate) fn run_scenarios() -> ApiResult<Vec<ScenarioRow>> {
    Ok(vec![scenario_bbs()?, scenario_rsa()?, scenario_cl()?, scenario_schnorr()?])
}
