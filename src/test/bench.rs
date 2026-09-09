//! 三方案（BBS / RSA / CL）统一基准测试驱动。
//!
//! 口径（以 BBS 为基准统一）：
//! - 阶段：keygen(一次性, 可配采样) → generate_user_sk → issue_request → issue_response
//!   → issue_update → show(第 i 次使用) → verify(第 i 次)
//! - 后续阶段全部复用同一个 keygen 的结果（同一次 run 内只 keygen 一次）。
//! - 每个阶段默认采样 N 次（默认 100）取平均值，同时给出 min / median / p90 / max。
//! - 三个方案串行执行（由调用方保证），本模块不做并发。
//!
//! 负例（耗时 + 是否被拒）：
//! - forge：篡改一份合法 show 后交给 verify，测“拒绝路径”耗时（必须被拒）；
//! - replay：同一份 show 第二次 verify，测 tag 池重放拒绝耗时；
//! - over_limit：show_credential(index = L+1) 在用户端被拒的耗时。
//!
//! 空间：
//! - theoretical：与 BBS 同类风格的紧凑定长字节（元素直接相加），并附元素清单注释。
//!   元素位宽：G1=48B、G2=96B、Fr=32B；RSA 模长 2048/3072 → 256/384B；
//!   CL 素数位 1024/1536 → n ≈ 2048/3072 → 256/384B。
//! - actual_json：真实 `serde_json::to_vec` 字节数（如实反映十进制字符串 / 字节数组膨胀）。

use crate::app::error::{ApiError, ApiResult};
use crate::credentials::bbs::{
    BBSCredential, BBSCredentialShow, BBSIssueRequest, BBSIssueResponse, BBSPublicKey, BBSScheme,
    BBSSecretKey, BBSUserSecretKey, reset_tag_pool as bbs_reset_tag_pool,
};
use crate::credentials::cl::{
    CLCredential, CLCredentialShow, CLIssueRequest, CLIssueResponse, CLPublicKey, CLScheme,
    CLSecretKey, CLUserSecretKey, reset_tag_pool as cl_reset_tag_pool,
};
use crate::credentials::rsa::{
    RSACredential, RSACredentialShow, RSAIssueRequest, RSAIssueResponse, RSAPublicKey, RSAScheme,
    RSASecretKey, RSAUserSecretKey, reset_tag_pools as rsa_reset_tag_pools,
};
use crate::credentials::schnorr::{
    SchnorrCredential, SchnorrCredentialShow, SchnorrPublicKey, SchnorrSecretKey, SchnorrSignature,
    reset_tag_pool as schnorr_reset_tag_pool,
};
use crate::credentials::traits::AnonymousCredentialScheme;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

// ---------- 全局取消标记（供“停止/刷新即停”使用） ----------
static CANCELLED: AtomicBool = AtomicBool::new(false);

pub(crate) fn cancel_benchmark() {
    CANCELLED.store(true, Ordering::SeqCst);
}

pub(crate) fn reset_bench_cancel() {
    CANCELLED.store(false, Ordering::SeqCst);
}

pub(crate) fn cancel_requested() -> bool {
    CANCELLED.load(Ordering::SeqCst)
}

pub(crate) fn cancel_error() -> ApiError {
    ApiError::Biz("benchmark cancelled".into())
}

// ---------- 测量互斥：常规基准任务与场景任务不可并发（共用标签池） ----------
static MEAS_BUSY: AtomicBool = AtomicBool::new(false);

/// 尝试占用测量通道（bench 与 scenario 二选一），成功返回 true
pub(crate) fn try_claim_meas() -> bool {
    !MEAS_BUSY.swap(true, Ordering::SeqCst)
}

pub(crate) fn release_meas() {
    MEAS_BUSY.store(false, Ordering::SeqCst);
}

// ---------- 常量与元素位宽说明 ----------
/// G1 压缩点字节数（BLS12-381）
pub(crate) const G1_BYTES: u64 = 48;
/// G2 压缩点字节数（BLS12-381）
pub(crate) const G2_BYTES: u64 = 96;
/// Fr 标量字节数（BLS12-381）
pub(crate) const FR_BYTES: u64 = 32;

/// BBS 范围证明位数 k = ⌈log2(L+1)⌉（= L 的二进制位长），与 bbs.rs 的 compute_bit_length 保持一致
pub(crate) fn bbs_bit_length(usage_limit: u32) -> usize {
    (32 - usage_limit.leading_zeros()) as usize
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

// ---------- 统计 ----------
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Stats {
    pub samples: usize,
    pub mean_ms: f64,
    pub min_ms: f64,
    pub median_ms: f64,
    pub p90_ms: f64,
    pub max_ms: f64,
}

fn stats_of(mut vals: Vec<f64>) -> Stats {
    let n = vals.len();
    let mean = if n > 0 { vals.iter().sum::<f64>() / n as f64 } else { 0.0 };
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let min = vals.first().copied().unwrap_or(0.0);
    let max = vals.last().copied().unwrap_or(0.0);
    let median = if n == 0 {
        0.0
    } else {
        vals[n / 2]
    };
    let p90 = if n == 0 {
        0.0
    } else {
        let idx = ((n as f64 * 0.9).ceil() as usize).min(n) - 1;
        vals[idx]
    };
    Stats {
        samples: n,
        mean_ms: mean,
        min_ms: min,
        median_ms: median,
        p90_ms: p90,
        max_ms: max,
    }
}

/// 预热 warmup 次后采样 samples 次，每次执行 `f()`（返回 ApiResult，失败即整体报错）。
fn sample_times<F>(warmup: usize, samples: usize, mut f: F) -> ApiResult<Stats>
where
    F: FnMut() -> ApiResult<()>,
{
    for _ in 0..warmup {
        if cancel_requested() {
            return Err(cancel_error());
        }
        f()?;
    }
    let mut vals = Vec::with_capacity(samples);
    for _ in 0..samples {
        if cancel_requested() {
            return Err(cancel_error());
        }
        let t = Instant::now();
        f()?;
        vals.push(ms(t.elapsed()));
    }
    Ok(stats_of(vals))
}

/// 拒绝路径计时：prep() 在计时外完成准备（构造/登记），rej() 为计时内“仅拒绝检查”动作，
/// 返回 (拒绝耗时统计, 是否始终被拒)。循环中带取消检查。
fn rejection_stats<Prep, Rej>(warmup: usize, n: usize, mut prep: Prep, mut rej: Rej) -> ApiResult<(Stats, bool)>
where
    Prep: FnMut() -> ApiResult<()>,
    Rej: FnMut() -> ApiResult<bool>,
{
    for _ in 0..warmup {
        prep()?;
        rej()?;
    }
    let mut vals = Vec::with_capacity(n);
    let mut all_rejected = true;
    for _ in 0..n {
        if cancel_requested() {
            return Err(cancel_error());
        }
        prep()?;
        let t = Instant::now();
        let rej_flag = rej()?;
        vals.push(ms(t.elapsed()));
        all_rejected &= rej_flag;
    }
    Ok((stats_of(vals), all_rejected))
}

/// base64 字符串字段“解码→翻转中间字节→重编码”（保持可解析）
fn flip_b64_str(s: &str) -> String {
    match crate::credentials::wire::b64_decode(s) {
        Ok(mut b) if !b.is_empty() => {
            let idx = b.len() / 2;
            b[idx] ^= 0x01;
            crate::credentials::wire::b64_encode(&b)
        }
        _ => s.to_string(),
    }
}

// ---------- 负例与空间结果 ----------
#[derive(Clone, Debug, Serialize)]
pub(crate) struct NegResult {
    pub name: String,           // forge / replay / over_limit
    pub note: String,           // 说明/披露
    pub rejected: bool,         // 是否按预期被拒绝（forge/replay/over_limit 应为 true）
    pub stats: Stats,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ArtifactSize {
    pub artifact: String,
    /// 理论紧凑字节（元素相加），附元素清单注释
    pub theoretical: u64,
    pub theory_note: String,
    /// 实际 JSON wire 字节（serde_json::to_vec 结果）
    pub actual_json: u64,
}

/// 一个 case 跑完后的完整结果
#[derive(Clone, Debug, Serialize)]
pub(crate) struct CaseResult {
    pub id: String,          // 如 bbs-381 / rsa-2048 / rsa-3072 / cl-2048 / cl-3072
    pub label: String,
    pub security: String,    // 参数/安全位说明
    pub usage_limit: u32,
    pub keygen: Stats,
    pub issue_request: Stats,
    pub issue_response: Stats,
    pub issue_update: Stats,
    pub show: Stats,
    pub verify: Stats,
    pub serialize_rt: Vec<(String, Stats)>,
    pub negatives: Vec<NegResult>,
    pub sizes: Vec<ArtifactSize>,
}

// =====================================================================
// BBS case
// =====================================================================
struct BbsCase {
    pk: BBSPublicKey,
    sk: BBSSecretKey,
    user_sk: BBSUserSecretKey,
}

fn bbs_new() -> ApiResult<BbsCase> {
    let (pk, sk) = BBSScheme::keygen()?;
    let user_sk = BBSScheme::generate_user_sk();
    Ok(BbsCase { pk, sk, user_sk })
}

fn bbs_issue_once(
    c: &BbsCase,
    L: u32,
) -> ApiResult<(BBSIssueRequest, BBSIssueResponse, BBSCredential)> {
    let req = BBSScheme::issue_request(&c.pk, &c.user_sk, L)?;
    let resp = BBSScheme::issue_response(&c.pk, &c.sk, &req)?;
    let cred = BBSScheme::issue_update(&c.pk, &req, &resp, &c.user_sk)?;
    Ok((req, resp, cred))
}

fn run_bbs_case(L: u32, n: usize, keygen_n: usize, warmup: usize) -> ApiResult<CaseResult> {
    // keygen 单独统计（每次独立生成新钥，仅用于测量 keygen 成本）
    let keygen = sample_times(warmup, keygen_n, || {
        BBSScheme::keygen().map(|_| ())
    })?;

    // 复用同一 keygen 结果：构建一次驱动，之后所有阶段用它
    let c = bbs_new()?;
    let (req0, resp0, cred0) = bbs_issue_once(&c, L)?;

    // 阶段计时（复用 c.pk/c.sk/c.user_sk；keygen 结果复用一次）
    // 口径：每行只测“本阶段”的纯成本。response/update 所需的请求、响应对
    // 在计时外一次性准备（req_for_resp / (req0, resp0)），避免把前一阶段
    // 的成本累计进本行（与 Schnorr 的分阶段口径一致）。
    let issue_request = sample_times(warmup, n, || {
        BBSScheme::issue_request(&c.pk, &c.user_sk, L).map(|_| ())
    })?;
    let req_for_resp = BBSScheme::issue_request(&c.pk, &c.user_sk, L)?;
    let issue_response = sample_times(warmup, n, || {
        BBSScheme::issue_response(&c.pk, &c.sk, &req_for_resp).map(|_| ())
    })?;
    let issue_update = sample_times(warmup, n, || {
        // BBS 与其他方案口径对齐：update 只计“合成”本身，
        // 不含双线性配对验签（验签成本见 verify 行；正常运行仍走带验签的 issue_update）
        crate::credentials::bbs::issue_update_assembly(&resp0, &c.user_sk, L);
        Ok(())
    })?;

    // show + verify（同一凭证不同 index；每轮重置 tag 池，测独立单次成本）
    let mut show_stats: Vec<f64> = Vec::new();
    let mut verify_stats: Vec<f64> = Vec::new();
    for w in 0..warmup {
        bbs_reset_tag_pool();
        let i = (w as u32 % L) + 1;
        let show = BBSScheme::show_credential(&c.pk, &c.user_sk, &cred0, i)?;
        BBSScheme::verify_credential(&c.pk, &show)?;
    }
    for k in 0..n {
        if cancel_requested() {
            return Err(cancel_error());
        }
        bbs_reset_tag_pool();
        let i = (k as u32 % L) + 1;
        let t = Instant::now();
        let show = BBSScheme::show_credential(&c.pk, &c.user_sk, &cred0, i)?;
        show_stats.push(ms(t.elapsed()));
        let t = Instant::now();
        BBSScheme::verify_credential(&c.pk, &show)?;
        verify_stats.push(ms(t.elapsed()));
    }
    let show = stats_of(show_stats);
    let verify = stats_of(verify_stats);

    // 序列化/反序列化往返（request / response / show）
    let ser_req = sample_times(warmup, n.min(50).max(3), || {
        serde_json::to_vec(&req0).map_err(|e| ApiError::SerializationError(e.to_string()))?;
        let _x: BBSIssueRequest = serde_json::from_slice(
            &serde_json::to_vec(&req0).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;
    let ser_resp = sample_times(warmup, n.min(50).max(3), || {
        let _x: BBSIssueResponse = serde_json::from_slice(
            &serde_json::to_vec(&resp0).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;
    let show1 = BBSScheme::show_credential(&c.pk, &c.user_sk, &cred0, 1)?;
    let ser_show = sample_times(warmup, n.min(50).max(3), || {
        let _x: BBSCredentialShow = serde_json::from_slice(
            &serde_json::to_vec(&show1).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;

    // 负例
    let mut negatives = Vec::new();
    // forge：仅计“篡改后验证被拒”的拒绝路径耗时（构造/登记在计时外）
    {
        let i = (rand_u32() % L) + 1;
        let good = BBSScheme::show_credential(&c.pk, &c.user_sk, &cred0, i)?;
        let mut bad = BBSCredentialShow {
            tag: good.tag,
            proof: good.proof.clone(),
        };
        // 用另一个合法群点替换 tag：结构可解析，签名/关系校验必失败
        bad.tag = c.pk.g_commit;
        let (stats, rejected_all) = rejection_stats(
            warmup,
            n,
            || {
                bbs_reset_tag_pool();
                Ok(())
            },
            || match BBSScheme::verify_credential(&c.pk, &bad) {
                Ok(true) => Ok(false),
                Ok(false) => Ok(true),
                Err(_) => Ok(true),
            },
        )?;
        negatives.push(NegResult {
            name: "forge".into(),
            note: "篡改合法 show 的 tag 后仅计时 verify（拒绝路径）".into(),
            rejected: rejected_all,
            stats,
        });
    }
    // replay：仅计第二次（重放拒绝）的验证耗时；首次登记在计时外
    {
        let show = BBSScheme::show_credential(&c.pk, &c.user_sk, &cred0, 1)?;
        let (stats, rejected_all) = rejection_stats(
            warmup,
            n,
            || {
                bbs_reset_tag_pool();
                match BBSScheme::verify_credential(&c.pk, &show) {
                    Ok(true) => Ok(()),
                    _ => Ok(()),
                }
            },
            || match BBSScheme::verify_credential(&c.pk, &show) {
                Ok(_) => Ok(false),
                Err(_) => Ok(true),
            },
        )?;
        negatives.push(NegResult {
            name: "replay".into(),
            note: "同一 show 第二次 verify（仅计时重放拒绝路径）".into(),
            rejected: rejected_all,
            stats,
        });
    }
    // over_limit：index = L+1 用户端拒绝
    {
        let mut rejected_all = true;
        let stats = sample_times(warmup, n.min(20).max(3), || {
            match BBSScheme::show_credential(&c.pk, &c.user_sk, &cred0, L + 1) {
                Err(_) => Ok(()),
                Ok(_) => {
                    rejected_all = false;
                    Ok(())
                }
            }
        })?;
        negatives.push(NegResult {
            name: "over_limit".into(),
            note: format!("show_credential(index=L+1={}) 应被用户端拒绝", L + 1),
            rejected: rejected_all,
            stats,
        });
    }

    let sizes = bbs_sizes(&c, L, &req0, &resp0, &cred0)?;

    Ok(CaseResult {
        id: "bbs-381".into(),
        label: "BBS".into(),
        security: "BLS12-381（≈126-128bit 安全）".into(),
        usage_limit: L,
        keygen,
        issue_request,
        issue_response,
        issue_update,
        show,
        verify,
        serialize_rt: vec![
            ("request".into(), ser_req),
            ("response".into(), ser_resp),
            ("show".into(), ser_show),
        ],
        negatives,
        sizes,
    })
}

fn bbs_sizes(
    c: &BbsCase,
    L: u32,
    req: &BBSIssueRequest,
    resp: &BBSIssueResponse,
    cred: &BBSCredential,
) -> ApiResult<Vec<ArtifactSize>> {
    let show = BBSScheme::show_credential(&c.pk, &c.user_sk, cred, 1)?;
    let k = bbs_bit_length(L) as u64;

    let mut out = Vec::new();
    // pk: issuer_pk,w (G2), g,g0,g1,h,h0,g_commit,h_commit (G1)
    out.push(ArtifactSize {
        artifact: "pk".into(),
        theoretical: 2 * G2_BYTES + 7 * G1_BYTES,
        theory_note: "2×G2(96B)=192 + 7×G1(48B)=336，共528B".into(),
        actual_json: serde_json::to_vec(&c.pk).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "sk".into(),
        theoretical: FR_BYTES,
        theory_note: "1×Fr(32B)（issuer 私钥）".into(),
        actual_json: serde_json::to_vec(&c.sk).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "user_sk".into(),
        theoretical: 2 * FR_BYTES,
        theory_note: "2×Fr(32B)：s', r（本地保存，无 wire 序列化）".into(),
        actual_json: 0,
    });
    out.push(ArtifactSize {
        artifact: "issue_request".into(),
        theoretical: G1_BYTES + G1_BYTES + 3 * FR_BYTES,
        theory_note: "commitment G1(48) + POK{t G1(48), z_s,z_r,challenge 3×Fr(96)}，共192B".into(),
        actual_json: serde_json::to_vec(req).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "issue_response".into(),
        theoretical: G1_BYTES + 2 * FR_BYTES,
        theory_note: "A G1(48) + e,s'' 2×Fr(64)，共112B".into(),
        actual_json: serde_json::to_vec(resp).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "credential".into(),
        theoretical: G1_BYTES + 3 * FR_BYTES,
        theory_note: "A G1(48) + e,s,r 3×Fr(96)，共144B（usage_limit:u32 未计）".into(),
        actual_json: serde_json::to_vec(cred).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "show".into(),
        theoretical: G1_BYTES + 8 * G1_BYTES + 7 * FR_BYTES + k * (G1_BYTES + 5 * FR_BYTES),
        theory_note: format!(
            "tag G1(48) + A',Ā,d,T1..T_commit,committed_i 8×G1(384) + 7×Fr(224) + 范围证明 k=⌈log2(L+1)⌉={k} ×每bit(承诺G1 48 + c0,c1,z0,z1,zr 5×Fr 160)，共{}B",
            G1_BYTES + 8 * G1_BYTES + 7 * FR_BYTES + k * (G1_BYTES + 5 * FR_BYTES)
        ),
        actual_json: serde_json::to_vec(&show).map(|b| b.len() as u64).unwrap_or(0),
    });
    Ok(out)
}

fn rand_u32() -> u32 {
    // 简单 splitmix64 伪随机（避免依赖 rand::Rng::gen：edition 2024 保留字）
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0x9E3779B97F4A7C15);
    let mut x = COUNTER.fetch_add(0x9E3779B97F4A7C15, Ordering::Relaxed);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58476D1CE4E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D049BB133111EB);
    x ^= x >> 31;
    (x & 0xFFFF_FFFF) as u32
}

// =====================================================================
// RSA case
// =====================================================================
struct RsaCase {
    bits: usize,
    pk: RSAPublicKey,
    sk: RSASecretKey,
    user_sk: RSAUserSecretKey,
}

fn rsa_new(bits: usize) -> ApiResult<RsaCase> {
    let (pk, sk) = RSAScheme::keygen_with_bits(bits)?;
    let user_sk = RSAScheme::generate_user_sk();
    Ok(RsaCase {
        bits,
        pk,
        sk,
        user_sk,
    })
}

fn rsa_issue_once(
    c: &RsaCase,
    L: u32,
) -> ApiResult<(RSAIssueRequest, RSAIssueResponse, RSACredential)> {
    let req = RSAScheme::issue_request(&c.pk, &c.user_sk, L)?;
    let resp = RSAScheme::issue_response(&c.pk, &c.sk, &req)?;
    let cred = RSAScheme::issue_update(&c.pk, &req, &resp, &c.user_sk)?;
    Ok((req, resp, cred))
}

fn run_rsa_case(bits: usize, L: u32, n: usize, keygen_n: usize, warmup: usize) -> ApiResult<CaseResult> {
    let id = format!("rsa-{bits}");
    let security = format!("RSA-{bits}（≈{}bit 安全）", if bits >= 3072 { 128 } else { 112 });

    let keygen = sample_times(warmup, keygen_n, || {
        RSAScheme::keygen_with_bits(bits).map(|_| ())
    })?;

    let c = rsa_new(bits)?;
    let (req0, resp0, cred0) = rsa_issue_once(&c, L)?;

    let issue_request = sample_times(warmup, n, || {
        RSAScheme::issue_request(&c.pk, &c.user_sk, L).map(|_| ())
    })?;
    // 口径：每行只测本阶段纯成本（请求/响应对在计时外准备，见 BBS 注释）
    let req_for_resp = RSAScheme::issue_request(&c.pk, &c.user_sk, L)?;
    let issue_response = sample_times(warmup, n, || {
        RSAScheme::issue_response(&c.pk, &c.sk, &req_for_resp).map(|_| ())
    })?;
    let issue_update = sample_times(warmup, n, || {
        RSAScheme::issue_update(&c.pk, &req0, &resp0, &c.user_sk).map(|_| ())
    })?;

    let mut show_stats: Vec<f64> = Vec::new();
    let mut verify_stats: Vec<f64> = Vec::new();
    for w in 0..warmup {
        rsa_reset_tag_pools();
        let i = (w as u32 % L) + 1;
        let show = RSAScheme::show_credential(&c.pk, &c.user_sk, &cred0, i)?;
        RSAScheme::verify_credential(&c.pk, &show)?;
    }
    for k in 0..n {
        if cancel_requested() {
            return Err(cancel_error());
        }
        rsa_reset_tag_pools();
        let i = (k as u32 % L) + 1;
        let t = Instant::now();
        let show = RSAScheme::show_credential(&c.pk, &c.user_sk, &cred0, i)?;
        show_stats.push(ms(t.elapsed()));
        let t = Instant::now();
        RSAScheme::verify_credential(&c.pk, &show)?;
        verify_stats.push(ms(t.elapsed()));
    }
    let show = stats_of(show_stats);
    let verify = stats_of(verify_stats);

    let m = n.min(50).max(3);
    let ser_req = sample_times(warmup, m, || {
        let _x: RSAIssueRequest = serde_json::from_slice(
            &serde_json::to_vec(&req0).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;
    let ser_resp = sample_times(warmup, m, || {
        let _x: RSAIssueResponse = serde_json::from_slice(
            &serde_json::to_vec(&resp0).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;
    let show1 = RSAScheme::show_credential(&c.pk, &c.user_sk, &cred0, 1)?;
    let ser_show = sample_times(warmup, m, || {
        let _x: RSACredentialShow = serde_json::from_slice(
            &serde_json::to_vec(&show1).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;

    // 负例
    let mut negatives = Vec::new();
    // forge：仅计“篡改消息后 PSS 验签失败”的拒绝路径耗时
    {
        let i = (rand_u32() % L) + 1;
        let good = RSAScheme::show_credential(&c.pk, &c.user_sk, &cred0, i)?;
        let mut bad = good.clone();
        if !bad.tag.is_empty() {
            bad.tag[0] ^= 1;
        }
        let (stats, rejected_all) = rejection_stats(
            warmup,
            n,
            || {
                rsa_reset_tag_pools();
                Ok(())
            },
            || match RSAScheme::verify_credential(&c.pk, &bad) {
                Ok(true) => Ok(false),
                Ok(false) => Ok(true),
                Err(_) => Ok(true),
            },
        )?;
        negatives.push(NegResult {
            name: "forge".into(),
            note: "篡改 tag(=消息)后仅计时 PSS 验签（拒绝路径）".into(),
            rejected: rejected_all,
            stats,
        });
    }
    // replay：仅计第二次（重放拒绝）的验证耗时
    {
        let show = RSAScheme::show_credential(&c.pk, &c.user_sk, &cred0, 1)?;
        let (stats, rejected_all) = rejection_stats(
            warmup,
            n,
            || {
                rsa_reset_tag_pools();
                match RSAScheme::verify_credential(&c.pk, &show) {
                    Ok(true) => Ok(()),
                    _ => Ok(()),
                }
            },
            || match RSAScheme::verify_credential(&c.pk, &show) {
                Ok(_) => Ok(false),
                Err(_) => Ok(true),
            },
        )?;
        negatives.push(NegResult {
            name: "replay".into(),
            note: "同一 show 第二次 verify（仅计时重放拒绝路径）".into(),
            rejected: rejected_all,
            stats,
        });
    }
    // over_limit
    {
        let mut rejected_all = true;
        let stats = sample_times(warmup, n.min(20).max(3), || {
            match RSAScheme::show_credential(&c.pk, &c.user_sk, &cred0, L + 1) {
                Err(_) => Ok(()),
                Ok(_) => {
                    rejected_all = false;
                    Ok(())
                }
            }
        })?;
        negatives.push(NegResult {
            name: "over_limit".into(),
            note: format!("show_credential(index=L+1={}) 应被用户端拒绝", L + 1),
            rejected: rejected_all,
            stats,
        });
    }

    let sizes = rsa_sizes(&c, L, &req0, &resp0, &cred0)?;

    Ok(CaseResult {
        id: id.clone(),
        label: format!("RSA-{bits}"),
        security,
        usage_limit: L,
        keygen,
        issue_request,
        issue_response,
        issue_update,
        show,
        verify,
        serialize_rt: vec![
            ("request".into(), ser_req),
            ("response".into(), ser_resp),
            ("show".into(), ser_show),
        ],
        negatives,
        sizes,
    })
}

fn rsa_sizes(
    c: &RsaCase,
    L: u32,
    req: &RSAIssueRequest,
    resp: &RSAIssueResponse,
    cred: &RSACredential,
) -> ApiResult<Vec<ArtifactSize>> {
    let mb = (c.bits / 8) as u64; // 模长字节
    let show = RSAScheme::show_credential(&c.pk, &c.user_sk, cred, 1)?;
    let l = L as u64;

    let mut out = Vec::new();
    out.push(ArtifactSize {
        artifact: "pk".into(),
        theoretical: mb + 8,
        theory_note: format!("n({mb}B)+e(≈8B，估算)"),
        actual_json: serde_json::to_vec(&c.pk).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "sk".into(),
        theoretical: 3 * mb,
        theory_note: format!("p+q+d ≈ 3×n({mb}B)=3×{mb}B（估算，CRT 参数未计）"),
        actual_json: serde_json::to_vec(&c.sk).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "user_sk".into(),
        theoretical: 0,
        theory_note: "RSA 方案用户无真正私钥（占位类型，0B）".into(),
        actual_json: 0,
    });
    out.push(ArtifactSize {
        artifact: "issue_request".into(),
        theoretical: l * (2 * mb + 64),
        theory_note: format!(
            "L={l} 份 × [盲消息({mb}B) + msg(32B) + secret({mb}B) + msg_randomizer(32B)] ≈ {}B（注意请求结构内携带用户本地 blinding_infos）",
            l * (2 * mb + 64)
        ),
        actual_json: serde_json::to_vec(req).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "issue_response".into(),
        theoretical: l * mb,
        theory_note: format!("L={l} 份盲签名，每份 {mb}B"),
        actual_json: serde_json::to_vec(resp).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "credential".into(),
        theoretical: l * (mb + 64),
        theory_note: format!("L={l} 份 × [msg(32B)+sig({mb}B)+randomizer(32B)]"),
        actual_json: serde_json::to_vec(cred).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "show".into(),
        theoretical: mb + 64,
        theory_note: format!("msg(32B)+sig({mb}B)+msg_randomizer(32B)"),
        actual_json: serde_json::to_vec(&show).map(|b| b.len() as u64).unwrap_or(0),
    });
    Ok(out)
}

// =====================================================================
// CL case
// =====================================================================
struct ClCase {
    prime_bits: usize,
    n_bytes: u64,
    pk: CLPublicKey,
    sk: CLSecretKey,
    user_sk: CLUserSecretKey,
}

fn cl_new(prime_bits: usize) -> ApiResult<ClCase> {
    let (pk, sk) = CLScheme::keygen_with_bits(prime_bits)?;
    let user_sk = CLScheme::generate_user_sk();
    let n_bytes = (prime_bits as u64 * 2 + 7) / 8;
    Ok(ClCase {
        prime_bits,
        n_bytes,
        pk,
        sk,
        user_sk,
    })
}

fn cl_issue_once(
    c: &ClCase,
    L: u32,
) -> ApiResult<(CLIssueRequest, CLIssueResponse, CLCredential)> {
    let req = CLScheme::issue_request(&c.pk, &c.user_sk, L)?;
    let resp = CLScheme::issue_response(&c.pk, &c.sk, &req)?;
    let cred = CLScheme::issue_update(&c.pk, &req, &resp, &c.user_sk)?;
    Ok((req, resp, cred))
}

fn run_cl_case(
    prime_bits: usize,
    L: u32,
    n: usize,
    keygen_n: usize,
    warmup: usize,
) -> ApiResult<CaseResult> {
    let id = format!("cl-{}", prime_bits * 2);
    let security = format!(
        "CL n≈{}（素数 {}×2bit，≈{}bit 安全）",
        prime_bits * 2,
        prime_bits,
        if prime_bits >= 1536 { 128 } else { 112 }
    );

    let keygen = sample_times(warmup, keygen_n, || {
        CLScheme::keygen_with_bits(prime_bits).map(|_| ())
    })?;

    let c = cl_new(prime_bits)?;
    let (req0, resp0, cred0) = cl_issue_once(&c, L)?;

    let issue_request = sample_times(warmup, n, || {
        CLScheme::issue_request(&c.pk, &c.user_sk, L).map(|_| ())
    })?;
    // 口径：每行只测本阶段纯成本（请求/响应对在计时外准备，见 BBS 注释）
    let req_for_resp = CLScheme::issue_request(&c.pk, &c.user_sk, L)?;
    let issue_response = sample_times(warmup, n, || {
        CLScheme::issue_response(&c.pk, &c.sk, &req_for_resp).map(|_| ())
    })?;
    let issue_update = sample_times(warmup, n, || {
        // 与其他方案口径对齐：CL update 只计“合成”(step3 + s=r+s')，
        // 不含 CLSignatureScheme::verify 的模幂验签（验签成本见 verify 行）
        crate::credentials::cl::issue_update_assembly(&req0, &resp0, &c.user_sk).map(|_| ())
    })?;

    let mut show_stats: Vec<f64> = Vec::new();
    let mut verify_stats: Vec<f64> = Vec::new();
    for w in 0..warmup {
        cl_reset_tag_pool();
        let i = (w as u32 % L) + 1;
        let show = CLScheme::show_credential(&c.pk, &c.user_sk, &cred0, i)?;
        CLScheme::verify_credential(&c.pk, &show)?;
    }
    for k in 0..n {
        if cancel_requested() {
            return Err(cancel_error());
        }
        cl_reset_tag_pool();
        let i = (k as u32 % L) + 1;
        let t = Instant::now();
        let show = CLScheme::show_credential(&c.pk, &c.user_sk, &cred0, i)?;
        show_stats.push(ms(t.elapsed()));
        let t = Instant::now();
        CLScheme::verify_credential(&c.pk, &show)?;
        verify_stats.push(ms(t.elapsed()));
    }
    let show = stats_of(show_stats);
    let verify = stats_of(verify_stats);

    let m = n.min(50).max(3);
    let ser_req = sample_times(warmup, m, || {
        let _x: CLIssueRequest = serde_json::from_slice(
            &serde_json::to_vec(&req0).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;
    let ser_resp = sample_times(warmup, m, || {
        let _x: CLIssueResponse = serde_json::from_slice(
            &serde_json::to_vec(&resp0).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;
    let show1 = CLScheme::show_credential(&c.pk, &c.user_sk, &cred0, 1)?;
    let ser_show = sample_times(warmup, m, || {
        let _x: CLCredentialShow = serde_json::from_slice(
            &serde_json::to_vec(&show1).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;

    // 负例
    let mut negatives = Vec::new();
    // forge：仅计“篡改 z_m 后验证被拒”的拒绝路径耗时
    {
        let i = (rand_u32() % L) + 1;
        let good = CLScheme::show_credential(&c.pk, &c.user_sk, &cred0, i)?;
        let mut bad = good.clone();
        bad.proof.z_m = flip_b64_str(&good.proof.z_m);
        let (stats, rejected_all) = rejection_stats(
            warmup,
            n,
            || {
                cl_reset_tag_pool();
                Ok(())
            },
            || match CLScheme::verify_credential(&c.pk, &bad) {
                Ok(true) => Ok(false),
                Ok(false) => Ok(true),
                Err(_) => Ok(true),
            },
        )?;
        negatives.push(NegResult {
            name: "forge".into(),
            note: "篡改 proof.z_m 后仅计时 verify（拒绝路径）".into(),
            rejected: rejected_all,
            stats,
        });
    }
    // replay：仅计第二次（重放拒绝）的验证耗时
    {
        let show = CLScheme::show_credential(&c.pk, &c.user_sk, &cred0, 1)?;
        let (stats, rejected_all) = rejection_stats(
            warmup,
            n,
            || {
                cl_reset_tag_pool();
                match CLScheme::verify_credential(&c.pk, &show) {
                    Ok(true) => Ok(()),
                    _ => Ok(()),
                }
            },
            || match CLScheme::verify_credential(&c.pk, &show) {
                Ok(_) => Ok(false),
                Err(_) => Ok(true),
            },
        )?;
        negatives.push(NegResult {
            name: "replay".into(),
            note: "同一 show 第二次 verify（仅计时重放拒绝路径）".into(),
            rejected: rejected_all,
            stats,
        });
    }
    // over_limit
    {
        let mut rejected_all = true;
        let stats = sample_times(warmup, n.min(20).max(3), || {
            match CLScheme::show_credential(&c.pk, &c.user_sk, &cred0, L + 1) {
                Err(_) => Ok(()),
                Ok(_) => {
                    rejected_all = false;
                    Ok(())
                }
            }
        })?;
        negatives.push(NegResult {
            name: "over_limit".into(),
            note: format!("show_credential(index=L+1={}) 应被用户端拒绝", L + 1),
            rejected: rejected_all,
            stats,
        });
    }

    let sizes = cl_sizes(&c, L, &req0, &resp0, &cred0)?;

    Ok(CaseResult {
        id,
        label: format!("CL-{}", prime_bits * 2),
        security,
        usage_limit: L,
        keygen,
        issue_request,
        issue_response,
        issue_update,
        show,
        verify,
        serialize_rt: vec![
            ("request".into(), ser_req),
            ("response".into(), ser_resp),
            ("show".into(), ser_show),
        ],
        negatives,
        sizes,
    })
}

fn cl_sizes(
    c: &ClCase,
    _L: u32,
    req: &CLIssueRequest,
    resp: &CLIssueResponse,
    cred: &CLCredential,
) -> ApiResult<Vec<ArtifactSize>> {
    let nb = c.n_bytes;
    let show = CLScheme::show_credential(&c.pk, &c.user_sk, cred, 1)?;

    let mut out = Vec::new();
    out.push(ArtifactSize {
        artifact: "pk".into(),
        theoretical: 5 * nb,
        theory_note: format!("n,a,b,c,g 各 {nb}B（十进制 JSON ≈×2.4）"),
        actual_json: serde_json::to_vec(&c.pk).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "sk".into(),
        theoretical: nb,
        theory_note: format!("p,q 各 ≈{nb}/2 B"),
        actual_json: serde_json::to_vec(&c.sk).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "user_sk".into(),
        theoretical: 32 + 128,
        theory_note: "m(256bit=32B) + message_randomness(1024bit=128B)".into(),
        actual_json: serde_json::to_vec(&c.user_sk).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "issue_request".into(),
        theoretical: nb + 32 + 3 * nb,
        theory_note: format!("commitment({nb}B) + challenge(32B) + v',m',r'(各≈{nb}B，估算)"),
        actual_json: serde_json::to_vec(req).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "issue_response".into(),
        theoretical: (596 + 2724) / 8 + nb,
        theory_note: format!("e(≈596bit=75B) + v({nb}B) + s'(≈2724bit=341B)，估算"),
        actual_json: serde_json::to_vec(resp).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "credential".into(),
        theoretical: (596 / 8) + (2725 / 8) + nb,
        theory_note: format!("e(≈75B)+s(≈341B)+v({nb}B)，估算"),
        actual_json: serde_json::to_vec(cred).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "show".into(),
        theoretical: nb + 75 + 341 + 2 * nb + 3 * 128 + 32,
        theory_note: format!("tag({nb}B)+e(75B)+s(341B)+v'({nb}B)+t_sig({nb}B)+t_tag({nb}B)+z_m,z_i,z_r(各≈128B)+challenge(32B)，估算"),
        actual_json: serde_json::to_vec(&show).map(|b| b.len() as u64).unwrap_or(0),
    });
    Ok(out)
}

// =====================================================================
// Schnorr BS1 (P-256 兼容实现于 BLS12-381 G1) —— 折叠进 6 阶段
// issue_request=BS1.U1(用户盲化) / issue_response=BS1.S1+S2 / issue_update=BS1.U2
// =====================================================================
struct SchCase {
    pk: SchnorrPublicKey,
    sk: SchnorrSecretKey,
}

fn sch_new() -> SchCase {
    let (pk, sk) = crate::credentials::schnorr::keygen();
    SchCase { pk, sk }
}

/// 确定性 token 消息（32B，可复现）
fn sch_msg(i: u64) -> Vec<u8> {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"sch-token");
    h.update(i.to_be_bytes());
    h.finalize().to_vec()
}

fn run_schnorr_case(
    L: u32,
    n: usize,
    keygen_n: usize,
    warmup: usize,
) -> ApiResult<CaseResult> {
    use crate::credentials::schnorr::{blind, sign_phase1, sign_phase2, unblind};

    let keygen = sample_times(warmup, keygen_n, || {
        crate::credentials::schnorr::keygen();
        Ok(())
    })?;

    let c = sch_new();
    let l = L as usize;
    let msgs: Vec<Vec<u8>> = (0..L as u64).map(sch_msg).collect();

    // fixture：每 token 的 S1 状态 / msg1 / 用户盲化状态 / S2 输出 / 最终签名
    let mut msg1s = Vec::with_capacity(l);
    let mut us_list = Vec::with_capacity(l);
    let mut ch_list = Vec::with_capacity(l);
    let mut msg2_list = Vec::with_capacity(l);
    let mut sigs = Vec::with_capacity(l);
    for m in &msgs {
        let (st, m1) = sign_phase1(&c.sk, &c.pk);
        let (us, ch) = blind(&c.pk, m, &m1)?;
        let m2 = sign_phase2(&st, &ch);
        let sig = unblind(&us, &m2)?;
        msg1s.push(m1);
        us_list.push(us);
        ch_list.push(ch);
        msg2_list.push(m2);
        sigs.push(sig);
    }
    let credential = SchnorrCredential {
        messages: msgs.clone(),
        signatures: sigs,
        usage_count: 0,
        usage_limit: L,
    };

    // U1（用户盲化）—— issue_request
    let issue_request = sample_times(warmup, n, || {
        for (m, m1) in msgs.iter().zip(msg1s.iter()) {
            let _ = blind(&c.pk, m, m1)?;
        }
        Ok(())
    })?;

    // S1 + S2（发行方）—— issue_response（challenge 用 fixture 的 ch，不另行计时）
    let issue_response = sample_times(warmup, n, || {
        for ch_i in ch_list.iter() {
            let (st, _m1) = sign_phase1(&c.sk, &c.pk);
            let _ = sign_phase2(&st, ch_i);
        }
        Ok(())
    })?;

    // U2（去盲）—— issue_update：与其他方案口径对齐，只计纯去盲组合，
    // 不含 unblind 内的 Y==X^y 点乘校验（校验与验签同类，见 verify 行）
    let issue_update = sample_times(warmup, n, || {
        for (us_i, m2_i) in us_list.iter().zip(msg2_list.iter()) {
            crate::credentials::schnorr::unblind_assembly(us_i, m2_i);
        }
        Ok(())
    })?;

    // show + verify（单次使用，查表 / BS1.Ver）
    let mut show_stats: Vec<f64> = Vec::new();
    let mut verify_stats: Vec<f64> = Vec::new();
    for w in 0..warmup {
        schnorr_reset_tag_pool();
        let i = (w as u32 % L) + 1;
        let show = crate::credentials::schnorr::show_index(&credential, i)?;
        crate::credentials::schnorr::verify_show(&c.pk, &show)?;
    }
    for k in 0..n {
        if cancel_requested() {
            return Err(cancel_error());
        }
        schnorr_reset_tag_pool();
        let i = (k as u32 % L) + 1;
        let t = Instant::now();
        let show = crate::credentials::schnorr::show_index(&credential, i)?;
        show_stats.push(ms(t.elapsed()));
        let t = Instant::now();
        crate::credentials::schnorr::verify_show(&c.pk, &show)?;
        verify_stats.push(ms(t.elapsed()));
    }
    let show = stats_of(show_stats);
    let verify = stats_of(verify_stats);

    let m = n.min(50).max(3);
    let ser_show = sample_times(warmup, m, || {
        let s = crate::credentials::schnorr::show_index(&credential, 1)?;
        let _x: SchnorrCredentialShow = serde_json::from_slice(
            &serde_json::to_vec(&s).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;
    let ser_cred = sample_times(warmup, m, || {
        let _x: SchnorrCredential = serde_json::from_slice(
            &serde_json::to_vec(&credential)
                .map_err(|e| ApiError::SerializationError(e.to_string()))?,
        )
        .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
        Ok(())
    })?;

    // 负例
    let mut negatives = Vec::new();
    // forge：仅计“篡改签名后验证被拒”的拒绝路径耗时
    {
        let i = (rand_u32() % L) + 1;
        let good = crate::credentials::schnorr::show_index(&credential, i)?;
        let mut bad = good.clone();
        if !bad.signature.y_prime.is_empty() {
            let l = bad.signature.y_prime.len();
            bad.signature.y_prime[l - 1] ^= 1;
        }
        let (stats, rejected_all) = rejection_stats(
            warmup,
            n,
            || {
                schnorr_reset_tag_pool();
                Ok(())
            },
            || match crate::credentials::schnorr::verify_show(&c.pk, &bad) {
                Ok(true) => Ok(false),
                _ => Ok(true), // false / Err 均视为被拒
            },
        )?;
        negatives.push(NegResult {
            name: "forge".into(),
            note: "篡改签名 y' 后仅计时验证（拒绝路径）".into(),
            rejected: rejected_all,
            stats,
        });
    }
    // replay：仅计第二次（重放拒绝）的验证耗时
    {
        let show = crate::credentials::schnorr::show_index(&credential, 1)?;
        let (stats, rejected_all) = rejection_stats(
            warmup,
            n,
            || {
                schnorr_reset_tag_pool();
                match crate::credentials::schnorr::verify_show(&c.pk, &show) {
                    Ok(true) => Ok(()),
                    _ => Ok(()),
                }
            },
            || match crate::credentials::schnorr::verify_show(&c.pk, &show) {
                Ok(_) => Ok(false),
                Err(_) => Ok(true),
            },
        )?;
        negatives.push(NegResult {
            name: "replay".into(),
            note: "同一 show 第二次 verify（仅计时重放拒绝路径）".into(),
            rejected: rejected_all,
            stats,
        });
    }
    // over_limit
    {
        let mut rejected_all = true;
        let stats = sample_times(warmup, n.min(20).max(3), || {
            match crate::credentials::schnorr::show_index(&credential, L + 1) {
                Err(_) => Ok(()),
                Ok(_) => {
                    rejected_all = false;
                    Ok(())
                }
            }
        })?;
        negatives.push(NegResult {
            name: "over_limit".into(),
            note: format!("show_credential(index=L+1={}) 应被用户端拒绝", L + 1),
            rejected: rejected_all,
            stats,
        });
    }

    let sizes = schnorr_sizes(&c, L, &credential)?;

    Ok(CaseResult {
        id: "sch-p256".into(),
        label: "Schnorr(P-256)".into(),
        security: "盲 Schnorr（P-256 ≈128bit）；階段摺疊：issue_request=U1, issue_response=S1+S2, issue_update=U2"
            .into(),
        usage_limit: L,
        keygen,
        issue_request,
        issue_response,
        issue_update,
        show,
        verify,
        serialize_rt: vec![
            ("credential".into(), ser_cred),
            ("show".into(), ser_show),
        ],
        negatives,
        sizes,
    })
}

fn schnorr_sizes(
    c: &SchCase,
    L: u32,
    cred: &SchnorrCredential,
) -> ApiResult<Vec<ArtifactSize>> {
    let show = crate::credentials::schnorr::show_index(cred, 1)?;
    let l = L as u64;
    let mut out = Vec::new();
    out.push(ArtifactSize {
        artifact: "pk".into(),
        theoretical: crate::credentials::schnorr::POINT_BYTES as u64,
        theory_note: format!(
            "1×P 点 {}B（P-256 压缩）",
            crate::credentials::schnorr::POINT_BYTES
        ),
        actual_json: serde_json::to_vec(&c.pk).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "sk".into(),
        theoretical: crate::credentials::schnorr::SCALAR_BYTES as u64,
        theory_note: "1×scalar 32B（x）".into(),
        actual_json: serde_json::to_vec(&c.sk).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "user_sk".into(),
        theoretical: 0,
        theory_note: "用户无持久私钥（盲化随机数按次生成，0B）".into(),
        actual_json: 0,
    });
    out.push(ArtifactSize {
        artifact: "issue_request".into(),
        theoretical: l * 32,
        theory_note: format!("折叠：U1 输入 = 每 token 消息 32B × L={l}"),
        actual_json: 0,
    });
    out.push(ArtifactSize {
        artifact: "issue_response".into(),
        theoretical: l * (2 * crate::credentials::schnorr::POINT_BYTES as u64 + 2 * 32),
        theory_note: format!(
            "折叠：S1 输出 msg1(A,Y)=2×{}B + S2 输出 msg2(s,y)=2×32B，按 token 估算 ×L={l}",
            crate::credentials::schnorr::POINT_BYTES
        ),
        actual_json: 0,
    });
    out.push(ArtifactSize {
        artifact: "credential".into(),
        theoretical: l * (32 + 3 * 32),
        theory_note: format!("L={l} 份 × [消息32B + 签名(c',s',y') 3×32B]"),
        actual_json: serde_json::to_vec(cred).map(|b| b.len() as u64).unwrap_or(0),
    });
    out.push(ArtifactSize {
        artifact: "show".into(),
        theoretical: 32 + 3 * 32,
        theory_note: "消息32B + 签名(c',s',y') 96B".into(),
        actual_json: serde_json::to_vec(&show).map(|b| b.len() as u64).unwrap_or(0),
    });
    Ok(out)
}

// 统一入口
// =====================================================================

/// 支持的 case 标识与描述
pub(crate) fn bench_cases() -> Vec<(&'static str, &'static str)> {
    vec![
        ("bbs-381", "BBS / BLS12-381"),
        ("rsa-2048", "RSA-2048"),
        ("rsa-3072", "RSA-3072"),
        ("cl-2048", "CL n≈2048"),
        ("cl-3072", "CL n≈3072"),
        ("sch-p256", "Schnorr (P-256)"),
    ]
}

/// 对某个 case 跑完整一轮（阶段计时 + 负例 + 空间），L=usage_limit。
///
/// n: 每个阶段采样次数（默认 100）；keygen_n: keygen 采样次数（可单独调低）。
pub(crate) fn run_bench_case(
    case: &str,
    L: u32,
    n: usize,
    keygen_n: usize,
    warmup: usize,
) -> ApiResult<CaseResult> {
    if L == 0 {
        return Err(ApiError::InvalidParameter("L must be >= 1".into()));
    }
    let n = n.max(1);
    let keygen_n = keygen_n.max(1);
    let warmup = warmup.max(1);
    match case {
        "bbs-381" => run_bbs_case(L, n, keygen_n, warmup),
        "rsa-2048" => run_rsa_case(2048, L, n, keygen_n, warmup),
        "rsa-3072" => run_rsa_case(3072, L, n, keygen_n, warmup),
        "cl-2048" => run_cl_case(1024, L, n, keygen_n, warmup),
        "cl-3072" => run_cl_case(1536, L, n, keygen_n, warmup),
        "sch-p256" => run_schnorr_case(L, n, keygen_n, warmup),
        _ => Err(ApiError::InvalidParameter(format!(
            "unknown bench case: {case}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_smoke_all_cases() {
        // 极小参数冒烟：验证统一驱动、负例与空间测量可跑通
        for (case, _label) in bench_cases() {
            let r = run_bench_case(case, 5, 3, 1, 1).unwrap_or_else(|e| panic!("{case}: {e}"));
            assert!(r.issue_request.mean_ms >= 0.0, "{case}");
            assert!(r.issue_update.mean_ms >= 0.0, "{case}");
            assert!(r.show.mean_ms > 0.0, "{case}");
            assert!(r.verify.mean_ms > 0.0, "{case}");
            assert_eq!(r.sizes.len(), 7, "{case}");
            for s in &r.sizes {
                assert!(s.theory_note.contains("B") || s.theory_note.contains("b"), "{case}");
            }
            for neg in &r.negatives {
                if neg.name == "forge" || neg.name == "replay" || neg.name == "over_limit" {
                    assert!(neg.rejected, "{case} {neg:?}");
                }
            }
        }
    }
}

