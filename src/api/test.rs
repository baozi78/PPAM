use axum::{Router, debug_handler, extract::Json, routing};
use serde::{Deserialize, Serialize};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::Instant;
use sysinfo::System;

use crate::app::AppState;
use crate::app::error::{ApiError, ApiResult};
use crate::app::response::ApiResponse;

pub fn create_router() -> Router<AppState> {
    Router::new()
        .route("/bench", routing::post(bench))
        .route("/bench/run", routing::post(bench_run))
        .route("/bench/progress", routing::get(bench_progress))
        .route("/bench/result", routing::get(bench_result))
        .route("/bench/cases", routing::get(bench_cases_list))
        .route("/bench/cancel", routing::post(bench_cancel))
        .route("/system/info", routing::get(get_system_info))
}

#[derive(Debug, Deserialize)]
pub struct BenchRequest {
    pub group_id: String,
    pub op: String,
    pub amount: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct BenchResult {
    pub duration_ms: Option<f64>,
    pub user_ms: Option<f64>,
    pub issuer_ms: Option<f64>,
}

#[debug_handler]
pub async fn bench(Json(req): Json<BenchRequest>) -> ApiResult<ApiResponse<BenchResult>> {
    let scheme = match req.group_id.as_str() {
        "g1" => "bbs",
        "g2" => "cl",
        "g3" => "rsa",
        _ => "bbs",
    }
    .to_string();
    let op = req.op;
    let amount = req.amount.unwrap_or(1).max(1);

    let result = tokio::task::spawn_blocking(move || match (scheme.as_str(), op.as_str()) {
        ("bbs", "init") => Ok(BenchResult {
            duration_ms: Some(crate::test::benchmark_bbs_init()?),
            user_ms: None,
            issuer_ms: None,
        }),
        ("bbs", "keygen") => Ok(BenchResult {
            duration_ms: Some(crate::test::benchmark_bbs_keygen()?),
            user_ms: None,
            issuer_ms: None,
        }),
        ("bbs", "generate") => {
            let (user_ms, issuer_ms) = crate::test::benchmark_bbs_generate(amount)?;
            Ok(BenchResult {
                duration_ms: None,
                user_ms: Some(user_ms),
                issuer_ms: Some(issuer_ms),
            })
        }
        ("bbs", "consume") => {
            let (user_ms, issuer_ms) = crate::test::benchmark_bbs_consume(amount)?;
            Ok(BenchResult {
                duration_ms: None,
                user_ms: Some(user_ms),
                issuer_ms: Some(issuer_ms),
            })
        }
        ("cl", "init") => Ok(BenchResult {
            duration_ms: Some(crate::test::benchmark_cl_init()?),
            user_ms: None,
            issuer_ms: None,
        }),
        ("cl", "keygen") => Ok(BenchResult {
            duration_ms: Some(crate::test::benchmark_cl_keygen()?),
            user_ms: None,
            issuer_ms: None,
        }),
        ("cl", "generate") => {
            let (user_ms, issuer_ms) = crate::test::benchmark_cl_generate(amount)?;
            Ok(BenchResult {
                duration_ms: None,
                user_ms: Some(user_ms),
                issuer_ms: Some(issuer_ms),
            })
        }
        ("cl", "consume") => {
            let (user_ms, issuer_ms) = crate::test::benchmark_cl_consume(amount)?;
            Ok(BenchResult {
                duration_ms: None,
                user_ms: Some(user_ms),
                issuer_ms: Some(issuer_ms),
            })
        }
        ("rsa", "init") => Ok(BenchResult {
            duration_ms: Some(crate::test::benchmark_rsa_init()?),
            user_ms: None,
            issuer_ms: None,
        }),
        ("rsa", "keygen") => Ok(BenchResult {
            duration_ms: Some(crate::test::benchmark_rsa_keygen()?),
            user_ms: None,
            issuer_ms: None,
        }),
        ("rsa", "generate") => {
            let (user_ms, issuer_ms) = crate::test::benchmark_rsa_generate(amount)?;
            Ok(BenchResult {
                duration_ms: None,
                user_ms: Some(user_ms),
                issuer_ms: Some(issuer_ms),
            })
        }
        ("rsa", "consume") => {
            let (user_ms, issuer_ms) = crate::test::benchmark_rsa_consume(amount)?;
            Ok(BenchResult {
                duration_ms: None,
                user_ms: Some(user_ms),
                issuer_ms: Some(issuer_ms),
            })
        }
        (_, op) => Err(ApiError::InvalidParameter(format!(
            "unsupported bench op: {}",
            op
        ))),
    })
    .await
    .map_err(|e| ApiError::Other(e.to_string()))??;

    Ok(ApiResponse::ok("ok", Some(result)))
}

#[derive(Debug, Serialize, Clone)]
pub struct SystemInfo {
    pub cpu_brand: Option<String>,
    pub physical_cores: Option<usize>,
    pub total_memory_bytes: u64,
    /// 编译 profile：release / debug（debug 结果不可横向对比）
    pub profile: String,
    pub pkg_version: String,
    pub rustc_version: String,
}

static SYSTEM_INFO: OnceLock<SystemInfo> = OnceLock::new();

fn rustc_version() -> String {
    std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn build_system_info() -> SystemInfo {
    let mut sys = System::new_all();
    sys.refresh_all();

    let cpu_brand = sys.cpus().first().map(|c| c.brand().to_string());
    let profile = if cfg!(debug_assertions) {
        "debug".to_string()
    } else {
        "release".to_string()
    };

    SystemInfo {
        cpu_brand,
        physical_cores: sys.physical_core_count(),
        total_memory_bytes: sys.total_memory(),
        profile,
        pkg_version: env!("CARGO_PKG_VERSION").to_string(),
        rustc_version: rustc_version(),
    }
}

/// 供 /system/info 与 bench meta 共用（惰性初始化一次）
pub(crate) fn ensure_system_info() -> SystemInfo {
    SYSTEM_INFO.get_or_init(build_system_info).clone()
}

#[debug_handler]
pub async fn get_system_info() -> ApiResult<ApiResponse<SystemInfo>> {
    Ok(ApiResponse::ok("ok", Some(ensure_system_info())))
}

// =====================================================================
// 统一基准任务（run / progress / result）—— 全局串行，避免并发干扰
// =====================================================================

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BenchRunMeta {
    pub profile: String,
    pub pkg_version: String,
    pub rustc_version: String,
    pub cpu_brand: Option<String>,
    pub physical_cores: Option<usize>,
    pub total_memory_bytes: u64,
    pub timestamp_ms: u64,
    pub cases: Vec<String>,
    pub l_values: Vec<u32>,
    pub samples: usize,
    pub keygen_samples: usize,
    pub warmup: usize,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BenchOutcome {
    pub meta: BenchRunMeta,
    pub elapsed_ms: f64,
    pub results: Vec<crate::test::bench::CaseResult>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BenchProgress {
    pub running: bool,
    pub total: usize,
    pub done: usize,
    pub stage: String,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct BenchJobState {
    running: bool,
    total: usize,
    done: usize,
    stage: String,
    last_error: Option<String>,
    result: Option<BenchOutcome>,
}

static BENCH_JOB: LazyLock<Mutex<BenchJobState>> = LazyLock::new(|| Mutex::new(BenchJobState::default()));

#[derive(Debug, Deserialize)]
pub struct BenchRunRequest {
    /// 支持的 case：bbs-381 / rsa-2048 / rsa-3072 / cl-2048 / cl-3072（缺省为全部）
    pub cases: Option<Vec<String>>,
    /// usage_limit 取值列表（1..=5000，缺省 [100]）
    #[serde(default = "default_l_values")]
    pub l_values: Vec<u32>,
    /// 每个阶段采样次数（默认 100）
    #[serde(default = "default_samples")]
    pub samples: u32,
    /// keygen 采样次数（可单独调低，默认 20）
    #[serde(default = "default_keygen_samples")]
    pub keygen_samples: u32,
    /// 预热次数（默认 3）
    #[serde(default = "default_warmup")]
    pub warmup: u32,
}

fn default_l_values() -> Vec<u32> {
    vec![100]
}
fn default_samples() -> u32 {
    100
}
fn default_keygen_samples() -> u32 {
    20
}
fn default_warmup() -> u32 {
    3
}

fn bench_job_snapshot() -> BenchProgress {
    let j = BENCH_JOB.lock().unwrap();
    BenchProgress {
        running: j.running,
        total: j.total,
        done: j.done,
        stage: j.stage.clone(),
        last_error: j.last_error.clone(),
    }
}

#[debug_handler]
pub async fn bench_progress() -> ApiResult<ApiResponse<BenchProgress>> {
    Ok(ApiResponse::ok("ok", Some(bench_job_snapshot())))
}

/// 最近一次完整结果（完成后返回 outcome；运行中返回 pending）
#[debug_handler]
pub async fn bench_result() -> ApiResult<ApiResponse<Option<BenchOutcome>>> {
    let j = BENCH_JOB.lock().unwrap();
    let (msg, data) = if j.running {
        ("pending", None)
    } else if let Some(ref r) = j.result {
        (
            if j.last_error.is_some() { "error" } else { "ok" },
            Some(Some(r.clone())),
        )
    } else {
        ("pending", None)
    };
    Ok(ApiResponse::ok(msg, data))
}

#[debug_handler]
pub async fn bench_cases_list() -> ApiResult<ApiResponse<Vec<(String, String)>>> {
    let list = crate::test::bench::bench_cases()
        .into_iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    Ok(ApiResponse::ok("ok", Some(list)))
}

#[debug_handler]
pub async fn bench_run(Json(req): Json<BenchRunRequest>) -> ApiResult<ApiResponse<BenchProgress>> {
    // 1. 校验参数
    let supported: Vec<String> = crate::test::bench::bench_cases()
        .into_iter()
        .map(|(a, _)| a.to_string())
        .collect();
    let cases = req.cases.clone().unwrap_or_else(|| supported.clone());
    for c in &cases {
        if !supported.contains(c) {
            return Err(ApiError::InvalidParameter(format!("unknown case: {c}")));
        }
    }
    let l_values = if req.l_values.is_empty() {
        default_l_values()
    } else {
        req.l_values.clone()
    };
    for &l in &l_values {
        if l == 0 || l > 5000 {
            return Err(ApiError::InvalidParameter(format!("l_values must be in 1..=5000, got {l}")));
        }
    }
    let samples = req.samples.clamp(1, 5000) as usize;
    let keygen_samples = req.keygen_samples.clamp(1, 200) as usize;
    let warmup = req.warmup.clamp(1, 20) as usize;

    // 2. 检查是否已有任务在跑（全局串行）
    {
        let mut job = BENCH_JOB.lock().unwrap();
        if job.running {
            return Err(ApiError::Biz("bench job already running, wait for it".into()));
        }
        job.running = true;
        job.total = cases.len() * l_values.len();
        job.done = 0;
        job.stage = "starting".to_string();
        job.last_error = None;
        job.result = None;
    }
    // 测量互斥：与场景任务互斥（两者共用方案标签池）
    if !crate::test::bench::try_claim_meas() {
        {
            let mut job = BENCH_JOB.lock().unwrap();
            job.running = false;
        }
        return Err(ApiError::Biz(
            "a measurement job (benchmark or scenario) is already running".into(),
        ));
    }
    crate::test::bench::reset_bench_cancel();

    // 3. 后台串行执行（阻塞线程），进度写入全局状态
    let _handle = tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let info = ensure_system_info();
        let meta = BenchRunMeta {
            profile: info.profile.clone(),
            pkg_version: info.pkg_version.clone(),
            rustc_version: info.rustc_version.clone(),
            cpu_brand: info.cpu_brand.clone(),
            physical_cores: info.physical_cores,
            total_memory_bytes: info.total_memory_bytes,
            timestamp_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            cases: cases.clone(),
            l_values: l_values.clone(),
            samples,
            keygen_samples,
            warmup,
        };

        let mut results = Vec::new();
        let mut fatal: Option<String> = None;

        'outer: for case in &cases {
            for &l in &l_values {
                {
                    let mut job = BENCH_JOB.lock().unwrap();
                    job.stage = format!("{case} L={l} 运行中");
                }
                match crate::test::bench::run_bench_case(case, l, samples, keygen_samples, warmup) {
                    Ok(r) => results.push(r),
                    Err(e) => {
                        fatal = Some(format!("{case} L={l}: {e}"));
                        break 'outer;
                    }
                }
                {
                    let mut job = BENCH_JOB.lock().unwrap();
                    job.done += 1;
                }
            }
        }

        let cancelled = crate::test::bench::cancel_requested();
        let outcome = BenchOutcome {
            meta,
            elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
            results,
        };

        let mut job = BENCH_JOB.lock().unwrap();
        job.running = false;
        if cancelled {
            // 用户停止/刷新：不发布不完整结果
            job.last_error = Some("benchmark cancelled by user".into());
            job.stage = "cancelled".into();
            job.result = None;
        } else {
            job.last_error = fatal.clone();
            job.stage = if fatal.is_some() { "failed".into() } else { "done".into() };
            job.result = Some(outcome);
        }
        drop(job);
        crate::test::bench::release_meas();
    });

    Ok(ApiResponse::ok("started", Some(bench_job_snapshot())))
}

/// 请求停止当前基准任务（后台轮询时尽快中断；若在单次长步骤中需等该步结束）
#[debug_handler]
pub async fn bench_cancel() -> ApiResult<ApiResponse<BenchProgress>> {
    crate::test::bench::cancel_benchmark();
    Ok(ApiResponse::ok("cancelling", Some(bench_job_snapshot())))
}
