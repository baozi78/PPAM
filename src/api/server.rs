use axum::extract::{Json, State};
use axum::{Router, debug_handler, routing};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use tokio::sync::RwLock;

use crate::app::AppState;
use crate::app::error::{ApiError, ApiResult};
use crate::app::response::ApiResponse;
use crate::credentials::bbs::{self, BBSPublicKey, BBSScheme, BBSSecretKey};
use crate::credentials::cl::{self, CLPublicKey, CLScheme, CLSecretKey};
use crate::credentials::rsa::{self, RSAPublicKey, RSAScheme, RSASecretKey};
use crate::credentials::schnorr::{self as schnorr, SchnorrPublicKey, SchnorrSecretKey};
use crate::credentials::tag_pood::TagPool;
use crate::credentials::traits::AnonymousCredentialScheme;
use crate::entity::tokentype::TokenType;
use std::time::{SystemTime, UNIX_EPOCH, Instant};

const POOL_FILE_PATH: &str = "data/pool.json";
const EVENTS_FILE_PATH: &str = "data/server_events.json";
const TXN_FILE_PATH: &str = "data/transactions.json";
const USERS_FILE_PATH: &str = "data/users.json";

fn resolve_path(path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(p)
    }
}

#[derive(Clone, Debug)]
pub struct ServerKeys {
    pub bbs_pk: BBSPublicKey,
    pub bbs_sk: BBSSecretKey,
    pub cl_pk: CLPublicKey,
    pub cl_sk: CLSecretKey,
    pub rsa_pk: RSAPublicKey,
    pub rsa_sk: RSASecretKey,
    pub schnorr_pk: SchnorrPublicKey,
    pub schnorr_sk: SchnorrSecretKey,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
struct PoolJson {
    #[serde(default)]
    pub bbs: Vec<Vec<u8>>,
    #[serde(default)]
    pub cl: Vec<Vec<u8>>,
    #[serde(default)]
    pub rsa: Vec<RsaPoolEntry>,
    #[serde(default)]
    pub schnorr: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RsaPoolEntry {
    pub pk_hex: String,
    pub pool: TagPool,
}

static SERVER_KEYS: LazyLock<RwLock<Option<ServerKeys>>> = LazyLock::new(|| RwLock::new(None));

/// 全局 IO 串行锁：users.json / pool.json / transactions.json / server_events.json
/// 等“整文件读-改-写”操作的临界区（先拿锁，不再嵌套加锁）。
pub(crate) static IO_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

pub(crate) async fn lock_io() -> tokio::sync::MutexGuard<'static, ()> {
    IO_LOCK.lock().await
}

pub fn create_router() -> Router<AppState> {
    Router::new()
        .route("/status", routing::get(get_status))
        .route("/events", routing::get(list_events))
        .route("/reset", routing::post(reset_all))
        .route("/issue_response", routing::post(issue_response))
        .route("/verify", routing::post(verify_credential))
}

pub async fn init_server_state() -> anyhow::Result<()> {
    let keys = crate::config::fixed_keys::fixed_server_keys()
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
    {
        let mut guard = SERVER_KEYS.write().await;
        *guard = Some(keys);
    }
    let pool_path = resolve_path(POOL_FILE_PATH);
    if pool_path.exists() {
        if let Ok(pool_json) = read_json_struct::<PoolJson, _>(&pool_path) {
            apply_pool_json(&pool_json)?;
        }
    } else {
        write_json_struct(&pool_path, &PoolJson::default())?;
    }
    Ok(())
}

pub(crate) async fn get_server_keys() -> ApiResult<ServerKeys> {
    if let Some(keys) = SERVER_KEYS.read().await.clone() {
        return Ok(keys);
    }
    let keys = crate::config::fixed_keys::fixed_server_keys()
        .map_err(|e| ApiError::Other(e.to_string()))?;
    let mut guard = SERVER_KEYS.write().await;
    *guard = Some(keys.clone());
    Ok(keys)
}

#[derive(Debug, Serialize)]
struct StatusResponse {
    pub server_json_exists: bool,
    pub pool_json_exists: bool,
    pub pool_bbs_used: usize,
    pub pool_cl_used: usize,
    pub pool_rsa_keys: usize,
    pub pool_schnorr_used: usize,
}

#[derive(Debug, Deserialize)]
pub struct ResetPayload {
    /// "server"：清空服务器运行数据（pool/events）；"all"：再清空全部用户（账本匿名保留）
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerEvent {
    pub token_type: TokenType,
    /// "issue" 或 "verify"
    pub status: String,
    /// 毫秒时间戳
    pub time: u64,
    /// 本次操作耗时（毫秒）
    pub duration_ms: u32,
    /// 操作后该类型的token数量（依据tag池或条目计数）
    pub count: u32,
}

fn events_path() -> PathBuf {
    resolve_path(EVENTS_FILE_PATH)
}

fn read_events() -> anyhow::Result<Vec<ServerEvent>> {
    let path = events_path();
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = std::fs::read_to_string(&path)?;
    let list: Vec<ServerEvent> = serde_json::from_str(&content)?;
    Ok(list)
}

fn write_events(list: &[ServerEvent]) -> anyhow::Result<()> {
    let path = events_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(list)?;
    std::fs::write(&path, json)?;
    Ok(())
}

pub(crate) fn append_event(ev: ServerEvent) -> anyhow::Result<()> {
    let mut list = read_events().unwrap_or_default();
    list.push(ev);
    write_events(&list)
}

#[debug_handler]
pub async fn list_events() -> ApiResult<ApiResponse<Vec<ServerEvent>>> {
    let list = read_events().unwrap_or_default();
    Ok(ApiResponse::ok("ok", Some(list)))
}

#[debug_handler]
pub async fn get_status() -> ApiResult<ApiResponse<StatusResponse>> {
    let pool_json_exists = resolve_path(POOL_FILE_PATH).exists();

    let pool_bbs_used = bbs::get_tag_pool_bytes().len();
    let pool_cl_used = cl::get_tag_pool_bytes().len();
    let pool_rsa_keys = rsa::export_tag_pools().len();
    let pool_schnorr_used = schnorr::get_tag_pool_bytes().len();

    Ok(ApiResponse::ok(
        "ok",
        Some(StatusResponse {
            server_json_exists: false, // 密钥为代码内置（TEST-ONLY），不再使用 server.json
            pool_json_exists,
            pool_bbs_used,
            pool_cl_used,
            pool_rsa_keys,
            pool_schnorr_used,
        }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct IssueResponsePayload {
    pub token_type: TokenType,
    pub request: serde_json::Value,
}

#[debug_handler]
pub async fn issue_response(
    Json(payload): Json<IssueResponsePayload>,
) -> ApiResult<ApiResponse<serde_json::Value>> {
    let _io = lock_io().await;
    let start = Instant::now();
    let keys = get_server_keys().await?;
    let pool_path = resolve_path(POOL_FILE_PATH);
    if !pool_path.exists() {
        write_json_struct(&pool_path, &PoolJson::default())
            .map_err(|e| ApiError::Other(e.to_string()))?;
    }
    match payload.token_type {
        TokenType::BBS => {
            let req: <BBSScheme as AnonymousCredentialScheme>::IssueRequest =
                serde_json::from_value(payload.request)
                    .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
            let resp = BBSScheme::issue_response(&keys.bbs_pk, &keys.bbs_sk, &req)?;
            let value = serde_json::to_value(resp)
                .map_err(|e| ApiError::SerializationError(e.to_string()))?;
            let duration_ms = (start.elapsed().as_secs_f64() * 1000.0) as u32;
            let count = 1;
            let _ = append_event(ServerEvent {
                token_type: TokenType::BBS,
                status: "issue".to_string(),
                time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64,
                duration_ms,
                count,
            });
            Ok(ApiResponse::ok("ok", Some(value)))
        }
        TokenType::CL => {
            let req: <CLScheme as AnonymousCredentialScheme>::IssueRequest =
                serde_json::from_value(payload.request)
                    .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
            let resp = CLScheme::issue_response(&keys.cl_pk, &keys.cl_sk, &req)?;
            let value = serde_json::to_value(resp)
                .map_err(|e| ApiError::SerializationError(e.to_string()))?;
            let duration_ms = (start.elapsed().as_secs_f64() * 1000.0) as u32;
            let count = 1;
            let _ = append_event(ServerEvent {
                token_type: TokenType::CL,
                status: "issue".to_string(),
                time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64,
                duration_ms,
                count,
            });
            Ok(ApiResponse::ok("ok", Some(value)))
        }
        TokenType::RsaBlind => {
            let req: <RSAScheme as AnonymousCredentialScheme>::IssueRequest =
                serde_json::from_value(payload.request)
                    .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
            let resp = RSAScheme::issue_response(&keys.rsa_pk, &keys.rsa_sk, &req)?;
            let value = serde_json::to_value(resp)
                .map_err(|e| ApiError::SerializationError(e.to_string()))?;
            let duration_ms = (start.elapsed().as_secs_f64() * 1000.0) as u32;
            let count = 1;
            let _ = append_event(ServerEvent {
                token_type: TokenType::RsaBlind,
                status: "issue".to_string(),
                time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64,
                duration_ms,
                count,
            });
            Ok(ApiResponse::ok("ok", Some(value)))
        }
        _ => Err(ApiError::Biz("unsupported token_type".to_string())),
    }
}

#[derive(Debug, Deserialize)]
pub struct VerifyPayload {
    pub token_type: TokenType,
    pub show: serde_json::Value,
}

#[debug_handler]
pub async fn verify_credential(Json(payload): Json<VerifyPayload>) -> ApiResult<ApiResponse<bool>> {
    let _io = lock_io().await;
    let ok = verify_credential_core(payload, true).await?;
    Ok(ApiResponse::ok("ok", Some(ok)))
}

/// verifier 内核（不持有 IO 锁，也不判定是否记录事件；由调用方保证串行）。
/// `record_event`：endpoint 传 true 记录 verify 事件；spend 批量消耗时传 false，
/// 由 spend 在整批成功后统一记录，避免中途失败留下“幻影事件”。
pub(crate) async fn verify_credential_core(
    payload: VerifyPayload,
    record_event: bool,
) -> ApiResult<bool> {
    let start = Instant::now();
    let pool_path = resolve_path(POOL_FILE_PATH);
    if !pool_path.exists() {
        write_json_struct(&pool_path, &PoolJson::default())
            .map_err(|e| ApiError::Other(e.to_string()))?;
    }
    let keys = get_server_keys().await?;
    let pool_json =
        read_json_struct::<PoolJson, _>(&pool_path).map_err(|e| ApiError::Other(e.to_string()))?;
    apply_pool_json(&pool_json).map_err(|e| ApiError::Other(e.to_string()))?;

    let ok = match payload.token_type {
        TokenType::BBS => {
            let show: <BBSScheme as AnonymousCredentialScheme>::CredentialShow =
                serde_json::from_value(payload.show)
                    .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
            BBSScheme::verify_credential(&keys.bbs_pk, &show)?
        }
        TokenType::CL => {
            let show: <CLScheme as AnonymousCredentialScheme>::CredentialShow =
                serde_json::from_value(payload.show)
                    .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
            CLScheme::verify_credential(&keys.cl_pk, &show)?
        }
        TokenType::RsaBlind => {
            let show: <RSAScheme as AnonymousCredentialScheme>::CredentialShow =
                serde_json::from_value(payload.show)
                    .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
            RSAScheme::verify_credential(&keys.rsa_pk, &show)?
        }
        TokenType::Schnorr => {
            let show: crate::credentials::schnorr::SchnorrCredentialShow =
                serde_json::from_value(payload.show)
                    .map_err(|e| ApiError::DeserializationError(e.to_string()))?;
            schnorr::verify_show(&keys.schnorr_pk, &show)?
        }
        _ => return Err(ApiError::Biz("unsupported token_type".to_string())),
    };

    let updated = collect_pool_json();
    write_json_struct(&pool_path, &updated).map_err(|e| ApiError::Other(e.to_string()))?;

    if record_event {
        let duration_ms = (start.elapsed().as_secs_f64() * 1000.0) as u32;
        let count = 1;
        let _ = append_event(ServerEvent {
            token_type: payload.token_type,
            status: "verify".to_string(),
            time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64,
            duration_ms,
            count,
        });
    }
    Ok(ok)
}

/// 供批量消耗（user::spend_tokens，调用方已持 IO 锁）内部验证使用：
/// 不重复加锁、不逐条记录 verify 事件。
pub(crate) async fn verify_show(token_type: TokenType, show: serde_json::Value) -> ApiResult<bool> {
    verify_credential_core(VerifyPayload { token_type, show }, false).await
}

#[debug_handler]
pub async fn reset_all(
    State(state): State<AppState>,
    Json(payload): Json<ResetPayload>,
) -> ApiResult<ApiResponse<()>> {
    let _io = lock_io().await;
    // 密钥为代码内置固定密钥（TEST-ONLY）：两种注销都不删除公私钥，仅清运行数据。
    // 清空内存中的池与事件计数
    bbs::reset_tag_pool();
    cl::reset_tag_pool();
    rsa::reset_tag_pools();
    schnorr::reset_tag_pool();

    let pool_path = resolve_path(POOL_FILE_PATH);
    let txn_path = resolve_path(TXN_FILE_PATH);
    let events_path = resolve_path(EVENTS_FILE_PATH);
    let users_path = resolve_path(USERS_FILE_PATH);

    // 服务端运行数据：pool（已用 tag）与 events 清空（写回空结构，不删除文件）
    write_json_struct(&pool_path, &PoolJson::default()).map_err(|e| ApiError::Other(e.to_string()))?;
    let empty_events: Vec<ServerEvent> = Vec::new();
    write_json_struct(&events_path, &empty_events).map_err(|e| ApiError::Other(e.to_string()))?;

    if payload.scope == "all" {
        // 注销全部用户与服务器：清空 users；账本交易保留但身份匿名化
        let empty_users: Vec<crate::entity::user::User> = Vec::new();
        write_json_struct(&users_path, &empty_users).map_err(|e| ApiError::Other(e.to_string()))?;
        let mut txns: Vec<crate::entity::transaction::Transaction> =
            read_json_struct(&txn_path).unwrap_or_default();
        for t in txns.iter_mut() {
            t.username = "anonymous".to_string();
        }
        write_json_struct(&txn_path, &txns).map_err(|e| ApiError::Other(e.to_string()))?;
        {
            let mut cache = state.user_cache.write().await;
            cache.clear();
        }
    }
    // 注销服务器：保留 users 与 transactions（另一侧记录保留）
    Ok(ApiResponse::ok("reset", None))
}

// ---------- 池快照/恢复（供批量消耗失败回滚） ----------
pub(crate) struct PoolSnapshot {
    pub bbs: Vec<Vec<u8>>,
    pub cl: Vec<Vec<u8>>,
    pub rsa: std::collections::HashMap<Vec<u8>, TagPool>,
    pub schnorr: Vec<Vec<u8>>,
}

pub(crate) fn snapshot_pools() -> PoolSnapshot {
    PoolSnapshot {
        bbs: bbs::get_tag_pool_bytes(),
        cl: cl::get_tag_pool_bytes(),
        rsa: rsa::export_tag_pools(),
        schnorr: schnorr::get_tag_pool_bytes(),
    }
}

pub(crate) fn restore_pools(snap: &PoolSnapshot) {
    bbs::set_tag_pool_bytes(snap.bbs.clone());
    cl::set_tag_pool_bytes(snap.cl.clone());
    rsa::import_tag_pools(snap.rsa.clone());
    schnorr::set_tag_pool_bytes(snap.schnorr.clone());
}

pub(crate) fn persist_pool_now() -> anyhow::Result<()> {
    let updated = collect_pool_json();
    write_json_struct(&resolve_path(POOL_FILE_PATH), &updated)
}

fn apply_pool_json(pool: &PoolJson) -> anyhow::Result<()> {
    bbs::set_tag_pool_bytes(pool.bbs.clone());
    cl::set_tag_pool_bytes(pool.cl.clone());
    schnorr::set_tag_pool_bytes(pool.schnorr.clone());
    let mut rsa_pools = std::collections::HashMap::new();
    for entry in &pool.rsa {
        let pk_bytes = hex_decode(&entry.pk_hex)?;
        rsa_pools.insert(pk_bytes, entry.pool.clone());
    }
    rsa::import_tag_pools(rsa_pools);
    Ok(())
}

fn collect_pool_json() -> PoolJson {
    let rsa_entries = rsa::export_tag_pools()
        .into_iter()
        .map(|(pk_bytes, pool)| RsaPoolEntry {
            pk_hex: hex_encode(&pk_bytes),
            pool,
        })
        .collect::<Vec<_>>();

    PoolJson {
        bbs: bbs::get_tag_pool_bytes(),
        cl: cl::get_tag_pool_bytes(),
        rsa: rsa_entries,
        schnorr: schnorr::get_tag_pool_bytes(),
    }
}

fn read_json_struct<T: for<'de> Deserialize<'de>, P: AsRef<Path>>(path: P) -> anyhow::Result<T> {
    let content = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&content)?)
}

fn write_json_struct<T: Serialize, P: AsRef<Path>>(path: P, value: &T) -> anyhow::Result<()> {
    let path_obj = path.as_ref();
    if let Some(parent) = path_obj.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if !path_obj.exists() {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path_obj)?;
        file.write_all(b"{}")?;
        file.flush()?;
    }
    let json = serde_json::to_string_pretty(value)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path_obj)?;
    file.write_all(json.as_bytes())?;
    file.flush()?;
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(anyhow::anyhow!("invalid hex length"));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> anyhow::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(anyhow::anyhow!("invalid hex char")),
    }
}
