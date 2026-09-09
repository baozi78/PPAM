use crate::app::AppState;
use crate::app::error::{ApiError, ApiResult};
use crate::app::response::ApiResponse;
use crate::app::utils::{hash_password, read_json_file, verify_password, write_json_file};
use crate::entity::token::{Token, TokenData};
use crate::entity::tokentype::TokenType;
use crate::entity::transaction::Transaction;
use crate::entity::user::{LoginRequest, RegisterRequest, User, UserResponse};
use axum::extract::{Json, Path, State};
use axum::{Router, debug_handler, routing};
use serde::Deserialize;
use std::time::Instant;
use uuid::Uuid;

const USER_FILE_PATH: &str = "data/users.json";
pub fn create_router() -> Router<AppState> {
    Router::new()
        .route("/", routing::get(list_users).post(register_user))
        .route("/auth", routing::post(auth_user))
        .route("/types", routing::get(list_token_types))
        .route("/{username}", routing::get(get_user_by_username))
        .route("/id/{id}", routing::get(get_user_by_id).put(update_user))
        .route("/{username}/tokens", routing::post(add_user_token_group))
        .route("/{username}/transactions", routing::get(get_transactions))
        .route("/{username}/mint", routing::post(mint_tokens))
        .route("/{username}/spend", routing::post(spend_tokens))
        .route("/{username}/deregister", routing::post(deregister_user))
}

/// 用户响应附带默认返回的服务端公钥（TEST-ONLY 固定密钥）
async fn user_response_with_keys(user: &User) -> ApiResult<UserResponse> {
    let mut resp = UserResponse::from(user);
    let keys = crate::api::server::get_server_keys().await?;
    resp.server_public_keys = Some(serde_json::json!({
        "bbs": serde_json::to_value(&keys.bbs_pk).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        "cl": serde_json::to_value(&keys.cl_pk).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        "rsa": serde_json::to_value(&keys.rsa_pk).map_err(|e| ApiError::SerializationError(e.to_string()))?,
        "schnorr": serde_json::to_value(&keys.schnorr_pk).map_err(|e| ApiError::SerializationError(e.to_string()))?,
    }));
    Ok(resp)
}

#[derive(Debug, Deserialize)]
pub struct DeregisterRequest {
    pub password: String,
}

/// 注销（删除）本登录用户：删除用户与本地钱包；账本交易保留但身份匿名为 anonymous
#[debug_handler]
pub async fn deregister_user(
    State(state): State<AppState>,
    Path(username): Path<String>,
    Json(req): Json<DeregisterRequest>,
) -> ApiResult<ApiResponse<()>> {
    let _io = crate::api::server::lock_io().await;
    let hash = state
        .user_cache
        .read()
        .await
        .get(&username)
        .cloned()
        .ok_or_else(|| ApiError::UserNotFound(username.clone()))?;
    let ok = verify_password(&req.password, &hash).map_err(|e| ApiError::Other(e.to_string()))?;
    if !ok {
        return Err(ApiError::InvalidPassword);
    }
    let mut users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    let before = users.len();
    users.retain(|u| u.username != username);
    if users.len() == before {
        return Err(ApiError::UserNotFound(username));
    }
    write_json_file(USER_FILE_PATH, &users)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    {
        let mut cache = state.user_cache.write().await;
        cache.remove(&username);
    }
    // 账本保留：用户名匿名化（不再可关联到该用户）
    let mut txns: Vec<Transaction> = read_json_file("data/transactions.json")
        .await
        .unwrap_or_default();
    for t in txns.iter_mut() {
        if t.username == username {
            t.username = "anonymous".to_string();
        }
    }
    write_json_file("data/transactions.json", &txns)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    Ok(ApiResponse::ok("deregistered", None))
}

#[debug_handler]
pub async fn list_users() -> ApiResult<ApiResponse<Vec<User>>> {
    let users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    Ok(ApiResponse::ok("ok", Some(users)))
}

/// 根据用户名查询用户
#[debug_handler]
pub async fn get_user_by_username(
    Path(username): Path<String>,
) -> ApiResult<ApiResponse<Option<User>>> {
    let users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    let user = users.into_iter().find(|u| u.username == username);
    Ok(ApiResponse::ok("ok", Some(user)))
}

/// 根据用户ID查询用户
#[debug_handler]
pub async fn get_user_by_id(Path(user_id): Path<Uuid>) -> ApiResult<ApiResponse<Option<User>>> {
    let users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    let user = users.into_iter().find(|u| u.id == user_id);
    Ok(ApiResponse::ok("ok", Some(user)))
}

#[debug_handler]
pub async fn register_user(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<ApiResponse<UserResponse>> {
    let _io = crate::api::server::lock_io().await;
    let mut users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    if users.iter().any(|u| u.username == req.username) {
        return Err(ApiError::UserAlreadyExists(req.username));
    }
    let password_hash = hash_password(&req.password).map_err(|e| ApiError::Other(e.to_string()))?;
    let user = User::new(req.username, password_hash).map_err(|e| ApiError::Biz(e))?;
    let resp = user_response_with_keys(&user).await?;
    users.push(user);
    write_json_file(USER_FILE_PATH, &users)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    {
        let mut cache = state.user_cache.write().await;
        cache.insert(
            resp.username.clone(),
            users.last().unwrap().password_hash.clone(),
        );
    }
    Ok(ApiResponse::ok("created", Some(resp)))
}

#[debug_handler]
pub async fn auth_user(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<ApiResponse<AuthResponse>> {
    let _io = crate::api::server::lock_io().await;
    let mut users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    let maybe_idx = users.iter().position(|u| u.username == req.username);
    let user = if let Some(idx) = maybe_idx {
        let existing = users.get(idx).cloned().unwrap();
        let ok = verify_password(&req.password, &existing.password_hash)
            .map_err(|e| ApiError::Other(e.to_string()))?;
        if !ok {
            return Err(ApiError::InvalidPassword);
        }
        existing
    } else {
        let password_hash =
            hash_password(&req.password).map_err(|e| ApiError::Other(e.to_string()))?;
        let new_user =
            User::new(req.username.clone(), password_hash).map_err(|e| ApiError::Biz(e))?;
        users.push(new_user.clone());
        write_json_file(USER_FILE_PATH, &users)
            .await
            .map_err(|e| ApiError::Other(e.to_string()))?;
        new_user
    };
    {
        let mut cache = state.user_cache.write().await;
        cache.insert(user.username.clone(), user.password_hash.clone());
    }
    let user_resp = user_response_with_keys(&user).await?;
    let mut txns: Vec<Transaction> = read_json_file("data/transactions.json")
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    txns.retain(|t| t.username == user_resp.username);
    txns.sort_by(|a, b| b.time.cmp(&a.time));
    Ok(ApiResponse::ok(
        "ok",
        Some(AuthResponse {
            user: user_resp,
            transactions: txns,
        }),
    ))
}

#[derive(Debug, serde::Serialize)]
pub struct AuthResponse {
    pub user: UserResponse,
    pub transactions: Vec<Transaction>,
}
#[derive(Debug, serde::Deserialize)]
pub struct UpdateRequest {
    pub username: String,
    pub password: String,
    pub updated_user: User,
}

#[debug_handler]
pub async fn update_user(
    State(state): State<AppState>,
    Path(user_id): Path<Uuid>,
    Json(req): Json<UpdateRequest>,
) -> ApiResult<ApiResponse<()>> {
    let _io = crate::api::server::lock_io().await;
    let mut users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    if user_id != req.updated_user.id {
        return Err(ApiError::Biz("路径ID与用户ID不一致".to_string()));
    }
    let idx = users
        .iter()
        .position(|u| u.id == user_id && u.username == req.username)
        .ok_or_else(|| ApiError::UserNotFound(user_id.to_string()))?;
    let ok = verify_password(&req.password, &users[idx].password_hash)
        .map_err(|e| ApiError::Other(e.to_string()))?;
    if !ok {
        return Err(ApiError::InvalidPassword);
    }
    users[idx] = req.updated_user;
    write_json_file(USER_FILE_PATH, &users)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    {
        let mut cache = state.user_cache.write().await;
        cache.insert(req.username.clone(), users[idx].password_hash.clone());
    }
    Ok(ApiResponse::ok("updated", None))
}

#[debug_handler]
pub async fn list_token_types() -> ApiResult<ApiResponse<Vec<TokenType>>> {
    let types = vec![
        TokenType::RsaBlind,
        TokenType::BBS,
        TokenType::CL,
        TokenType::Schnorr,
    ];
    Ok(ApiResponse::ok("ok", Some(types)))
}

#[debug_handler]
pub async fn get_transactions(
    Path(username): Path<String>,
) -> ApiResult<ApiResponse<Vec<Transaction>>> {
    // Check if user exists first
    let users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    if !users.iter().any(|u| u.username == username) {
        return Err(ApiError::UserNotFound(username));
    }

    let mut txns: Vec<Transaction> = read_json_file("data/transactions.json")
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    txns.retain(|t| t.username == username);
    txns.sort_by(|a, b| b.time.cmp(&a.time));
    Ok(ApiResponse::ok("ok", Some(txns)))
}

#[derive(Debug, serde::Deserialize)]
pub struct AddTokenRequest {
    #[serde(default)]
    pub password: Option<String>,
    pub token_type: TokenType,
}

#[debug_handler]
pub async fn add_user_token_group(
    State(state): State<AppState>,
    Path(username): Path<String>,
    Json(req): Json<AddTokenRequest>,
) -> ApiResult<ApiResponse<UserResponse>> {
    let _io = crate::api::server::lock_io().await;
    let mut users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    let idx = users
        .iter()
        .position(|u| u.username == username)
        .ok_or_else(|| ApiError::UserNotFound(username.clone()))?;
    // 同类型组已存在时不覆盖（避免清空已发行凭证）
    if users[idx].tokens.contains_key(&req.token_type) {
        return Err(ApiError::Biz(format!(
            "token group for type {:?} already exists",
            req.token_type
        )));
    }
    // 为该类型插入一个 Token（名称用类型名，占位），数据为空列表
    users[idx].tokens.insert(
        req.token_type,
        Token::new(
            req.token_type,
            format!("{:?}", req.token_type),
            TokenData::List(Vec::new()),
            None,
        ),
    );
    write_json_file(USER_FILE_PATH, &users)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    {
        let mut cache = state.user_cache.write().await;
        cache.insert(
            users[idx].username.clone(),
            users[idx].password_hash.clone(),
        );
    }
    let resp = UserResponse::from(&users[idx]);
    Ok(ApiResponse::ok("token_group_updated", Some(resp)))
}

#[derive(Debug, serde::Deserialize)]
pub struct MintRequest {
    pub password: String,
    pub token_type: TokenType,
    pub amount: u32,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct SpendRequest {
    pub password: String,
    pub token_type: TokenType,
    pub amount: u32,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "scheme", content = "data")]
enum StoredCredential {
    Rsa {
        credential: crate::credentials::rsa::RSACredential,
    },
    Bbs {
        credential: crate::credentials::bbs::BBSCredential,
        used: u32,
    },
    Cl {
        user_sk: crate::credentials::cl::CLUserSecretKey,
        credential: crate::credentials::cl::CLCredential,
        used: u32,
    },
    Schnorr {
        credential: crate::credentials::schnorr::SchnorrCredential,
    },
}

#[debug_handler]
pub async fn mint_tokens(
    State(state): State<AppState>,
    Path(username): Path<String>,
    Json(req): Json<MintRequest>,
) -> ApiResult<ApiResponse<Vec<Transaction>>> {
    let _io = crate::api::server::lock_io().await;
    let start = Instant::now();
    let hash = if let Some(h) = state.user_cache.read().await.get(&username).cloned() {
        h
    } else {
        return Err(ApiError::UserNotFound(username));
    };
    let ok = verify_password(&req.password, &hash).map_err(|e| ApiError::Other(e.to_string()))?;
    if !ok {
        return Err(ApiError::InvalidPassword);
    }

    let keys = crate::api::server::get_server_keys().await?;
    let usage_limit = req.amount.max(1).min(5000);

    let mut users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    let idx = users
        .iter()
        .position(|u| u.username == username)
        .ok_or_else(|| ApiError::UserNotFound(username.clone()))?;

    let stored = match req.token_type {
        TokenType::BBS => {
            use crate::credentials::traits::AnonymousCredentialScheme;
            let user_sk = crate::credentials::bbs::BBSScheme::generate_user_sk();
            let issue_req = crate::credentials::bbs::BBSScheme::issue_request(
                &keys.bbs_pk,
                &user_sk,
                usage_limit,
            )?;
            let issue_resp = crate::credentials::bbs::BBSScheme::issue_response(
                &keys.bbs_pk,
                &keys.bbs_sk,
                &issue_req,
            )?;
            let credential = crate::credentials::bbs::BBSScheme::issue_update(
                &keys.bbs_pk,
                &issue_req,
                &issue_resp,
                &user_sk,
            )?;
            StoredCredential::Bbs {
                credential,
                used: 0,
            }
        }
        TokenType::CL => {
            use crate::credentials::traits::AnonymousCredentialScheme;
            let user_sk = crate::credentials::cl::CLScheme::generate_user_sk();
            let issue_req = crate::credentials::cl::CLScheme::issue_request(
                &keys.cl_pk,
                &user_sk,
                usage_limit,
            )?;
            let issue_resp = crate::credentials::cl::CLScheme::issue_response(
                &keys.cl_pk,
                &keys.cl_sk,
                &issue_req,
            )?;
            let credential = crate::credentials::cl::CLScheme::issue_update(
                &keys.cl_pk,
                &issue_req,
                &issue_resp,
                &user_sk,
            )?;
            StoredCredential::Cl {
                user_sk,
                credential,
                used: 0,
            }
        }
        TokenType::RsaBlind => {
            use crate::credentials::traits::AnonymousCredentialScheme;
            let user_sk = crate::credentials::rsa::RSAScheme::generate_user_sk();
            let issue_req = crate::credentials::rsa::RSAScheme::issue_request(
                &keys.rsa_pk,
                &user_sk,
                usage_limit,
            )?;
            let issue_resp = crate::credentials::rsa::RSAScheme::issue_response(
                &keys.rsa_pk,
                &keys.rsa_sk,
                &issue_req,
            )?;
            let credential = crate::credentials::rsa::RSAScheme::issue_update(
                &keys.rsa_pk,
                &issue_req,
                &issue_resp,
                &user_sk,
            )?;
            StoredCredential::Rsa { credential }
        }
        TokenType::Schnorr => {
            // Schnorr(BS1) 一次性 ℓ 令牌：由服务器直接为 ℓ 个随机消息签发
            use sha2::{Digest, Sha256};
            let mut messages = Vec::with_capacity(usage_limit as usize);
            let mut signatures = Vec::with_capacity(usage_limit as usize);
            for i in 0..usage_limit {
                let mut h = Sha256::new();
                h.update(Uuid::new_v4().as_bytes());
                h.update(i.to_le_bytes());
                let msg = h.finalize();
                let sig = crate::credentials::schnorr::issue_one(
                    &keys.schnorr_pk,
                    &keys.schnorr_sk,
                    &msg,
                )?;
                messages.push(msg.to_vec());
                signatures.push(sig);
            }
            let credential = crate::credentials::schnorr::SchnorrCredential {
                messages,
                signatures,
                usage_count: 0,
                usage_limit,
            };
            StoredCredential::Schnorr { credential }
        }
        _ => return Err(ApiError::Biz("unsupported token_type".to_string())),
    };

    let token = users[idx].tokens.entry(req.token_type).or_insert_with(|| {
        Token::new(
            req.token_type,
            format!("{:?}", req.token_type),
            TokenData::List(Vec::new()),
            None,
        )
    });

    if !matches!(token.data, TokenData::List(_)) {
        token.data = TokenData::List(Vec::new());
    }
    if let TokenData::List(list) = &mut token.data {
        let s = serde_json::to_string(&stored)
            .map_err(|e| ApiError::SerializationError(e.to_string()))?;
        list.push(s);
        token.total_count = list.len() as u32;
    }

    write_json_file(USER_FILE_PATH, &users)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;

    let duration_ms = (start.elapsed().as_secs_f64() * 1000.0) as u32;
    
    // 记录到 Server Event Log
    {
        use crate::api::server::ServerEvent;
        use std::time::{SystemTime, UNIX_EPOCH};
        let count = req.amount;
        let _ = crate::api::server::append_event(ServerEvent {
            token_type: req.token_type,
            status: "issue".to_string(),
            time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64,
            duration_ms,
            count,
        });
    }

    let txns = append_and_list_transactions(
        &username,
        usage_limit as i64,
        req.token_type,
        req.description.clone(),
        "mint".to_string(),
        duration_ms,
    )
    .await?;

    Ok(ApiResponse::ok("minted", Some(txns)))
}

#[debug_handler]
pub async fn spend_tokens(
    State(state): State<AppState>,
    Path(username): Path<String>,
    Json(req): Json<SpendRequest>,
) -> ApiResult<ApiResponse<Vec<Transaction>>> {
    let _io = crate::api::server::lock_io().await;
    let start = Instant::now();
    let hash = if let Some(h) = state.user_cache.read().await.get(&username).cloned() {
        h
    } else {
        return Err(ApiError::UserNotFound(username));
    };
    let ok = verify_password(&req.password, &hash).map_err(|e| ApiError::Other(e.to_string()))?;
    if !ok {
        return Err(ApiError::InvalidPassword);
    }
    let keys = crate::api::server::get_server_keys().await?;

    let count = req.amount.max(1).min(5000);
    let users: Vec<User> = read_json_file(USER_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    let idx = users
        .iter()
        .position(|u| u.username == username)
        .ok_or_else(|| ApiError::UserNotFound(username.clone()))?;

    // 仅读取现有凭证（不再先修改），供“规划→验证→提交”流程使用
    let parsed = {
        let token = users[idx]
            .tokens
            .get(&req.token_type)
            .ok_or_else(|| ApiError::Biz("token group not found".to_string()))?;
        let list = match &token.data {
            TokenData::List(list) => list,
            _ => return Err(ApiError::Biz("token group storage invalid".to_string())),
        };
        list.iter()
            .map(|s| {
                serde_json::from_str::<StoredCredential>(s)
                    .map_err(|e| ApiError::DeserializationError(e.to_string()))
            })
            .collect::<ApiResult<Vec<_>>>()?
    };

    use crate::credentials::traits::AnonymousCredentialScheme;

    /// 规划的消耗项：凭证下标 + 将要出示的 index + 已生成的出示
    enum PlannedShow {
        Bbs(crate::credentials::bbs::BBSCredentialShow),
        Cl(crate::credentials::cl::CLCredentialShow),
        Rsa(crate::credentials::rsa::RSACredentialShow),
        Schnorr(crate::credentials::schnorr::SchnorrCredentialShow),
    }

    // 1) 规划：只读地检查可用额度并生成出示（此阶段无任何副作用）
    let mut plan: Vec<(usize, u32, PlannedShow)> = Vec::new();
    let mut remaining = count;
    let dummy_bbs_user_sk = crate::credentials::bbs::BBSScheme::generate_user_sk();
    let dummy_rsa_user_sk = crate::credentials::rsa::RSAScheme::generate_user_sk();
    match req.token_type {
        TokenType::BBS => {
            for (i, cred) in parsed.iter().enumerate() {
                if remaining == 0 {
                    break;
                }
                if let StoredCredential::Bbs { credential, used } = cred {
                    let take = (credential.usage_limit.saturating_sub(*used)).min(remaining);
                    for k in 1..=take {
                        let index = *used + k;
                        let show = crate::credentials::bbs::BBSScheme::show_credential(
                            &keys.bbs_pk,
                            &dummy_bbs_user_sk,
                            credential,
                            index,
                        )?;
                        plan.push((i, index, PlannedShow::Bbs(show)));
                    }
                    remaining -= take;
                }
            }
        }
        TokenType::CL => {
            for (i, cred) in parsed.iter().enumerate() {
                if remaining == 0 {
                    break;
                }
                if let StoredCredential::Cl {
                    user_sk,
                    credential,
                    used,
                } = cred
                {
                    let take = (credential.usage_limit.saturating_sub(*used)).min(remaining);
                    for k in 1..=take {
                        let index = *used + k;
                        let show = crate::credentials::cl::CLScheme::show_credential(
                            &keys.cl_pk,
                            user_sk,
                            credential,
                            index,
                        )?;
                        plan.push((i, index, PlannedShow::Cl(show)));
                    }
                    remaining -= take;
                }
            }
        }
        TokenType::RsaBlind => {
            for (i, cred) in parsed.iter().enumerate() {
                if remaining == 0 {
                    break;
                }
                if let StoredCredential::Rsa { credential } = cred {
                    let take =
                        (credential.usage_limit.saturating_sub(credential.usage_count)).min(remaining);
                    for k in 1..=take {
                        let index = credential.usage_count + k;
                        let show = crate::credentials::rsa::RSAScheme::show_credential(
                            &keys.rsa_pk,
                            &dummy_rsa_user_sk,
                            credential,
                            index,
                        )?;
                        plan.push((i, index, PlannedShow::Rsa(show)));
                    }
                    remaining -= take;
                }
            }
        }
        TokenType::Schnorr => {
            for (i, cred) in parsed.iter().enumerate() {
                if remaining == 0 {
                    break;
                }
                if let StoredCredential::Schnorr { credential } = cred {
                    let take =
                        (credential.usage_limit.saturating_sub(credential.usage_count)).min(remaining);
                    for k in 1..=take {
                        let index = credential.usage_count + k;
                        let show =
                            crate::credentials::schnorr::show_index(credential, index)?;
                        plan.push((i, index, PlannedShow::Schnorr(show)));
                    }
                    remaining -= take;
                }
            }
        }
        _ => return Err(ApiError::Biz("unsupported token_type".to_string())),
    }
    if remaining > 0 {
        return Err(ApiError::UsageLimitExceeded);
    }

    // 2) 统一验证（验证前快照 tag 池；任一步失败即回滚池并返回，不写入 users.json）
    let snap = crate::api::server::snapshot_pools();
    let mut verify_err: Option<ApiError> = None;
    for item in &plan {
        let value = match &item.2 {
            PlannedShow::Bbs(s) => serde_json::to_value(s)
                .map_err(|e| ApiError::SerializationError(e.to_string()))?,
            PlannedShow::Cl(s) => serde_json::to_value(s)
                .map_err(|e| ApiError::SerializationError(e.to_string()))?,
            PlannedShow::Rsa(s) => serde_json::to_value(s)
                .map_err(|e| ApiError::SerializationError(e.to_string()))?,
            PlannedShow::Schnorr(s) => serde_json::to_value(s)
                .map_err(|e| ApiError::SerializationError(e.to_string()))?,
        };
        match crate::api::server::verify_show(req.token_type, value).await {
            Ok(true) => {}
            Ok(false) => {
                verify_err = Some(ApiError::VerificationError("show rejected".to_string()));
                break;
            }
            Err(e) => {
                verify_err = Some(e);
                break;
            }
        }
    }
    if let Some(e) = verify_err {
        crate::api::server::restore_pools(&snap);
        let _ = crate::api::server::persist_pool_now();
        return Err(e);
    }

    // 3) 提交：更新 used/usage_count（每个凭证取本批已消耗的最大 index）
    let mut consumed = vec![0u32; parsed.len()];
    for &(i, index, _) in &plan {
        if index > consumed[i] {
            consumed[i] = index;
        }
    }
    let mut parsed = parsed;
    for (i, &last) in consumed.iter().enumerate() {
        match (req.token_type, &mut parsed[i]) {
            (TokenType::BBS, StoredCredential::Bbs { used, .. }) => *used = last,
            (TokenType::CL, StoredCredential::Cl { used, .. }) => *used = last,
            (TokenType::RsaBlind, StoredCredential::Rsa { credential }) => {
                credential.usage_count = last
            }
            (TokenType::Schnorr, StoredCredential::Schnorr { credential }) => {
                credential.usage_count = last
            }
            _ => {}
        }
    }

    parsed.retain(|c| match (req.token_type, c) {
        (TokenType::BBS, StoredCredential::Bbs { credential, used }) => {
            *used < credential.usage_limit
        }
        (
            TokenType::CL,
            StoredCredential::Cl {
                credential, used, ..
            },
        ) => *used < credential.usage_limit,
        (TokenType::RsaBlind, StoredCredential::Rsa { credential }) => {
            credential.usage_count < credential.usage_limit
        }
        (TokenType::Schnorr, StoredCredential::Schnorr { credential }) => {
            credential.usage_count < credential.usage_limit
        }
        _ => true,
    });

    let mut users = users;
    let token = users[idx]
        .tokens
        .get_mut(&req.token_type)
        .ok_or_else(|| ApiError::Biz("token group not found".to_string()))?;
    if let TokenData::List(list) = &mut token.data {
        list.clear();
        for c in &parsed {
            let s = serde_json::to_string(c)
                .map_err(|e| ApiError::SerializationError(e.to_string()))?;
            list.push(s);
        }
    }
    token.total_count = match &token.data {
        TokenData::List(list) => list.len() as u32,
        _ => 0,
    };
    drop(token);
    write_json_file(USER_FILE_PATH, &users)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;

    // 整批成功后才记录一条 verify 事件（count = 消耗次数）
    {
        use crate::api::server::ServerEvent;
        use std::time::{SystemTime, UNIX_EPOCH};
        let duration_ms = (start.elapsed().as_secs_f64() * 1000.0) as u32;
        let _ = crate::api::server::append_event(ServerEvent {
            token_type: req.token_type,
            status: "verify".to_string(),
            time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64,
            duration_ms,
            count,
        });
    }

    let service = req.service.clone().unwrap_or_else(|| "wallet".to_string());
    let duration_ms = (start.elapsed().as_secs_f64() * 1000.0) as u32;
    let txns = append_and_list_transactions(
        &username,
        -(count as i64),
        req.token_type,
        req.description.clone(),
        service,
        duration_ms,
    )
    .await?;
    Ok(ApiResponse::ok("spent", Some(txns)))
}

async fn append_and_list_transactions(
    username: &str,
    amount: i64,
    token_type: TokenType,
    description: Option<String>,
    service: String,
    duration_ms: u32,
) -> ApiResult<Vec<Transaction>> {
    let txn = Transaction::new(
        username.to_string(),
        service,
        amount,
        token_type,
        duration_ms,
        description,
    );
    let mut all_txns: Vec<Transaction> = read_json_file("data/transactions.json")
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    all_txns.push(txn);
    write_json_file("data/transactions.json", &all_txns)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    let mut list: Vec<Transaction> = all_txns
        .into_iter()
        .filter(|t| t.username == username)
        .collect();
    list.sort_by(|a, b| b.time.cmp(&a.time));
    Ok(list)
}
