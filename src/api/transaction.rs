use crate::app::AppState;
use crate::app::error::{ApiError, ApiResult};
use crate::app::response::ApiResponse;
use crate::app::utils::{read_json_file, verify_password, write_json_file};
use crate::entity::transaction::{CreateTransactionRequest, Transaction, TransactionQuery};
use axum::extract::{Json, Path, State};
use axum::{Router, debug_handler, routing};

const TRANSACTION_FILE_PATH: &str = "data/transactions.json";

pub fn create_router() -> Router<AppState> {
    Router::new()
        .route("/{username}/income", routing::post(create_income))
        .route("/{username}/expense", routing::post(create_expense))
        .route("/{username}/query", routing::post(query_transactions))
}

#[derive(Debug, serde::Deserialize)]
pub struct TxnCreatePayload {
    pub password: String,
    pub request: CreateTransactionRequest,
}

#[derive(Debug, serde::Deserialize)]
pub struct TxnQueryPayload {
    pub password: String,
    pub query: TransactionQuery,
}

#[debug_handler]
pub async fn create_income(
    State(state): State<AppState>,
    Path(username): Path<String>,
    Json(payload): Json<TxnCreatePayload>,
) -> ApiResult<ApiResponse<Vec<Transaction>>> {
    let hash = if let Some(h) = state.user_cache.read().await.get(&username).cloned() {
        h
    } else {
        return Err(ApiError::UserNotFound(username));
    };
    let ok =
        verify_password(&payload.password, &hash).map_err(|e| ApiError::Other(e.to_string()))?;
    if !ok {
        return Err(ApiError::InvalidPassword);
    }
    let mut req = payload.request;
    if req.amount <= 0 {
        req.amount = req.amount.abs();
    }
    let txn = Transaction::new(
        username.clone(),
        req.service,
        req.amount,
        req.token_type,
        req.duration_seconds,
        req.description,
    );
    // 追加到全局交易文件
    let mut all_txns: Vec<Transaction> = read_json_file(TRANSACTION_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    all_txns.push(txn);
    write_json_file(TRANSACTION_FILE_PATH, &all_txns)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    // 返回该用户的最新交易列表
    let mut list: Vec<Transaction> = all_txns
        .into_iter()
        .filter(|t| t.username == username)
        .collect();
    list.sort_by(|a, b| b.time.cmp(&a.time));
    Ok(ApiResponse::ok("income_created", Some(list)))
}

#[debug_handler]
pub async fn create_expense(
    State(state): State<AppState>,
    Path(username): Path<String>,
    Json(payload): Json<TxnCreatePayload>,
) -> ApiResult<ApiResponse<Vec<Transaction>>> {
    let hash = if let Some(h) = state.user_cache.read().await.get(&username).cloned() {
        h
    } else {
        return Err(ApiError::UserNotFound(username));
    };
    let ok =
        verify_password(&payload.password, &hash).map_err(|e| ApiError::Other(e.to_string()))?;
    if !ok {
        return Err(ApiError::InvalidPassword);
    }
    let mut req = payload.request;
    if req.amount >= 0 {
        req.amount = -req.amount.abs();
    } else {
        req.amount = -req.amount.abs();
    }
    let txn = Transaction::new(
        username.clone(),
        req.service,
        req.amount,
        req.token_type,
        req.duration_seconds,
        req.description,
    );
    // 追加到全局交易文件
    let mut all_txns: Vec<Transaction> = read_json_file(TRANSACTION_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    all_txns.push(txn);
    write_json_file(TRANSACTION_FILE_PATH, &all_txns)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    // 返回该用户的最新交易列表
    let mut list: Vec<Transaction> = all_txns
        .into_iter()
        .filter(|t| t.username == username)
        .collect();
    list.sort_by(|a, b| b.time.cmp(&a.time));
    Ok(ApiResponse::ok("expense_created", Some(list)))
}

#[debug_handler]
pub async fn query_transactions(
    State(state): State<AppState>,
    Path(username): Path<String>,
    Json(payload): Json<TxnQueryPayload>,
) -> ApiResult<ApiResponse<Vec<Transaction>>> {
    let hash = if let Some(h) = state.user_cache.read().await.get(&username).cloned() {
        h
    } else {
        return Err(ApiError::UserNotFound(username));
    };
    let ok =
        verify_password(&payload.password, &hash).map_err(|e| ApiError::Other(e.to_string()))?;
    if !ok {
        return Err(ApiError::InvalidPassword);
    }
    let mut list: Vec<Transaction> = read_json_file(TRANSACTION_FILE_PATH)
        .await
        .map_err(|e| ApiError::Other(e.to_string()))?;
    list.retain(|t| t.username == username);
    if let Some(token_type) = &payload.query.token_type {
        list.retain(|t| t.token_type == *token_type);
    }
    if let Some(is_income) = &payload.query.is_income {
        list.retain(|t| {
            if *is_income {
                t.is_income()
            } else {
                t.is_expense()
            }
        });
    }
    if let Some(start_time) = &payload.query.start_time {
        list.retain(|t| t.time >= *start_time);
    }
    if let Some(end_time) = &payload.query.end_time {
        list.retain(|t| t.time <= *end_time);
    }
    list.sort_by(|a, b| b.time.cmp(&a.time));
    Ok(ApiResponse::ok("ok", Some(list)))
}
