use crate::app::response::ApiResponse;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use thiserror::Error;
pub type ApiResult<T> = Result<T, ApiError>;
#[derive(Debug, Error)]
pub enum ApiError {
    #[error("Not Found")]
    NotFound,
    #[error("Method Not Allowed")]
    MethodNotAllowed,
    #[error("{0}")]
    Biz(String),
    #[error("Internal Server Error")]
    Internal(#[from] anyhow::Error),
    #[error("用户已存在: {0}")]
    UserAlreadyExists(String),

    #[error("用户不存在: {0}")]
    UserNotFound(String),

    #[error("密码错误")]
    InvalidPassword,

    #[error("交易不存在: {0}")]
    TransactionNotFound(String),

    #[error("文件操作失败: {0}")]
    FileError(#[from] std::io::Error),

    #[error("JSON序列化/反序列化失败: {0}")]
    JsonError(#[from] serde_json::Error),

    #[error("密码哈希失败: {0}")]
    BcryptError(#[from] bcrypt::BcryptError),

    #[error("Serialization error: {0}")]
    SerializationError(String),

    #[error("Deserialization error: {0}")]
    DeserializationError(String),

    #[error("Invalid credential")]
    InvalidCredential,

    #[error("Usage limit exceeded")]
    UsageLimitExceeded,

    #[error("Invalid proof")]
    InvalidProof,

    #[error("Key generation error: {0}")]
    KeyGenError(String),

    #[error("Signature error: {0}")]
    SignatureError(String),

    #[error("Verification error: {0}")]
    VerificationError(String),

    #[error("Range proof error: {0}")]
    RangeProofError(String),

    #[error("Ursa error: {0}")]
    UrsaError(String),

    #[error("RSA error: {0}")]
    RsaError(String),

    #[error("Invalid parameter: {0}")]
    InvalidParameter(String),

    #[error("Invalid key size")]
    InvalidKeySize,

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Tag already used")]
    TagAlreadyUsed,

    #[error("Proof verification failed")]
    ProofVerificationFailed,

    #[error("其他错误: {0}")]
    Other(String),
}

impl ApiError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            ApiError::NotFound => StatusCode::NOT_FOUND,
            ApiError::Biz(_) => StatusCode::OK,
            ApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            ApiError::UserAlreadyExists(_) => StatusCode::ALREADY_REPORTED,
            ApiError::UserNotFound(_) => StatusCode::NOT_FOUND,
            ApiError::InvalidPassword => StatusCode::NOT_FOUND,
            ApiError::TransactionNotFound(_) => StatusCode::NOT_FOUND,
            ApiError::FileError(_) => StatusCode::NOT_FOUND,
            ApiError::Other(_) => StatusCode::NOT_FOUND,
            // 其余业务/密码学错误：HTTP 200 + code!=0 + message JSON，
            // 与 ApiResponse 成功形态一致，确保前端始终能 res.json() 读到错误信息。
            _ => StatusCode::OK,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let status_code = self.status_code();
        let body = axum::Json(ApiResponse::<()>::err(self.to_string(), None));
        (status_code, body).into_response()
    }
}
