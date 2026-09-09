use crate::app::error::ApiError;
use crate::app::error::ApiResult;
use axum::Json;

use serde::{Serialize, de::DeserializeOwned};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

fn resolve_path(path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(p)
    }
}

pub async fn read_json_file<T: DeserializeOwned>(path: &str) -> ApiResult<Vec<T>> {
    let path = resolve_path(path);
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        file.write_all(b"[]")?;
        file.flush()?;
    }
    let file = OpenOptions::new().read(true).open(&path)?;
    let data: Vec<T> = serde_json::from_reader(file).map_err(|e| ApiError::Other(e.to_string()))?;
    let json = Json(data);
    Ok(json.0)
}

pub async fn write_json_file<T: Serialize>(path: &str, data: &[T]) -> ApiResult<()> {
    let path = resolve_path(path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if !path.exists() {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        file.write_all(b"[]")?;
        file.flush()?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)?;
    let json = Json(data);
    let json = serde_json::to_string_pretty(&json.0).map_err(|e| ApiError::Other(e.to_string()))?;
    file.write_all(json.as_bytes())?;
    file.flush()?;
    Ok(())
}

/// 密码哈希工具
pub fn hash_password(password: &str) -> ApiResult<String> {
    let hash =
        bcrypt::hash(password, bcrypt::DEFAULT_COST).map_err(|e| ApiError::Other(e.to_string()))?;
    Ok(hash)
}

/// 密码验证工具
pub fn verify_password(password: &str, hash: &str) -> ApiResult<bool> {
    let result = bcrypt::verify(password, hash).map_err(|e| ApiError::Other(e.to_string()))?;
    Ok(result)
}
