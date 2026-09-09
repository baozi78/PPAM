use std::collections::HashMap;

use crate::entity::tokentype::TokenType;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

// ========================== Token 实体类 ==========================
/// Token 实体类（支持多种存储形式）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Token {
    /// Token 唯一标识（UUID）
    pub id: Uuid,
    /// Token 类型
    pub token_type: TokenType,
    /// 该类型 Token 总数
    pub total_count: u32,
    /// Token 存储数据（根据类型动态存储不同格式）
    pub data: TokenData,
    /// 创建时间
    pub created_at: u64,
}

/// Token 数据存储容器（支持多种存储格式）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "storage_type", content = "value")]
pub enum TokenData {
    /// 单个字符串格式（适用于 Primary 类型）
    SingleString(String),
    /// 列表格式（适用于 Session 类型）
    List(Vec<String>),
    /// 键值对格式（适用于 ApiAccess 类型）
    KeyValue(HashMap<String, String>),
    /// 带过期时间的字符串（适用于 Temporary 类型）
    TimedString { value: String, expires_at: u64 },
    /// 特权信息格式（适用于 Privileged 类型）
    PrivilegeInfo {
        value: String,
        permissions: Vec<String>,
    },
}

impl Token {
    /// 创建新 Token（简化构造方法）
    pub fn new(
        token_type: TokenType,
        name: String,
        data: TokenData,
        expired_at: Option<u64>,
    ) -> Self {
        // 根据存储数据自动计算总数
        let total_count = match &data {
            TokenData::SingleString(_) => 1,
            TokenData::List(list) => list.len() as u32,
            TokenData::KeyValue(map) => map.len() as u32,
            TokenData::TimedString { .. } => 1,
            TokenData::PrivilegeInfo { .. } => 1,
        };

        Self {
            id: Uuid::new_v4(),
            token_type,
            total_count,
            data,
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64,
        }
    }

    /// 添加 Token 数据（自动更新总数）
    pub fn add_data(&mut self, new_data: String) -> Result<(), String> {
        match &mut self.data {
            TokenData::SingleString(_) => {
                self.data = TokenData::SingleString(new_data);
                self.total_count = 1;
                Ok(())
            }
            TokenData::List(list) => {
                list.push(new_data);
                self.total_count = list.len() as u32;
                Ok(())
            }
            TokenData::KeyValue(map) => {
                // 键值对格式需要特殊处理，这里假设 new_data 是 "key:value" 格式
                let parts: Vec<&str> = new_data.splitn(2, ':').collect();
                if parts.len() == 2 {
                    map.insert(parts[0].to_string(), parts[1].to_string());
                    self.total_count = map.len() as u32;
                    Ok(())
                } else {
                    Err("键值对格式错误，应为 'key:value'".to_string())
                }
            }
            TokenData::TimedString { .. } => Err("临时 Token 不支持添加数据".to_string()),
            TokenData::PrivilegeInfo { .. } => Err("特权 Token 不支持添加数据".to_string()),
        }
    }
}
