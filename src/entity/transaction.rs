use crate::entity::tokentype::TokenType;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transaction {
    /// 所属用户名
    pub username: String,
    /// 交易唯一标识
    pub id: Uuid,
    /// 交易时间
    pub time: u64,
    /// 关联服务名称
    pub service: String,
    /// Token 数量
    pub amount: i64,
    /// 涉及的 Token 类型
    pub token_type: TokenType,
    /// 服务耗时（秒）
    pub duration_seconds: u32,
    /// 交易描述（可选）
    pub description: Option<String>,
}

impl Transaction {
    /// 创建新交易记录
    pub fn new(
        username: String,
        service: String,
        amount: i64,
        token_type: TokenType,
        duration_seconds: u32,
        description: Option<String>,
    ) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        Self {
            username,
            id: Uuid::new_v4(),
            time: now,
            service,
            amount,
            token_type,
            duration_seconds,
            description,
        }
    }

    /// 判断是否为收入交易
    pub fn is_income(&self) -> bool {
        self.amount > 0
    }

    /// 判断是否为支出交易
    pub fn is_expense(&self) -> bool {
        self.amount < 0
    }
}
// 创建交易请求结构体
#[derive(Debug, Deserialize)]
pub struct CreateTransactionRequest {
    pub service: String,
    pub amount: i64,
    pub token_type: TokenType,
    pub duration_seconds: u32,
    pub description: Option<String>,
}

// 交易查询过滤条件
#[derive(Debug, Deserialize)]
pub struct TransactionQuery {
    pub token_type: Option<TokenType>,
    pub is_income: Option<bool>,
    pub start_time: Option<u64>,
    pub end_time: Option<u64>,
}
