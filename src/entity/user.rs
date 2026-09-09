use crate::entity::token::{Token, TokenData};
use crate::entity::tokentype::TokenType;
use crate::entity::transaction::Transaction;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    /// 用户唯一标识（UUID）
    pub id: Uuid,
    /// 账号名称（唯一）
    pub username: String,
    /// 密码哈希（存储加密后的密码，不存储明文）
    pub password_hash: String,
    /// 所有 Token 集合（按 Token 类型分类）
    pub tokens: HashMap<TokenType, Token>,
    /// 交易记录列表（收入+支出）
    pub transactions: Vec<Transaction>,
    /// 用户创建时间
    pub created_at: u64,
}

impl User {
    /// 创建新用户（核心构造方法）
    pub fn new(username: String, password_hash: String) -> Result<Self, String> {
        // 基础校验
        if username.is_empty() {
            return Err("用户名不能为空".to_string());
        }
        if password_hash.is_empty() {
            return Err("密码哈希不能为空".to_string());
        }

        // 初始化默认 Token（每种类型至少一个）
        let tokens = HashMap::new();

        /*tokens.insert(
            TokenType::ApiAccess,
            Token::new(
                TokenType::ApiAccess,
                "CL".to_string(),
                TokenData::KeyValue(HashMap::new()),
                Some(Utc::now() + Duration::from_hours(24000)), // 90天过期
            ),
        );
        tokens.insert(
            TokenType::Temporary,
            Token::new(
                TokenType::Temporary,
                "PS".to_string(),
                TokenData::TimedString {
                    value: format!("temp_{}", Uuid::new_v4()),
                    expires_at: Utc::now() + Duration::from_hours(24000), // 24小时过期
                },
                Some(Utc::now() + Duration::from_hours(24000)),
            ),
        );
        tokens.insert(
            TokenType::Privileged,
            Token::new(
                TokenType::Privileged,
                "SPS".to_string(),
                TokenData::PrivilegeInfo {
                    value: format!("priv_{}", Uuid::new_v4()),
                    permissions: vec!["read".to_string(), "write".to_string()],
                },
                None, // 永不过期（需谨慎使用）
            ),
        );*/

        Ok(Self {
            id: Uuid::new_v4(),
            username,
            password_hash,
            tokens,
            transactions: Vec::new(),
            created_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64,
        })
    }

    /// 添加交易记录
    pub fn add_transaction(&mut self, transaction: Transaction) {
        self.transactions.push(transaction);
    }

    /// 计算指定 Token 类型的总余额
    pub fn get_token_balance(&self, token_type: TokenType) -> i64 {
        self.transactions
            .iter()
            .filter(|t| t.token_type == token_type)
            .map(|t| t.amount)
            .sum()
    }

    /// 计算所有 Token 类型的总余额
    pub fn get_total_token_balance(&self) -> HashMap<TokenType, i64> {
        let mut balances = HashMap::new();
        for token_type in [
            TokenType::RsaBlind,
            TokenType::BBS,
            TokenType::CL,
            // TokenType::PS,
            // TokenType::BbsPlus,
            // TokenType::Other,
        ] {
            balances.insert(token_type, self.get_token_balance(token_type));
        }
        balances
    }

    /// 获取指定类型的 Token
    pub fn get_token(&self, token_type: TokenType) -> Option<&Token> {
        self.tokens.get(&token_type)
    }

    /// 修改密码（仅更新密码哈希）
    pub fn change_password(&mut self, new_password_hash: String) -> Result<(), String> {
        if new_password_hash.is_empty() {
            return Err("新密码哈希不能为空".to_string());
        }
        self.password_hash = new_password_hash;
        Ok(())
    }
}
// 注册请求结构体
#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub password: String,
}

// 登录请求结构体
#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

// 用户响应结构体（隐藏密码哈希等敏感信息）
#[derive(Debug, Serialize)]
pub struct UserResponse {
    pub id: Uuid,
    pub username: String,
    pub created_at: u64,
    pub token_types: Vec<TokenType>, // 只返回Token类型，不返回具体Token值
    /// 新建/登录时默认返回的服务端公钥（TEST-ONLY 固定密钥）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_public_keys: Option<serde_json::Value>,
}

impl From<&User> for UserResponse {
    fn from(user: &User) -> Self {
        Self {
            id: user.id,
            username: user.username.clone(),
            created_at: user.created_at,
            token_types: user.tokens.keys().cloned().collect(),
            server_public_keys: None,
        }
    }
}
