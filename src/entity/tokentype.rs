use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
pub enum TokenType {
    RsaBlind,
    BBS,
    CL,
    Schnorr,
    // PS,
    // SPS,
    // BbsPlus,
    // Other,
}

impl Default for TokenType {
    fn default() -> Self {
        TokenType::BBS
    }
}
