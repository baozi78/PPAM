//! 统一 wire 编码规则（方案 A）
//!
//! - 字节数据（群元素压缩点、标量、签名、消息、密钥材料…）→ **base64 字符串**；
//! - 大整数（CL 的 n/a/b/c/g/p/q 等）→ **无符号大端(BE)字节 → base64**；
//! - 说明：base64 文本开销 ≈ 4/3（+ 少量 JSON 键名），消除十进制字符串(~2.4x)
//!   与 serde_json 把 `Vec<u8>` 序列化成数字数组(~4x)以及嵌套 JSON 的双重编码。

use crate::app::error::{ApiError, ApiResult};
use num_bigint::{BigInt, Sign};

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// base64 编码（标准字母表 + padding）
pub(crate) fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let b0 = data[i] as u32;
        let b1 = data[i + 1] as u32;
        let b2 = data[i + 2] as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        out.push(ALPHABET[n as usize & 63] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let b0 = data[i] as u32;
        let n = b0 << 16;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let b0 = data[i] as u32;
        let b1 = data[i + 1] as u32;
        let n = (b0 << 16) | (b1 << 8);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        out.push('=');
    }
    out
}

/// base64 解码（允许带/不带 padding）
pub(crate) fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let chars: Vec<char> = compact.chars().collect();
    let total = chars.len();

    // 剥离尾部 padding（最多 2 个 '='）
    let mut n_eq = 0;
    while n_eq < total && chars[total - 1 - n_eq] == '=' {
        n_eq += 1;
    }
    if n_eq > 2 {
        return Err("invalid base64 padding".into());
    }
    let body = &chars[..total - n_eq];
    if body.contains(&'=') {
        return Err("padding not at end".into());
    }
    if body.len() % 4 == 1 {
        return Err("invalid base64 length".into());
    }
    if n_eq > 0 && (body.len() + n_eq) % 4 != 0 {
        return Err("invalid base64 length".into());
    }

    let val = |c: char| -> Result<u32, String> {
        match c {
            'A'..='Z' => Ok(c as u32 - 'A' as u32),
            'a'..='z' => Ok(c as u32 - 'a' as u32 + 26),
            '0'..='9' => Ok(c as u32 - '0' as u32 + 52),
            '+' => Ok(62),
            '/' => Ok(63),
            _ => Err("invalid base64 char".into()),
        }
    };
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 2);
    let mut i = 0;
    while i + 4 <= body.len() {
        let a = val(body[i])?;
        let b = val(body[i + 1])?;
        let c = val(body[i + 2])?;
        let d = val(body[i + 3])?;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    let rem = body.len() - i;
    if rem == 2 {
        let a = val(body[i])?;
        let b = val(body[i + 1])?;
        let n = (a << 18) | (b << 12);
        out.push((n >> 16) as u8);
    } else if rem == 3 {
        let a = val(body[i])?;
        let b = val(body[i + 1])?;
        let c = val(body[i + 2])?;
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
    } else if rem == 1 {
        return Err("invalid base64 length".into());
    }
    Ok(out)
}

/// 大整数 → 无符号大端字节（0 编码为单个 0x00）
pub(crate) fn bigint_be_bytes(b: &BigInt) -> Vec<u8> {
    let bytes = b.to_bytes_be().1;
    if bytes.is_empty() {
        vec![0u8]
    } else {
        bytes
    }
}

/// 无符号大端字节 → 大整数
pub(crate) fn bigint_from_be_bytes(v: &[u8]) -> BigInt {
    BigInt::from_bytes_be(Sign::Plus, v)
}

/// 大整数 → base64（无符号大端字节）
pub(crate) fn bigint_to_b64(b: &BigInt) -> String {
    b64_encode(&bigint_be_bytes(b))
}

/// base64 → 大整数
pub(crate) fn bigint_from_b64(s: &str) -> Result<BigInt, String> {
    let bytes = b64_decode(s)?;
    Ok(bigint_from_be_bytes(&bytes))
}

/// 供 CL 等模块使用：base64 字符串 → ApiResult
pub(crate) fn bigint_from_b64_api(s: &str) -> ApiResult<BigInt> {
    bigint_from_b64(s).map_err(ApiError::SerializationError)
}

/// serde 辅助：`Vec<u8>` 字段 → base64 字符串
pub(crate) mod bytes_b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(v: &Vec<u8>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        s.serialize_str(&super::b64_encode(v))
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let x = String::deserialize(d)?;
        super::b64_decode(&x).map_err(serde::de::Error::custom)
    }
}

/// serde 辅助：`Vec<Vec<u8>>` 字段 → base64 字符串数组
pub(crate) mod bytes_vec_b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(v: &Vec<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for item in v {
            seq.serialize_element(&super::b64_encode(item))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D>(d: D) -> Result<Vec<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let list = Vec::<String>::deserialize(d)?;
        list.iter()
            .map(|x| super::b64_decode(x).map_err(serde::de::Error::custom))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip() {
        for len in [0usize, 1, 2, 3, 4, 5, 7, 48, 64, 384] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
            let enc = b64_encode(&data);
            assert_eq!(b64_decode(&enc).unwrap(), data, "len={len}");
            // 去 padding 再解也应一致
            let no_pad = enc.trim_end_matches('=');
            assert_eq!(b64_decode(no_pad).unwrap(), data, "no-pad len={len}");
        }
    }

    #[test]
    fn bigint_roundtrip() {
        let vals = vec![
            BigInt::from(0u8),
            BigInt::from(1u8),
            BigInt::from(255u8),
            (BigInt::from(1u32) << 2048) - BigInt::from(1u32),
        ];
        for v in vals {
            let s = bigint_to_b64(&v);
            assert_eq!(bigint_from_b64(&s).unwrap(), v);
        }
    }
}
