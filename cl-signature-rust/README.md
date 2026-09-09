# CL Signature with Tag Proof - Rust 实现

## 项目简介

这是一个基于 Rust 的 Camenisch-Lysyanskaya (CL) 签名方案实现，包含匿名凭证和零知识证明功能。

该实现遵循 Camenisch-Lysyanskaya 论文 "A Signature Scheme with Efficient Protocols" 中的协议设计，并集成了高效的零知识范围证明。

## 核心功能

### 1. CL 签名基础功能
- **匿名凭证颁发**: 实现论文中 Figure 1 协议，支持用户隐私保护的凭证申请
- **凭证证明**: 实现论文中 Figure 3 协议，生成凭证持有的零知识证明

### 2. 扩展的 Tag 次数证明
- **Tag 计算**: 计算 `tag = g^{1/(m+i)} mod n`
- **零知识证明**: 证明知道 `i` 使得 `tag^{m+i} = g mod n`
- **范围证明**: 证明 `i ∈ (0, 2^16)` 
- **完整集成**: Tag 证明完全集成到现有的零知识证明系统中

### 3. 范围证明
- 采用了基于 Bulletproofs 的范围证明

#### 范围证明性能基准

| 范围大小 | 平均证明生成 | 平均验证时间 | 平均总时间 |
|----------|-------------|-------------|-----------|
| (0, 2^8)  | 1.40ms     | 0.25ms      | 1.65ms    |
| (0, 2^16) | 2.57ms     | 0.56ms      | 3.14ms    |
| (0, 2^32) | 4.67ms     | 0.85ms      | 5.53ms    |
| (0, 2^64) | 9.87ms     | 1.24ms      | 11.11ms   |

<!-- ## 测试环境规格

### 硬件配置
- **CPU**: Intel(R) Xeon(R) Platinum 8488C
  - 架构: x86_64
  - 核心数: 48 cores / 96 threads
- **内存**: 充足的系统内存用于大整数运算

### 软件环境
- **操作系统**: Ubuntu 22.04 LTS (Linux 6.14.0-28-generic)
- **Rust 版本**: rustc 1.88.0+ (推荐使用最新稳定版)
- **优化级别**: `--release` 模式 (用于性能测试) -->

## 环境搭建步骤

### 1. 安装 Rust 环境

```bash
# 下载并安装 Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

# 重新加载环境变量
source "$HOME/.cargo/env"

# 验证安装
rustc --version
cargo --version
```

### 2. 克隆并构建项目

```bash
# 克隆项目
git clone <repository-url>
cd cl-signature-rust

# 构建项目
cargo build --release

# 运行测试
cargo test
```

### 3. 运行性能测试

```bash
# 运行简化的性能测试
cargo run --bin simple_bench --release

# 运行详细的范围证明性能测试 (推荐)
cargo run --bin detailed_range_bench --release

# 运行完整的benchmark (需要更长时间)
cargo bench
```

## 基准测试结果

### 性能测试结果

| 操作类别 | 具体操作 | 平均时间 | 主要组成 | 说明 |
|---------|---------|---------|----------|------|
| **系统初始化** | RSA密钥生成 | 使用固定参数 | - | 使用预计算参数避免长时间等待 |
| | | | | |
| **匿名颁发** | **总计** | **269ms** | | **完整颁发流程** |
| | 用户承诺生成 | 189ms | 范围证明(164.67ms)+承诺 | 用户创建消息承诺并生成知识证明 |
| | 颁发者盲签名 | 79ms | 范围证明验证(27.8ms)+签名 | 颁发者验证承诺并生成盲签名 |
| | 用户签名完成 | 1.2µs | 算术运算 | 用户恢复最终签名 |
| | | | | |
| **凭证证明** | ZKP生成 | 205.4ms | 范围证明(129.59ms)+次数证明 | 包含tag=g^{1/(m+i)}的完整证明 |
| | | | | |
| **凭证验证** | ZKP验证 | 93.8ms | 范围证明验证(20.24ms)+其他验证 | 验证包括tag在内的所有证明 |

### 详细范围证明性能分析

#### 凭证颁发阶段的范围证明

| 范围证明类型 | 创建时间 | 验证时间 | 证明内容 | 位长度 |
|------------|---------|---------|---------|-------|
| **消息范围证明** | 48.3ms | - | 证明 message ∈ [0, 2^256) | 256位 |
| **随机数范围证明** | 170.1ms | - | 证明 randomness ∈ [0, 2^1024) | 1024位 |
| **颁发验证** | - | 30.0ms | 验证上述两个范围证明 | - |
| **总计** | **218.4ms** | **30.0ms** | | |

#### 凭证证明阶段的范围证明  

| 范围证明类型 | 创建时间 | 验证时间 | 证明内容 | 位长度 |
|------------|---------|---------|---------|-------|
| **Epsilon范围证明** | 91.7ms | 13.1ms | 证明 ε ∈ [2^(e-1), 2^e) | 动态 |
| **Xi范围证明** | 39.3ms | 9.8ms | 证明 ξ ∈ [2^255, 2^256) | 256位 |
| **I范围证明** | 3.4ms | 1.4ms | 证明 i ∈ (0, 2^16) | 16位 |
| **总计** | **134.5ms** | **24.2ms** | | |


## 使用示例

### 基本CL签名的匿名凭证颁发

```rust
use cl_signature_rust::*;
use num_bigint::BigInt;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. 系统初始化
    let (public_key, secret_key) = CLSignatureScheme::setup();
    
    // 2. 匿名凭证颁发
    let message = BigInt::from(42u64);
    let message_randomness = BigInt::from(12345u64);
    
    // 用户: 创建承诺和证明
    let (commitment, request) = CLSignatureScheme::issue_credential_step1(
        &public_key, &message, &message_randomness
    );
    
    // 颁发者: 验证并签名
    let blind_signature = CLSignatureScheme::issue_credential_step2(
        &public_key, &secret_key, &request
    )?;
    
    // 用户: 完成签名
    let signature = CLSignatureScheme::issue_credential_step3(
        &commitment, &blind_signature
    );
    
    println!("✓ 凭证颁发完成");
    Ok(())
}
```

### 凭证的使用和验证

```rust
use cl_signature_rust::*;
use num_bigint::BigInt;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 设置参数
    let (public_key, secret_key) = CLSignatureScheme::setup();
    let message = BigInt::from(42u64);
    let message_randomness = BigInt::from(12345u64);
    let i = BigInt::from(12345u32); // i ∈ (0, 2^16)
    
    // 获取凭证 (省略颁发步骤...)
    // let signature = ...;
    
    // 生成包含tag证明的零知识证明
    let hidden_attributes = vec![0];
    let revealed_attributes = vec![];
    
    let proof = CLSignatureScheme::prove_signature_knowledge(
        &public_key,
        &signature,
        &message,
        &message_randomness,
        &revealed_attributes,
        &hidden_attributes,
        &i  // Tag证明参数
    );
    
    // 验证证明
    let is_valid = CLSignatureScheme::verify_signature_proof_with_signature(
        &public_key,
        &proof,
        &signature,
        &vec![] // 无公开消息
    );
    
    println!("✓ Tag证明验证结果: {}", is_valid);
    Ok(())
}
```


### 项目结构
```
cl-signature-rust/
├── src/
│   ├── lib.rs                    # 核心CL签名实现
│   ├── constants.rs              # 安全参数配置
│   ├── utils.rs                  # 数论工具函数
│   ├── main.rs                  # 示例程序
│   └── generate_params.rs        # 参数生成工具
├── benches/
│   ├── cl_benchmark.rs           # Criterion性能测试
│   ├── simple_bench.rs           # 简化性能测试
│   └── detailed_range_bench.rs   # 详细范围证明性能测试
│   └── quick_setup_test.rs       # 初始化时间测试（耗时较多）
├── Cargo.toml
└── README.md
```

## 许可证

本项目采用 Apache 2.0 许可证。详见 [LICENSE](LICENSE) 文件。

## 相关资源

- [CL签名原理详解](https://link.springer.com/chapter/10.1007/3-540-36413-7_20)
- [Bulletproofs论文](https://eprint.iacr.org/2017/1066.pdf)  
