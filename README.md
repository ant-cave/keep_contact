# Keep Contact - 去中心化端到端加密聊天软件

一个基于Rust开发的去中心化P2P聊天应用,使用端到端加密保护通信隐私。

## 项目结构

```
keep_contact/
├── src/
│   ├── main.rs          # 程序入口
│   ├── lib.rs           # 库入口
│   ├── crypto/          # 加密模块(签名、加密)
│   ├── network/         # 网络模块(P2P通信)
│   ├── node/            # 节点模块(节点管理)
│   └── storage/         # 存储模块(数据持久化)
├── Cargo.toml           # 项目配置
├── .rustfmt.toml        # 代码格式化配置
└── clippy.toml           # Clippy检查配置
```

## 编译运行

### 前置要求

- Rust 1.70+ (推荐使用最新稳定版)
- Cargo (随Rust安装)

### 编译项目

```bash
cargo build --release
```

### 运行项目

```bash
cargo run
```

### 运行测试

```bash
cargo test
```

### 代码检查

```bash
# 格式化代码
cargo fmt

# Clippy检查
cargo clippy
```

## 当前开发阶段

**阶段0: 最小化骨架(MVP)**

- [x] 项目初始化
- [x] 最小化加密模块
  - [x] Ed25519签名功能
  - [x] AES-GCM加密功能
  - [x] 单元测试

## 技术栈

- **运行时**: tokio
- **加密**: ed25519-dalek, aes-gcm
- **序列化**: serde, serde_json
- **错误处理**: anyhow

## 开发说明

- 代码风格遵循 `.rustfmt.toml` 配置
- 使用 Clippy 进行代码质量检查
- 注释使用简体中文,占比15%-30%