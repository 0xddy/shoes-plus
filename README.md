<div align="center">

# shoes-plus

**面向生产环境维护的 Shoes 分支**

[![CI](https://github.com/0xddy/shoes-plus/actions/workflows/test.yml/badge.svg)](https://github.com/0xddy/shoes-plus/actions/workflows/test.yml)

[上游项目](https://github.com/cfal/shoes) · [配置文档](CONFIG.md) · [示例](examples) · [MIT License](LICENSE)

</div>

内核移植自 [cfal/shoes v0.3.6](https://github.com/cfal/shoes/releases/tag/v0.3.6)。本分支保留嵌入式动态用户、流量计量和 DNS 策略接口，节点控制面由 node-agent-rs 提供。

## 支持

| 类别 | 内容 |
|---|---|
| 协议 | HTTP(S) CONNECT（HTTP/1.1、HTTP/2）、WireGuard（Unix）、SOCKS5、VMess、VLESS、Trojan、Shadowsocks、Snell、Hysteria2、TUIC、AnyTLS、NaiveProxy |
| 传输 | TCP、QUIC、TLS、Reality、Vision、XHTTP（H1/H2/H3）、WebSocket、ShadowTLS、H2MUX、UoT、XUDP |
| 能力 | 规则路由、DNS、代理链、热重载、动态用户、流量计量、TUN |

## 构建

构建需要 Rust 1.99.1 或更高版本。

```bash
git clone https://github.com/0xddy/shoes-plus.git
cd shoes-plus
cargo build --release --locked
```

## 运行

```yaml
# config.yaml
- address: 127.0.0.1:1080
  protocol:
    type: socks
```

```bash
./target/release/shoes --dry-run config.yaml
./target/release/shoes config.yaml
```

完整配置见 [CONFIG.md](CONFIG.md)，更多用法见 [examples](examples)。

## 检查

```bash
cargo fmt --all --check
cargo clippy --all-targets --locked --no-deps
cargo test --all-targets --locked
```

## License

[MIT](LICENSE)，保留上游项目原始版权声明。
