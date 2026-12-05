# Cray 1.1 与 Xray v26.11.9 协议对照

对照以仓库随包的 Xray v26.11.9 为准。协议名称、别名与角色来自 [Xray 配置注册表](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go)，传输方式来自 [Xray 传输配置](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/transport_internet.go)。

## 原先缺少的出站

| Xray 出站 | Cray 1.1 |
| --- | --- |
| HTTP | TCP 上的 HTTP/1.1 CONNECT，可选 Basic 认证与 TLS |
| SOCKS | TCP 上的 SOCKS5 CONNECT，可选用户名密码认证与 TLS |
| Shadowsocks | TCP 支持四种 SIP004 AEAD、三种 Shadowsocks 2022 和 AES 2022 身份链，另支持可兼容对端的 `none` |
| Freedom（`direct`） | TCP 直连目标地址，独立配置用 `freedom` |
| Blackhole（`block`） | 拒绝请求，返回 HTTP 403 或 SOCKS5 规则禁止。独立配置用 `blackhole` |
| DNS | 固定服务器的 DNS-over-TCP 或 DoT 转发。通过本地 SOCKS5 或 HTTP CONNECT 请求目标 TCP 53 |
| Hysteria（Hysteria2） | 待适配，使用 Xray |
| MASQUE | 待适配，使用 Xray |
| WireGuard | 待适配，使用 Xray |
| Loopback | 待适配。Xray 的该出站会将流量送回带标签的入站和路由器 |

Cray 已有 Trojan、VMess AEAD、标准 VLESS 和 AnyTLS 的 TCP 出站。其中 AnyTLS 在仓库的 Xray 实验补丁中单独维护。Cray 的 Shadowsocks 支持 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`、`xchacha20-ietf-poly1305`、`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm` 和 `2022-blake3-chacha20-poly1305`。2022 方法使用 Base64 编码的 PSK，AES-128 为 16 字节，AES-256 和 ChaCha20 为 32 字节。AES 支持至多八个用冒号分隔的身份密钥，末尾填写用户密钥。

## 入站和传输

Cray 提供绑定在 `127.0.0.1` 的 HTTP 代理和 SOCKS5 CONNECT，可独立监听或共用一个端口。Xray 还支持 TCP/UDP 隧道（`tunnel` / `dokodemo-door`）、各协议的服务端入站，以及 TUN。Cray 的 TCP 直连、DNS 转发和拒绝按单出站工作。Xray 的内置 DNS、路由规则、协议服务端和 UDP 转发仍由 Xray 提供。

Cray 支持 RAW/TCP、TLS 和 HTTPUpgrade（HTTP/1.1 升级后传输原始流）。XHTTP、WebSocket、gRPC、mKCP、XDrive、Hysteria 和 MASQUE 传输仍由 Xray 提供。VLESS Vision、VLESS 协议层加密与 REALITY 分别属于流控和安全配置。Cray 的 VLESS 当前使用标准 TCP 流程。
