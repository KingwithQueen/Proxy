# v2rayN 7.25.6 for Windows 7 SP1 x64

此目录基于 [v2rayN 7.25.6 正式版](https://github.com/2dust/v2rayN/releases/tag/7.25.6) 的 Windows WPF 客户端（上游提交 `1883178b5f1e222b6c6db2782e7a3d989b7cc18f`）。项目目标是 `net48`，支持 Cray 和 Xray 两种内核。

## 编译

按[构建指南](../docs/Build-Win7.md)准备构建工具。在仓库根目录执行以下命令，生成带 Cray 和 Xray 的 Win7 SP1 x64 测试包。

```powershell
.\build-win7.ps1 -Client Net48 -ToolsRoot '<工具链目录>'
```

输出为 `dist\v2rayN-7.25.6-Cray-Xray-Win7-SP1-x64.zip`。如已下载 [Xray Win7 x64 发布包](https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-win7-64.zip)，可在构建命令中添加 `-XrayArchive '<压缩包路径>'`。解压到可写目录后，在已安装 .NET Framework 4.8 的测试机上运行 `v2rayN.exe`。

## 配置和切换内核

包内的 `Cray.exe` 位于 `bin\cray\`，`xray.exe` 位于 `bin\xray\`，`geoip.dat` 和 `geosite.dat` 位于 `bin\`。新版可在独立目录运行，通过客户端的导入功能迁移节点。首次运行时，系统代理选项默认为「不改变系统代理」。

新建节点，或右键现有节点选择「编辑」，在「Core 类型」中选择 Cray 或 Xray。保存后将节点「设为活动」。留空时使用该协议的默认内核。可以在「参数设置 → Core 类型设置」中为 VMess、VLESS、Trojan、Shadowsocks 和 SOCKS 修改默认内核。AnyTLS 默认使用 Cray。

Cray 支持 VMess AEAD、标准 VLESS、Trojan、AnyTLS、Shadowsocks（含 2022）和 HTTP/SOCKS5 上游代理。VMess、VLESS、Trojan、Shadowsocks 及 HTTP/SOCKS5 节点可使用 HTTPUpgrade。客户端通过标准输入传递 Cray 配置，HTTP 与 SOCKS5 共用设置中的本地端口。

Cray 使用一个仅监听回环地址的 TCP 代理端口。启用 Cray 节点前请关闭 TUN、局域网访问、本地认证和第二端口。需要订阅代理链、UDP 转发或 v2rayN 的路由和 DNS 规则时，请使用 Xray。
