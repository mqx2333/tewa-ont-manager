# TEWA-ONT-Manager

> 天邑 / 电信天翼光猫（TEWA-708G 等同系列）**超管密码获取 + IPv6 放行规则管理 + Telnet 开关 + IPv6 路由修复 / 健康检测**的一体化 GUI 工具。

[![License: GPL-3.0](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Windows-lightgrey.svg)](#环境要求)
[![GUI](https://img.shields.io/badge/GUI-tkinter-informational.svg)](#)
[![No deps](https://img.shields.io/badge/dependencies-none-success.svg)](#环境要求)

---

## 简介

本工具面向社区常见的 **天邑（TEWA）博通方案光猫**（如 `TEWA-708G`、`708E`、`707G`、`1006E`、`1100E` 等电信天翼网关），把散落的手工命令整合成一个开箱即用的图形界面，用于**自有设备**的网络调试：

- 免登录开启 Telnet → 由设备 MAC 离线推导 **SU 密码** → 提权到 `root`；
- 读取网页**超级管理员（telecomadmin）密码**；
- 图形化管理光猫 **`ip6tables` 的 IPv6 端口放行规则**（新增 / 删除 / 导出）；
- 一键 **开关 Telnet**（网络层拦截，带防锁死自动恢复）；
- 一键 **修复 IPv6 委派路由**（解决前缀变更后全屋 IPv6 双向不通的固件老毛病）；
- 一键 **IPv6 路由健康检测**：路由是否 on-link、放行前缀是否过期、本机出站、端口有无服务在监听，一次给出结论与建议。

整个程序**只依赖 Python 3 标准库**（含 tkinter），单文件即可运行，无需安装任何第三方包。

---

## ✨ 功能特性

| 标签页 | 功能 |
| --- | --- |
| **① 超管密码** | 一键 `开启Telnet → 读取设备MAC → 离线算SU → 提权 → telecomadmin get`，自动复制密码到剪贴板，并列出 3 个 SU 候选。 |
| **② 放行规则** | 查看光猫 `ip6tables` 的 `INPUT` / `FORWARD` 规则；按「链 × 协议 × 端口 × 地址范围」批量添加放行（自动跳过重复规则）；选中即删；支持导出为 `.sh` 脚本。 |
| **③ Telnet 开关** | 一键开 / 关 Telnet。关闭采用 `iptables` 只拦截**新**连接（不影响当前会话），并可设置 N 秒后**自动恢复**，避免把自己锁在外面。 |
| **④ IPv6 路由修复 / 检测** | ①「检测路由健康」一次性核对四件事并给出红/黄/绿结论：光猫委派路由有无下一跳、放行规则前缀是否与当前 `/64` 一致、本机 IPv6 出站、规则端口有无服务在监听；②「一键修复」自动补回指向二级路由的下一跳；③「重钉放行」把旧前缀规则换成当前前缀，规则丢失时按常用端口补一套。 |

- 支持多网段掩码/前缀范围的放行（如 `-d 2001:db8:1:2::/64`）。
- 自动探测二级路由下一跳（邻居表 / EUI-64 反推，多级兜底），并用邻居表状态判断链路可达。
- 全部网络操作在后台线程执行，界面不卡死。
- **常驻 root 会话复用**：连接/提权只做一次，后续刷新、加删规则、修复路由无需重连。
- **Telnet 读取自适应**：按输出静默窗口返回，而非固定 `sleep`，单条命令快约一倍。
- 参数（光猫 IP / 端口 / 常用端口 / 自动检测间隔）自动保存到用户目录，下次启动直接可用。

## 🖼 界面

**④ IPv6 路由修复 / 健康检测** —— 红/黄/绿结论 + 四段明细 + 建议：

![IPv6 路由健康检测](docs/screenshot-1.png)

**② 放行规则** —— 查看 / 添加 / 删除 / 导出：

![放行规则管理](docs/screenshot-2.png)

> 截图为演示数据，地址取自 `2001:db8::/32` 文档保留段，不含任何真实网络信息。

## 🔧 环境要求

- **Windows**（本工具用 PowerShell / `ipconfig` 做本机 IPv6 探测，WebUI 交互界面基于 tkinter）。
- **Python 3.8+**，且包含 `tkinter`（官方安装包默认自带，无需额外安装）。
- 电脑与光猫处于同一局域网（默认光猫地址 `192.168.1.1`）。

## 🚀 快速开始

### 方式一：下载即用（推荐，无需 Python）

1. 打开 [Releases](https://github.com/mqx2333/tewa-ont-manager/releases/latest)
2. 下载 `TEWA-ONT-Manager.exe`（单文件，Windows 10/11 x64）
3. 双击运行

> 首次运行 Windows 可能弹 SmartScreen：点「更多信息 → 仍要运行」（exe 未做代码签名）。

### 方式二：从源码运行

```bash
# 1) 克隆
git clone https://github.com/mqx2333/tewa-ont-manager.git
cd tewa-ont-manager

# 2) 运行（二选一）
python ont_manager.py
# 或双击
run.bat
```

### 使用步骤

1. **连接参数**：确认「光猫 IP / Telnet 端口 / 用户 / 密码」正确（默认 `192.168.1.1` / `23` / `telnetadmin` / `telnetadmin`）。
2. **① 超管密码**：点「⚡ 一键获取超管密码」。工具会自动开 Telnet、读 MAC、算 SU、提权并取回密码。
3. **② 放行规则**：点「连接并提权」→「刷新规则」，在「添加放行」里填端口（支持逗号分隔多个）后点「添加放行」（重复规则会自动跳过）；选中规则可「删除」或「导出为 .sh」。
4. **③ Telnet 开关**：按需一键开 / 关。
5. **④ IPv6 路由修复**：先点「🔍 检测路由健康」——
   - 状态灯 **❌ 异常 / ⚠️ 注意 / ✅ 正常**，日志给出四段明细与「该点哪个按钮」；
   - 提示 on-link → 点「⚡ 一键修复」；
   - 提示前缀过期 / 没有 /64 放行规则 → 点「📌 重钉放行」（规则全丢时会按 ② 页的常用端口补一套）；
   - 可勾选「启动后自动检测」并设间隔，重启光猫后开工具就能看到是否又坏了。

## ❓ 常见问题

**Q：点「检测路由健康」要等多久？界面会不会卡？**
约 5~8 秒（读光猫路由/规则 + 本机出站 + 端口探测）。期间按钮置灰、状态灯显示「检测中…」，界面可正常拖动/切换页签，不会卡死。

**Q：报「连上了 23 端口但没读到设备信息」怎么办？**
光猫通常只允许 **1 个 Telnet 会话**。请关掉其它 Telnet 客户端、或另一个工具窗口（包括本工具的第二个实例）后重试；仍然不行就重启光猫。
工具内部：除「一键获取超管密码」会临时独占会话外，其余操作（刷新/加删规则/检测/修复）共用同一个常驻会话，不会自己和自己抢。

**Q：为什么放行规则在光猫重启后又没了？**
`ip6tables` 规则只在内存里，重启即回到固件默认。重启后打开工具 → ④ 页「检测路由健康」→「📌 重钉放行」，即可按当前前缀补回来。

**Q：换了宽带/重启光猫后全屋 IPv6 都上不了？**
这是委派前缀被装成 `on-link` 的老问题，④ 页「一键修复」补一条下一跳即可，一次修复全屋恢复。

## 🧠 工作原理（简述）

- **SU 密码**：光猫把 `root` 密码存成 `/etc/passwd` 的 MD5-crypt 哈希，而该密码由**设备 MAC 经固定置换/位运算算法**派生（每台不同、可离线算出）。本工具内置该算法，产生 3 个候选逐一尝试 `su`。
- **Telnet 开启**：`http://<网关>:8080/entelnet.cgi` 是一个**免登录**的开启接口。
- **放行规则**：本质是对光猫 `ip6tables` 的 `INPUT` / `FORWARD` 链插入 `ACCEPT` 规则（`-I <chain> 1 ... -j ACCEPT`），让入站 IPv6 流量命中规则而不落入末尾的 `DROP`。
- **IPv6 路由修复**：部分固件在**运营商重新下发前缀**后，会把委派前缀装成 `on-link`（无下一跳），导致光猫直接向局域网做邻居发现（NDP）而主机其实在二级路由后面 → 双向不通。本工具为前缀补一条 `via <二级路由> dev br0` 的路由。
- **健康检测**：读取光猫的 `ip -6 route`、`ip -6 neigh`、`ip6tables -S`，与本机由 RA 下发的 `/64` 前缀对比，据此判断「委派路由是否 on-link」「放行规则是否仍钉在旧前缀」「规则里的端口在本机有没有服务在听」；下一跳可达性以邻居表状态（REACHABLE/DELAY/…）为准，避免部分固件 ping 全局下一跳失败造成的误报。
- **会话复用**：Telnet 只连接、提权一次，之后复用同一 root 会话；会话失效才重连，因此连续操作不再每条命令都重连 + 试 SU。

> ⚠️ 以上放行规则与路由均为**运行时**改动，**光猫重启后失效**，需要重新执行。

## 🆕 更新日志

### v1.1.0 (2026-12-10)

- ➕ 新增「🔍 检测路由健康」：一次核对 **光猫委派路由 / 放行规则前缀 / 本机 IPv6 出站 / 端口监听**，给出红·黄·绿结论与可执行建议。
- ➕ 新增「📌 重钉放行」：把旧前缀规则替换为当前 `/64`；规则已丢失时按常用端口一键补一套。
- ➕ 修复后自动复检；可勾选「启动后自动检测」并设置间隔。
- ⚡ `root` 会话常驻复用：连续操作免重连 + 免重试 SU（每次约省 3~5 秒）。
- ⚡ Telnet 读取改为「静默自适应」，不再固定 `sleep`，单条命令快约一倍。
- 🐛 修复：邻居表输出省略 `dev` 字段时解析为空；部分固件 ping 全局下一跳失败被误判「不可达」；DHCPv6 的 546/547 端口被误当作业务端口。
- 🐛 修复：点击「检测路由健康」时界面假死（工作线程直接调用 Tk → 改为结果队列回传主线程）；后台线程不再读取 Tk 变量。
- ⚡ 端口探测改为并发、与出站自检并行，单次检测从约 16 秒降到约 8 秒。
- 🔧 添加放行自动去重；连接参数与常用端口自动保存。

### v1.0.0 (2026-10-07)

- 首个版本：超管密码 / 放行规则 / Telnet 开关 / IPv6 路由修复；以 GPL-3.0 开源。

## ⚠️ 免责声明

- 本项目仅供**自有设备**的网络运维与学习研究，**请勿用于任何未授权设备或非法用途**。
- 关闭防火墙 / 放行入站端口会让内网服务**暴露在公网**，请自行评估风险并配置好各终端的主机防火墙。
- 修改运营商设备可能触发其远程管理（TR-069）回滚，或导致设备离线。**使用前请务必备份 / 记录 LOID、宽带账号等关键信息，后果自负。**
- 作者不对因使用本工具造成的任何直接或间接损失负责。

## 📄 许可证

本项目以 **GNU General Public License v3.0 (GPL-3.0)** 开源，全文见 [LICENSE](LICENSE)。

```
This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.
```

## 🙏 致谢

- SU 密码算法源自社区（chinesesuper 等）对天邑固件的逆向成果，本项目仅做工程化整合。
- 感谢所有为家庭光猫互操作、IPv6 放行方案做出贡献的网友。

## 👥 贡献者 / Contributors

| 贡献者 | 角色 | 链接 |
| --- | --- | --- |
| **mqx2333** | 项目作者 / 维护者 | https://github.com/mqx2333 |
| **DeepSeek** | AI 模型（代码生成 / 调试协助） | https://www.deepseek.com |
| **DeepSeek Harness** | AI Agent 运行环境（v1.1.0 功能开发、真机联调、打包与发布） | — |
| **OpenCode** | AI 编程 Agent（CLI，驱动本项目 v1.0.0 开发） | https://opencode.ai |

> 本项目由作者与上述 AI 工具协作完成。欢迎通过 Issue / PR 参与贡献，也欢迎把你的名字加进 [`CONTRIBUTORS.md`](CONTRIBUTORS.md)。

---

<details>
<summary><b>English</b></summary>

**TEWA-ONT-Manager** is an all-in-one GUI toolkit for **TEWA / China Telecom fiber ONTs** (e.g. TEWA-708G and siblings):

- One-click recovery of the router **super-admin password** (opens Telnet, reads the device MAC, derives the `SU` password offline, escalates to `root`).
- GUI management of the ONT's **`ip6tables` IPv6 allow rules** (add / delete / export; duplicates skipped automatically).
- One-click **Telnet on/off** with a lockout-safe auto-recovery timer.
- One-click **fix for broken IPv6 delegated-prefix routing** after the ISP changes the prefix.
- One-click **IPv6 health check**: delegated route on-link or not, allow-rule prefix still current, local outbound, and whether any service listens on the allowed ports.

Windows + Python 3 stdlib only (tkinter). No third-party dependencies.

> For your **own** devices only. Use at your own risk.

Licensed under **GPL-3.0**.

Contributors: [mqx2333](https://github.com/mqx2333) · **DeepSeek** (AI model) · **OpenCode** (AI coding agent). See [CONTRIBUTORS.md](CONTRIBUTORS.md).

</details>
