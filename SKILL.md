---
name: linux-ir
description: Linux主机应急响应技能。当用户需要对Linux主机进行应急响应、事件调查、入侵排查、恶意软件检测（Rootkit/木马/后门/挖矿程序）、账号安全审计、网络连接分析、日志分析时使用。触发关键词：应急响应、入侵排查、主机检查、安全检查、Rootkit检测、木马排查。
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or Trae IDE) with Bash access to target Linux host or via SSH.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "true"
---

# Linux 主机应急响应 (Incident Response)

全面的Linux主机入侵检测与应急响应技能。覆盖网络连接、账号安全、进程分析、持久化机制、日志审计、Rootkit检测、恶意文件排查，并生成完整Markdown报告。

## 支持文档

- [01-network.md](01-network.md) — 网络连接与流量分析
- [02-accounts.md](02-accounts.md) — 账号与权限审计
- [03-processes.md](03-processes.md) — 进程与计划任务分析
- [04-persistence.md](04-persistence.md) — 持久化机制检测
- [05-logs.md](05-logs.md) — 系统与应用日志分析
- [06-rootkit.md](06-rootkit.md) — Rootkit与恶意软件检测
- [07-files.md](07-files.md) — 可疑文件与木马排查
- [08-report.md](08-report.md) — 报告模板与输出规范

---

## 快速启动

收到应急响应请求时，按以下顺序执行全部7个检查阶段，最终输出完整报告。

### 阶段总览

| 阶段 | 内容 | 参考文档 |
|------|------|----------|
| 1 | 网络连接审计 | [01-network.md](01-network.md) |
| 2 | 账号与权限检查 | [02-accounts.md](02-accounts.md) |
| 3 | 进程与计划任务 | [03-processes.md](03-processes.md) |
| 4 | 持久化机制检测 | [04-persistence.md](04-persistence.md) |
| 5 | 日志审计 | [05-logs.md](05-logs.md) |
| 6 | Rootkit & 恶意软件 | [06-rootkit.md](06-rootkit.md) |
| 7 | 可疑文件排查 | [07-files.md](07-files.md) |
| 8 | 生成报告 | [08-report.md](08-report.md) |

### 基础信息采集（所有阶段前先执行）

```bash
# 主机基本信息
uname -a
hostname
cat /etc/os-release
uptime
date
command -v timedatectl >/dev/null 2>&1 && timedatectl 2>/dev/null

# 当前登录用户
w
who
last | head -20
lastlog 2>/dev/null | head -20
```

---

## 关键发现分级

| 级别 | 颜色 | 含义 |
|------|------|------|
| CRITICAL | 🔴 | 确认入侵/活跃威胁 |
| HIGH | 🟠 | 强烈可疑/高风险配置 |
| MEDIUM | 🟡 | 可疑迹象/需要关注 |
| LOW | 🔵 | 信息性发现/最佳实践偏差 |
| INFO | ⚪ | 正常信息记录 |

---

## 枢纽判断

- 发现活跃网络外联 C2 → 立即隔离主机，优先执行阶段1+6
- 发现 Rootkit 特征 → 优先执行阶段6，考虑从可信介质启动检查
- 发现异常账号 → 立即执行阶段2，检查 sudo/SSH 配置
- 发现挖矿进程 → 执行阶段3+6+7
- 仅有日志线索 → 优先执行阶段5，回溯攻击时间线
