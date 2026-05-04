# 阶段1 — 网络连接与流量分析

## 目标
- 发现异常外联连接（C2、反弹Shell、数据外泄）
- 识别可疑监听端口（后门、Webshell）
- 分析网络配置与ARP欺骗迹象

---

## 1.1 当前连接状态

```bash
# 查看所有TCP/UDP连接（含进程PID）
ss -tulnp
netstat -antp 2>/dev/null || ss -antp

# 按状态分组统计
ss -s

# 仅看ESTABLISHED连接（活跃外联）
ss -tnp state established

# 查看LISTEN端口（后门监听）
ss -tlnp
```

**重点关注：**
- 非常规端口的 LISTEN（如 4444、8888、31337、12345）
- 向公网 IP 的 ESTABLISHED 连接（排除正常业务后剩余的）
- 进程名为空或显示为 `(deleted)` 的连接

---

## 1.2 连接进程关联

```bash
# 找出所有建立连接的进程
ss -antp | awk '{print $NF}' | grep -oP 'pid=\K[0-9]+' | sort -u | while read pid; do
  echo "=== PID $pid ==="
  ls -la /proc/$pid/exe 2>/dev/null
  cat /proc/$pid/cmdline 2>/dev/null | tr '\0' ' '; echo
done

# 通过 lsof 查看网络连接（如已安装）
lsof -i -n -P 2>/dev/null | grep -E "ESTABLISHED|LISTEN"
```

---

## 1.3 DNS 查询记录

```bash
# 检查 /etc/resolv.conf（是否被篡改为恶意DNS）
cat /etc/resolv.conf

# 检查 hosts 文件劫持
cat /etc/hosts
grep -vE "^\s*#|^\s*$" /etc/hosts

# systemd-resolved 日志（若使用）
journalctl -u systemd-resolved --since "24 hours ago" 2>/dev/null | tail -50
```

---

## 1.4 网络接口与ARP

```bash
# 网络接口状态
ip addr show
ip link show

# 路由表（是否被篡改）
ip route show
ip route show table all

# ARP 缓存（检测 ARP 欺骗）
arp -n
ip neigh show

# 检查混杂模式（嗅探器）
ip link show | grep -i promisc
```

---

## 1.5 防火墙规则检查

```bash
# iptables 规则（检查异常REDIRECT/转发）
iptables -L -n -v 2>/dev/null
iptables -t nat -L -n -v 2>/dev/null
iptables -t mangle -L -n -v 2>/dev/null

# nftables（新系统）
nft list ruleset 2>/dev/null

# ufw 状态
ufw status verbose 2>/dev/null

# firewalld 状态
firewall-cmd --list-all 2>/dev/null
```

---

## 1.6 可疑流量抓取（若有 tcpdump）

```bash
# 抓取 DNS 查询（检测 DNS 隧道/外泄）
timeout 30 tcpdump -i any -nn port 53 -w /tmp/dns_capture.pcap 2>/dev/null

# 抓取非常规端口连接
timeout 30 tcpdump -i any -nn 'not port 22 and not port 80 and not port 443' -c 200 2>/dev/null

# 检测 ICMP 隧道
timeout 30 tcpdump -i any -nn icmp -c 50 2>/dev/null
```

---

## 1.7 出口路径与名称解析（篡改/旁路排查）

```bash
# 默认出口路由（异常下一跳/多默认路由）
ip route show default

# 策略路由（ip rule）与多路由表（投毒/旁路常用）
ip rule show
ip route show table all
[ -f /etc/iproute2/rt_tables ] && cat /etc/iproute2/rt_tables

# DNS 真实生效配置（systemd-resolved）
command -v resolvectl >/dev/null 2>&1 && resolvectl status 2>/dev/null

# NetworkManager（如存在）
command -v nmcli >/dev/null 2>&1 && nmcli -t dev show 2>/dev/null | head -80
```

---

## 分析要点

| 现象 | 可能威胁 |
|------|----------|
| 向境外 IP 的持续 ESTABLISHED | C2 通信/数据外泄 |
| 非业务端口 LISTEN + 未知进程 | 后门/反弹 Shell |
| `/etc/hosts` 被修改 | DNS 劫持 |
| 接口处于混杂模式 | 网络嗅探 |
| 大量 DNS TXT 查询 | DNS 隧道 |
| iptables NAT 规则异常 | 流量重定向/中间人 |
| ICMP 包含大量数据 | ICMP 隧道 |
