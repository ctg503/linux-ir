# 阶段3 — 进程与计划任务分析

## 目标
- 发现恶意进程（挖矿、C2 Agent、反弹 Shell）
- 检测隐藏进程（Rootkit 特征）
- 审计 Cron / Systemd Timer / At 计划任务

---

## 3.1 进程全面审计

```bash
# 完整进程列表（含 CPU/内存占用）
ps auxf
ps -eo pid,ppid,user,stat,pcpu,pmem,comm,args --sort=-pcpu | head -30

# 查找 CPU 占用异常（挖矿特征：持续高CPU）
ps -eo pid,pcpu,pmem,comm,args --sort=-pcpu | head -20

# 检查内存占用大的进程
ps -eo pid,pmem,rss,comm,args --sort=-pmem | head -20

# 查看完整命令行（包含参数）
ps -eo pid,cmd --sort=pid | head -50
```

---

## 3.2 进程与文件关联

```bash
# 检查进程对应的可执行文件路径（已删除的仍在运行 = 典型木马手法）
for pid_dir in /proc/[0-9]*; do
  ls -l "$pid_dir/exe" 2>/dev/null
done | grep -v "Permission denied" | grep -v "No such" | head -200

# 找出 exe 已被删除但仍在运行的进程
for pid_dir in /proc/[0-9]*; do
  ls -l "$pid_dir/exe" 2>/dev/null
done | grep "(deleted)"

# 恢复被删除的运行中恶意文件（取证）
for pid in $(ls /proc | grep -E '^[0-9]+$'); do
  if ls -la /proc/$pid/exe 2>/dev/null | grep -q "(deleted)"; then
    echo "[!] PID $pid exe 已删除，尝试恢复..."
    cp /proc/$pid/exe /tmp/recovered_$pid 2>/dev/null
    md5sum /tmp/recovered_$pid 2>/dev/null
  fi
done

# 进程打开的文件（找异常临时文件/隐藏文件）
lsof -p <suspicious_pid> 2>/dev/null

# 检查进程内存映射（是否有注入的库）
cat /proc/<pid>/maps 2>/dev/null | grep -vE "^$|heap|stack|vvar|vdso"
```

---

## 3.3 隐藏进程检测

```bash
# 方法1: 对比 /proc 目录与 ps 输出（Rootkit 会隐藏 /proc 条目）
comm -23 \
  <(ls /proc | grep -E '^[0-9]+$' | sort) \
  <(ps -eo pid --no-headers | tr -d ' ' | sort)

# 方法2: 使用 kill -0 探测 PID（按 pid_max 上限，避免 1..65535 的无意义扫描）
PID_MAX=$(cat /proc/sys/kernel/pid_max 2>/dev/null || echo 65535)
for i in $(seq 1 "$PID_MAX"); do
  kill -0 $i 2>/dev/null && echo "$i exists"
done | comm -23 - <(ps -eo pid --no-headers | tr -d ' ' | sort)

# 方法3: 比较 /proc 与 ps 的差异
diff <(ls /proc/ | grep -E '^[0-9]+$' | sort -n) \
     <(ps -eo pid --no-headers | awk '{print $1}' | sort -n)
```

---

## 3.4 Cron 计划任务检查

```bash
# 系统级 Cron
cat /etc/crontab
ls -la /etc/cron.*
cat /etc/cron.d/* 2>/dev/null
cat /etc/cron.hourly/* 2>/dev/null
cat /etc/cron.daily/* 2>/dev/null
cat /etc/cron.weekly/* 2>/dev/null
cat /etc/cron.monthly/* 2>/dev/null

# 所有用户的 Crontab
for user in $(cut -d: -f1 /etc/passwd); do
  CRON=$(crontab -u $user -l 2>/dev/null)
  if [ -n "$CRON" ]; then
    echo "=== crontab of $user ==="
    echo "$CRON"
  fi
done

# 检查 /var/spool/cron（直接查看文件）
ls -la /var/spool/cron/ 2>/dev/null
ls -la /var/spool/cron/crontabs/ 2>/dev/null
cat /var/spool/cron/root 2>/dev/null
```

---

## 3.5 Systemd 服务检查

```bash
# 列出所有启用的服务
command -v systemctl >/dev/null 2>&1 && systemctl list-units --type=service --state=running
command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files --type=service --state=enabled

# 检查最近修改的 Systemd 服务文件（植入时间）
find /etc/systemd /usr/lib/systemd /lib/systemd -name "*.service" -newer /etc/passwd 2>/dev/null

# 查看可疑服务的内容
systemctl cat <suspicious_service>

# Systemd Timer（定时任务）
command -v systemctl >/dev/null 2>&1 && systemctl list-timers --all

# 用户级 Systemd 服务（~/.config/systemd/user/）
find /home /root -path "*/systemd/user/*.service" 2>/dev/null | while read f; do
  echo "=== $f ==="
  cat "$f"
done
```

---

## 3.6 At / Anacron 任务

```bash
# at 任务队列
atq 2>/dev/null
ls -la /var/spool/at/ 2>/dev/null
cat /var/spool/at/* 2>/dev/null

# anacron 任务
cat /etc/anacrontab 2>/dev/null

# rc.local（启动脚本）
cat /etc/rc.local 2>/dev/null
ls -la /etc/rc.d/ 2>/dev/null
```

---

## 3.7 挖矿程序特征检测

```bash
# CPU 使用率持续 >50% 的进程
ps -eo pid,pcpu,comm,args --sort=-pcpu | awk '$2>50{print}'

# 常见挖矿程序名称
ps aux | grep -iE "xmrig|minerd|cpuminer|kworkerds|kdevtmpfsi|\
ld-linux|sysupdate|networkservice|.x86_64|watchbog|kinsing|kthreaddk"

# 挖矿程序常用连接特征（矿池端口）
ss -antp | grep -E ":3333|:4444|:5555|:7777|:8888|:14444|:45560|:14433"

# 检查 /tmp /dev/shm 下的可执行文件（挖矿程序常驻地）
find /tmp /dev/shm /var/tmp -type f -executable 2>/dev/null
find /tmp /dev/shm -name ".*" 2>/dev/null  # 隐藏文件
```

---

## 分析要点

| 现象 | 可能威胁 |
|------|----------|
| exe 路径为 `(deleted)` | 典型木马/后门手法 |
| /proc 存在但 ps 不显示 | Rootkit 进程隐藏 |
| Cron 中有 wget/curl/bash | 持久化下载执行 |
| Systemd 服务比系统文件新 | 植入的持久化服务 |
| 持续高 CPU + 矿池端口 | 挖矿木马 |
| /tmp 下有可执行文件 | 恶意载荷投放 |
