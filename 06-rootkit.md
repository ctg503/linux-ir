# 阶段6 — Rootkit 与恶意软件检测

## 目标
- 检测用户态 Rootkit（LD_PRELOAD 注入、命令替换）
- 检测内核态 Rootkit（LKM 隐藏进程/文件/网络）
- 使用多种工具交叉验证
- 恶意软件特征扫描

---

## 6.1 专用 Rootkit 检测工具

```bash
# === chkrootkit（用户态+内核态 Rootkit 检测）===
if command -v chkrootkit >/dev/null 2>&1; then
  chkrootkit 2>&1 | grep -v "not found\|not infected\|nothing found"
else
  echo "[!] 未安装 chkrootkit：如获授权可安装后执行（debian: apt install chkrootkit / rhel: yum install chkrootkit）"
fi

# === rkhunter（更全面的检测）===
if command -v rkhunter >/dev/null 2>&1; then
  rkhunter --update 2>/dev/null
  rkhunter --check --skip-keypress --rwo 2>&1
  cat /var/log/rkhunter.log 2>/dev/null | grep -iE "warning|infected|found" | head -50
else
  echo "[!] 未安装 rkhunter：如获授权可安装后执行（debian: apt install rkhunter / rhel: yum install rkhunter）"
fi

# === ClamAV 反病毒扫描 ===
if command -v clamscan >/dev/null 2>&1; then
  command -v freshclam >/dev/null 2>&1 && freshclam 2>/dev/null
  clamscan -r --infected --remove=no /tmp /dev/shm /var/tmp /usr/bin /usr/sbin 2>&1 | \
    grep -v "^$\|Empty file"
else
  echo "[!] 未安装 ClamAV：如获授权可安装后执行（debian: apt install clamav / rhel: yum install clamav）"
fi
```

---

## 6.2 系统命令完整性验证

```bash
# 使用包管理器验证核心命令的完整性
# Debian/Ubuntu
command -v dpkg >/dev/null 2>&1 && dpkg -V 2>/dev/null | grep -vE "^\?\?\?\?\?\?\?  [cd]" | head -20

# RHEL/CentOS（rpm 验证）
command -v rpm >/dev/null 2>&1 && rpm -Va 2>/dev/null | grep -vE "^\.{8}  [cd]" | head -30

# 手动检查关键命令的 MD5（与已知安全值比较）
for cmd in ls ps netstat ss lsof find stat; do
  bin=$(command -v "$cmd" 2>/dev/null)
  if [ -n "$bin" ]; then
    echo "$cmd: $(md5sum $bin 2>/dev/null)"
    # 检查是否链接到异常位置
    file $bin
    ls -la $bin
  fi
done

# 检查 ls/ps 等命令是否被替换（Rootkit 手法）
LS_BIN=$(command -v ls 2>/dev/null)
PS_BIN=$(command -v ps 2>/dev/null)
[ -n "$LS_BIN" ] && strings "$LS_BIN" 2>/dev/null | grep -iE "rootkit|hide|secret"
[ -n "$PS_BIN" ] && strings "$PS_BIN" 2>/dev/null | grep -iE "rootkit|hide|secret"
```

---

## 6.3 /proc 文件系统异常检测

```bash
# 检查 /proc/modules（加载的内核模块）与 lsmod 差异
diff <(cat /proc/modules | awk '{print $1}' | sort) \
     <(lsmod | awk 'NR>1{print $1}' | sort)

# 检查 /proc/net/tcp /proc/net/tcp6（原始网络连接，Rootkit 更难完全隐藏）
if command -v python3 >/dev/null 2>&1; then
  python3 - <<'PY' 2>/dev/null | head -50
import ipaddress
def parse(path):
    try:
        with open(path,"r",encoding="utf-8",errors="ignore") as f:
            next(f)
            for line in f:
                cols=line.split()
                la,ra,state=cols[1],cols[2],cols[3]
                lip_hex,lport_hex=la.split(":"); rip_hex,rport_hex=ra.split(":")
                lip=str(ipaddress.IPv4Address(int.from_bytes(bytes.fromhex(lip_hex)[::-1],"big")))
                rip=str(ipaddress.IPv4Address(int.from_bytes(bytes.fromhex(rip_hex)[::-1],"big")))
                lport=int(lport_hex,16); rport=int(rport_hex,16)
                yield f"{path}: {lip}:{lport} -> {rip}:{rport} state={state}"
    except Exception:
        return
for p in ("/proc/net/tcp","/proc/net/tcp6"):
    for row in parse(p):
        print(row)
PY
else
  head -30 /proc/net/tcp 2>/dev/null
  head -30 /proc/net/tcp6 2>/dev/null
fi

# /proc/net/tcp 与 ss 的连接数差异（Rootkit 会隐藏条目）
echo "ss 看到的连接数: $(ss -tn | wc -l)"
echo "/proc/net/tcp 中的条目数: $(cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | wc -l)"
```

---

## 6.4 LD_PRELOAD Rootkit 检测

```bash
# 直接检查 /etc/ld.so.preload（最常见的 Rootkit 注入点）
if [ -f /etc/ld.so.preload ]; then
  echo "[!!! CRITICAL] /etc/ld.so.preload 存在！"
  cat /etc/ld.so.preload
  while read -r lib; do
    [ -n "$lib" ] && ls -la "$lib" 2>/dev/null
  done </etc/ld.so.preload
fi

# 使用 strace 检测 ls 是否被 hook（需要 strace）
command -v strace >/dev/null 2>&1 && strace ls /tmp 2>&1 | grep "open\|openat" | grep -v "ENOENT\|EACCES" | head -20

# 检测进程是否有异常预加载的 .so
for pid in $(ls /proc | grep -E '^[0-9]+$'); do
  maps="/proc/$pid/maps"
  if [ -r "$maps" ]; then
    suspicious=$(grep "\.so" "$maps" | grep -vE \
      "/lib|/usr/lib|/usr/local/lib|linux-vdso|ld-linux" 2>/dev/null)
    if [ -n "$suspicious" ]; then
      echo "[!] PID $pid ($(cat /proc/$pid/comm 2>/dev/null)) 加载了异常库:"
      echo "$suspicious"
    fi
  fi
done
```

---

## 6.5 文件系统完整性检查

```bash
# AIDE（高级入侵检测环境）
command -v aide >/dev/null 2>&1 && aide --check 2>/dev/null | head -30

# Tripwire
command -v tripwire >/dev/null 2>&1 && tripwire --check 2>/dev/null | head -30

# 查找最近24小时内修改的系统文件（排除 /proc /sys /run /dev）
find / -not \( -path /proc -prune \) \
       -not \( -path /sys -prune \) \
       -not \( -path /run -prune \) \
       -not \( -path /dev -prune \) \
  -newer /etc/passwd -type f -mtime -1 2>/dev/null | \
  grep -vE "\.log$|/var/log/|/tmp/|/var/tmp/" | head -30

# 查找最近7天修改的 /bin /sbin /usr/bin /usr/sbin 文件
find /bin /sbin /usr/bin /usr/sbin -mtime -7 -type f 2>/dev/null
```

---

## 6.6 内存中的恶意代码检测

```bash
# 检查 /proc/<pid>/environ（环境变量中的 LD_PRELOAD）
for pid in $(ps -eo pid --no-headers | tr -d ' '); do
  env=$(cat /proc/$pid/environ 2>/dev/null | tr '\0' '\n')
  if echo "$env" | grep -q "LD_PRELOAD"; then
    echo "[!] PID $pid 设置了 LD_PRELOAD:"
    echo "$env" | grep "LD_PRELOAD"
  fi
done

# 从 cmdline / maps 中抓取反弹/C2 特征（比直接读 /proc/<pid>/mem 更稳更轻）
for pid in $(ps -eo pid --no-headers | tr -d ' '); do
  cmd=$(tr '\0' ' ' </proc/$pid/cmdline 2>/dev/null)
  echo "$cmd" | grep -qiE "/dev/tcp/|bash -i|nc -e|ncat -e|socat|curl |wget |python.*socket" && \
    echo "[!] suspicious cmdline: pid=$pid $cmd"
  maps="/proc/$pid/maps"
  [ -r "$maps" ] && grep "\.so" "$maps" 2>/dev/null | \
    grep -vE "/lib|/usr/lib|/usr/local/lib|linux-vdso|ld-linux" | head -3 | \
    sed "s/^/[!] suspicious so: pid=$pid /"
done 2>/dev/null
```

---

## 6.7 常见 Rootkit 特征快速检测

```bash
# 检测已知 Rootkit 的特征文件/目录
for path in \
  /dev/.udev/rules.d \
  /dev/shm/... \
  /lib/libproc.so \
  /usr/share/.agusE \
  /etc/cron.d/.system \
  /tmp/.ICE-unix/... \
  /var/tmp/.ICE-unix; do
  [ -e "$path" ] && echo "[!] 发现已知 Rootkit 路径: $path"
done

# 检测隐藏在 /dev 下的文件（Rootkit 常见藏身处）
find /dev -type f 2>/dev/null | grep -v "/dev/stdin\|/dev/stdout\|/dev/stderr"

# 检测 /proc/kallsyms 中的异常符号（内核 Rootkit）
grep -iE "hide_process\|hide_file\|hook_getdents\|hook_read" \
  /proc/kallsyms 2>/dev/null
```

---

## 分析要点

| 现象 | 可能威胁 | 严重程度 |
|------|----------|----------|
| `/etc/ld.so.preload` 存在 | LD_PRELOAD Rootkit | 🔴 CRITICAL |
| chkrootkit 输出 INFECTED | 已知 Rootkit 特征 | 🔴 CRITICAL |
| /proc 与 ss 连接数不一致 | 内核级网络隐藏 | 🔴 CRITICAL |
| 系统命令 rpm/dpkg 验证失败 | 命令被替换 | 🔴 CRITICAL |
| 进程加载非系统路径的 .so | LD_PRELOAD 注入 | 🟠 HIGH |
| /dev 下有普通文件 | Rootkit 文件藏匿 | 🟠 HIGH |
| 未签名内核模块 | LKM Rootkit | 🟠 HIGH |
| 进程内存含 bash -i /dev/tcp | 内存中的反弹 Shell | 🟠 HIGH |
