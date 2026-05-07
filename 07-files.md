# 阶段7 — 可疑文件与木马排查

## 目标
- 定位恶意载荷、C2 工具、横向移动工具
- 分析可疑文件特征（ELF、脚本、打包文件）
- 提取 IOC（威胁指标）用于威胁情报

---

## 7.1 高危目录扫描

```bash
# /tmp /dev/shm /var/tmp 是恶意软件最常用的落地点
echo "=== 高危目录内容 ==="
ls -laR /tmp/ 2>/dev/null
ls -laR /dev/shm/ 2>/dev/null
ls -laR /var/tmp/ 2>/dev/null

# 查找可执行文件（木马载荷）
find /tmp /dev/shm /var/tmp -type f -executable 2>/dev/null

# 查找隐藏文件（点开头）
find /tmp /dev/shm /var/tmp /var/www /opt -name ".*" -type f 2>/dev/null

# 查找最近创建/修改的文件（攻击窗口内）
find /tmp /dev/shm /var/tmp -mtime -3 -type f 2>/dev/null
```

### 7.1.1 近 1 个月新增文件（从当前时间回溯）

```bash
# 近 1 个月内新增/修改的文件（全盘扫描，开销较大）
SINCE="$(date -d '1 month ago' '+%F %T' 2>/dev/null || date -v-1m '+%F %T')"
echo "[*] since: $SINCE"

find / \
  -not \( -path /proc -prune \) \
  -not \( -path /sys -prune \) \
  -not \( -path /dev -prune \) \
  -not \( -path /run -prune \) \
  -type f -newermt "$SINCE" 2>/dev/null | head -200

# 近 1 个月内新增/修改的可执行文件（更贴近木马载荷）
find / \
  -not \( -path /proc -prune \) \
  -not \( -path /sys -prune \) \
  -not \( -path /dev -prune \) \
  -not \( -path /run -prune \) \
  -type f -executable -newermt "$SINCE" 2>/dev/null | head -200

# 对近 1 个月新增/修改的可疑文件做快速指纹（类型/权限/哈希）
find / \
  -not \( -path /proc -prune \) \
  -not \( -path /sys -prune \) \
  -not \( -path /dev -prune \) \
  -not \( -path /run -prune \) \
  -type f -newermt "$SINCE" 2>/dev/null | head -200 | \
  while read -r f; do
    echo "=== $f ==="
    ls -la "$f" 2>/dev/null
    file -b "$f" 2>/dev/null
    sha256sum "$f" 2>/dev/null
  done

# 近 1 个月新增/修改的 SUID/SGID 文件（提权落点）
find / \
  -not \( -path /proc -prune \) \
  -not \( -path /sys -prune \) \
  -not \( -path /dev -prune \) \
  -not \( -path /run -prune \) \
  -type f -perm /6000 -newermt "$SINCE" 2>/dev/null | head -200

# 近 1 个月新增/修改且带 capabilities 的文件（setcap 持久化）
command -v getcap >/dev/null 2>&1 && \
  find / \
    -not \( -path /proc -prune \) \
    -not \( -path /sys -prune \) \
    -not \( -path /dev -prune \) \
    -not \( -path /run -prune \) \
    -type f -newermt "$SINCE" 2>/dev/null | head -500 | \
    while read -r f; do
      getcap "$f" 2>/dev/null
    done | head -200

# 指定时间窗示例（自定义日期边界）
find / -type f -newermt "2024-09-22 00:00" -a -not -newermt "2024-09-22 23:59" 2>/dev/null
```

---

## 7.2 ELF 文件分析

```bash
# 分析可疑 ELF 文件
analyze_elf() {
  local file="$1"
  echo "=== 分析文件: $file ==="
  file "$file"
  ls -la "$file"
  md5sum "$file"
  sha256sum "$file"
  
  # 提取字符串（C2 地址、命令等）
  strings "$file" | grep -iE \
    "http://|https://|ftp://|\
[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:\
[0-9]{2,5}|/bin/sh|/bin/bash|\
nc |ncat |socat |wget |curl " | head -30
  
  # 检查是否加壳
  strings "$file" | grep -iE "UPX|FSG|MPRESS|PECompact"
  
  # 导入的系统调用（判断功能）
  readelf -d "$file" 2>/dev/null | grep "NEEDED"
}

# 对所有可疑文件执行分析
for f in $(find /tmp /dev/shm /var/tmp -type f -executable 2>/dev/null); do
  analyze_elf "$f"
done
```

---

## 7.3 恶意脚本特征扫描

```bash
# Shell 脚本中的恶意特征
find / -name "*.sh" -not \( -path /proc -prune \) \
       -not \( -path /sys -prune \) \
  -newer /etc/passwd -type f 2>/dev/null | head -20 | \
  xargs -r grep -lE "bash -i >&|/dev/tcp/|nc -e|ncat -e|\
curl.*sh|wget.*sh|python.*socket|base64 -d" 2>/dev/null

# Python 脚本恶意特征
find /tmp /var/tmp /opt /home /root -name "*.py" 2>/dev/null | \
  xargs -r grep -lE "import socket|subprocess|os\\.system|exec\\(|eval\\(|__import__" 2>/dev/null

# Base64 编码的 Payload（常用于混淆）
find /tmp /var/tmp /dev/shm -type f 2>/dev/null | while read f; do
  if strings "$f" 2>/dev/null | grep -qE "^[A-Za-z0-9+/]{50,}={0,2}$"; then
    echo "[!] 发现 Base64 内容: $f"
    strings "$f" | grep -E "^[A-Za-z0-9+/]{50,}={0,2}$" | head -3
  fi
done
```

---

## 7.4 后门与 C2 工具识别

```bash
# 常见 C2 框架特征（Cobalt Strike / Metasploit / Sliver / Havoc）
for proc_dir in /proc/[0-9]*/exe; do
  exe=$(readlink "$proc_dir" 2>/dev/null)
  if [ -n "$exe" ] && [ -f "$exe" ]; then
    # 检查 CS Beacon 特征
    strings "$exe" 2>/dev/null | grep -iE \
      "ReflectiveDll|METERPRETER|MsfPayload|cobaltstrike|beacon|havoc|sliver" | \
      head -3 && echo "  ^^ $exe"
  fi
done 2>/dev/null

# 常见反弹 Shell 工具检测
for tool in nc ncat netcat socat telnet; do
  bin=$(command -v "$tool" 2>/dev/null)
  [ -n "$bin" ] && echo "[*] 发现工具: $bin" && ls -la "$bin"
done

# 检测 nohup/disown 运行的后台进程（持久化反弹 Shell）
ps aux | grep -E "nohup|disown" | grep -v grep
```

---

## 7.5 打包/压缩的恶意载荷

```bash
# 查找最近的压缩包（数据外泄或载荷分发）
find / -not \( -path /proc -prune \) -not \( -path /sys -prune \) \
  \( -name "*.tar.gz" -o -name "*.zip" -o -name "*.tgz" \) \
  -newer /etc/passwd -type f 2>/dev/null | grep -vE "/var/cache|/usr/share" | head -20

# UPX 脱壳（如已安装）
for f in $(find /tmp /dev/shm /var/tmp -type f -executable 2>/dev/null); do
  if strings "$f" 2>/dev/null | grep -q "UPX"; then
    echo "[*] UPX 打包文件: $f"
    upx -d -o /tmp/unpacked_$(basename $f) "$f" 2>/dev/null && \
      echo "  已脱壳到 /tmp/unpacked_$(basename $f)"
  fi
done
```

---

## 7.6 IOC 提取

```bash
# 从所有可疑文件中提取 IP 地址
find /tmp /dev/shm /var/tmp /opt -type f -executable 2>/dev/null | \
  xargs strings 2>/dev/null | \
  grep -oE "[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}" | \
  grep -v "127\.\|0\.0\.\|255\.\|10\.\|192\.168\.\|172\.1[6-9]\.\|172\.2[0-9]\.\|172\.3[0-1]\." | \
  sort -u

# 提取域名
find /tmp /dev/shm /var/tmp /opt -type f -executable 2>/dev/null | \
  xargs strings 2>/dev/null | \
  grep -oE "[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]\.[a-zA-Z]{2,}" | \
  grep -vE "debian|ubuntu|centos|redhat|fedora|linux|localhost" | \
  sort -u | head -30

# 生成 MD5 / SHA256 哈希（用于威胁情报查询）
find /tmp /dev/shm /var/tmp -type f -executable 2>/dev/null | while read f; do
  echo "MD5: $(md5sum $f 2>/dev/null)"
  echo "SHA256: $(sha256sum $f 2>/dev/null)"
done
```

---

## 7.7 挖矿木马专项检测

```bash
# 已知挖矿程序文件名/路径
MINER_PATTERNS="xmrig|minerd|cpuminer|kworkerds|kdevtmpfsi|ld-linux-x86\
|sysupdate|networkservice|watchbog|kinsing|kthreaddk|pamdicks"

find / -not \( -path /proc -prune \) -not \( -path /sys -prune \) \
  -regextype posix-extended -regex ".*($MINER_PATTERNS).*" \
  -type f 2>/dev/null

# 矿池地址特征
find /tmp /dev/shm /var/tmp -type f 2>/dev/null | \
  xargs strings 2>/dev/null | \
  grep -iE "pool\.(supportxmr|minexmr|f2pool|antpool|nanopool)\
|stratum\+tcp://|\.nicehash\.com|xmr\." | sort -u

# 检查 cron 中的挖矿下载命令
grep -r -iE "xmrig|minerd|cryptonight|monero|wget.*chmod\+x\|curl.*bash" \
  /etc/cron* /var/spool/cron/ 2>/dev/null
```

---

## 分析要点

| 现象 | 可能威胁 |
|------|----------|
| /tmp 下有 ELF 可执行文件 | 恶意载荷 |
| 字符串含 C2 IP:PORT | 后门/RAT |
| UPX 打包的非正常程序 | 混淆的恶意软件 |
| 含 xmrig/minerd 特征 | 挖矿木马 |
| base64 解码后含 bash/python | 混淆的 Shellcode |
| /dev/shm 有隐藏文件 | 无文件攻击驻留 |
