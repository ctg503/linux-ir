# 阶段5 — 日志全面审计

## 目标
- 先探测系统类型，精确定位各类日志路径
- SSH 日志：暴力破解、异常登录、提权操作
- Web 日志：Webshell、SQL注入、扫描、文件包含
- 系统日志：内核异常、Rootkit模块加载、服务崩溃
- 应用日志：数据库、FTP、邮件、容器
- 日志完整性：清空/篡改/重定向检测
- 命令历史：攻击者操作轨迹

---

## 5.0 系统类型探测与日志路径自动定位

**所有后续日志检查均依赖本节输出的路径变量，必须优先执行。**

```bash
#!/bin/bash
# ============================================================
# 系统类型探测 + 日志路径自动定位
# ============================================================

echo "========================================"
echo "  系统探测"
echo "========================================"

# --- 发行版识别 ---
if [ -f /etc/os-release ]; then
  . /etc/os-release
  DISTRO_ID="${ID}"
  DISTRO_NAME="${NAME}"
  DISTRO_VERSION="${VERSION_ID}"
elif [ -f /etc/redhat-release ]; then
  DISTRO_ID="rhel"
  DISTRO_NAME=$(cat /etc/redhat-release)
elif [ -f /etc/debian_version ]; then
  DISTRO_ID="debian"
  DISTRO_NAME="Debian $(cat /etc/debian_version)"
else
  DISTRO_ID="unknown"
  DISTRO_NAME="Unknown"
fi

echo "发行版: $DISTRO_NAME"
echo "ID: $DISTRO_ID"
echo "内核: $(uname -r)"
echo "架构: $(uname -m)"

# --- Init 系统识别 ---
if command -v systemctl &>/dev/null && systemctl --version &>/dev/null 2>&1; then
  INIT_SYSTEM="systemd"
elif [ -f /etc/init.d/rcS ] || [ -f /sbin/openrc ]; then
  INIT_SYSTEM="openrc"
else
  INIT_SYSTEM="sysv"
fi
echo "Init系统: $INIT_SYSTEM"

# ============================================================
# 按发行版家族设置日志路径
# ============================================================
case "$DISTRO_ID" in
  ubuntu|debian|kali|raspbian|linuxmint|pop)
    FAMILY="debian"
    LOG_AUTH="/var/log/auth.log"
    LOG_SYSLOG="/var/log/syslog"
    LOG_KERN="/var/log/kern.log"
    LOG_DPKG="/var/log/dpkg.log"
    LOG_APT="/var/log/apt/history.log"
    LOG_FAIL2BAN="/var/log/fail2ban.log"
    PKG_VERIFY="dpkg -V"
    ;;
  rhel|centos|fedora|rocky|almalinux|ol|amzn|anolis)
    FAMILY="rhel"
    LOG_AUTH="/var/log/secure"
    LOG_SYSLOG="/var/log/messages"
    LOG_KERN="/var/log/messages"
    LOG_DPKG="/var/log/yum.log"
    LOG_APT="/var/log/dnf.log"
    LOG_FAIL2BAN="/var/log/fail2ban.log"
    PKG_VERIFY="rpm -Va"
    ;;
  sles|opensuse*|suse*)
    FAMILY="suse"
    LOG_AUTH="/var/log/messages"
    LOG_SYSLOG="/var/log/messages"
    LOG_KERN="/var/log/messages"
    LOG_DPKG="/var/log/zypp/history"
    LOG_APT="/var/log/zypp/history"
    LOG_FAIL2BAN="/var/log/fail2ban.log"
    PKG_VERIFY="rpm -Va"
    ;;
  arch|manjaro|endeavouros)
    FAMILY="arch"
    LOG_AUTH=""   # arch 默认用 journald，无独立 auth.log
    LOG_SYSLOG="/var/log/syslog"
    LOG_KERN=""
    LOG_DPKG="/var/log/pacman.log"
    LOG_APT="/var/log/pacman.log"
    LOG_FAIL2BAN="/var/log/fail2ban.log"
    PKG_VERIFY=""
    ;;
  alpine)
    FAMILY="alpine"
    LOG_AUTH="/var/log/messages"
    LOG_SYSLOG="/var/log/messages"
    LOG_KERN="/var/log/messages"
    LOG_DPKG=""
    LOG_APT=""
    LOG_FAIL2BAN=""
    PKG_VERIFY=""
    ;;
  *)
    FAMILY="unknown"
    # 兜底：自动探测
    LOG_AUTH=$(ls /var/log/auth.log /var/log/secure /var/log/messages 2>/dev/null | head -1)
    LOG_SYSLOG=$(ls /var/log/syslog /var/log/messages 2>/dev/null | head -1)
    LOG_KERN=$(ls /var/log/kern.log /var/log/messages 2>/dev/null | head -1)
    LOG_DPKG=""
    LOG_APT=""
    LOG_FAIL2BAN=""
    PKG_VERIFY=""
    ;;
esac

echo "发行版家族: $FAMILY"

# --- journald 是否为主要日志后端 ---
if [ "$INIT_SYSTEM" = "systemd" ]; then
  JOURNALD_PERSISTENT=$(journalctl --disk-usage 2>/dev/null | grep -v "Archived")
  if journalctl -n 1 &>/dev/null 2>&1; then
    USE_JOURNALD="yes"
    echo "journald: 可用"
  else
    USE_JOURNALD="no"
  fi
else
  USE_JOURNALD="no"
fi

# --- Web 服务日志路径探测 ---
echo ""
echo "=== Web 服务探测 ==="
WEB_ACCESS_LOGS=""
WEB_ERROR_LOGS=""

# Nginx
for p in /var/log/nginx/access.log \
          /usr/local/nginx/logs/access.log \
          /opt/nginx/logs/access.log; do
  [ -f "$p" ] && WEB_ACCESS_LOGS="$WEB_ACCESS_LOGS $p" && echo "[Nginx] access: $p"
done
for p in /var/log/nginx/error.log \
          /usr/local/nginx/logs/error.log \
          /opt/nginx/logs/error.log; do
  [ -f "$p" ] && WEB_ERROR_LOGS="$WEB_ERROR_LOGS $p" && echo "[Nginx] error: $p"
done
# Nginx 自定义日志（解析配置）
if command -v nginx &>/dev/null; then
  while read -r t p; do
    [ -z "$p" ] && continue
    case "$t" in
      access)
        [ -f "$p" ] && WEB_ACCESS_LOGS="$WEB_ACCESS_LOGS $p" && echo "[Nginx] access: $p"
        ;;
      error)
        [ -f "$p" ] && WEB_ERROR_LOGS="$WEB_ERROR_LOGS $p" && echo "[Nginx] error: $p"
        ;;
    esac
  done < <(
    nginx -T 2>/dev/null | awk '
      $1=="access_log" && $2!="off" && $2!~ /^syslog:/ && $2!~ /^stderr$/ {p=$2; sub(/;$/,"",p); print "access",p}
      $1=="error_log" && $2!~ /^syslog:/ && $2!~ /^stderr$/ {p=$2; sub(/;$/,"",p); print "error",p}
    ' | sort -u
  )
fi

# Apache2 / httpd
for p in /var/log/apache2/access.log \
          /var/log/apache2/access_log \
          /var/log/httpd/access_log \
          /usr/local/apache2/logs/access_log \
          /var/log/apache/access.log; do
  [ -f "$p" ] && WEB_ACCESS_LOGS="$WEB_ACCESS_LOGS $p" && echo "[Apache] access: $p"
done
for p in /var/log/apache2/error.log \
          /var/log/httpd/error_log \
          /usr/local/apache2/logs/error_log \
          /var/log/apache/error.log; do
  [ -f "$p" ] && WEB_ERROR_LOGS="$WEB_ERROR_LOGS $p" && echo "[Apache] error: $p"
done
# Apache 自定义日志（解析配置）
for conf_dir in /etc/apache2 /etc/httpd; do
  [ -d "$conf_dir" ] || continue
  while read -r t p; do
    [ -z "$p" ] && continue
    case "$t" in
      access)
        [ -f "$p" ] && WEB_ACCESS_LOGS="$WEB_ACCESS_LOGS $p" && echo "[Apache] access: $p"
        ;;
      error)
        [ -f "$p" ] && WEB_ERROR_LOGS="$WEB_ERROR_LOGS $p" && echo "[Apache] error: $p"
        ;;
    esac
  done < <(
    grep -rhE "^[[:space:]]*(CustomLog|ErrorLog)[[:space:]]+" "$conf_dir" 2>/dev/null | \
      grep -v "^[[:space:]]*#" | \
      awk '
        $1=="CustomLog" && $2!~ /^\|/ {p=$2; sub(/;$/,"",p); print "access",p}
        $1=="ErrorLog"  && $2!~ /^\|/ {p=$2; sub(/;$/,"",p); print "error",p}
      ' | sort -u
  )
done

# Tomcat
for p in /var/log/tomcat*/localhost_access_log*.txt \
          /opt/tomcat*/logs/localhost_access_log*.txt \
          /usr/local/tomcat/logs/localhost_access_log*.txt; do
  for f in $p; do
    [ -f "$f" ] || continue
    echo "[Tomcat] access: $f"
    WEB_ACCESS_LOGS="$WEB_ACCESS_LOGS $f"
  done
done

# --- 数据库日志路径探测 ---
echo ""
echo "=== 数据库服务探测 ==="
DB_LOGS=""

# MySQL / MariaDB
for p in /var/log/mysql/error.log \
          /var/log/mysqld.log \
          /var/log/mariadb/mariadb.log \
          /var/lib/mysql/*.err; do
  for f in $p; do
    [ -f "$f" ] || continue
    echo "[MySQL/MariaDB] $f"
    DB_LOGS="$DB_LOGS $f"
  done
done

# PostgreSQL
for p in /var/log/postgresql/postgresql-*.log \
          /var/lib/pgsql/data/pg_log/*.log \
          /var/lib/postgresql/*/main/log/*.log; do
  for f in $p; do
    [ -f "$f" ] || continue
    echo "[PostgreSQL] $f"
    DB_LOGS="$DB_LOGS $f"
  done
done

# Redis
for p in /var/log/redis/redis-server.log \
          /var/log/redis.log; do
  [ -f "$p" ] && echo "[Redis] $p" && DB_LOGS="$DB_LOGS $p"
done

# --- SSH 日志补充探测 ---
echo ""
echo "=== SSH 日志探测 ==="
# 若 LOG_AUTH 文件不存在，则用 journald
if [ -n "$LOG_AUTH" ] && [ -f "$LOG_AUTH" ]; then
  echo "SSH日志(文件): $LOG_AUTH"
  SSH_LOG_CMD="grep -h"
  SSH_LOG_FILE="$LOG_AUTH"
elif [ "$USE_JOURNALD" = "yes" ]; then
  echo "SSH日志(journald): journalctl -u sshd"
  SSH_LOG_CMD="journalctl_ssh"
else
  echo "[!] 未找到 SSH 日志！"
  SSH_LOG_CMD=""
  SSH_LOG_FILE=""
fi

echo ""
echo "========================================"
echo "  路径汇总"
echo "========================================"
echo "AUTH LOG  : ${LOG_AUTH:-journald}"
echo "SYSLOG    : ${LOG_SYSLOG:-journald}"
echo "KERN LOG  : ${LOG_KERN:-dmesg/journald}"
echo "PKG LOG   : ${LOG_DPKG:-N/A}"
echo "WEB ACCESS: ${WEB_ACCESS_LOGS:-未发现}"
echo "WEB ERROR : ${WEB_ERROR_LOGS:-未发现}"
echo "DB LOGS   : ${DB_LOGS:-未发现}"
echo "FAIL2BAN  : ${LOG_FAIL2BAN:-N/A}"
echo "========================================"
```

> **后续所有命令均使用上面探测到的变量**（`$LOG_AUTH`、`$WEB_ACCESS_LOGS` 等），不再硬编码路径。

---

## 5.1 SSH 日志分析

```bash
# --- SSH 日志统一读取函数 ---
ssh_log() {
  if [ -n "$LOG_AUTH" ] && [ -f "$LOG_AUTH" ]; then
    cat "$LOG_AUTH"
    # 同时读取轮转的历史文件
    zcat ${LOG_AUTH}.*.gz 2>/dev/null
    cat ${LOG_AUTH}.1 2>/dev/null
  elif [ "$USE_JOURNALD" = "yes" ]; then
    journalctl -u sshd -u ssh --no-pager --since "30 days ago" 2>/dev/null
  fi
}

echo "=== 5.1.1 SSH 成功登录 ==="
ssh_log | grep "Accepted" | \
  awk '{
    # 提取: 时间 用户 来源IP 认证方式
    for(i=1;i<=NF;i++){
      if($i=="Accepted"){method=$(i+1); user=$(i+3); ip=$(i+5)}
    }
    print $1,$2,$3, "user="user, "from="ip, "method="method
  }' | sort

echo ""
echo "=== 5.1.2 暴力破解检测（失败登录 Top IP）==="
ssh_log | grep "Failed password" | \
  grep -oE "[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" | \
  sort | uniq -c | sort -rn | head -20

echo ""
echo "=== 5.1.3 爆破后成功入侵检测（最高危）==="
FAIL_IPS=$(ssh_log | grep "Failed password" | \
  grep -oE "[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" | sort -u)
for ip in $FAIL_IPS; do
  if ssh_log | grep -q "Accepted.*$ip"; then
    echo "[!!! CRITICAL] $ip 爆破后成功登录！"
    ssh_log | grep "Accepted.*$ip"
  fi
done

echo ""
echo "=== 5.1.4 root 直接登录 ==="
ssh_log | grep "Accepted.*root"

echo ""
echo "=== 5.1.5 密码登录（非密钥）==="
ssh_log | grep "Accepted password"

echo ""
echo "=== 5.1.6 枚举用户名（Invalid user Top 20）==="
ssh_log | grep "Invalid user" | \
  awk '{print $8}' | sort | uniq -c | sort -rn | head -20

echo ""
echo "=== 5.1.7 sudo/su 提权记录 ==="
ssh_log | grep -E "sudo:.*COMMAND|sudo:.*NOT in sudoers|su:.*session opened" | tail -30

echo ""
echo "=== 5.1.8 wtmp/btmp 登录历史 ==="
echo "[wtmp 成功登录]"
last -F 2>/dev/null | grep -v "reboot\|wtmp begins" | head -30
echo "[btmp 失败登录 Top IP]"
lastb -F 2>/dev/null | grep -oE "[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" | \
  sort | uniq -c | sort -rn | head -10
```

---

## 5.2 Web 服务日志分析

```bash
# --- Web 日志统一分析函数 ---
analyze_web_access() {
  local log="$1"
  [ ! -f "$log" ] && return
  echo ""
  echo "========================================"
  echo "  Web 访问日志: $log"
  echo "========================================"

  echo "[*] Top 10 来源 IP:"
  awk '{print $1}' "$log" | sort | uniq -c | sort -rn | head -10

  echo "[*] HTTP 状态码分布:"
  awk '{print $9}' "$log" | grep -E '^[0-9]+$' | \
    sort | uniq -c | sort -rn

  echo "[*] 404 最多的路径（目录扫描特征）:"
  awk '$9==404{print $7}' "$log" | sort | uniq -c | sort -rn | head -20

  echo "[*] POST 请求到脚本文件（Webshell 访问）:"
  grep "POST" "$log" | grep -iE "\.(php|asp|aspx|jsp|jspx|phtml|phar)" | \
    grep -vE "wp-login|wp-cron|xmlrpc|login\.php|register\.php" | \
    awk '{print $1,$6,$7,$9}' | sort | uniq -c | sort -rn | head -20

  echo "[*] SQL 注入特征:"
  grep -iE "union.{0,20}select|sleep\([0-9]+\)|benchmark\(|load_file\(|\
into.{0,10}outfile|information_schema|%27|0x[0-9a-f]{6,}|'--|\
\sor\s1=1|\sand\s1=1|xp_cmdshell|cast\(.*as\s+varchar" "$log" | \
    awk '{print $1,$7}' | head -20

  echo "[*] 路径穿越/文件包含:"
  grep -iE "(\.\./){2,}|%2e%2e|%252e|/etc/passwd|/etc/shadow|\
/proc/self|php://input|php://filter|file://|expect://" "$log" | \
    awk '{print $1,$7}' | head -10

  echo "[*] XSS 特征:"
  grep -iE "<script|javascript:|onerror=|onload=|alert\(|%3cscript|%3e|svg.*onload" \
    "$log" | awk '{print $1,$7}' | head -10

  echo "[*] 命令注入特征:"
  grep -E "\|.*bash|\`[^\`]+\`|%60|;.*wget|;.*curl|;.*/bin/sh|%3b.*wget|\$\(.*\)" \
    "$log" | awk '{print $1,$7}' | head -10

  echo "[*] 扫描器 User-Agent:"
  grep -iE "sqlmap|nmap|nikto|masscan|zgrab|dirbuster|gobuster|ffuf|\
whatweb|wfuzz|nuclei|hydra|metasploit|burpsuite|awvs|nessus|acunetix|w3af" \
    "$log" | awk '{print $1,$12}' | sort -u | head -10

  echo "[*] 大响应体（可能数据外泄，>1MB）:"
  awk '{if ($10+0 > 1048576) print $1,$7,$10"bytes"}' "$log" | head -10
}

# 对所有发现的 Web 访问日志执行分析
for log in $WEB_ACCESS_LOGS; do
  analyze_web_access "$log"
done

# --- Web 错误日志 ---
echo ""
echo "=== Web 错误日志分析 ==="
for log in $WEB_ERROR_LOGS; do
  [ ! -f "$log" ] && continue
  echo "--- $log ---"
  echo "[PHP Fatal/Warning（泄露路径）:]"
  grep -iE "PHP Fatal|PHP Warning|PHP Parse error|PHP Notice" "$log" | tail -10
  echo "[权限拒绝（探测敏感文件）:]"
  grep -iE "Permission denied|No such file" "$log" | tail -10
  echo "[最近50条错误:]"
  tail -50 "$log"
done
```

---

## 5.3 系统日志分析

```bash
# --- syslog/messages 统一读取 ---
syslog_read() {
  if [ -n "$LOG_SYSLOG" ] && [ -f "$LOG_SYSLOG" ]; then
    cat "$LOG_SYSLOG"
    zcat ${LOG_SYSLOG}.*.gz 2>/dev/null
    cat ${LOG_SYSLOG}.1 2>/dev/null
  elif [ "$USE_JOURNALD" = "yes" ]; then
    journalctl --no-pager --since "7 days ago" 2>/dev/null
  fi
}

echo "=== 5.3.1 内核模块加载（Rootkit 植入）==="
syslog_read | grep -iE "insmod|modprobe|module.*loaded|kernel.*taint" | tail -20
# 同时检查 dmesg
dmesg | grep -iE "module\|insmod\|modprobe\|taint" | tail -20

echo ""
echo "=== 5.3.2 内核污染值解析 ==="
TAINT=$(cat /proc/sys/kernel/tainted 2>/dev/null || echo 0)
echo "Tainted 值: $TAINT"
python3 -c "
taint=$TAINT
flags={1:'PROPRIETARY_MODULE',2:'FORCED_MODULE(强制加载！)',4:'STAGING_DRIVER',
  8:'UNSIGNED_MODULE(未签名！)',16:'SOFTLOCKUP',32:'FIRMWARE_WORKAROUND',
  64:'OOT_MODULE(树外模块)',128:'UNSIGNED_MODULE',256:'KERNEL_LIVE_PATCH',
  512:'AUX',1024:'RANDSTRUCT',2048:'LIVEPATCH',4096:'OOPS(内核崩溃过)'}
if taint==0:
    print('  [OK] 内核干净')
else:
    for bit,name in flags.items():
        if taint & bit: print(f'  [!] {name}')
" 2>/dev/null

echo ""
echo "=== 5.3.3 OOM Killer（进程耗尽内存，挖矿特征）==="
syslog_read | grep -iE "oom.kill|out of memory|killed process" | tail -10

echo ""
echo "=== 5.3.4 服务崩溃/Segfault ==="
syslog_read | grep -iE "segfault|core dump|service.*failed\|systemd.*failed" | tail -20

echo ""
echo "=== 5.3.5 系统重启记录（攻击者重启加载 Rootkit）==="
last reboot | head -10
syslog_read | grep -iE "shutdown\|reboot\|restart" | tail -10

echo ""
echo "=== 5.3.6 时间修改记录（篡改日志时间戳）==="
syslog_read | grep -iE "ntpd\|chronyd\|time.*adjust\|clock.*skew\|settimeofday" | tail -10

echo ""
echo "=== 5.3.7 journald 服务告警汇总（systemd 系统）==="
if [ "$USE_JOURNALD" = "yes" ]; then
  for svc in sshd ssh nginx apache2 httpd mysql mariadb postgresql \
             docker containerd cron crond auditd; do
    COUNT=$(journalctl -u "$svc" --since "24 hours ago" --no-pager 2>/dev/null | \
      grep -ciE "error|failed|warning|attack" 2>/dev/null || echo 0)
    [ "$COUNT" -gt 0 ] && echo "[!] $svc: $COUNT 条告警" && \
      journalctl -u "$svc" --since "24 hours ago" --no-pager 2>/dev/null | \
      grep -iE "error|failed|warning|attack" | tail -5
  done
fi
```

---

## 5.4 包管理器日志（软件安装审计）

```bash
echo "=== 5.4 软件安装记录（攻击者可能安装工具）==="
case "$FAMILY" in
  debian)
    echo "--- apt/dpkg 安装历史 ---"
    [ -n "$LOG_DPKG" ] && [ -f "$LOG_DPKG" ] && grep -E "install|upgrade" "$LOG_DPKG" 2>/dev/null | tail -30
    [ -n "$LOG_APT" ] && [ -f "$LOG_APT" ] && grep -E "install|upgrade" "$LOG_APT" 2>/dev/null | tail -20
    ;;
  rhel|suse)
    echo "--- yum/dnf/rpm 安装历史 ---"
    [ -f /var/log/yum.log ] && tail -30 /var/log/yum.log
    [ -f /var/log/dnf.log ] && \
      grep -iE "install|upgrade" /var/log/dnf.log | tail -30
    ;;
  arch)
    echo "--- pacman 安装历史 ---"
    grep -E "installed|upgraded" /var/log/pacman.log 2>/dev/null | tail -30
    ;;
esac

# 检查是否安装了黑客工具
echo ""
echo "=== 可疑工具安装检测 ==="
for tool in nmap masscan nc netcat ncat socat hydra john hashcat \
            sqlmap nikto metasploit msfconsole beef-xss aircrack-ng \
            mimikatz proxychains tor; do
  if command -v "$tool" &>/dev/null; then
    echo "[!] 发现工具: $tool -> $(command -v "$tool")"
  fi
done
```

---

## 5.5 应用日志分析

```bash
echo "=== 5.5.1 数据库日志 ==="
for log in $DB_LOGS; do
  [ ! -f "$log" ] && continue
  echo "--- $log ---"
  echo "[危险操作:]"
  grep -iE "drop table|drop database|into outfile|load_file|grant.*all|\
create user|alter user|update.*password|truncate|flush privileges" "$log" | tail -20
  echo "[认证失败:]"
  grep -iE "Access denied|authentication.*failure|password.*failed" "$log" | \
    tail -10 | awk '{print $0}' | head -10
done

echo ""
echo "=== 5.5.2 FTP 日志 ==="
# vsftpd
for p in /var/log/vsftpd.log /var/log/xferlog; do
  [ -f "$p" ] || continue
  echo "--- $p ---"
  echo "[上传文件（可能是恶意载荷）:]"
  grep -iE "OK UPLOAD\|STOR\b" "$p" | tail -20
  echo "[登录失败:]"
  grep -iE "FAIL LOGIN\|530" "$p" | \
    grep -oE "[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" | \
    sort | uniq -c | sort -rn | head -10
done

echo ""
echo "=== 5.5.3 Docker 日志 ==="
if command -v docker &>/dev/null; then
  echo "[异常容器（exec/attach 操作）:]"
  journalctl -u docker --since "24 hours ago" --no-pager 2>/dev/null | \
    grep -iE "exec|attach|pull.*error|oom" | tail -20
  echo "[运行中容器的错误输出:]"
  docker ps -q 2>/dev/null | while read cid; do
    NAME=$(docker inspect --format '{{.Name}}' "$cid" 2>/dev/null)
    OUT=$(docker logs --tail 50 "$cid" 2>&1 | \
      grep -iE "error|fail|shell|reverse|connect|exec" | head -5)
    [ -n "$OUT" ] && echo "  容器 $NAME:" && echo "$OUT"
  done
fi

echo ""
echo "=== 5.5.4 Fail2ban 日志 ==="
[ -n "$LOG_FAIL2BAN" ] && [ -f "$LOG_FAIL2BAN" ] && {
  echo "[已封禁 IP Top 20:]"
  grep "Ban " "$LOG_FAIL2BAN" | \
    grep -oE "[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+" | \
    sort | uniq -c | sort -rn | head -20
}
```

---

## 5.6 日志完整性检查

```bash
echo "=== 5.6 日志完整性检查 ==="

# 检查所有关键日志文件
for log in \
  "$LOG_AUTH" "$LOG_SYSLOG" "$LOG_KERN" \
  /var/log/wtmp /var/log/btmp /var/log/lastlog \
  /var/log/audit/audit.log \
  $WEB_ACCESS_LOGS $WEB_ERROR_LOGS; do
  [ -z "$log" ] || [ ! -e "$log" ] && continue
  if [ -L "$log" ]; then
    echo "[!!! CRITICAL] $log 是符号链接 -> $(readlink $log 2>/dev/null)"
    continue
  fi
  SIZE=$(stat -c%s "$log" 2>/dev/null || stat -f%z "$log" 2>/dev/null)
  MTIME=$(stat -c"%y" "$log" 2>/dev/null | cut -d. -f1)
  if [ "$SIZE" -eq 0 ] 2>/dev/null; then
    echo "[!!! CRITICAL] $log 大小为0 — 已被清空！"
  else
    echo "[OK] $log | ${SIZE}B | 修改: $MTIME"
  fi
done

echo ""
echo "=== 日志服务状态 ==="
for svc in rsyslog syslog-ng syslogd auditd; do
  if command -v systemctl >/dev/null 2>&1 && systemctl is-active "$svc" &>/dev/null 2>&1; then
    echo "[OK] $svc 运行中"
  elif command -v "$svc" &>/dev/null; then
    echo "[!] $svc 已安装但未运行！"
  fi
done

echo ""
echo "=== rsyslog 外发检测（日志重定向/外泄）==="
grep -rE "@@?[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|@@?\w+\.\w+\.\w+" \
  /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null | grep -v "^#"
```

---

## 5.7 命令历史记录

```bash
echo "=== 5.7 命令历史分析 ==="
for user_dir in /root /home/*; do
  username=$(basename "$user_dir")
  for hist in .bash_history .zsh_history .history .sh_history; do
    f="$user_dir/$hist"
    # 符号链接检测
    if [ -L "$f" ]; then
      echo "[!!! CRITICAL] $f 是符号链接 -> $(readlink $f)（主动规避记录！）"
      continue
    fi
    [ ! -s "$f" ] && [ -e "$f" ] && \
      echo "[!] $f 为空（历史可能被清除）" && continue
    [ ! -f "$f" ] && continue
    echo "--- $f ($username) 可疑命令 ---"
    grep -iE "wget|curl|nc |ncat|socat|chmod \+x|/tmp/|/dev/shm/|\
python.*-c|perl.*-e|base64|xxd|/bin/sh|/bin/bash -i|\
ssh .*@|scp |rsync.*@|iptables|history -c|unset HISTFILE|\
export HISTSIZE=0|rm -rf /var/log|> /var/log" "$f" | head -30
  done
done

echo ""
echo "=== HISTFILE 禁用检测 ==="
grep -rE "HISTSIZE=0|HISTFILESIZE=0|unset HISTFILE|HISTFILE=/dev/null" \
  /etc/profile /etc/bashrc /etc/environment \
  /root/.bashrc /root/.bash_profile \
  /home/*/.bashrc /home/*/.bash_profile 2>/dev/null
```

---

## 5.8 攻击时间线重建

```bash
echo "========================================"
echo "  攻击时间线（最近 48 小时）"
echo "========================================"
(
  # SSH 事件
  if [ -n "$LOG_AUTH" ] && [ -f "$LOG_AUTH" ]; then
    grep -hE "Accepted|Failed password|Invalid user|sudo:|su:" \
      "$LOG_AUTH" ${LOG_AUTH}.1 2>/dev/null
    zcat ${LOG_AUTH}.*.gz 2>/dev/null | \
      grep -E "Accepted|Failed password|Invalid user"
  elif [ "$USE_JOURNALD" = "yes" ]; then
    journalctl -u sshd --since "48 hours ago" --no-pager 2>/dev/null | \
      grep -E "Accepted|Failed|Invalid|sudo"
  fi

  # 系统事件
  if [ -n "$LOG_SYSLOG" ] && [ -f "$LOG_SYSLOG" ]; then
    grep -hE "insmod|modprobe|OOM|segfault|shutdown|reboot" \
      "$LOG_SYSLOG" ${LOG_SYSLOG}.1 2>/dev/null
  fi

  # Web 异常
  for log in $WEB_ACCESS_LOGS; do
    [ -f "$log" ] && \
      awk '$9>=500 || ($6=="\"POST" && $7~/\.(php|asp|jsp)$/)' "$log" 2>/dev/null
  done

  # auditd execve
  [ -f /var/log/audit/audit.log ] && \
    grep "type=EXECVE" /var/log/audit/audit.log | tail -100

) 2>/dev/null | sort | tail -200
```

---

## 分析要点

| 现象 | 可能威胁 | 级别 |
|------|----------|------|
| 失败 IP 后出现 Accepted | SSH 爆破成功入侵 | 🔴 CRITICAL |
| 关键日志文件大小为 0 | 日志被清空 | 🔴 CRITICAL |
| root 密码登录成功 | 账号已被攻破 | 🔴 CRITICAL |
| .bash_history → /dev/null | 主动规避记录 | 🔴 CRITICAL |
| kernel tainted FORCED_MODULE | 强制加载可疑内核模块 | 🔴 CRITICAL |
| POST 到异常 PHP 返回 200 | Webshell 被访问 | 🔴 CRITICAL |
| 数据库日志 INTO OUTFILE | SQL 注入写文件 | 🟠 HIGH |
| rsyslog 向外 IP 转发 | 日志外泄/重定向 | 🟠 HIGH |
| 深夜非工作时间成功登录 | 可疑访问时间 | 🟠 HIGH |
| 发现黑客工具（nmap/hydra等） | 攻击者安装的工具 | 🟠 HIGH |
| 大量 404 + 相同 IP | 目录扫描 | 🟡 MEDIUM |
| FTP 日志大量 STOR 操作 | 恶意文件上传 | 🟡 MEDIUM |
| HISTSIZE=0 在配置文件 | 规避命令记录 | 🟡 MEDIUM |
