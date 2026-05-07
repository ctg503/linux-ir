# 阶段4 — 持久化机制检测

## 目标
- 识别攻击者建立的所有持久化手段
- 覆盖启动项、动态链接劫持、内核模块、Web Shell

---

## 4.1 启动项与 Init 脚本

```bash
# SysV init 脚本（老系统）
ls -la /etc/init.d/
ls -la /etc/rc*.d/

# 检查异常的 init.d 脚本（比 /etc/passwd 新的文件）
find /etc/init.d /etc/rc*.d -newer /etc/passwd -type f 2>/dev/null

# /etc/profile.d/ —— 用户登录时执行
ls -la /etc/profile.d/
cat /etc/profile.d/*.sh 2>/dev/null | grep -vE "^#|^$"

# /etc/environment /etc/profile
cat /etc/environment
grep -vE "^#|^$" /etc/profile

# 用户级启动文件
find /root /home -maxdepth 2 \( -name ".bashrc" -o -name ".bash_profile" -o -name ".profile" -o -name ".zshrc" -o -name ".zprofile" \) \
  -type f -print0 2>/dev/null | \
  xargs -0 -r grep -lE "curl|wget|nc|ncat|bash -i|python.*socket|/tmp|/dev/shm" 2>/dev/null

# cron allow/deny（是否被用来限制审计/隐藏用户任务）
ls -la /etc/cron.allow /etc/cron.deny 2>/dev/null
cat /etc/cron.allow /etc/cron.deny 2>/dev/null
```

---

## 4.2 动态链接库劫持

```bash
# LD_PRELOAD 环境变量（进程级注入）
grep -r "LD_PRELOAD" /etc/environment /etc/profile /etc/profile.d/ \
  /root/.bashrc /home/*/.bashrc 2>/dev/null

# /etc/ld.so.preload（系统级 .so 注入，Rootkit 常用）
cat /etc/ld.so.preload 2>/dev/null
ls -la /etc/ld.so.preload 2>/dev/null

# ld.so.conf 中的异常路径
cat /etc/ld.so.conf
cat /etc/ld.so.conf.d/* 2>/dev/null

# 查找最近添加的 .so 文件
find /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib -name "*.so*" \
  -newer /etc/passwd -type f 2>/dev/null
```

---

## 4.3 内核模块检测

```bash
# 加载的内核模块列表
lsmod

# 与标准系统比较（找出非系统模块）
lsmod | awk 'NR>1{print $1}' | while read mod; do
  modinfo $mod 2>/dev/null | grep -E "filename|description|author" | head -3
  echo "---"
done

# 检查内核模块文件（找非标准路径的 .ko）
find /lib/modules -name "*.ko" -newer /etc/passwd 2>/dev/null

# 已安装但不在 /sys/module 中的（可疑隐藏模块）
diff <(lsmod | awk 'NR>1{print $1}' | sort) \
     <(ls /sys/module/ | sort) 2>/dev/null

# 内核版本与补丁状态
uname -r
cat /proc/version
```

---

## 4.4 Web Shell 检测

```bash
# PHP Webshell 特征（eval/system/passthru/exec + base64）
find /var/www /srv /opt /usr/share/nginx /usr/share/apache2 \
  -name "*.php" -type f -print0 2>/dev/null | \
  xargs -0 -r grep -lE "eval\(.*base64_decode|system\(.*\$_|passthru\(.*\$_|\
shell_exec\(.*\$_|assert\(.*\$_REQUEST|preg_replace.*\/e.*\$_" 2>/dev/null

# JSP/ASP Webshell
find /var/www /opt /srv \( -name "*.jsp" -o -name "*.asp" -o -name "*.aspx" \) \
  -type f -print0 2>/dev/null | xargs -0 -r grep -lE "Runtime.exec|ProcessBuilder|cmd\\.exe" 2>/dev/null

# 最近修改的 Web 文件（攻击时间窗口内）
find /var/www /srv /opt -name "*.php" -newer /etc/passwd \
  -type f 2>/dev/null | head -20
find /var/www /srv /opt -name "*.php" -mtime -7 -type f 2>/dev/null | head -20

# 隐藏文件（.xxx.php 双扩展名或点开头）
find /var/www /srv /opt \( -name ".*" -o -name "*.php.*" \) -type f 2>/dev/null | head -20

# 检查上传目录中的可执行文件
find /var/www /srv -type d \( -iname "*upload*" -o -iname "*uploads*" \) -print0 2>/dev/null | \
  xargs -0 -r find 2>/dev/null \( -name "*.php" -o -name "*.phtml" -o -name "*.phar" \) | head -20
```

---

## 4.5 定时任务与服务持久化汇总

```bash
# 所有可能的持久化路径一次性检查
for path in \
  /etc/crontab \
  /etc/cron.d \
  /var/spool/cron \
  /etc/init.d \
  /etc/rc.local \
  /etc/profile.d \
  /etc/systemd/system \
  /usr/lib/systemd/system \
  /etc/ld.so.preload; do
  if [ -e "$path" ]; then
    echo "=== $path ==="
    ls -la "$path" 2>/dev/null
  fi
done

# systemd drop-in（ExecStart 覆盖/注入常用）
find /etc/systemd/system -type f -path "*.service.d/*.conf" 2>/dev/null | while read -r f; do
  echo "=== $f ==="
  cat "$f"
done

# udev 规则（插入设备触发执行）
ls -la /etc/udev/rules.d/ /lib/udev/rules.d/ 2>/dev/null
find /etc/udev/rules.d /lib/udev/rules.d -type f -newer /etc/passwd 2>/dev/null | head -50

# polkit 规则（提权/持久化）
ls -la /etc/polkit-1/rules.d/ /usr/share/polkit-1/rules.d/ 2>/dev/null
find /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d -type f -newer /etc/passwd 2>/dev/null | head -50
```

---

## 4.6 MOTD / SSH Banner 后门

```bash
# MOTD 脚本（登录后执行）
ls -la /etc/update-motd.d/ 2>/dev/null
cat /etc/update-motd.d/* 2>/dev/null | grep -vE "^#|^$"

# SSH Banner
grep "Banner" /etc/ssh/sshd_config
cat /etc/issue /etc/issue.net 2>/dev/null
```

---

## 分析要点

| 现象 | 可能威胁 |
|------|----------|
| `/etc/ld.so.preload` 存在 | LD_PRELOAD Rootkit 系统级注入 |
| 非标准内核模块（无签名/路径异常） | 内核级 Rootkit |
| Web 目录有 eval(base64_decode) | PHP Webshell |
| profile.d 中有 wget/curl | 登录触发的持久化 |
| init.d 中有新创建的服务 | 启动项持久化 |
| 上传目录有 .php 文件 | 文件上传 Webshell |
