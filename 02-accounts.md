# 阶段2 — 账号与权限审计

## 目标
- 发现未授权账号、幽灵账号、后门账号
- 检查权限提升配置（sudo/SUID）
- 审计SSH密钥与授权访问

---

## 2.1 用户账号审计

```bash
# 查看所有用户账号
cat /etc/passwd

# 找出可登录的账号（非 /sbin/nologin 或 /bin/false）
grep -vE "nologin|false|sync|halt|shutdown" /etc/passwd

# UID=0 的账号（除 root 外均异常）
awk -F: '$3==0 {print}' /etc/passwd

# 最近新建的账号（按 /etc/shadow 修改时间）
ls -lt /etc/passwd /etc/shadow /etc/group

# 空密码账号（危险：允许无密码登录）
awk -F: '($2=="") {print "[!!!] empty password: "$1}' /etc/shadow 2>/dev/null

# 被锁定/禁用密码的账号（用于区分风险）
awk -F: '($2 ~ /^!|^\*/ ) {print "[*] locked password: "$1}' /etc/shadow 2>/dev/null

# 检查 /etc/passwd 中的异常条目（直接写入密码hash）
awk -F: '$2 != "x" && $2 != "" {print "[!] 直接密码hash: "$0}' /etc/passwd

# 重复 UID/GID（常见伪装手法）
cut -d: -f3 /etc/passwd | sort | uniq -d | while read uid; do
  echo "[!] duplicate UID=$uid"
  awk -F: -v u="$uid" '$3==u{print}' /etc/passwd
done
cut -d: -f3 /etc/group | sort | uniq -d | while read gid; do
  echo "[!] duplicate GID=$gid"
  awk -F: -v g="$gid" '$3==g{print}' /etc/group
done
```

---

## 2.2 组权限检查

```bash
# 查看所有组
cat /etc/group

# wheel/sudo 组成员（谁有提权资格）
grep -E "^(sudo|wheel|admin):" /etc/group

# 找出属于多个特权组的用户
id <username>  # 对可疑用户执行

# 检查 /etc/sudoers 配置
cat /etc/sudoers 2>/dev/null
ls -la /etc/sudoers.d/
cat /etc/sudoers.d/* 2>/dev/null

# 查找 NOPASSWD 条目（无需密码提权）
grep -r "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null
```

---

## 2.3 SSH 授权密钥检查

```bash
# 检查所有用户的 authorized_keys
find /root /home -name "authorized_keys" -type f 2>/dev/null | while read f; do
  echo "=== $f ==="
  cat "$f"
done

# 检查 SSH 配置（后门配置）
cat /etc/ssh/sshd_config | grep -vE "^#|^$"
ls -la /etc/ssh/sshd_config.d/ 2>/dev/null
cat /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -vE "^#|^$"

# 关键配置项检查
grep -E "PermitRootLogin|PasswordAuthentication|AuthorizedKeysFile|PermitEmptyPasswords|AllowUsers|DenyUsers|Port " /etc/ssh/sshd_config
grep -rE "PermitRootLogin|PasswordAuthentication|AuthorizedKeysFile|PermitEmptyPasswords|AllowUsers|DenyUsers|Port |ForceCommand|PermitUserEnvironment|AuthorizedKeysCommand" \
  /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null | grep -vE "^\s*#"

# 检查 SSH 已知主机（攻击者曾连接过哪些机器）
find /root /home -name "known_hosts" 2>/dev/null | while read f; do
  echo "=== $f ==="
  cat "$f"
done

# authorized_keys 权限/可疑选项（command=、from=、permitopen= 常用于限制/后门）
find /root /home -path "*/.ssh/authorized_keys" -type f 2>/dev/null | while read -r f; do
  echo "=== perms: $f ==="
  ls -la "$f" 2>/dev/null
  echo "=== options: $f ==="
  grep -nE "command=|from=|permitopen=|environment=|no-pty|no-agent-forwarding|no-port-forwarding" "$f" 2>/dev/null | head -20
  command -v ssh-keygen >/dev/null 2>&1 && {
    echo "=== fingerprints: $f ==="
    ssh-keygen -lf "$f" 2>/dev/null | head -20
  }
done

# SSH 私钥（攻击者留下的横向移动工具）
find /root /home /tmp /var /opt \( -name "id_rsa" -o -name "id_ed25519" -o -name "*.pem" \) -type f 2>/dev/null
```

---

## 2.4 PAM 与认证配置

```bash
# 检查 PAM 配置（是否被植入后门模块）
ls -la /etc/pam.d/
cat /etc/pam.d/sshd
cat /etc/pam.d/su
cat /etc/pam.d/sudo

# 检查 PAM 模块文件（异常 .so 文件）
find /lib/security /lib64/security /usr/lib/security -name "*.so" -newer /etc/passwd 2>/dev/null

# 检查 nsswitch（名称解析配置是否被篡改）
cat /etc/nsswitch.conf
```

---

## 2.5 特权文件检查

```bash
# SUID/SGID 文件（攻击者常用于提权）
find / \
  -not \( -path /proc -prune \) \
  -not \( -path /sys -prune \) \
  -not \( -path /dev -prune \) \
  -not \( -path /run -prune \) \
  -perm /6000 -type f 2>/dev/null

# 对比已知正常 SUID 列表（常见异常路径）
find / -perm -4000 -type f 2>/dev/null | grep -vE \
  "/bin/(su|ping|mount|umount|newgrp|passwd|gpasswd|chsh|chfn|pkexec)|\
/usr/bin/(sudo|chfn|chsh|gpasswd|newgrp|passwd|pkexec|at|crontab|wall|write|ssh-agent)|\
/usr/sbin/(pam_timestamp_check|unix_chkpwd|userhelper|mount|umount)"

# 可写的敏感文件
ls -la /etc/passwd /etc/shadow /etc/sudoers /etc/crontab

# World-writable 文件（任何人可写）
find /etc /usr/bin /usr/sbin /bin /sbin -writable -type f 2>/dev/null

# 检查 .bashrc / .bash_profile 中的后门
find /root /home \( -name ".bashrc" -o -name ".bash_profile" -o -name ".profile" \) -type f -print0 2>/dev/null | \
  xargs -0 -r grep -lE "nc|curl|wget|bash -i|python.*socket" 2>/dev/null

# lastlog（长时间未登录但突然登录的账号）
lastlog 2>/dev/null | head -50
```

---

## 分析要点

| 现象 | 可能威胁 |
|------|----------|
| 多个 UID=0 账号 | 后门账号 |
| sudoers 中有 NOPASSWD + ALL | 权限持久化 |
| 非预期的 authorized_keys | SSH 后门 |
| /tmp 或 /dev/shm 下有私钥 | 横向移动工具 |
| 非系统目录下的 SUID 二进制 | 本地提权工具 |
| PAM 模块比 /etc/passwd 新 | PAM 后门（万能密码） |
| .bashrc 含 curl/nc 命令 | 启动时反弹 Shell |
