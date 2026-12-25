# SSH 登录日志分析

解析 Linux 的 auth.log，统计 SSH 登录成功/失败，找出疑似爆破的来源 IP。

这是我学安全运营时练手写的小工具。背景是: 服务器 SSH 暴露在公网时，日志里经常能看到一堆 `Failed password`，手动 grep 只能看个大概，想快速知道"谁在爆破、试了哪些账号、有没有得手"，就写了这个脚本。

## 怎么运行

```bash
# 用自带的样例日志试
python3 ssh_log_analyzer.py sample/auth.log

# 分析自己机器的日志（Debian/Ubuntu，CentOS/RHEL 是 /var/log/secure）
sudo python3 ssh_log_analyzer.py /var/log/auth.log

# 失败次数达到 20 次才算疑似爆破，每类排行只看前 5
python3 ssh_log_analyzer.py /var/log/auth.log --threshold 20 --top 5
```

只用 Python 标准库，不用装任何东西。

## 样例输出

样例日志是自己编的: 内网 IP 正常登录了几次，两个公网 IP 在爆破，一个试了一堆常见用户名，一个集中撞 root。

```
日志文件: sample/auth.log
总行数 35，识别到 SSH 登录相关行 32
登录失败 19 次，登录成功 3 次

失败次数最多的来源 IP:
  203.0.113.45         10
  198.51.100.23        8
  192.168.1.20         1

被尝试最多的用户名:
  root                 8
  cei                  1
  ...

疑似爆破来源 (失败 >= 5 次):
  203.0.113.45 失败 10 次，试过用户名: admin, deploy, ftp, git, oracle, postgres, test, ubuntu, user, www
  198.51.100.23 失败 8 次，试过用户名: root
```

如果某个爆破 IP 后来还有成功登录，脚本会单独标出来，那是最需要马上确认的情况。

## 我学到的点

- sshd 日志有几种固定格式: `Failed password for ...`、`Accepted password/publickey for ...`、`Invalid user ...`。用正则把用户名和 IP 提取出来，再用 Counter 统计就够了。
- 判断爆破不能只看失败次数。试一堆不存在的用户名（admin、oracle、ftp 这种）是典型的扫描式爆破；只撞 root 一个账号，可能是针对性尝试。两种情况处置思路不一样。
- 失败不可怕，可怕的是失败之后跟了一次成功。所以脚本专门检查爆破 IP 有没有成功登录记录。
- 日志里还有 CRON、systemd 之类的无关行，匹配不上就跳过，不能让一行怪数据把脚本搞崩。文件不存在、空文件也做了处理。

## 后面想加的

- 按时间段统计，看爆破集中在几点（比如凌晨）
- 输出可以直接贴进 fail2ban 或防火墙的封禁名单
- 识别"成功登录的 IP 是不是平时没见过的新 IP"
