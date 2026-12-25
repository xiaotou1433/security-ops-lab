#!/usr/bin/env python3
# 解析 Linux auth.log，统计 SSH 登录成功/失败，找出疑似爆破的来源 IP。
# 用法: python3 ssh_log_analyzer.py [日志文件] [--threshold 5] [--top 10]

import argparse
import re
import sys
from collections import Counter, defaultdict

# 匹配 sshd 的几种常见日志行
FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\S+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from (\S+) port \d+"
)
INVALID_RE = re.compile(r"Invalid user (\S+) from (\S+)")


def parse(path):
    failed_by_ip = Counter()
    failed_by_user = Counter()
    success_by_ip = Counter()
    success_by_user = Counter()
    invalid_users = Counter()
    # 记录每个 IP 试过哪些用户名，判断是撞一个账号还是扫一堆账号
    users_by_ip = defaultdict(set)
    total = 0
    matched = 0

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total += 1
            m = FAILED_RE.search(line)
            if m:
                user, ip = m.groups()
                failed_by_ip[ip] += 1
                failed_by_user[user] += 1
                users_by_ip[ip].add(user)
                matched += 1
                continue
            m = ACCEPTED_RE.search(line)
            if m:
                user, ip = m.groups()
                success_by_ip[ip] += 1
                success_by_user[user] += 1
                matched += 1
                continue
            m = INVALID_RE.search(line)
            if m:
                user, ip = m.groups()
                invalid_users[user] += 1
                users_by_ip[ip].add(user)
                matched += 1

    return {
        "total": total,
        "matched": matched,
        "failed_by_ip": failed_by_ip,
        "failed_by_user": failed_by_user,
        "success_by_ip": success_by_ip,
        "success_by_user": success_by_user,
        "invalid_users": invalid_users,
        "users_by_ip": users_by_ip,
    }


def show_counter(title, counter, top):
    print(title)
    if not counter:
        print("  (无)")
        print()
        return
    for name, count in counter.most_common(top):
        print(f"  {name:<20} {count}")
    print()


def main():
    parser = argparse.ArgumentParser(description="SSH 登录日志分析")
    parser.add_argument("logfile", nargs="?", default="/var/log/auth.log",
                        help="auth.log 路径，默认 /var/log/auth.log")
    parser.add_argument("--threshold", type=int, default=5,
                        help="失败次数达到多少算疑似爆破，默认 5")
    parser.add_argument("--top", type=int, default=10,
                        help="每类排行显示前几名，默认 10")
    args = parser.parse_args()

    try:
        r = parse(args.logfile)
    except FileNotFoundError:
        print(f"找不到文件: {args.logfile}", file=sys.stderr)
        print("提示: Debian/Ubuntu 是 /var/log/auth.log，"
              "CentOS/RHEL 是 /var/log/secure，读不到时可能要加 sudo。",
              file=sys.stderr)
        return 1
    except PermissionError:
        print(f"没有权限读 {args.logfile}，试试 sudo 运行。", file=sys.stderr)
        return 1

    failed_total = sum(r["failed_by_ip"].values())
    success_total = sum(r["success_by_ip"].values())

    print(f"日志文件: {args.logfile}")
    print(f"总行数 {r['total']}，识别到 SSH 登录相关行 {r['matched']}")
    print(f"登录失败 {failed_total} 次，登录成功 {success_total} 次")
    print()

    show_counter("失败次数最多的来源 IP:", r["failed_by_ip"], args.top)
    show_counter("被尝试最多的用户名:", r["failed_by_user"], args.top)
    show_counter("不存在的用户名 (invalid user):", r["invalid_users"], args.top)
    show_counter("登录成功的来源 IP:", r["success_by_ip"], args.top)

    # 疑似爆破: 失败次数超阈值的 IP
    print(f"疑似爆破来源 (失败 >= {args.threshold} 次):")
    suspects = [(ip, c) for ip, c in r["failed_by_ip"].most_common()
                if c >= args.threshold]
    if not suspects:
        print("  (无)")
    for ip, count in suspects:
        users = ", ".join(sorted(r["users_by_ip"][ip]))
        print(f"  {ip} 失败 {count} 次，试过用户名: {users}")
        # 爆破之后又成功登录，是最需要马上查的情况
        if r["success_by_ip"].get(ip):
            print(f"    注意: 这个 IP 后来有 {r['success_by_ip'][ip]} 次成功登录，"
                  "要确认是不是本人操作")
    return 0


if __name__ == "__main__":
    sys.exit(main())
