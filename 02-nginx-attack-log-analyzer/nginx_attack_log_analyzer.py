#!/usr/bin/env python3
# 解析 Nginx access.log，挑出可疑请求并按类型统计。
# 用法: python3 nginx_attack_log_analyzer.py [日志文件] [--top 10] [--examples 3]

import argparse
import re
import sys
from collections import Counter, defaultdict
from urllib.parse import unquote_plus

# Nginx 默认 combined 格式:
# IP - 用户 [时间] "方法 路径 协议" 状态码 大小 "来源页" "UA"
LOG_RE = re.compile(
    r'^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) ([^"]*?) HTTP/[^"]*" '
    r'(\d{3}) \S+ "[^"]*" "([^"]*)"'
)

# 每类规则是一组正则，命中任意一条就算这一类。
# 匹配前路径会先做 URL 解码，所以规则里写解码后的样子。
RULES = {
    "SQL注入": [
        r"union\s+(all\s+)?select",
        r"\bor\s+1\s*=\s*1\b",
        r"'\s*or\s*'",
        r"information_schema",
        r"\b(sleep|benchmark)\s*\(",
        r"\bselect\b.+\bfrom\b",
        r"\b(drop|truncate)\s+table\b",
        r"xp_cmdshell",
    ],
    "XSS": [
        r"<\s*script",
        r"<\s*(img|svg|iframe)\b",
        r"\bon(error|load|click)\s*=",
        r"javascript\s*:",
        r"\balert\s*\(",
        r"document\.cookie",
    ],
    "目录遍历": [
        r"\.\./",
        r"\.\.\\",
        r"/etc/(passwd|shadow)",
        r"boot\.ini",
        r"win\.ini",
    ],
    "命令注入": [
        r"[;|]\s*(cat|ls|id|whoami|ping|nc|curl|wget)\b",
        r"\$\([^)]*\)",
        r"/bin/(sh|bash)",
        r"`[^`]+`",
    ],
    "敏感路径探测": [
        r"/\.env\b",
        r"/\.git/",
        r"/\.aws/",
        r"wp-login\.php",
        r"phpmyadmin",
        r"\.(sql|bak|zip|tar\.gz)(\?|$)",
        r"/actuator\b",
    ],
}

# 扫描器一般在 UA 里直接写自己名字
SCANNER_UA = [
    "sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei",
    "dirbuster", "gobuster", "wpscan", "hydra", "nessus", "acunetix",
]

COMPILED = {
    name: [re.compile(p, re.IGNORECASE) for p in patterns]
    for name, patterns in RULES.items()
}


def decode(path):
    # 解两遍，抓 %2527 这种双重编码；正常路径解完不变
    text = path
    for _ in range(2):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text


def classify(path, ua):
    hits = []
    text = decode(path)
    for name, patterns in COMPILED.items():
        if any(p.search(text) for p in patterns):
            hits.append(name)
    ua_lower = ua.lower()
    if any(tool in ua_lower for tool in SCANNER_UA):
        hits.append("扫描器UA")
    return hits


def main():
    parser = argparse.ArgumentParser(description="Nginx 攻击日志分析")
    parser.add_argument("logfile", nargs="?", default="/var/log/nginx/access.log",
                        help="access.log 路径，默认 /var/log/nginx/access.log")
    parser.add_argument("--top", type=int, default=10,
                        help="可疑 IP 排行显示前几名，默认 10")
    parser.add_argument("--examples", type=int, default=3,
                        help="每类可疑请求显示几条样例，默认 3")
    args = parser.parse_args()

    total = 0
    parsed = 0
    status_count = Counter()
    category_count = Counter()
    ip_count = Counter()
    ip_categories = defaultdict(set)
    examples = defaultdict(list)

    try:
        f = open(args.logfile, "r", encoding="utf-8", errors="ignore")
    except FileNotFoundError:
        print(f"找不到文件: {args.logfile}", file=sys.stderr)
        print("提示: 默认路径是 /var/log/nginx/access.log，"
              "实际位置看 nginx.conf 里的 access_log 配置。",
              file=sys.stderr)
        return 1
    except PermissionError:
        print(f"没有权限读 {args.logfile}，试试 sudo 运行。", file=sys.stderr)
        return 1

    with f:
        for line in f:
            total += 1
            m = LOG_RE.match(line)
            if not m:
                continue
            parsed += 1
            ip, method, path, status, ua = m.groups()
            status_count[status] += 1
            hits = classify(path, ua)
            if not hits:
                continue
            ip_count[ip] += 1
            for name in hits:
                category_count[name] += 1
                ip_categories[ip].add(name)
                if len(examples[name]) < args.examples:
                    examples[name].append(f"{ip} {method} {path} -> {status}")

    suspicious = sum(ip_count.values())
    print(f"日志文件: {args.logfile}")
    print(f"总行数 {total}，成功解析 {parsed}，解析不了 {total - parsed}")
    print(f"可疑请求 {suspicious} 条，涉及 {len(ip_count)} 个来源 IP")
    print()

    print("状态码分布:")
    if not status_count:
        print("  (无)")
    for status, count in sorted(status_count.items()):
        print(f"  {status}  {count}")
    print()

    print("可疑请求分类 (一条请求可能同时命中多类):")
    if not category_count:
        print("  (无)")
    for name, count in category_count.most_common():
        print(f"  {name:<12} {count}")
    print()

    print("可疑请求最多的来源 IP:")
    if not ip_count:
        print("  (无)")
    for ip, count in ip_count.most_common(args.top):
        kinds = "、".join(sorted(ip_categories[ip]))
        print(f"  {ip:<16} {count} 条  [{kinds}]")
    print()

    if examples:
        print("样例 (每类前几条，人工确认是不是误报):")
        for name in category_count:
            print(f"  [{name}]")
            for line in examples[name]:
                print(f"    {line}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
