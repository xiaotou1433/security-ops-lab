#!/usr/bin/env python3
# 文件完整性监控: 给目录建 SHA256 基线, 之后对比找出新增/修改/删除的文件
# 用法:
#   python3 file_integrity_monitor.py init <目录> [--baseline baseline.json]
#   python3 file_integrity_monitor.py check <目录> [--baseline baseline.json]
# check 发现变化时退出码为 1, 没变化为 0, 参数或文件错误为 2

import argparse
import hashlib
import json
import os
import sys

# 网站目录里突然出现这类后缀要重点看, 可能是上传落地的脚本文件
SUSPICIOUS_EXT = {".php", ".phtml", ".jsp", ".jspx", ".asp", ".aspx",
                  ".ashx", ".cfm", ".pl", ".cgi", ".sh", ".exe", ".dll"}


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def scan(root):
    # 返回 {相对路径: {"sha256": ..., "size": ...}}, 路径统一用 / 分隔
    result = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            result[rel] = {"sha256": file_sha256(full),
                           "size": os.path.getsize(full)}
    return result


def cmd_init(args):
    if not os.path.isdir(args.directory):
        print(f"目录不存在: {args.directory}", file=sys.stderr)
        return 2
    baseline = scan(args.directory)
    with open(args.baseline, "w", encoding="utf-8") as f:
        json.dump(baseline, f, ensure_ascii=False, indent=2, sort_keys=True)
    print(f"基线已写入 {args.baseline}, 共 {len(baseline)} 个文件")
    return 0


def cmd_check(args):
    if not os.path.isdir(args.directory):
        print(f"目录不存在: {args.directory}", file=sys.stderr)
        return 2
    if not os.path.isfile(args.baseline):
        print(f"基线文件不存在: {args.baseline}, 先跑 init", file=sys.stderr)
        return 2
    try:
        with open(args.baseline, encoding="utf-8") as f:
            baseline = json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError):
        print(f"基线文件不是合法 JSON: {args.baseline}", file=sys.stderr)
        return 2

    current = scan(args.directory)
    added = sorted(set(current) - set(baseline))
    deleted = sorted(set(baseline) - set(current))
    modified = sorted(p for p in set(current) & set(baseline)
                      if current[p]["sha256"] != baseline[p]["sha256"])

    print(f"基线 {len(baseline)} 个文件, 当前 {len(current)} 个文件")
    if not (added or deleted or modified):
        print("没有变化")
        return 0

    if added:
        print(f"\n新增 {len(added)} 个:")
        for p in added:
            mark = "  <-- 可疑后缀, 重点排查" if os.path.splitext(p)[1].lower() in SUSPICIOUS_EXT else ""
            print(f"  + {p} ({current[p]['size']} 字节){mark}")
    if modified:
        print(f"\n修改 {len(modified)} 个:")
        for p in modified:
            print(f"  * {p} ({baseline[p]['size']} -> {current[p]['size']} 字节)")
    if deleted:
        print(f"\n删除 {len(deleted)} 个:")
        for p in deleted:
            print(f"  - {p}")
    return 1


def main():
    parser = argparse.ArgumentParser(description="文件完整性监控")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "check"):
        p = sub.add_parser(name)
        p.add_argument("directory", help="要监控的目录, 比如网站根目录")
        p.add_argument("--baseline", default="baseline.json",
                       help="基线文件路径, 默认当前目录下 baseline.json")
    args = parser.parse_args()
    if args.command == "init":
        return cmd_init(args)
    return cmd_check(args)


if __name__ == "__main__":
    sys.exit(main())
