#!/usr/bin/env python3
# 解析导出的 Windows 安全事件 (CSV 或 XML), 统计 4624/4625 登录成功失败,
# 找出失败集中的来源 IP、深夜成功登录, 以及"多次失败后突然成功"这类可疑情况。
# 用法: python3 windows_logon_analyzer.py [事件文件] [--threshold 10] [--top 10]

import argparse
import csv
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timezone

LOGON_TYPES = {
    "2": "2 交互式(本机键盘)",
    "3": "3 网络(共享/远程调用)",
    "4": "4 批处理(计划任务)",
    "5": "5 服务",
    "7": "7 解锁",
    "8": "8 网络明文",
    "9": "9 新凭据(RunAs)",
    "10": "10 远程桌面(RDP)",
    "11": "11 缓存凭据",
}

# 4625 的 SubStatus 常见值, 能区分是密码错还是账号根本不存在
FAIL_REASONS = {
    "0xc0000064": "用户名不存在",
    "0xc000006a": "密码错误",
    "0xc0000234": "账号已锁定",
    "0xc0000072": "账号已禁用",
    "0xc000006f": "不在允许登录时段",
    "0xc0000070": "工作站限制",
    "0xc0000193": "账号已过期",
    "0xc0000071": "密码已过期",
}

# CSV 列名在不同导出方式下不一样, 统一映射到内部字段
FIELD_ALIASES = {
    "event_id": ["eventid", "event id", "id", "事件 id", "事件id"],
    "time": ["timecreated", "date and time", "time", "日期和时间", "时间"],
    "user": ["targetusername", "account name", "username", "user", "帐户名", "账户名"],
    "ip": ["ipaddress", "source network address", "source ip", "源网络地址"],
    "logon_type": ["logontype", "logon type", "登录类型"],
    "workstation": ["workstationname", "workstation name", "工作站名"],
    "status": ["status", "状态"],
    "sub_status": ["substatus", "sub status", "子状态"],
    "message": ["message", "description", "描述"],
}

TIME_FORMATS = [
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%Y/%m/%d %p %I:%M:%S",
]


def parse_time(text):
    text = (text or "").strip()
    if not text:
        return None
    # XML 的 SystemTime 是 UTC (带 Z), 转成本地时间再统计, 不然深夜判断会错位
    if text.endswith("Z"):
        text = re.sub(r"(\.\d+)?Z$", "", text)
        try:
            utc = datetime.strptime(text, "%Y-%m-%dT%H:%M:%S")
            return utc.replace(tzinfo=timezone.utc).astimezone().replace(tzinfo=None)
        except ValueError:
            return None
    for fmt in TIME_FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def clean(value):
    value = (value or "").strip()
    # 本机登录的源地址常是 "-" 或 "::1", 统一成一个说法
    if value in ("-", "::1", "127.0.0.1"):
        return "(本机)"
    return value


def from_message(event):
    # 事件查看器导出的 CSV 只有 Description 一列正文, 字段要从正文里抠
    msg = event.pop("message", "") or ""
    if not msg:
        return event
    patterns = {
        "user": r"(?:Account Name|帐户名|账户名)\s*:\s*(\S+)",
        "ip": r"(?:Source Network Address|源网络地址)\s*:\s*(\S+)",
        "logon_type": r"(?:Logon Type|登录类型)\s*:\s*(\d+)",
        "workstation": r"(?:Workstation Name|工作站名)\s*:\s*(\S+)",
        "sub_status": r"(?:Sub Status|子状态)\s*:\s*(0x[0-9a-fA-F]+)",
    }
    for key, pattern in patterns.items():
        if not event.get(key):
            m = re.search(pattern, msg)
            if m:
                event[key] = m.group(1)
    return event


def parse_csv(path):
    events, skipped = [], 0
    # 事件查看器在中文系统导出的 CSV 可能是 GBK, 先按 utf-8-sig 读, 不行再退
    for encoding in ("utf-8-sig", "gbk"):
        try:
            with open(path, newline="", encoding=encoding) as f:
                rows = list(csv.reader(f))
            break
        except UnicodeDecodeError:
            continue
    else:
        raise ValueError("文件编码读不了")
    if not rows:
        return events, skipped
    header = [h.strip().lower() for h in rows[0]]
    col = {}
    for field, aliases in FIELD_ALIASES.items():
        for i, name in enumerate(header):
            if name in aliases:
                col[field] = i
                break
    if "event_id" not in col:
        raise ValueError("CSV 里找不到 Event ID 列, 确认是安全事件导出的文件")
    for row in rows[1:]:
        if not row or all(not c.strip() for c in row):
            continue
        event = {field: row[i].strip() if i < len(row) else ""
                 for field, i in col.items()}
        if not event["event_id"].isdigit():
            skipped += 1
            continue
        events.append(from_message(event))
    return events, skipped


def parse_xml(path):
    with open(path, encoding="utf-8-sig", errors="ignore") as f:
        text = f.read().strip()
    if not text:
        return [], 0
    # wevtutil 导出的 XML 是多个 <Event> 平铺, 没有根节点, 自己包一层
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        root = ET.fromstring("<Events>" + text + "</Events>")
    events, skipped = [], 0
    for node in root.iter():
        if node.tag.split("}")[-1] != "Event":
            continue
        event = {}
        for child in node.iter():
            tag = child.tag.split("}")[-1]
            if tag == "EventID":
                event["event_id"] = (child.text or "").strip()
            elif tag == "TimeCreated":
                event["time"] = child.get("SystemTime", "")
            elif tag == "Data" and child.get("Name"):
                event[child.get("Name")] = (child.text or "").strip()
        mapped = {
            "event_id": event.get("event_id", ""),
            "time": event.get("time", ""),
            "user": event.get("TargetUserName", ""),
            "ip": event.get("IpAddress", ""),
            "logon_type": event.get("LogonType", ""),
            "workstation": event.get("WorkstationName", ""),
            "status": event.get("Status", ""),
            "sub_status": event.get("SubStatus", ""),
        }
        if not mapped["event_id"].isdigit():
            skipped += 1
            continue
        events.append(mapped)
    return events, skipped


def load_events(path):
    if path.lower().endswith(".xml"):
        return parse_xml(path)
    return parse_csv(path)


def main():
    parser = argparse.ArgumentParser(description="Windows 登录事件 4624/4625 分析")
    parser.add_argument("path", help="导出的安全事件 CSV 或 XML")
    parser.add_argument("--threshold", type=int, default=10,
                        help="同一来源失败达到几次算疑似爆破 (默认 10)")
    parser.add_argument("--top", type=int, default=10, help="排行榜显示几条")
    args = parser.parse_args()

    try:
        events, skipped = load_events(args.path)
    except FileNotFoundError:
        print(f"文件不存在: {args.path}", file=sys.stderr)
        return 1
    except (ValueError, ET.ParseError) as e:
        print(f"解析失败: {e}", file=sys.stderr)
        return 1

    success = [e for e in events if e["event_id"] == "4624"]
    failed = [e for e in events if e["event_id"] == "4625"]
    other = len(events) - len(success) - len(failed)

    print(f"共 {len(events)} 条事件: 4624 成功 {len(success)}, "
          f"4625 失败 {len(failed)}, 其他 {other}, 跳过坏行 {skipped}")
    if not success and not failed:
        print("没有 4624/4625, 检查导出时有没有勾选登录审核")
        return 0

    for e in events:
        e["user"] = clean(e.get("user")) or "(未知)"
        e["ip"] = clean(e.get("ip")) or "(未知)"
        e["dt"] = parse_time(e.get("time"))

    def show(title, counter):
        if counter:
            print(f"\n{title}")
            for name, count in counter.most_common(args.top):
                print(f"  {name}: {count}")

    show("失败最多的来源 IP:", Counter(e["ip"] for e in failed))
    show("被尝试最多的账号:", Counter(e["user"] for e in failed))
    show("成功登录的账号:", Counter(e["user"] for e in success))
    show("成功登录类型:", Counter(
        LOGON_TYPES.get(e.get("logon_type", ""), e.get("logon_type") or "(未知)")
        for e in success))
    reasons = Counter()
    for e in failed:
        code = (e.get("sub_status") or "").strip().lower()
        if code:
            reasons[f"{code} {FAIL_REASONS.get(code, '')}".strip()] += 1
    show("失败原因 (SubStatus):", reasons)

    hours = Counter(e["dt"].hour for e in success if e["dt"])
    if hours:
        print("\n成功登录的小时分布:")
        print("  " + "  ".join(f"{h:02d}时:{hours.get(h, 0)}" for h in range(24)))

    # 疑似爆破: 同一 IP 失败次数达到阈值, 看它试了哪些账号
    fail_by_ip = defaultdict(list)
    for e in failed:
        fail_by_ip[e["ip"]].append(e)
    suspects = {ip: rows for ip, rows in fail_by_ip.items()
                if len(rows) >= args.threshold}
    if suspects:
        print(f"\n疑似爆破 (同一来源失败 >= {args.threshold} 次):")
        for ip, rows in sorted(suspects.items(), key=lambda x: -len(x[1])):
            users = Counter(e["user"] for e in rows)
            tried = ", ".join(f"{u}({c})" for u, c in users.most_common(5))
            print(f"  {ip}: 失败 {len(rows)} 次, 试过的账号 {tried}")

    # 最值得看的一条: 多次失败之后, 同一 IP 同一账号成功了
    success_after = []
    fail_count = Counter()
    for e in sorted(events, key=lambda x: x["dt"] or datetime.min):
        key = (e["ip"], e["user"])
        if e["event_id"] == "4625":
            fail_count[key] += 1
        elif e["event_id"] == "4624" and fail_count[key] >= 3:
            success_after.append((e, fail_count[key]))
    if success_after:
        print("\n多次失败后成功 (重点排查, 可能已经猜中密码):")
        for e, n in success_after:
            when = e["dt"].strftime("%Y-%m-%d %H:%M:%S") if e["dt"] else e.get("time")
            kind = LOGON_TYPES.get(e.get("logon_type", ""), e.get("logon_type"))
            print(f"  {when} {e['user']} 从 {e['ip']} 登录成功, "
                  f"此前同来源失败 {n} 次, 类型 {kind}")

    # 深夜成功登录不一定是攻击, 但值得和值班/加班情况对一下
    night = [e for e in success if e["dt"] and e["dt"].hour < 6]
    if night:
        print("\n深夜 (0-6 点) 成功登录:")
        for e in sorted(night, key=lambda x: x["dt"]):
            kind = LOGON_TYPES.get(e.get("logon_type", ""), e.get("logon_type"))
            print(f"  {e['dt'].strftime('%Y-%m-%d %H:%M:%S')} {e['user']} "
                  f"从 {e['ip']}, 类型 {kind}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
