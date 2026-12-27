#!/usr/bin/env python3
# 多线程 TCP 端口扫描 + Banner 抓取，只扫自己有授权的目标。
import argparse
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 6379: "redis",
    8080: "http-alt", 8443: "https-alt",
}
def parse_ports(text):
    # 支持 "22,80,443" 和 "1-1024" 两种写法，可以混着用
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                start, _, end = part.partition("-")
                start, end = int(start), int(end)
                if start > end:
                    raise ValueError(f"端口范围写反了: {part}")
                ports.update(range(start, end + 1))
            else:
                ports.add(int(part))
        except ValueError:
            raise ValueError(f"端口写法不对: {part}（例子: 22,80,443 或 1-1024）")
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"端口超出 1-65535: {sorted(bad)}")
    if not ports:
        raise ValueError("没有要扫的端口")
    return sorted(ports)


def grab_banner(sock, port, timeout):
    # 有些服务连上就先说话（SSH、FTP），HTTP 要先发请求才回，所以分两步试
    data = b""
    try:
        sock.settimeout(timeout)
        data = sock.recv(1024)
    except OSError:
        pass
    if not data:
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = sock.recv(1024)
        except OSError:
            return ""
    text = data.decode("utf-8", errors="ignore").strip()
    # 只留第一行，太长截断
    line = text.splitlines()[0].strip() if text else ""
    return line[:80]


def scan_one(ip, port, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        # connect_ex 连上返回 0，连不上返回错误码，不抛异常
        if sock.connect_ex((ip, port)) != 0:
            return None
        return port, grab_banner(sock, port, timeout)
    finally:
        sock.close()


def main():
    parser = argparse.ArgumentParser(description="TCP 端口扫描，只扫自己有授权的目标")
    parser.add_argument("target", help="目标 IP 或域名，例如 127.0.0.1")
    parser.add_argument("-p", "--ports", default="common",
                        help="端口: common（常用端口，默认）、22,80,443 或 1-1024")
    parser.add_argument("--timeout", type=float, default=1.0, help="单个端口超时秒数，默认 1")
    parser.add_argument("--threads", type=int, default=100, help="并发线程数，默认 100")
    args = parser.parse_args()

    if args.timeout <= 0 or args.threads < 1:
        print("timeout 要大于 0，threads 至少 1", file=sys.stderr)
        return 2
    try:
        ports = sorted(COMMON_PORTS) if args.ports == "common" else parse_ports(args.ports)
    except ValueError as e:
        print(f"端口参数不对: {e}", file=sys.stderr)
        return 2
    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"解析不了这个目标: {args.target}", file=sys.stderr)
        return 1

    print(f"目标 {args.target} ({ip})，共 {len(ports)} 个端口，超时 {args.timeout}s，线程 {args.threads}")
    start = time.time()
    open_ports = []
    with ThreadPoolExecutor(max_workers=min(args.threads, len(ports))) as pool:
        futures = [pool.submit(scan_one, ip, p, args.timeout) for p in ports]
        for fut in as_completed(futures):
            result = fut.result()
            if result:
                open_ports.append(result)

    for port, banner in sorted(open_ports):
        parts = [f"{port}/tcp", "open"]
        if port in COMMON_PORTS:
            parts.append(COMMON_PORTS[port])
        if banner:
            parts.append(banner)
        print("  ".join(parts))
    print(f"扫完: 开放 {len(open_ports)} 个，用时 {time.time() - start:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
