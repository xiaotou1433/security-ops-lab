# Nginx 攻击日志分析

解析 Nginx 的 access.log，把可疑请求挑出来，按类型和来源 IP 统计。

学 Web 安全时在 DVWA 里练过 SQL 注入、XSS 这些，站在攻击方看是"payload 长什么样"，站在运营方看就是"日志里怎么认出这些 payload"。这个脚本练后者: 一堆正常访问里，快速看出谁在扫、扫的什么、有没有返回 200。

## 怎么运行

```bash
# 用自带的样例日志试
python3 nginx_attack_log_analyzer.py sample/access.log

# 分析自己机器的日志（路径看 nginx.conf 里的 access_log 配置）
sudo python3 nginx_attack_log_analyzer.py /var/log/nginx/access.log

# 可疑 IP 只看前 5，每类样例只留 1 条
python3 nginx_attack_log_analyzer.py /var/log/nginx/access.log --top 5 --examples 1
```

只用 Python 标准库。日志要是默认的 combined 格式（带来源页和 UA 的那种），改过 log_format 的话正则要跟着改。

## 它认哪些

- SQL 注入: `union select`、`or 1=1`、`sleep(`、`information_schema` 这类
- XSS: `<script`、`onerror=`、`alert(`、`document.cookie`
- 目录遍历: `../`、`/etc/passwd`、`/etc/shadow`
- 命令注入: `;cat`、`$(whoami)`、`/bin/sh`
- 敏感路径探测: `/.env`、`/.git/`、`wp-login.php`、`phpmyadmin`、`.sql` 备份文件
- 扫描器 UA: sqlmap、nikto、zgrab、nuclei 这些在 UA 里写自己名字的工具

匹配前先对路径做 URL 解码（解两遍），所以 `%2e%2e%2f` 这种编码过的 `../`、双重编码的 `%2520` 也能认出来。

## 样例输出

样例日志是自己编的: 内网正常访问，几个公网 IP 分别在做注入、XSS、遍历和敏感路径扫描，最后一行是乱码。

```
日志文件: sample/access.log
总行数 23，成功解析 22，解析不了 1
可疑请求 15 条，涉及 4 个来源 IP

状态码分布:
  200  12
  302  1
  403  2
  404  6
  500  1

可疑请求分类 (一条请求可能同时命中多类):
  扫描器UA        7
  敏感路径探测       5
  SQL注入        4
  目录遍历         3
  XSS          2
  命令注入         2

可疑请求最多的来源 IP:
  192.0.2.99       5 条  [扫描器UA、敏感路径探测]
  203.0.113.45     4 条  [SQL注入、扫描器UA]
  198.51.100.23    4 条  [XSS、目录遍历]
  203.0.113.77     2 条  [命令注入、目录遍历]
```

后面还会按类打出几条原始请求样例，方便人工确认。

## 我学到的点

- 看攻击日志先看状态码。扫 `/.env` 返回 404，说明没扫到东西，多半是全网撒网的自动化扫描；注入请求返回 200 或者 500，才需要认真确认有没有打成功。样例里注入那几条是 200，这才是最该先看的。
- 规则写太宽会误报。样例里有一条正常搜索 `q=union+jack+flag`，如果只匹配 `union` 一个词就会误报，所以注入规则要求 `union select` 连着出现。误报多了，告警就没人看了。
- 攻击者会编码 payload 躲检测，所以匹配前必须先 URL 解码。解一遍抓普通编码，解两遍抓双重编码；但解太多遍也可能把正常参数解出怪东西，这是个取舍。
- UA 能帮着定性。UA 里直接写 sqlmap、zgrab 的，基本可以确定是工具扫描；UA 伪装成普通浏览器的手动尝试，反而更值得盯。
- 一条请求可以同时命中多类，比如 `;cat /etc/passwd` 既是命令注入又带目录遍历特征，统计时不要强行只算一类。

## 后面想加的

- 按时间看攻击是不是集中在某个时段
- 同一个 IP 短时间内大量 404，单独标成目录扫描
- 把可疑 IP 输出成可以直接封禁的名单
