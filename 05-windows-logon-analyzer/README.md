# Windows 登录日志分析

解析导出的 Windows 安全事件, 统计 4624 (登录成功) 和 4625 (登录失败), 找出失败集中的来源 IP、深夜成功登录, 以及"多次失败后突然成功"的情况。

为什么做这个: Windows 机器被爆破 RDP 时, 安全日志里会先刷一串 4625, 如果后面跟一条同来源的 4624, 很可能密码已经被猜中了。只看成功/失败总数看不出来, 要把来源 IP、账号、时间、登录类型放在一起看。

支持两种导出格式:

- CSV: PowerShell 导出 (`Get-WinEvent` 后 `Export-Csv`) 的结构化列, 也兼容事件查看器直接导出的 CSV (那种只有 Description 正文, 脚本会从正文里抠账号和源地址)。
- XML: `wevtutil qe Security /f:xml` 导出的格式。

## 怎么运行

只需要 Python 3 标准库。

```
python3 windows_logon_analyzer.py sample/security_events.csv
python3 windows_logon_analyzer.py sample/security_events.xml
python3 windows_logon_analyzer.py events.csv --threshold 5
```

`--threshold` 是同一来源失败几次算疑似爆破, 默认 10。文件不存在或格式不对退出码 1。

在 Windows 上导出日志的命令 (管理员 PowerShell):

```
wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /f:xml > events.xml
```

## 样例

sample/security_events.csv 是自己编的: 白天正常登录, 深夜一个外部 IP 对 administrator 爆破 12 次后成功 (类型 10, 远程桌面), 中间还试了 admin、test 两个不存在的账号。

```
$ python3 windows_logon_analyzer.py sample/security_events.csv
共 22 条事件: 4624 成功 7, 4625 失败 15, 其他 0, 跳过坏行 0

失败最多的来源 IP:
  203.0.113.45: 14
  192.168.1.35: 1

被尝试最多的账号:
  administrator: 12
  ...

失败原因 (SubStatus):
  0xc000006a 密码错误: 13
  0xc0000064 用户名不存在: 2

疑似爆破 (同一来源失败 >= 10 次):
  203.0.113.45: 失败 14 次, 试过的账号 administrator(12), admin(1), test(1)

多次失败后成功 (重点排查, 可能已经猜中密码):
  2026-12-21 02:13:26 administrator 从 203.0.113.45 登录成功, 此前同来源失败 12 次, 类型 10 远程桌面(RDP)

深夜 (0-6 点) 成功登录:
  2026-12-21 02:13:26 administrator 从 203.0.113.45, 类型 10 远程桌面(RDP)
```

## 我学到的点

- 4624/4625 要先在组策略里开登录审核才会记录, 没开审核的机器被爆破了日志里也什么都没有。排查前先确认日志本身可信、时间对不对。
- 登录类型能说明入口: 2 是本机键盘, 3 是网络共享这类, 10 是远程桌面。外部 IP + 类型 10 + 深夜, 三个凑一起基本就要当事件处理了。
- 4625 的 SubStatus 能区分失败原因: 0xC000006A 是密码错, 0xC0000064 是用户名不存在。试一堆不存在的账号说明在扫账号, 只撞一个账号说明目标明确。
- XML 导出的时间是 UTC, 直接拿来判断"深夜"会差 8 小时, 脚本里转成了本地时间。CSV 导出的是本地时间, 两种格式混用时要注意。
- 失败次数多不等于出事, 关键看失败之后有没有成功。正常人输错一两次就成功了, 和爆破上百次后成功, 处置完全不一样。
