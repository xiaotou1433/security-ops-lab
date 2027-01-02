# security-ops-lab

学安全运营时练手写的小工具，都是 Python 标准库，能直接运行。方向是日志分析、告警研判这类日常运营工作，每个项目附样例数据或样例输出。

## 项目列表

| 目录 | 干什么 |
| --- | --- |
| [01-ssh-log-analyzer](01-ssh-log-analyzer/) | 解析 auth.log，统计 SSH 登录成功/失败，找出疑似爆破的来源 IP |
| [02-nginx-attack-log-analyzer](02-nginx-attack-log-analyzer/) | 解析 Nginx access.log，识别 SQL 注入、XSS、目录遍历、扫描器等可疑请求 |
| [03-port-scanner](03-port-scanner/) | 多线程 TCP 端口扫描 + Banner 抓取，只扫自己有授权的目标 |
| [04-file-integrity-monitor](04-file-integrity-monitor/) | 给目录建 SHA256 基线，对比找出新增/修改/删除文件，排查 WebShell 落地 |
| [05-windows-logon-analyzer](05-windows-logon-analyzer/) | 解析导出的 Windows 安全事件，统计 4624/4625，找爆破来源和深夜成功登录 |

后面计划做的: DNS 流量分析、资产指纹、告警研判报告。做完一个往这里加一个。

说明: 扫描类工具只对自己有授权的目标使用。样例数据都是自己编的，不含真实 IP 和账号信息。
