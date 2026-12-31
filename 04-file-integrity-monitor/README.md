# 文件完整性监控

给一个目录建 SHA256 基线, 之后再对比, 找出新增、修改、删除的文件。

为什么做这个: 排查 WebShell 落地时, 最直接的线索就是网站目录里多了不该有的脚本文件, 或者正常文件被改过。先有基线, 才知道什么变了。新增文件如果是 .php/.jsp/.aspx 这类可执行后缀, 会标出来重点排查。

## 怎么运行

只需要 Python 3 标准库。

先建基线 (在网站确认干净的时候做):

```
python3 file_integrity_monitor.py init /var/www/html --baseline baseline.json
```

之后定期检查:

```
python3 file_integrity_monitor.py check /var/www/html --baseline baseline.json
```

check 没变化退出码 0, 有变化退出码 1, 参数或文件错误退出码 2。可以挂 cron, 退出码非 0 时发告警。

## 样例

sample/site 是一个模拟的网站根目录 (index.html、app.js、style.css), sample/baseline.json 是它的基线。

```
$ python3 file_integrity_monitor.py check sample/site --baseline sample/baseline.json
基线 3 个文件, 当前 3 个文件
没有变化
```

自己动手试篡改场景: 把 sample/site 复制一份, 往里面放一个新文件、改一行 index.html、删掉 style.css, 再 check:

```
$ cp -r sample/site /tmp/site
$ echo hello > /tmp/site/upload.php
$ echo "<!-- tampered -->" >> /tmp/site/index.html
$ rm /tmp/site/style.css
$ python3 file_integrity_monitor.py check /tmp/site --baseline sample/baseline.json
基线 3 个文件, 当前 3 个文件

新增 1 个:
  + upload.php (6 字节)  <-- 可疑后缀, 重点排查

修改 1 个:
  * index.html (307 -> 325 字节)

删除 1 个:
  - style.css
```

## 我学到的点

- 基线必须在系统干净时建, 基线本身要放在被监控目录之外, 不然攻击者能连基线一起改。
- 只看修改时间不可靠, 时间可以伪造; 哈希对比的是内容, 改一个字节都会变。
- 正常更新也会触发"修改", 所以上线发版后要重新建基线, 并记录是谁在什么时候更新的, 不然告警全是噪音。
- 这个工具只能发现"变了", 不能判断是不是恶意。发现新增脚本文件后, 还要看文件内容、创建时间, 再去日志里找它是怎么进来的 (比如上传接口的访问记录)。
