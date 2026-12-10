# sorted-set-delta-wire

把两份不可变的有序成员清单转换成 SSD1 差量。清单由连续的 8 字节小端无符号整数构成，键须严格递增，空清单合法。适用于 POSIX 本地文件系统上的离线清单交接，使用 Python 3.11 标准库。[SSD1 字节规范](WIRE.md)

```sh
python3 -B -c 'import struct; open("base.bin","wb").write(struct.pack("<3Q",0,2,7)); open("next.bin","wb").write(struct.pack("<3Q",0,3,7))'
python3 -B -m sorted_set_delta_wire encode --base base.bin next.bin --output change.ssd
python3 -B -m sorted_set_delta_wire apply --base base.bin change.ssd --output received.bin
cmp next.bin received.bin
cat next.bin | python3 -B -m sorted_set_delta_wire encode --base base.bin - --output pipe.ssd
cat pipe.ssd | python3 -B -m sorted_set_delta_wire verify --base base.bin -
cat pipe.ssd | python3 -B -m sorted_set_delta_wire apply --base base.bin - --output received.bin
```

离线接收站错过一版清单时，可以把两份相邻差量折叠成一帧。发布方保留基础清单 A、A→B 与 B→C 两份 SSD1 差量（B、C 完整清单不必保留），`fold` 流式校验两跳并产出规范的 A→C 差量；产物与直接对 A、C 编码逐字节一致，接收站仍用原来的 `apply` 从 A 一次恢复 C。

```sh
python3 -B -m sorted_set_delta_wire fold --base a.bin --delta1 ab.ssd --delta2 bc.ssd --output ac.ssd --staging-bytes 131072
```

三个入口成功时输出一行 JSON，包含基础与目标的键数、SHA-256、组数、指令总数和各操作的指令数。失败以非零状态退出，诊断写到 stderr。读取期间请保持源文件稳定。基础清单在会话开始时逐块校验并复制到私有快照，后续归并只访问快照。`fold` 的 JSON 另含 `staging_peak_bytes`，即本次运行私有暂存的逻辑长度峰值。

## Python 接口

```python
import tempfile
from sorted_set_delta_wire import ApplySession, Limits, encode

limits = Limits(target_keys=8192, block=4096, seconds=10)
with open('base.bin', 'rb') as base, open('next.bin', 'rb') as target:
    with tempfile.TemporaryFile() as unpublished:
        details = encode(base, target, unpublished.write, limits=limits)
        unpublished.seek(0)
        base.seek(0)
        session = ApplySession(base, limits=limits)
        try:
            for block in iter(lambda: unpublished.read(1024), b''):
                session.feed(block)
            summary, checked = session.finish()
            with checked:
                received_bytes = sum(len(block) for block in iter(lambda: checked.read(4096), b''))
            print(summary['target_sha256'], received_bytes)
        finally:
            session.close()
```

基础和目标源可以是二进制读取器，也可以是字节块迭代器。返回 `b''` 的读取器表示 EOF，迭代器的空块会被跳过。调用者持有源和同步写入器，写入器每次返回实际接受的正字节数。`encode` 返回前需自行暂存并在失败时丢弃部分差量。需要文件发布时使用 `sorted_set_delta_wire.files.run_file`，它和 CLI 共用实现。

在已读到 EOF 后调用 `finish()`。它返回位于起点的已验证目标文件句柄，由调用者关闭。`verify=True` 时只做计数和摘要，返回的句柄为 `None`。会话在解析或 I/O 失败后关闭内部资源。再次使用时通过 `reset(new_base, limits=..., verify=...)` 建立全新快照和期限。单个会话由一个调用者串行驱动，回调重入会得到 `reentrant`，独立会话可交错推进。

## 资源和期限

`Limits` 可以收紧两个源各 262144 键和 2 MiB 的限制、12 MiB 差量、524288 指令、4096 组、每段 262144 键、2688 字节组体、64 KiB 工作块、18 MiB 私有磁盘及 60 秒期限。输出键数与暂存字节分别计账。KEEP 消费基础并计入目标，DROP 只消费基础，ADD 只计入目标。组结构最多同时持有一组原始内容和 128 个解码指令。解析时最多保留一个未完成字段，文件和清单游标保留固定数量的工作块，每个清单游标额外保留不足一个键的尾片。输出摘要缓冲最多 `max(block, 8)` 字节。编码的基础快照和差量暂存最多 14 MiB，应用的快照和目标暂存最多 4 MiB，验证的快照最多 2 MiB。各项还受合计磁盘限制。调用者持有的输入块、读取器缓冲和已接管句柄由调用者管理。

单调期限在读写、字段及键循环的有界工作单元之间检查。CLI 的 stdin 等待也使用剩余期限。调用者提供的阻塞回调及本地文件系统调用需由外部进程监督器提供硬期限。基线控制器会终止和回收超时进程。

## 文件发布及恢复

请使用由调用者控制的本地目录。发布为每个目标名保留一个 `.ssd1-<目标文件名 SHA-256>` 私有子目录，合作进程对其中固定的 `lock` 文件持非阻塞排他锁。子目录中的 `pending` 专用于该目标的未发布暂存件。锁文件保持稳定，重试持锁并校验暂存身份后清理遗留件。符号链接、非普通目标及与任一已打开输入同一文件身份的目标会被拒绝。

编码发布前用同一基础快照正式验证差量，并与输入目标计数及摘要比较。应用发布前读回已验证的暂存目标并再次比较长度和摘要。两条路径都先同步暂存文件，再原子替换目标，最后同步目标父目录。替换前被强杀时，重试会从输入重新编解码，旧输出仍可读取。`commit-uncertain` 表示替换后的目录同步失败。可用 `verify` 核对已见差量，或用 `apply` 重建到另一文件并逐字节比较已见目标，再重试发布。进程强杀测试覆盖替换前中断与旧文件完整性，依赖本地文件系统的锁、同步和原子重命名语义。

## 两跳折叠

`fold` 接受三个在操作期间保持稳定的普通文件（A 清单、A→B 帧、B→C 帧）和一个输出位置，可选 `--staging-bytes` 设定本次折叠的私有暂存字节上限。两份输入差量分别在各自的基础上走现有 SSD1 的结构、成员变更、限额、校验和与精确 EOF 检查：第一跳对 A，第二跳对由第一跳惰性产出的 B。第二跳若绑定了另一份同键数的中间清单，会在其帧头基础计数/摘要处被拒绝。诊断角色为 `delta1`、`delta2`，并在适用时保留帧内从零开始的字节偏移；截断、尾随字节、CRC 以及校验字段正确但无法应用的指令都能看出是哪一跳被拒绝。即使某个中间改动在最终结果中消失，包含它的帧仍须完整通过验收。

中间清单 B、C 以及最终清单都不会整份驻留内存，也不会整份落盘：每一跳是按需推进的惰性键流，各自打开私有只读描述符，因此基础游标与两跳流可以并发推进而不共享寻址位置。规范输出由原有流式编码器生成，天然与直接编码 A、C 逐字节一致，发布前再用原有 `apply` 独立回读核对。单次数据读写请求不超过 64 KiB，各帧与清单继续遵守 `Limits` 的全部资源限额。

私有暂存按运行全程同时存在的私有数据文件逻辑长度之和取峰值，计入未发布产物（打开且已取消链接的暂存文件）和校验暂存，排除原有输入与已发布产物；折叠唯一的私有数据文件就是未发布产物。超出 `--staging-bytes` 以 `staging-budget output @偏移` 明确失败并保留旧产物。发布复用同一套加锁、`pending` 暂存、fsync 与原子 `os.replace` 流程：替换前中断保留旧产物，用完好的原输入重试即可成功。

## 离线验收

```sh
python3 -B -m unittest discover -s tests
python3 -B tools/verify_baseline.py --report-dir /tmp/ssd1-report
python3 -B tools/verify_fold.py --report-dir /tmp/ssd1-fold-report
```

报告末行保留完整测试 stdout/stderr 和实际测量。两名直接派生工作进程从同一屏障开始，每轮独立完成 12 对生产编码、应用和发布，先预热一次再测三次。计时在输入生成后开始，在最后一个工作进程完成发布时结束。峰值 RSS 来自六个实测工作 PID 的 `wait4`，取最大单值，Linux 直接使用 KiB，Darwin 将字节换算为 KiB。报告仅描述实际执行环境。
