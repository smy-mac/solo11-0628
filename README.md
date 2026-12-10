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

三个入口成功时输出一行 JSON，包含基础与目标的键数、SHA-256、组数、指令总数和各操作的指令数。失败以非零状态退出，诊断写到 stderr。读取期间请保持源文件稳定。基础清单在会话开始时逐块校验并复制到私有快照，后续归并只访问快照。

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

## 两趟发布（32 KiB 单帧介质）

`release` 子命令是发布工位的本地入口。它读取操作期间保持稳定的旧、新两份规范清单（与 `encode` 相同的严格升序 uint64 校验和资源限额），先直接运行现有 `encode`：规范帧能装入 `--max-frame-bytes`（默认 32768，只能收紧，合法区间 1–32768）时只交付这一帧，字节与现有 `encode` 完全一致。

```sh
python3 -B -m sorted_set_delta_wire release \
  --base old.bin --target new.bin --dir release-out \
  [--max-frame-bytes 32768] \
  [--first-drop KEY] [--first-add KEY] \
  [--block 65536] [--seconds 60]
```

密集交错样本（仓库种子 73421 的 `interleaved` 负载）直接编码为 38,236 字节，超过 32 KiB。此时命令仅在新旧键数相同、且能构造键数与旧清单相同的中间清单 `M` 时拆成两帧：第一帧 `frame-01.ssd1` 是 `old -> M` 的完整规范帧，第二帧 `frame-02.ssd1` 是 `M -> new` 的完整规范帧；两帧都与对各自实际连接的两份清单运行现有 `encode` 的结果逐字节相同。拆法是确定性的：先满足调用方用 `--first-drop`/`--first-add`（可重复）指定的必办键——指定的删除键必须只存在于旧清单、新增键必须只存在于新清单——再按确定性的下标策略搜索趟次划分与基数，按两帧最大长度最小化选择。每趟都有实际成员变化，每项变更只推进一次；同一请求重复运行或改变清单读取分块（`--block`）时，帧数、顺序和字节一致。

交付是一个**全新目录** `--dir`：全部帧与 `release.json`（帧序号、完整文件长度、SHA-256、指令/组数、清单摘要、中间清单摘要、划分参数）先写入同级隐藏暂存目录，逐帧用现有 `ApplySession` 回读比对，fsync 后原子改名到位；目标路径已存在（含符号链接或普通文件）一律拒绝。规划或发布前任何失败都会清理暂存目录，指定目录不会出现半套结果；强杀只可能留下隐藏暂存目录，已命名的交付目录要么不存在、要么完整。清单非法、优先变更与输入不符、或在限额与交接条件内找不到方案时，命令以非零状态退出并在 stderr 给出诊断。

接收站仍只使用现有 `verify` 和 `apply`：

```sh
python3 -B -m sorted_set_delta_wire apply --base old.bin  release-out/frame-01.ssd1 --output mid.bin
python3 -B -m sorted_set_delta_wire verify --base mid.bin release-out/frame-02.ssd1
python3 -B -m sorted_set_delta_wire apply --base mid.bin  release-out/frame-02.ssd1 --output received.bin
cmp new.bin received.bin
```

第二趟若直接挂原清单、带尾随字节或在最后一个摘要字节前截断，现有入口都会拒绝；失败经暂存发布不会改动已生效的 `mid.bin`，重送完整第二趟即可继续。

## 离线验收

```sh
python3 -B -m unittest discover -s tests
python3 -B tools/verify_baseline.py --report-dir /tmp/ssd1-report
python3 -B tools/verify_split_release.py --report-dir /tmp/ssd1-split-report
```

`tests/test_release.py` 随 `unittest discover` 执行：空清单、键 `0`、`uint64` 最大值、小于空帧长度（119 字节）的介质上限、必办键不符、非法清单、目录拒绝覆盖、跨分块与重复运行的确定性，以及种子 73421 一轮全部 12 对负载的完整接收序列（第一趟应用与优先变更核验、第二趟三种拒绝输入、合成合法校验但成员操作非法的帧、失败后重送完成、逐字节结果与规范帧同一性）。

`tools/verify_split_release.py` 是容量回归：沿用 `tools/verify_baseline.py` 的种子派生（`SEED + 1000*round + 10*worker + case`）、8192 键清单与 `BLOCKS=(257,4093,8191,1021,16381,4096)` 分块；离线环境按 cgroup 核验固定为 2 CPU、2048 MiB、128 PID。每轮使用新目录，两个直接 fork 的独立进程各处理六对清单，预热一轮后实测三轮；逐个测量已发布帧的完整文件长度并取实测轮最大值判定 32,768 上限（种子交错负载两帧均为 31,884 字节，稀疏 25,617 字节单帧，成段 154 字节单帧），同时逐对执行上述接收与失败交接核对，报告写入 `report.json`。
