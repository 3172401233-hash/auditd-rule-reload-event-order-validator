# auditd-rule-reload-event-order-validator

面向 `auditd` 规则热重载与 worker 重启交错场景的**确定性顺序校验器/进程内参考模型**。它用标准库复现规则代次钉扎、在途系统调用屏障、PID/namespace 身份围栏、事件 ID 去重、回滚新代次和 WAL 恢复，并自动检查“每个特权操作恰好一条、且只由开始时钉住的完整规则代次判定”。

本项目不打开 Netlink、不修改真实 `auditd` 规则、不挂载文件系统、不重启宿主机 worker。所有毫秒时间均来自确定性逻辑时钟；它是回归验证与协议参考实现，不是直接部署到内核审计链路的守护进程。

## 一分钟运行

要求 Python 3.10+，仅使用标准库：

```bash
python3 --version
python3 -m unittest discover -s tests -p 'test_*.py' -v

python3 validate.py acceptance \
  --seeds 7,42,101,20261212 \
  --stress-ops 240 \
  --output artifacts/audit-acceptance.json \
  --strict

python3 validate.py demo \
  --output artifacts/audit-demo-report.json

bash run_checks.sh
```

当前环境 Python 3.14.4 下，`bash run_checks.sh` 已实际通过：

- `python3 -m unittest`：`Ran 21 tests ... OK`
- 验收门禁：`15/15 passed`（11 个主场景门禁 + 4 个压力 seed 门禁）
- 主场景：11 个已准入特权操作产生 11 条最终记录，1 个绕过尝试被 fail-closed 阻断
- 主场景最大切换收敛：`220 ms`
- 240 操作/seed 压力测试最大收敛：`252 ms`，阈值 `2000 ms`
- 主场景台账指纹：`a77efb8d13d4621a0a559431cec5368a8d0314b898b5b6b9cb7ee576769e77e1`
- 两次独立确定性重放指纹一致

正式报告：

- `artifacts/audit-acceptance.json`
- `artifacts/audit-demo-report.json`
- `artifacts/run-checks.log`

## 题面故障与处理契约

| 交错故障 | 旧实现风险 | 本项目的确定性保证 |
| --- | --- | --- |
| 热重载时存在正在执行的 `mount`/容器挂载 | 旧规则和新规则都处理同一操作，产生重复或矛盾记录 | 操作 `begin` 时从不可变规则表钉住 `generation_id`；终态只按该代次匹配一次，台账按 `op_id` 幂等写入 |
| 切换瞬间有已开始的特权操作 | 新规则切换漏掉旧操作，或旧 worker 继续按可变规则重复判定 | 每次切换生成 `SwitchBarrier`，记录边界内的在途 `op_id`；这些操作保留旧代次快照直到终态，屏障在全部完成后收敛 |
| 另一进程完全绕过审计 | 特权操作成功但没有审计记录 | 进程必须先在 `ProcessRegistry` 注册且 `audit_enabled=true`；审计入口对未注册/禁用身份 fail-closed，阻断并记录 `audit.bypass_blocked`，因此“未审计成功特权操作”为 0 |
| PID 被复用、审计事件序号也复用 | 只按 PID 或事件 ID 建索引，旧结果被新进程覆盖 | 进程令牌包含 `boot_id/pid/incarnation/pid_namespace/mount_namespace`；事件 UID 包含 `worker epoch incarnation + event_seq`；台账同时校验 `op_id` 和 `event_uid` 唯一绑定 |
| worker 崩溃/重启 | 待处理事件、规则代次和进程映射丢失或串写 | 追加式 `Journal` 记录代次安装、进程注册、操作开始、原始事件、记录提交、回滚和重启；`SafeAuditCoordinator.recover()` 可从日志重建状态并重放未完成事件 |
| 规则回滚删除新规则 | 已撤销规则仍被旧 worker/队列用于新操作，或回滚复用旧代次 ID | 回滚不是复活 G1 ID，而是复制目标快照安装一个新的 `rollback` 代次并写 `RollbackRecord`；新准入只能使用当前恢复代次；回滚前已钉住 G2 的在途操作仍按 G2 完整判定 |
| 切换需要快速收敛 | 无限等待旧 worker/队列 | 逻辑场景中最长屏障延迟远低于 2000ms；报告对每个屏障校验 `converged` 和 `latency_ms <= 2000` |
| 规则表/队列/映射/回滚无限增长 | 内存失控 | `BoundedDict`/`BoundedQueue` 同时限制条目数和确定性 JSON UTF-8 字节数；超限抛 `CapacityExceededError`，指标保留 `peak_*` 与 `rejected` |
| 未受影响进程也被切换干扰 | 正常审计中断或被错误代次改写 | 主场景包含 4 个跨切换/重启/回滚的正常操作，逐一断言记录存在且代次正确 |

`legacy.py` 是刻意保留的不安全对照实现。它会复现 6 类问题：重复代次记录、复用事件 ID 写成旧进程结果、PID 映射覆盖、绕过审计、回滚后仍应用已撤销规则、容器无内存上限；测试和验收会要求这些故障码全部被检出。

## 目录结构

```text
auditd_rule_reload_event_order_validator/
  models.py         # Rule/RuleGeneration/ProcessIdentity/Operation/Event/Record/Barrier
  bounded.py        # 条目数 + JSON 字节双上限容器与真实占用统计
  errors.py         # 容量、身份围栏、绕过、冲突等类型
  rules.py          # 单调不可变规则代次表与匹配
  registry.py       # PID incarnation + namespace 进程注册表
  journal.py        # 内存/WAL JSONL 追加日志与重放
  ledger.py         # 按 op_id/event_uid 幂等的审计台账和指纹
  coordinator.py    # 钉代次、屏障、回滚、worker 重启恢复、内存快照
  scenarios.py      # 主交错场景、多种子压力场景和步骤执行器
  invariants.py     # 全部安全不变量检查
  legacy.py         # 旧错误实现的负面对照
  validator.py      # 主验收、压力聚合、JSON 报告
  cli.py            # acceptance/demo 命令
  __main__.py       # python3 -m ...
tests/              # 21 个 unittest 回归测试
validate.py         # 根入口
run_checks.sh       # 编译、测试、验收、报告断言
docs/DESIGN.md      # 协议状态机和真实系统移植说明
```

## 代码调用示例

```python
from auditd_rule_reload_event_order_validator.scenarios import run_primary
from auditd_rule_reload_event_order_validator.invariants import check_run

scenario_run = run_primary()
violations = check_run(scenario_run)

print("records:", len(scenario_run.coordinator.ledger))
print("violations:", [v.code for v in violations])
print("fingerprint:", scenario_run.fingerprint)
```

也可以直接使用命令行：

```bash
python3 -m auditd_rule_reload_event_order_validator demo
python3 -m auditd_rule_reload_event_order_validator acceptance --seeds 7,42 --stress-ops 120
```

## 报告字段

`artifacts/audit-acceptance.json` 包含：

- `overall_passed` / `gate_summary`：总门禁结果；
- `measured.max_convergence_ms`：主场景和全部压力 seed 的最大逻辑收敛时间；
- `primary.gates`：11 个安全门禁及证据；
- `primary.primary_records`：11 条最终审计记录，含 `generation_id`、`generation_hash`、`event_uid`、进程令牌和命中规则；
- `primary.legacy_negative_control`：旧实现缺陷与检出码；
- `stress[]`：每个 seed 的记录数、阻断绕过数、违例、重放指纹、收敛时间和内存峰值；
- `memory`：各有界容器的当前/峰值条目与字节、硬上限和拒绝次数。

## 设计边界

- 时间是场景脚本中的确定性逻辑毫秒，不依赖 sleep 或真实调度；这使故障交错和复现指纹稳定。
- 模型中的“阻断绕过”是审计准入参考闸门；移植到真实 Linux 时，应把该闸门放在特权系统调用审计上下文建立点，或由审计子系统/LSM 钩子保证不可绕过。
- 真实 `auditd` 集成还需使用内核审计序列号、boot id、worker 持久化游标和 `auditctl` 代次确认；本仓库把这些语义压缩为可测试的 `worker_epoch_id`、Journal 和幂等台账。
- 若需要接入真实 JSONL 事件流，可沿用 `RawAuditEvent`/`AuditRecord` 契约，在 `coordinator` 外增加适配器；核心代次钉扎和去重逻辑不需要改变。
