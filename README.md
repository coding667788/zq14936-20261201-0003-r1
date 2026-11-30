# evidencepedigree

合成数字证物的可采信保管链核验器。针对一次**虚构**的终端安全事件，核对程序内
生成的 evidence manifest：给定合成采集件编号、摘要标识、采集与交接见证、设备
代次与保全规则，输出每个待采信证据的**最小充分保管链，或首个断点**，以及作为
审计依据的**冻结版本**和还需哪一类**独立证据**。

* 只用 Python 3.12 标准库（`enum`/`dataclasses`/`hashlib`/`typing`）。
* 纯函数、同步、单进程；无网络、并行、子进程、临时文件、真实账号或权限变更。
* 所有示例与测试数据都在进程内生成，规模沿用题面上限（≤8 证物、≤12 交接、
  ≤8 转换边、≤6 查询），不做放大压测。
* 无真实日志：输入只有合成 manifest。

## 快速开始

```python
from evidencepedigree import build_manifest, adjudicate, Rules

man = build_manifest(devices, edges, witnesses, queries,
                     rules=Rules(custody_window=6, preservation_deadline=100))
rep = adjudicate(man)
for v in rep.verdicts:
    print(v.to_row())
print(rep.summary())
```

运行演示与测试：

```
python -m evidencepedigree.demo
python -m unittest discover -s tests -t .
```

## 数据模型

| 记录 | 字段 | 含义 |
|------|------|------|
| `Device` | `device_id, digest, gen, org, collected, attested` | 一件采集件/派生件；`digest` 内容摘要，`gen` 设备代次，`org` 当前控制组织，`collected` 采集（或派生）时刻 |
| `Edge` | `edge_id, source, derived, recorded_at, witness` | **已登记的转换边**：`derived` 在 `recorded_at` 由 `source` 派生 |
| `Witness` | `witness_id, kind, at, actor, src_org, dst_org, device_id, ref` | 采集 / 交接 / 更正 / 宽限见证 |
| `Query` | `query_id, target, as_of, requester` | 要证明 `target` 在 `as_of` 由 `requester` 持有 |
| `Rules` | `custody_window, preservation_deadline, require_requester_custody, strict_independence` | 保全规则，裁决时整组冻结 |

`Kind`：`collect`（采集）、`handoff`（交接）、`correction`（**明确更正**）、
`grace`（**宽限/豁免**）。

## 裁决规则

1. **派生必须经已登记转换边引用原件**；没有入边的采集件视为原件，必须有采集见证。
2. **摘要一致**：派生件 `digest` 必须与原件一致；**代次一致**：摘要相同而 `gen`
   不同的两件按伪造拦截。
3. **控制组织来源**：转换发生在 `recorded_at`，此时派生件的 `org` 必须等于原件
   当时的保管方；派生件登记的 `collected` 必须等于转换完成时刻。
4. **保管期**：时间线上相邻两个已登记保管检查点的间隔不得超过 `custody_window`
   （**含端点**）。超过即视为期间发生过**未登记交接**，证物链断裂，并给出空白
   区间 `gap = (last_ok, gap_end)`。
5. **明确更正** 可引用原交接，在同一段内补一个保管检查点。**可以在 `as_of`
   之后、保全截止之前签发**（题面允许的补正），但硬约束是：
   * 不得晚于 `preservation_deadline` 签发——**事后（截止后）签发的宽限/更正
     不能给旧链补签**；
   * 相对原交接的跨度不得超过一个 `custody_window`（因此补正只能覆盖一个窗口
     内的空白）；
   * 不得改变原交接双方（只允许确认，不允许改签）；
   * 每笔交接最多被**一条**可用更正补正（重复补正 = 伪造）。
6. **宽限** 从不构成保管证据，也从不修补旧链；一律记为被拒绝的补正。
7. **合流**：某派生件有两个来源时，**两来源须分别采信**；来源之间必须落在互不
   相交的**组织组**上（`<group>/<unit>` 按 `/` 前归组，或用 `org_groups` 显式
   声明）。若两条支路共享逐字相同的保管组织，只计**一份独立来源**，不按伪造处理；
   若出现同组异名（如 `alpha/ir` 与 `alpha/forensics`），按**相关组织伪装独立**
   拦截。
8. **保全截止含端点**：`as_of == preservation_deadline` 仍可采信，
   `as_of > preservation_deadline` 判 `expired`。

## 相位与产物

每份 manifest 先经 `build_manifest` 规范化（类型、唯一性、引用完整、无环、上限）
并生成**内容哈希**（SHA-256，跨进程稳定）与**冻结版本号** `v1-<hash16>`；输入
顺序不影响结果。

`adjudicate(manifest) -> Report`，其中每个查询给出一个 `Verdict`：

| 字段 | 含义 |
|------|------|
| `status` | `admitted` / `broken` / `expired` |
| `chain` | 最小充分链；合流时是一棵**树**——`segments` 按采集件分批给出各段链，`steps` 为拼接后的线性视图 |
| `first_break` | 首个断点：`reason`、`at`、`after`（断点前最后成立的证据引用）、`gap`、`detail` |
| `frozen_version` / `basis_hash` | 审计依据：本轮冻结版本，以及"版本 + 链上各步"的稳定哈希 |
| `basis` | 链上各步的证据引用（交接/更正/采集见证 id，派生为 `X1+X2` 形式） |
| `evidence_groups` | 链上出现过的组织组 |
| `independent_sources` / `required_sources` | 独立来源份数 / 采信所需份数 |
| `needs` | 还需哪一类**独立证据**（见下） |

`Need` 取值：`collection_witness`（采集见证）、`registered_handoff`（已登记交接）、
`timely_correction`（截止前的明确更正）、`independent_source`（独立来源）、
`consistent_conversion`（一致且已登记的转换）、`custody_at_as_of`（查询时点的
持有证明）、`pre_deadline_attestation`（截止前的存证）。

报告级另有 `forgeries`（验证器拦截）与 `rejected_repairs`（被拒绝的补正尝试）：

* 拦截：`forgery_digest_same_generation_differs`（摘要同代次异）、
  `forgery_related_orgs_as_independent`（相关组织伪装独立）、
  `forgery_repeated_correction`（同一笔交接重复补正）。
* 拒绝：`blocked_late_correction`（逾期更正）、`blocked_correction_out_of_window`、
  `blocked_correction_changed_parties`、`blocked_correction_predates_handoff`、
  `blocked_correction_off_chain`、`blocked_grace_not_custody`（宽限不可补签）。

小 oracle：证物件数 ≤ 4 时，`Report.listed_chains` 为每个已采信查询穷举所有
合法短链（各段独立枚举后做笛卡尔积，含上限保护），供人工比对。

## 目录

```
evidencepedigree/
    __init__.py     对外导出
    model.py        规范化输入、Rules、冻结版本、结构校验
    adjudicate.py   谱系求值、时间线行走、最短链 DP、伪造拦截、裁决报告
    demo.py         可运行的合成场景
tests/
    test_evidencepedigree.py   51 个内存 unittest
```