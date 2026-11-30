"""evidencepedigree.adjudicate -- 保管链裁决。

对每个查询，沿"原件 -> 派生"的谱系构造保管时间线，逐段核验：

1. 谱系：派生件必须经已登记转换边引用原件；摘要一致、代次一致、转换发生在
   原件保管期内，且由原件当时的保管组织派生。
2. 保管时间线：采集见证 -> 交接见证 ->（可选的）明确更正 -> as_of。相邻检查点
   间隔超过 ``custody_window`` 即视为未登记交接，链断裂。
3. 更正（correction）是**回溯性**检查点：可在 as_of 之后、保全截止之前签发，
   用来补上原交接之后的一段保管空白；但不得超过一个窗口、不得改变原交接双方、
   每笔交接只能补正一次、且不得晚于保全截止签发。
4. 宽限（grace）从不构成保管证据，也从不修补旧链。
5. 合流派生件的各来源必须分别采信，且来源之间必须落在互不相交的组织组上；
   共享同一保管组织的多条支路只计一份独立来源（组织组按谱系传递计算）。

全部函数为纯函数、同步、单进程、无 IO。
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Iterable, Mapping, Sequence

from .model import (
    Device,
    Edge,
    EvidenceError,
    Kind,
    Manifest,
    Query,
    Rules,
    SMALL_ORACLE_MAX,
    Witness,
    _stable_hash,
)

__all__ = [
    "Break",
    "BreakReason",
    "Chain",
    "Checkpoint",
    "ForgeCode",
    "Forgery",
    "Need",
    "RejectedRepair",
    "Report",
    "Status",
    "Step",
    "Verdict",
    "adjudicate",
]

#: 小 oracle 场景中每个查询最多列出的短链条数
MAX_LISTED_CHAINS = 24


class Status(str, Enum):
    ADMITTED = "admitted"                        # 最小充分链成立
    BROKEN = "broken"                            # 存在首个断点
    EXPIRED = "expired"                          # 查询时点越过保全截止


class BreakReason(str, Enum):
    NO_COLLECTION_WITNESS = "no_collection_witness"
    COLLECT_INCONSISTENT = "collect_inconsistent"
    NOT_YET_COLLECTED = "not_yet_collected"
    UNREGISTERED_TRANSFER = "unregistered_transfer"
    CONTROL_ORG_MISMATCH = "control_org_mismatch"
    DERIVATION_AFTER_QUERY = "derivation_after_query"
    DERIVATION_BEFORE_SOURCE = "derivation_before_source"
    DERIVATION_TIME_MISMATCH = "derivation_time_mismatch"
    DERIVATION_ORG_MISMATCH = "derivation_org_mismatch"
    DIGEST_MISMATCH = "digest_mismatch"
    GENERATION_MISMATCH = "generation_mismatch"
    FORGED_INDEPENDENCE = "forged_independence"
    INSUFFICIENT_INDEPENDENCE = "insufficient_independence"
    PRESERVATION_EXPIRED = "preservation_expired"
    REQUESTER_NOT_CUSTODIAN = "requester_not_custodian"


class Need(str, Enum):
    """还需要哪一类独立证据。"""

    COLLECTION_WITNESS = "collection_witness"
    REGISTERED_HANDOFF = "registered_handoff"
    TIMELY_CORRECTION = "timely_correction"
    INDEPENDENT_SOURCE = "independent_source"
    CONSISTENT_CONVERSION = "consistent_conversion"
    CUSTODY_AT_AS_OF = "custody_at_as_of"
    PRE_DEADLINE_ATTESTATION = "pre_deadline_attestation"


class ForgeCode(str, Enum):
    """验证器拦截 / 拒绝的类型。"""

    GENERATION = "forgery_digest_same_generation_differs"
    RELATED_ORGS = "forgery_related_orgs_as_independent"
    DUPLICATE_REPAIR = "forgery_repeated_correction"
    LATE_CORRECTION = "blocked_late_correction"
    CORRECTION_OUT_OF_WINDOW = "blocked_correction_out_of_window"
    CORRECTION_PARTY_CHANGE = "blocked_correction_changed_parties"
    CORRECTION_OUT_OF_ORDER = "blocked_correction_predates_handoff"
    CORRECTION_OFF_CHAIN = "blocked_correction_off_chain"
    GRACE_UNUSABLE = "blocked_grace_not_custody"


_NEEDS: Mapping[BreakReason, tuple[Need, ...]] = {
    BreakReason.NO_COLLECTION_WITNESS: (Need.COLLECTION_WITNESS,),
    BreakReason.COLLECT_INCONSISTENT: (Need.COLLECTION_WITNESS,),
    BreakReason.NOT_YET_COLLECTED: (Need.COLLECTION_WITNESS,),
    BreakReason.UNREGISTERED_TRANSFER: (Need.REGISTERED_HANDOFF, Need.TIMELY_CORRECTION),
    BreakReason.CONTROL_ORG_MISMATCH: (Need.REGISTERED_HANDOFF,),
    BreakReason.DERIVATION_AFTER_QUERY: (Need.CONSISTENT_CONVERSION,),
    BreakReason.DERIVATION_BEFORE_SOURCE: (Need.CONSISTENT_CONVERSION,),
    BreakReason.DERIVATION_TIME_MISMATCH: (Need.CONSISTENT_CONVERSION,),
    BreakReason.DERIVATION_ORG_MISMATCH: (Need.REGISTERED_HANDOFF, Need.CONSISTENT_CONVERSION),
    BreakReason.DIGEST_MISMATCH: (Need.CONSISTENT_CONVERSION,),
    BreakReason.GENERATION_MISMATCH: (Need.CONSISTENT_CONVERSION,),
    BreakReason.FORGED_INDEPENDENCE: (Need.INDEPENDENT_SOURCE,),
    BreakReason.INSUFFICIENT_INDEPENDENCE: (Need.INDEPENDENT_SOURCE,),
    BreakReason.PRESERVATION_EXPIRED: (Need.PRE_DEADLINE_ATTESTATION,),
    BreakReason.REQUESTER_NOT_CUSTODIAN: (Need.CUSTODY_AT_AS_OF, Need.REGISTERED_HANDOFF),
}


# ---------------------------------------------------------------------------
# 报告数据结构
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Checkpoint:
    """时间线上的一个保管检查点。

    ``at`` 是该检查点在时间线上的位置；``repairs`` 指向它所修补的原交接
    witness_id（仅 correction 使用）。
    """

    ref: str
    kind: str          # collect | handoff | correction | derivation
    at: int
    org: str           # 检查点之后由谁保管
    src_org: str       # 检查点之前由谁保管（非交接时等于 org）
    device_id: str
    repairs: str = ""


@dataclass(frozen=True, slots=True)
class Step:
    """最小充分链上的一步（可直接用于审计引用）。"""

    kind: str
    ref: str
    at: int
    org: str
    device_id: str

    @classmethod
    def of(cls, cp: Checkpoint) -> "Step":
        return cls(cp.kind, cp.ref, cp.at, cp.org, cp.device_id)


@dataclass(frozen=True, slots=True)
class Break:
    """首个断点。"""

    reason: BreakReason
    at: int
    after: str                            # 断点前最后一个成立的证据引用
    device_id: str
    detail: str
    needs: tuple[Need, ...]
    gap: tuple[int, int] | None = None    # 未登记的保管空白 [last_ok, gap_end]

    @property
    def required(self) -> str:
        return self.needs[0].value if self.needs else ""


@dataclass(frozen=True, slots=True)
class Forgery:
    """验证器拦截的一条不可采信证据。"""

    code: ForgeCode
    refs: tuple[str, ...]
    detail: str


@dataclass(frozen=True, slots=True)
class RejectedRepair:
    """被拒绝的补正尝试（宽限 / 重复更正 / 越窗或逾期更正等）。"""

    code: ForgeCode
    witness_id: str
    ref: str
    detail: str


@dataclass(frozen=True, slots=True)
class Chain:
    """一条保管链。

    合流证据的最小充分链是一棵**树**：``segments`` 按"上游在前"的顺序给出
    各采集件自身的链段，``steps`` 是它们拼接后的线性视图（便于整体打印/
    哈希）。窗口与持有关系只在每个 ``segment`` 内部成立，跨段边界是派生，
    不是交接。
    """

    segments: tuple[tuple[Step, ...], ...]
    devices: tuple[str, ...]
    independent_sources: int

    @property
    def steps(self) -> tuple[Step, ...]:
        return tuple(s for seg in self.segments for s in seg)

    @property
    def length(self) -> int:
        return sum(len(seg) for seg in self.segments)

    def refs(self) -> tuple[str, ...]:
        return tuple(s.ref for s in self.steps)


@dataclass(frozen=True, slots=True)
class Verdict:
    """单个查询的裁决结果。"""

    query_id: str
    target: str
    as_of: int
    requester: str
    status: Status
    chain: Chain | None
    first_break: Break | None
    frozen_version: str
    basis: tuple[str, ...]              # 审计依据：所依赖证据的引用集合
    basis_hash: str
    evidence_groups: tuple[str, ...]    # 链上出现过的组织组
    independent_sources: int
    required_sources: int
    needs: tuple[Need, ...]
    notes: tuple[str, ...]

    @property
    def admitted(self) -> bool:
        return self.status is Status.ADMITTED

    def to_row(self) -> dict[str, object]:
        """扁平化为可直接打印 / 断言的裁决行。"""
        return {
            "query": self.query_id,
            "target": self.target,
            "as_of": self.as_of,
            "requester": self.requester,
            "status": self.status.value,
            "minimal_chain": None if self.chain is None else list(self.chain.refs()),
            "first_break": None
            if self.first_break is None
            else {
                "reason": self.first_break.reason.value,
                "after": self.first_break.after,
                "at": self.first_break.at,
                "gap": None if self.first_break.gap is None else list(self.first_break.gap),
                "detail": self.first_break.detail,
            },
            "frozen_version": self.frozen_version,
            "basis_hash": self.basis_hash,
            "independent_sources": self.independent_sources,
            "required_sources": self.required_sources,
            "needs": [n.value for n in self.needs],
        }


@dataclass(frozen=True, slots=True)
class Report:
    """整份 manifest 的裁决报告。"""

    frozen_version: str
    content_hash: str
    rules: tuple[tuple[str, object], ...]
    verdicts: tuple[Verdict, ...]
    forgeries: tuple[Forgery, ...]
    rejected_repairs: tuple[RejectedRepair, ...]
    listed_chains: Mapping[str, tuple[Chain, ...]] = field(default_factory=dict)

    def verdict(self, query_id: str) -> Verdict:
        for v in self.verdicts:
            if v.query_id == query_id:
                return v
        raise EvidenceError(f"未知查询 {query_id!r}")

    def forgery_codes(self) -> tuple[str, ...]:
        return tuple(sorted({f.code.value for f in self.forgeries}))

    def summary(self) -> str:
        """人类可读的一页摘要（审计归档用）。"""
        lines = [
            f"冻结版本 {self.frozen_version}  (content {self.content_hash[:16]})",
            "保全规则: " + ", ".join(f"{k}={v}" for k, v in self.rules),
            "-" * 68,
        ]
        for v in self.verdicts:
            if v.status is Status.ADMITTED:
                assert v.chain is not None
                lines.append(
                    f"{v.query_id} {v.target}@{v.as_of} -> ADMITTED "
                    f"chain={' > '.join(v.chain.refs())}"
                )
            else:
                b = v.first_break
                assert b is not None
                lines.append(
                    f"{v.query_id} {v.target}@{v.as_of} -> {v.status.value.upper()} "
                    f"break={b.reason.value} after={b.after or '-'} need={b.required}"
                )
        if self.forgeries:
            lines.append("-" * 68)
            for f in self.forgeries:
                lines.append(f"[拦截] {f.code.value}: {f.detail}")
        if self.rejected_repairs:
            lines.append("-" * 68)
            for r in self.rejected_repairs:
                lines.append(f"[拒绝] {r.code.value} {r.witness_id}: {r.detail}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# 内部：求值上下文
# ---------------------------------------------------------------------------

@dataclass(slots=True)
class _Seg:
    """某个采集件自身保管段（含其上游谱系）的求值结果。"""

    device_id: str
    checkpoints: tuple[Checkpoint, ...]
    upto: int
    edges_used: tuple[str, ...]
    parents: tuple["_Seg", ...]
    orgs: frozenset[str]          # 本段自身保管组织
    ancestry_orgs: frozenset[str] # 本段 + 全部上游分支的保管组织
    groups: frozenset[str]        # ancestry_orgs 对应的组织组
    independent: int
    required: int
    break_: "Break | None" = None

    @property
    def ok(self) -> bool:
        return self.break_ is None

    @property
    def holder(self) -> str:
        return self.checkpoints[-1].org if self.checkpoints else ""


@dataclass(slots=True)
class _Ctx:
    m: Manifest
    rules: Rules
    memo: dict[tuple[str, int], _Seg] = field(default_factory=dict)
    rejected: dict[str, RejectedRepair] = field(default_factory=dict)
    forgeries: dict[tuple[str, tuple[str, ...]], Forgery] = field(default_factory=dict)

    def reject(self, code: ForgeCode, w: Witness, detail: str) -> None:
        self.rejected.setdefault(
            w.witness_id, RejectedRepair(code=code, witness_id=w.witness_id, ref=w.ref, detail=detail)
        )

    def forge(self, code: ForgeCode, refs: Iterable[str], detail: str) -> None:
        key = (code.value, tuple(sorted(refs)))
        if key not in self.forgeries:
            self.forgeries[key] = Forgery(code=code, refs=tuple(sorted(refs)), detail=detail)


# ---------------------------------------------------------------------------
# 更正 / 宽限的可用性
# ---------------------------------------------------------------------------

def _correction_block(ctx: _Ctx, corr: Witness, handoff: Witness) -> ForgeCode | None:
    """返回阻断原因；``None`` 表示该更正可作为检查点使用。"""
    if corr.device_id != handoff.device_id:
        ctx.reject(ForgeCode.CORRECTION_OFF_CHAIN, corr, "更正涉及的采集件与其引用的交接不一致")
        return ForgeCode.CORRECTION_OFF_CHAIN
    if corr.at < handoff.at:
        ctx.reject(ForgeCode.CORRECTION_OUT_OF_ORDER, corr, "更正签发早于其引用的交接")
        return ForgeCode.CORRECTION_OUT_OF_ORDER
    if corr.at > ctx.rules.preservation_deadline:
        ctx.reject(
            ForgeCode.LATE_CORRECTION,
            corr,
            f"更正签发于 {corr.at}，晚于保全截止 {ctx.rules.preservation_deadline}，"
            f"不能给旧链补签",
        )
        return ForgeCode.LATE_CORRECTION
    if corr.at - handoff.at > ctx.rules.custody_window:
        ctx.reject(
            ForgeCode.CORRECTION_OUT_OF_WINDOW,
            corr,
            f"更正覆盖 {corr.at - handoff.at} 个时间单位，超过保管窗口 "
            f"{ctx.rules.custody_window}",
        )
        return ForgeCode.CORRECTION_OUT_OF_WINDOW
    if (corr.src_org, corr.dst_org) != (handoff.src_org, handoff.dst_org):
        ctx.reject(
            ForgeCode.CORRECTION_PARTY_CHANGE,
            corr,
            f"更正把 {handoff.src_org}->{handoff.dst_org} 改写成 "
            f"{corr.src_org}->{corr.dst_org}，只允许确认、不允许改签",
        )
        return ForgeCode.CORRECTION_PARTY_CHANGE
    return None


def _usable_corrections(ctx: _Ctx, device_id: str) -> dict[str, Witness]:
    """给每笔 handoff 选一个可用更正；其余**可用**更正按"重复补正"拦截。

    逾期、越窗、改签双方的更正自身已不可用（各自记为对应的拦截理由），
    不会因为它们同时存在就被误判成"同一笔交接被重复补正"。
    """
    by_ref: dict[str, list[Witness]] = {}
    for w in ctx.m.witnesses:
        if w.kind is Kind.CORRECTION and w.device_id == device_id:
            by_ref.setdefault(w.ref, []).append(w)
    chosen: dict[str, Witness] = {}
    for ref in sorted(by_ref):
        items = sorted(by_ref[ref], key=lambda w: (w.at, w.witness_id))
        handoff = ctx.m.witness(ref)
        usable = [w for w in items if _correction_block(ctx, w, handoff) is None]
        for extra in usable[1:]:
            ctx.reject(
                ForgeCode.DUPLICATE_REPAIR,
                extra,
                f"同一笔交接 {ref} 已被 {usable[0].witness_id} 补正，不能重复补正",
            )
        if usable:
            chosen[ref] = usable[0]
    return chosen


def _grace_rejections(ctx: _Ctx, device_id: str) -> None:
    for w in ctx.m.witnesses:
        if w.kind is Kind.GRACE and w.device_id == device_id:
            ctx.reject(
                ForgeCode.GRACE_UNUSABLE,
                w,
                f"宽限（引用 {w.ref}）属事后豁免，不构成保管证据，不能给旧链补签",
            )


# ---------------------------------------------------------------------------
# 保管段：时间线行走
# ---------------------------------------------------------------------------

_RANK = {"collect": 0, "derivation": 0, "handoff": 1, "correction": 2}


def _walk(
    ctx: _Ctx,
    device_id: str,
    start: Checkpoint,
    events: Sequence[tuple[str, Witness | None, Checkpoint]],
    upto: int,
) -> tuple[tuple[Checkpoint, ...], Break | None]:
    """从 ``start`` 走到 ``upto``，返回已验证序列或首个断点。

    各检查点按时间线位置排序后连接，相邻两点的间隔不得超过保管窗口。

    * 交接（handoff）：位置即见证时刻；``at > upto`` 的交接不可见。
    * 明确更正（correction）：本身是一次"确认持有"的检查点，**可以在
      ``as_of`` 之后、保全截止之前签发**（题面允许的补正），用来补上原交接
      之后的一段保管空白。三个硬约束在 :func:`_correction_block` 中核验：
      未过保全截止、跨度不超过一个窗口、不改签原交接双方。
    * 宽限（grace）从不进入时间线。

    由于更正相对其原交接的跨度本身就 ≤ 一个窗口，只要它出现在时间线上，
    原交接与它就已经都落在窗口内；因此"追溯补上空白"与"直接延长到 as_of"
    在可达性上等价，时间线采用后者的位置即可，无需额外标记。
    """
    win = ctx.rules.custody_window
    deadline = ctx.rules.preservation_deadline
    ordered = sorted(events, key=lambda e: (e[2].at, _RANK[e[2].kind], e[0]))
    seq: list[Checkpoint] = [start]
    prev = start
    applied_handoffs: set[str] = set()

    for _key, wit, cp in ordered:
        if cp.kind == "handoff":
            if cp.at > upto:
                continue
            eff = cp.at
        elif cp.kind == "correction":
            if cp.repairs not in applied_handoffs:
                continue
            if cp.at > deadline:
                continue  # 逾期更正被 _correction_block 拒绝，不参与时间线
            eff = min(cp.at, upto)
            if eff != cp.at:
                cp = replace(cp, at=eff)
        else:  # pragma: no cover - 仅内部使用
            eff = cp.at

        if eff < prev.at:
            continue
        gap = eff - prev.at
        if gap > win:
            return tuple(seq), Break(
                reason=BreakReason.UNREGISTERED_TRANSFER,
                at=prev.at,
                after=prev.ref,
                device_id=device_id,
                detail=(
                    f"{device_id} 在 [{prev.at},{eff}] 内无已登记交接，"
                    f"空白 {gap} 超过保管窗口 {win}"
                ),
                needs=_NEEDS[BreakReason.UNREGISTERED_TRANSFER],
                gap=(prev.at, eff),
            )
        if cp.kind == "handoff" and cp.src_org != prev.org:
            return tuple(seq), Break(
                reason=BreakReason.CONTROL_ORG_MISMATCH,
                at=cp.at,
                after=prev.ref,
                device_id=device_id,
                detail=(
                    f"交接 {cp.ref} 从 {cp.src_org} 移交，但 {prev.at} 起保管方为 "
                    f"{prev.org}，控制组织来源不符"
                ),
                needs=_NEEDS[BreakReason.CONTROL_ORG_MISMATCH],
                gap=(prev.at, cp.at),
            )
        if cp.kind == "correction" and cp.org != prev.org:
            # 更正指向的不是当前保管方：不可用，跳过（不构成断点）
            if wit is not None:
                ctx.reject(
                    ForgeCode.CORRECTION_OFF_CHAIN,
                    wit,
                    f"更正 {wit.witness_id} 声称的保管方 {cp.org} 与当前保管方 "
                    f"{prev.org} 不符，不在本链上",
                )
            continue
        prev = cp
        seq.append(cp)
        if cp.kind == "handoff":
            applied_handoffs.add(cp.ref)

    tail = upto - prev.at
    if tail > win:
        return tuple(seq), Break(
            reason=BreakReason.UNREGISTERED_TRANSFER,
            at=prev.at,
            after=prev.ref,
            device_id=device_id,
            detail=(
                f"{device_id} 自 {prev.at} 之后到查询时点 {upto} 无已登记交接，"
                f"空白 {tail} 超过保管窗口 {win}"
            ),
            needs=_NEEDS[BreakReason.UNREGISTERED_TRANSFER],
            gap=(prev.at, upto),
        )
    return tuple(seq), None


def _custody_events(ctx: _Ctx, device_id: str) -> list[tuple[str, Witness | None, Checkpoint]]:
    usable = _usable_corrections(ctx, device_id)
    events: list[tuple[str, Witness | None, Checkpoint]] = []
    for w in ctx.m.witnesses:
        if w.device_id != device_id:
            continue
        if w.kind is Kind.HANDOFF:
            events.append(
                (
                    w.witness_id,
                    w,
                    Checkpoint(
                        ref=w.witness_id,
                        kind="handoff",
                        at=w.at,
                        org=w.dst_org,
                        src_org=w.src_org,
                        device_id=device_id,
                    ),
                )
            )
    for ref, w in usable.items():
        events.append(
            (
                w.witness_id,
                w,
                Checkpoint(
                    ref=w.witness_id,
                    kind="correction",
                    at=w.at,
                    org=w.dst_org,
                    src_org=w.dst_org,
                    device_id=device_id,
                    repairs=ref,
                ),
            )
        )
    return events


# ---------------------------------------------------------------------------
# 最短链：DP 与枚举
# ---------------------------------------------------------------------------

def _link_ok(ci: Checkpoint, cj: Checkpoint, win: int) -> bool:
    if cj.at - ci.at > win:
        return False
    if cj.org == ci.org:
        return True
    return cj.kind == "handoff" and cj.src_org == ci.org


def _minimal_indices(
    seq: Sequence[Checkpoint], upto: int, win: int, holder: str
) -> tuple[int, ...]:
    """在已验证序列上求最短的那条链。

    "最小充分链"= 从采集见证起、足以证明"在 ``upto`` 由 ``holder`` 保管"的最少
    检查点：相邻检查点间隔不超过窗口，且末端的保管方等于 ``holder``。
    等长时优先选更接近 ``upto`` 的末端（审计上更贴证据），再按字典序定序，
    保证同一 manifest 的输出可复现。
    """
    n = len(seq)
    if n <= 1:  # pragma: no cover - 至少含起点
        return tuple(range(n))
    INF = (10**9, ())
    best: list[tuple[int, tuple[int, ...]]] = [INF] * n
    best[0] = (1, (0,))
    for j in range(1, n):
        for i in range(j):
            ci, cj = seq[i], seq[j]
            if not _link_ok(ci, cj, win):
                continue
            cnt, path = best[i]
            cand = (cnt + 1, path + (j,))
            if cand[0] < best[j][0] or (cand[0] == best[j][0] and cand[1] < best[j][1]):
                best[j] = cand
    ends = [
        (best[i][0], -seq[i].at, best[i][1])
        for i in range(n)
        if seq[i].org == holder and upto - seq[i].at <= win
    ]
    if not ends:  # pragma: no cover - _walk 已保证可覆盖
        return tuple(range(n))
    return min(ends)[2]


def _enumerate_paths(
    seq: Sequence[Checkpoint], upto: int, win: int, holder: str, cap: int
) -> list[tuple[int, ...]]:
    """枚举所有从起点覆盖到 ``upto`` 的合法短链（小 oracle 用）。"""
    n = len(seq)
    if n == 0:  # pragma: no cover
        return []
    out: list[tuple[int, ...]] = []

    def dfs(path: tuple[int, ...]) -> None:
        if len(out) >= cap:
            return
        i = path[-1]
        if seq[i].org == holder and upto - seq[i].at <= win:
            out.append(path)
        for j in range(i + 1, n):
            if _link_ok(seq[i], seq[j], win):
                dfs(path + (j,))
                if len(out) >= cap:
                    return

    dfs((0,))
    out.sort(key=lambda p: (len(p), -seq[p[-1]].at, p))
    return out


# ---------------------------------------------------------------------------
# 采集件求值
# ---------------------------------------------------------------------------

def _eval(ctx: _Ctx, device_id: str, upto: int) -> _Seg:
    key = (device_id, upto)
    hit = ctx.memo.get(key)
    if hit is not None:
        return hit
    seg = _eval_uncached(ctx, device_id, upto)
    ctx.memo[key] = seg
    return seg


def _eval_uncached(ctx: _Ctx, device_id: str, upto: int) -> _Seg:
    m = ctx.m
    dev = m.device(device_id)
    _grace_rejections(ctx, device_id)
    parents_in = m.edges_into(device_id)
    if not parents_in:
        return _eval_original(ctx, dev, upto)
    return _eval_derived(ctx, dev, upto, parents_in)


def _empty_seg(
    device_id: str,
    brk: Break,
    *,
    parents: tuple["_Seg", ...] = (),
    edges_used: tuple[str, ...] = (),
    upto: int = 0,
    independent: int = 0,
    required: int = 1,
) -> _Seg:
    return _Seg(
        device_id=device_id,
        checkpoints=(),
        upto=upto,
        edges_used=edges_used,
        parents=parents,
        orgs=frozenset(),
        ancestry_orgs=frozenset(),
        groups=frozenset(),
        independent=independent,
        required=required,
        break_=brk,
    )


def _eval_original(ctx: _Ctx, dev: Device, upto: int) -> _Seg:
    collects = [
        w for w in ctx.m.witnesses if w.kind is Kind.COLLECT and w.device_id == dev.device_id
    ]
    if not collects:
        return _empty_seg(
            dev.device_id,
            Break(
                reason=BreakReason.NO_COLLECTION_WITNESS,
                at=dev.collected,
                after="",
                device_id=dev.device_id,
                detail=f"原件 {dev.device_id} 缺少已登记的采集见证",
                needs=_NEEDS[BreakReason.NO_COLLECTION_WITNESS],
            ),
            upto=dev.collected,
        )
    if upto < dev.collected:
        return _empty_seg(
            dev.device_id,
            Break(
                reason=BreakReason.NOT_YET_COLLECTED,
                at=dev.collected,
                after="",
                device_id=dev.device_id,
                detail=f"查询时点 {upto} 早于采集时间 {dev.collected}",
                needs=_NEEDS[BreakReason.NOT_YET_COLLECTED],
            ),
            upto=dev.collected,
        )
    collect = min(collects, key=lambda w: (w.at, w.witness_id))
    if collect.at != dev.collected or collect.dst_org != dev.org:
        return _empty_seg(
            dev.device_id,
            Break(
                reason=BreakReason.COLLECT_INCONSISTENT,
                at=dev.collected,
                after=collect.witness_id,
                device_id=dev.device_id,
                detail=(
                    f"采集见证 {collect.witness_id}（at={collect.at}, org={collect.dst_org}）"
                    f"与采集件登记（collected={dev.collected}, org={dev.org}）不一致"
                ),
                needs=_NEEDS[BreakReason.COLLECT_INCONSISTENT],
            ),
            upto=dev.collected,
        )

    start = Checkpoint(
        ref=collect.witness_id,
        kind="collect",
        at=collect.at,
        org=collect.dst_org,
        src_org=collect.dst_org,
        device_id=dev.device_id,
    )
    seq, brk = _walk(ctx, dev.device_id, start, _custody_events(ctx, dev.device_id), upto)
    orgs = frozenset(cp.org for cp in seq)
    return _Seg(
        device_id=dev.device_id,
        checkpoints=seq,
        upto=upto,
        edges_used=(),
        parents=(),
        orgs=orgs,
        ancestry_orgs=orgs,
        groups=frozenset(ctx.m.group_of(o) for o in orgs),
        independent=1,
        required=1,
        break_=brk,
    )


def _eval_derived(ctx: _Ctx, dev: Device, upto: int, parents_in: Sequence[Edge]) -> _Seg:
    m = ctx.m
    edges_sorted = sorted(parents_in, key=lambda e: e.edge_id)

    # 派生件若另登记了采集见证，必须与登记一致（否则是冲突的自述）
    own_collects = [
        w for w in m.witnesses if w.kind is Kind.COLLECT and w.device_id == dev.device_id
    ]
    if own_collects:
        c = min(own_collects, key=lambda w: (w.at, w.witness_id))
        if c.at != dev.collected or c.dst_org != dev.org:
            return _empty_seg(
                dev.device_id,
                Break(
                    reason=BreakReason.COLLECT_INCONSISTENT,
                    at=dev.collected,
                    after=c.witness_id,
                    device_id=dev.device_id,
                    detail=(
                        f"派生件 {dev.device_id} 的采集见证 {c.witness_id}"
                        f"（at={c.at}, org={c.dst_org}）与其派生登记不一致"
                    ),
                    needs=_NEEDS[BreakReason.COLLECT_INCONSISTENT],
                ),
                upto=dev.collected,
            )

    src_segs: list[_Seg] = []
    for e in edges_sorted:
        src = m.device(e.source)
        if e.recorded_at > upto:
            return _empty_seg(
                dev.device_id,
                Break(
                    reason=BreakReason.DERIVATION_AFTER_QUERY,
                    at=e.recorded_at,
                    after=e.edge_id,
                    device_id=dev.device_id,
                    detail=(
                        f"{dev.device_id} 由 {e.source} 于 {e.recorded_at} 派生，"
                        f"晚于查询时点 {upto}"
                    ),
                    needs=_NEEDS[BreakReason.DERIVATION_AFTER_QUERY],
                ),
                upto=dev.collected,
            )
        if e.recorded_at < src.collected:
            return _empty_seg(
                dev.device_id,
                Break(
                    reason=BreakReason.DERIVATION_BEFORE_SOURCE,
                    at=e.recorded_at,
                    after=e.edge_id,
                    device_id=dev.device_id,
                    detail=(
                        f"转换 {e.edge_id} 登记时点 {e.recorded_at} 早于原件 "
                        f"{e.source} 的采集时间 {src.collected}"
                    ),
                    needs=_NEEDS[BreakReason.DERIVATION_BEFORE_SOURCE],
                ),
                upto=dev.collected,
            )
        if dev.digest != src.digest:
            return _empty_seg(
                dev.device_id,
                Break(
                    reason=BreakReason.DIGEST_MISMATCH,
                    at=e.recorded_at,
                    after=e.edge_id,
                    device_id=dev.device_id,
                    detail=(
                        f"派生件 {dev.device_id} 摘要 {dev.digest} 与原件 {e.source} "
                        f"摘要 {src.digest} 不一致"
                    ),
                    needs=_NEEDS[BreakReason.DIGEST_MISMATCH],
                ),
                upto=dev.collected,
            )
        if dev.gen != src.gen:
            ctx.forge(
                ForgeCode.GENERATION,
                (dev.device_id, e.source),
                f"摘要同为 {dev.digest}，但代次 {dev.gen} != {src.gen}，按伪造拦截",
            )
            return _empty_seg(
                dev.device_id,
                Break(
                    reason=BreakReason.GENERATION_MISMATCH,
                    at=e.recorded_at,
                    after=e.edge_id,
                    device_id=dev.device_id,
                    detail=(
                        f"{dev.device_id}(gen {dev.gen}) 与 {e.source}(gen {src.gen}) "
                        f"摘要相同却代次不同，转换不成立"
                    ),
                    needs=_NEEDS[BreakReason.GENERATION_MISMATCH],
                ),
                upto=dev.collected,
            )

        seg = _eval(ctx, e.source, e.recorded_at)
        if not seg.ok:
            assert seg.break_ is not None
            return _empty_seg(dev.device_id, seg.break_, upto=dev.collected)
        if seg.holder != dev.org:
            return _empty_seg(
                dev.device_id,
                Break(
                    reason=BreakReason.DERIVATION_ORG_MISMATCH,
                    at=e.recorded_at,
                    after=e.edge_id,
                    device_id=dev.device_id,
                    detail=(
                        f"转换 {e.edge_id} 发生在 {e.recorded_at}，此时 {e.source} 由 "
                        f"{seg.holder} 保管，而派生件控制组织为 {dev.org}"
                    ),
                    needs=_NEEDS[BreakReason.DERIVATION_ORG_MISMATCH],
                ),
                upto=dev.collected,
            )
        src_segs.append(seg)

    start_at = max(e.recorded_at for e in edges_sorted)
    if dev.collected != start_at:
        return _empty_seg(
            dev.device_id,
            Break(
                reason=BreakReason.DERIVATION_TIME_MISMATCH,
                at=start_at,
                after=edges_sorted[-1].edge_id,
                device_id=dev.device_id,
                detail=(
                    f"派生件 {dev.device_id} 登记的采集时点 {dev.collected} 与其来源转换"
                    f"完成时点 {start_at} 不一致"
                ),
                needs=_NEEDS[BreakReason.DERIVATION_TIME_MISMATCH],
            ),
            upto=dev.collected,
        )

    required = len(src_segs)
    independent, forged = _independence(ctx, dev.device_id, src_segs, dev.org)
    parents = tuple(src_segs)
    if ctx.rules.strict_independence and independent < required:
        # 相关组织伪装独立时，这是伪造；否则只是"共享保管组织只算一份"。
        reason = (
            BreakReason.FORGED_INDEPENDENCE if forged is not None
            else BreakReason.INSUFFICIENT_INDEPENDENCE
        )
        if forged is not None:
            i, j = forged
            detail = (
                f"{dev.device_id} 的两条来源分别由 {sorted(src_segs[i].orgs - {dev.org})} 与 "
                f"{sorted(src_segs[j].orgs - {dev.org})} 保管，同属一个组织组，"
                f"属相关组织伪装独立，按伪造拦截"
            )
        else:
            detail = (
                f"{dev.device_id} 的 {required} 条来源只落在 {independent} 个互不相交的"
                f"组织组上；共享同一保管组织的支路只计一份独立来源"
            )
        return _empty_seg(
            dev.device_id,
            Break(
                reason=reason,
                at=start_at,
                after=edges_sorted[-1].edge_id,
                device_id=dev.device_id,
                detail=detail,
                needs=_NEEDS[reason],
            ),
            parents=parents,
            edges_used=tuple(e.edge_id for e in edges_sorted),
            upto=dev.collected,
            independent=independent,
            required=required,
        )

    start = Checkpoint(
        ref="+".join(e.edge_id for e in edges_sorted),
        kind="derivation",
        at=start_at,
        org=dev.org,
        src_org=dev.org,
        device_id=dev.device_id,
    )
    seq, brk = _walk(ctx, dev.device_id, start, _custody_events(ctx, dev.device_id), upto)
    own_orgs = frozenset(cp.org for cp in seq)
    # 谱系传递：自身 + 上游的组织并集；组织组由并集推导
    ancestry = frozenset(set(own_orgs) | {o for p in parents for o in p.ancestry_orgs})
    return _Seg(
        device_id=dev.device_id,
        checkpoints=seq,
        upto=upto,
        edges_used=tuple(e.edge_id for e in edges_sorted),
        parents=parents,
        orgs=own_orgs,
        ancestry_orgs=ancestry,
        groups=frozenset(ctx.m.group_of(o) for o in ancestry),
        independent=independent,
        required=required,
        break_=brk,
    )


def _independence(
    ctx: _Ctx,
    device_id: str,
    segs: Sequence[_Seg],
    merge_org: str,
) -> tuple[int, tuple[int, int] | None]:
    """求合流来源的独立份数。

    合流必然要求每个来源在合流时点都由 ``merge_org`` 持有，因此判断两条支路
    是否独立时**忽略合流组织本身**（否则任何合流都会被判成不独立）；比较的是
    两者谱系中剩余的组织组是否相交。共享同一保管组织的支路并成一份。

    返回 ``(independent, forged_pair)``；``forged_pair`` 非空表示检测到
    "文本上是不同组织、却共享同一组织组"的伪装独立，需按伪造拦截。
    """
    k = len(segs)
    if k <= 1:
        return 1, None
    merge_group = ctx.m.group_of(merge_org)
    group_of = ctx.m.group_of

    # 判断"两条支路是否同源"时，去掉合流组织本身（合流时点所有来源都由它持有）。
    # 只看各支路自身段的**采集/派生组织**及其上游：这些才是来源的血统。
    def lineage(seg: _Seg) -> frozenset[str]:
        orgs: set[str] = {seg.checkpoints[0].org} if seg.checkpoints else set()
        for p in seg.parents:
            orgs |= p.ancestry_orgs
        return frozenset(o for o in orgs if group_of(o) != merge_group)

    parent = list(range(k))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i in range(k):
        for j in range(i + 1, k):
            if {group_of(o) for o in lineage(segs[i])} & {group_of(o) for o in lineage(segs[j])}:
                ra, rb = find(i), find(j)
                if ra != rb:
                    parent[rb] = ra
    comps = len({find(i) for i in range(k)})

    # 伪装独立：两条来源落在同一组织组上，但该组在两条支路上对应的组织名**不同**
    # （如 alpha/ir 与 alpha/forensics）。若两条支路共享逐字相同的组织（同一个上游
    # 原件或同一保管方），那是同一来源被复用，按"只计一份"处理，不构成伪造。
    forged_pair: tuple[int, int] | None = None
    if comps < k:
        lin = [set(lineage(s)) for s in segs]
        for i in range(k):
            for j in range(i + 1, k):
                by_group_i: dict[str, set[str]] = {}
                by_group_j: dict[str, set[str]] = {}
                for o in lin[i]:
                    by_group_i.setdefault(group_of(o), set()).add(o)
                for o in lin[j]:
                    by_group_j.setdefault(group_of(o), set()).add(o)
                offenders = sorted(
                    (a, b)
                    for g in set(by_group_i) & set(by_group_j)
                    for a in by_group_i[g]
                    for b in by_group_j[g]
                    if a != b and by_group_i[g] != by_group_j[g]
                )
                if offenders:
                    a, b = offenders[0]
                    forged_pair = (i, j)
                    ctx.forge(
                        ForgeCode.RELATED_ORGS,
                        (a, b),
                        f"{device_id} 的两条来源分别由 {a} 与 {b} 保管，"
                        f"两者同属组织组 {group_of(a)!r}，属相关组织伪装独立",
                    )
                    break
            if forged_pair is not None:
                break
    return comps, forged_pair


# ---------------------------------------------------------------------------
# 链的组装
# ---------------------------------------------------------------------------

def _flatten(seg: _Seg) -> list[_Seg]:
    """按拓扑序（上游优先）展平谱系。"""
    out: list[_Seg] = []
    for p in seg.parents:
        out.extend(_flatten(p))
    out.append(seg)
    return out


def _chain_from_seg(seg: _Seg, win: int) -> Chain:
    flat = _flatten(seg)
    segments: list[tuple[Step, ...]] = []
    for s in flat:
        idx = _minimal_indices(s.checkpoints, s.upto, win, s.holder)
        segments.append(tuple(Step.of(s.checkpoints[i]) for i in idx))
    return Chain(
        segments=tuple(segments),
        devices=tuple(s.device_id for s in flat),
        independent_sources=seg.independent,
    )


def _all_chains(seg: _Seg, win: int, cap: int) -> tuple[Chain, ...]:
    """小 oracle：枚举所有短链（各段独立枚举后做笛卡尔积，带上限）。"""
    flat = _flatten(seg)
    per_seg: list[list[tuple[Checkpoint, ...]]] = []
    for s in flat:
        paths = _enumerate_paths(s.checkpoints, s.upto, win, s.holder, cap)
        if not paths:
            return ()
        per_seg.append([tuple(s.checkpoints[i] for i in p) for p in paths])

    combos: list[tuple[tuple[Checkpoint, ...], ...]] = [()]
    for opts in per_seg:
        combos = [c + (o,) for c in combos for o in opts][:cap]

    chains = [
        Chain(
            segments=tuple(tuple(Step.of(cp) for cp in seg_cps) for seg_cps in combo),
            devices=tuple(s.device_id for s in flat),
            independent_sources=seg.independent,
        )
        for combo in combos
    ]
    chains.sort(key=lambda c: (c.length, c.refs()))
    return tuple(chains[:cap])


# ---------------------------------------------------------------------------
# 裁决
# ---------------------------------------------------------------------------

def _basis_hash(steps: Sequence[Step], frozen_version: str) -> str:
    parts = [frozen_version]
    for s in steps:
        parts.append(f"{s.kind}\t{s.ref}\t{s.at}\t{s.org}\t{s.device_id}")
    return _stable_hash(parts)[:16]


def _verdict(ctx: _Ctx, q: Query) -> Verdict:
    m = ctx.m
    rules = ctx.rules
    needs: list[Need] = []

    def finish(status: Status, seg: _Seg | None, brk: Break | None) -> Verdict:
        chain = None
        segments: tuple[tuple[Step, ...], ...] = ()
        indep, req = 1, 1
        groups: tuple[str, ...] = ()
        if seg is not None:
            indep = seg.independent or 1
            req = seg.required or 1
            groups = tuple(sorted(seg.groups))
            if status is Status.ADMITTED:
                chain = _chain_from_seg(seg, rules.custody_window)
                segments = chain.segments
        steps = tuple(s for seg_steps in segments for s in seg_steps)
        return Verdict(
            query_id=q.query_id,
            target=q.target,
            as_of=q.as_of,
            requester=q.requester,
            status=status,
            chain=chain,
            first_break=brk,
            frozen_version=m.frozen_version,
            basis=tuple(s.ref for s in steps),
            basis_hash=_basis_hash(steps, m.frozen_version),
            evidence_groups=groups,
            independent_sources=indep,
            required_sources=req,
            needs=tuple(dict.fromkeys(needs)),
            notes=(),
        )

    if q.as_of > rules.preservation_deadline:
        needs.extend(_NEEDS[BreakReason.PRESERVATION_EXPIRED])
        return finish(
            Status.EXPIRED,
            None,
            Break(
                reason=BreakReason.PRESERVATION_EXPIRED,
                at=q.as_of,
                after="",
                device_id=q.target,
                detail=(
                    f"查询时点 {q.as_of} 超过保全截止 {rules.preservation_deadline}；"
                    f"逾期签发的更正/宽限不能给旧链补签"
                ),
                needs=_NEEDS[BreakReason.PRESERVATION_EXPIRED],
            ),
        )

    seg = _eval(ctx, q.target, q.as_of)

    if seg.break_ is not None:
        brk = seg.break_
        needs.extend(brk.needs)
        return finish(Status.BROKEN, seg, brk)

    if rules.require_requester_custody and seg.holder != q.requester:
        needs.extend(_NEEDS[BreakReason.REQUESTER_NOT_CUSTODIAN])
        return finish(
            Status.BROKEN,
            seg,
            Break(
                reason=BreakReason.REQUESTER_NOT_CUSTODIAN,
                at=q.as_of,
                after=seg.checkpoints[-1].ref if seg.checkpoints else "",
                device_id=q.target,
                detail=(
                    f"查询时点 {q.as_of} 的保管组织为 {seg.holder}，"
                    f"并非查询方 {q.requester}"
                ),
                needs=_NEEDS[BreakReason.REQUESTER_NOT_CUSTODIAN],
            ),
        )

    return finish(Status.ADMITTED, seg, None)


def _scan_all(ctx: _Ctx) -> None:
    """与查询无关的全局拦截：摘要同代次异、重复补正、伪独立、宽限。"""
    m = ctx.m
    by_digest: dict[str, list[Device]] = {}
    for d in m.devices:
        by_digest.setdefault(d.digest, []).append(d)
    for digest, group in by_digest.items():
        gens = sorted({d.gen for d in group})
        if len(gens) > 1:
            ctx.forge(
                ForgeCode.GENERATION,
                tuple(d.device_id for d in group),
                f"摘要 {digest} 对应多个代次 {gens}，按伪造拦截",
            )

    refs: dict[str, list[Witness]] = {}
    for w in m.witnesses:
        if w.kind is Kind.CORRECTION:
            refs.setdefault(w.ref, []).append(w)
    for ref, items in refs.items():
        # 只有"可用"的更正才谈得上重复补正；逾期/越窗/改签的更正另行记录
        handoff = m.witness(ref)
        usable = [w for w in items if _correction_block(ctx, w, handoff) is None]
        if len(usable) > 1:
            ids = tuple(sorted(w.witness_id for w in usable))
            ctx.forge(
                ForgeCode.DUPLICATE_REPAIR,
                ids + (ref,),
                f"同一笔交接 {ref} 被 {len(usable)} 条更正重复补正：{', '.join(ids)}",
            )

    for w in m.witnesses:
        if w.kind is Kind.GRACE:
            ctx.reject(
                ForgeCode.GRACE_UNUSABLE,
                w,
                f"宽限（引用 {w.ref}）是事后豁免，不构成保管证据，不能给旧链补签",
            )

    for d in m.devices:
        ins = m.edges_into(d.device_id)
        if len(ins) < 2:
            continue
        segs = [
            s
            for s in (_eval(ctx, e.source, e.recorded_at) for e in sorted(ins, key=lambda e: e.edge_id))
            if s.ok
        ]
        if len(segs) == len(ins):
            _independence(ctx, d.device_id, segs, d.org)


def adjudicate(manifest: Manifest, *, list_small: bool = True) -> Report:
    """对整份 manifest 逐查询裁决，返回 :class:`Report`。

    ``list_small`` 为真时，若证物件数不超过 :data:`SMALL_ORACLE_MAX`，为每个
    获采信的查询额外列出所有短链（最多 :data:`MAX_LISTED_CHAINS` 条）。
    """
    if not isinstance(manifest, Manifest):
        raise EvidenceError("adjudicate 需要 Manifest")
    ctx = _Ctx(m=manifest, rules=manifest.rules)
    verdicts = tuple(_verdict(ctx, q) for q in manifest.queries)
    _scan_all(ctx)

    listed: dict[str, tuple[Chain, ...]] = {}
    if list_small and len(manifest.devices) <= SMALL_ORACLE_MAX:
        for q, v in zip(manifest.queries, verdicts):
            if not v.admitted:
                continue
            seg = _eval(ctx, q.target, q.as_of)
            chains = _all_chains(seg, manifest.rules.custody_window, MAX_LISTED_CHAINS)
            if chains:
                listed[q.query_id] = chains

    return Report(
        frozen_version=manifest.frozen_version,
        content_hash=manifest.content_hash,
        rules=manifest.rules.frozen(),
        verdicts=verdicts,
        forgeries=tuple(sorted(ctx.forgeries.values(), key=lambda f: (f.code.value, f.refs))),
        rejected_repairs=tuple(
            sorted(ctx.rejected.values(), key=lambda r: (r.code.value, r.witness_id))
        ),
        listed_chains=listed,
    )
