"""evidencepedigree.model -- 规范化输入、保全校验与冻结版本。

本模块只负责"能否构成一个合法 manifest"：字段类型、标识唯一、引用完整、
无环、规模上限，以及生成可复现的冻结版本号（审计依据）。链是否完整、
哪一段断裂等语义裁决在 :mod:`evidencepedigree.adjudicate` 中完成。

命名约定
--------
组织标识为 ``<group>`` 或 ``<group>/<unit>``；默认以 ``/`` 之前的部分作为
"组织组"，同一组织组内的组织视为相关组织。也可以用 ``org_groups`` 显式
声明映射（键为组织名，值为组名），显式声明优先。该约定用于
"两条支路是否互相独立"的判定，见 :meth:`Manifest.group_of`。
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Iterable, Mapping, Sequence

__all__ = [
    "DEFAULT_RULES",
    "CapExceeded",
    "Device",
    "Edge",
    "EvidenceError",
    "Kind",
    "Manifest",
    "Query",
    "RULES",
    "Rules",
    "RULE_TEXT",
    "TypeMismatch",
    "Witness",
    "build_manifest",
]

# ---------------------------------------------------------------------------
# 规模上限（沿用题面，避免放大压测）
# ---------------------------------------------------------------------------

MAX_DEVICES = 8      # 证物
MAX_WITNESSES = 12   # 交接 / 见证
MAX_EDGES = 8        # 转换边
MAX_QUERIES = 6      # 查询

#: 小 oracle 阈值：证物件数不超过该值时列举所有短链
SMALL_ORACLE_MAX = 4


class EvidenceError(ValueError):
    """manifest 不合法（结构、引用、重复、环）。"""


class CapExceeded(EvidenceError):
    """超过题面给定的规模上限。"""


class TypeMismatch(EvidenceError):
    """字段类型或取值形态不符。"""


class Kind(str, Enum):
    """见证类型。"""

    COLLECT = "collect"        # 采集见证：原件进入保管
    HANDOFF = "handoff"        # 交接见证：保管组织之间的移交
    CORRECTION = "correction"  # 明确更正：引用原交接，修补该段
    GRACE = "grace"            # 宽限/豁免：绝不能给旧链补签


# ---------------------------------------------------------------------------
# 不可变记录
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Device:
    """一件合成采集件（原件或派生件）。

    device_id : 采集件编号
    digest    : 摘要标识（内容摘要）；派生件必须与原件一致
    gen       : 设备代次；摘要相同的两件不得处于不同代次
    org       : 当前控制组织（采集/派生完成时持有它的组织）
    collected : 采集时间（原件的保管期起点）
    attested  : 采集见证人
    """

    device_id: str
    digest: str
    gen: int
    org: str
    collected: int
    attested: str


@dataclass(frozen=True, slots=True)
class Edge:
    """已登记的转换边：``derived`` 在 ``recorded_at`` 由 ``source`` 派生。"""

    edge_id: str
    source: str
    derived: str
    recorded_at: int
    witness: str


@dataclass(frozen=True, slots=True)
class Witness:
    """一条采集/交接/更正/宽限见证。

    kind      : :class:`Kind`
    at        : 见证登记时间
    actor     : 见证人
    src_org   : 移交前保管组织（collect 为采集方）
    dst_org   : 移交后保管组织（collect 为采集后的保管组织）
    device_id : 涉及的采集件
    ref       : correction / grace 引用的原 handoff witness_id；其它为空串

    correction 的语义是"检查点"：在 ``at`` 时刻，``dst_org`` 确认自己仍持有
    ``ref`` 所指交接之后的采集件。它不改变保管方，只提供一个可核验的中间时点。
    grace 的语义是"宽限/豁免"，永远不构成保管证据。
    """

    witness_id: str
    kind: Kind
    at: int
    actor: str
    src_org: str
    dst_org: str
    device_id: str
    ref: str = ""


@dataclass(frozen=True, slots=True)
class Query:
    """一次待采信证据查询：要证明 ``target`` 在 ``as_of`` 由 ``requester`` 持有。"""

    query_id: str
    target: str
    as_of: int
    requester: str


# ---------------------------------------------------------------------------
# 保全规则
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Rules:
    """不可变的保全规则集合；裁决时整组冻结并记入审计依据。

    custody_window
        保管期内相邻两件已登记保管事件之间允许的最大间隔（含端点）。
        超过即视为期间发生过**未登记交接**，证物链断裂。
    preservation_deadline
        保全截止时刻。``as_of`` 超过它即超期；更正/宽限在该时刻之后
        签发的一律不能用于补签旧链。
    require_requester_custody
        为真时，要求 ``as_of`` 时刻的保管组织等于查询方。
    strict_independence
        为真时，合流派生件的各来源必须落在互不相交的组织组上，
        否则只算一份独立来源、不足以采信。
    """

    custody_window: int = 10
    preservation_deadline: int = 100
    require_requester_custody: bool = True
    strict_independence: bool = True

    def __post_init__(self) -> None:
        if isinstance(self.custody_window, bool) or not isinstance(self.custody_window, int):
            raise TypeMismatch("rules.custody_window 必须为整数")
        if self.custody_window < 0:
            raise TypeMismatch("rules.custody_window 不得为负")
        if isinstance(self.preservation_deadline, bool) or not isinstance(
            self.preservation_deadline, int
        ):
            raise TypeMismatch("rules.preservation_deadline 必须为整数")
        if self.preservation_deadline < 0:
            raise TypeMismatch("rules.preservation_deadline 不得为负")

    def frozen(self) -> tuple[tuple[str, object], ...]:
        """稳定的、可直接写入审计记录的规则快照。"""
        return (
            ("custody_window", self.custody_window),
            ("preservation_deadline", self.preservation_deadline),
            ("require_requester_custody", self.require_requester_custody),
            ("strict_independence", self.strict_independence),
        )


DEFAULT_RULES = Rules()

#: 人类可读的规则说明（供报告直接引用）
RULE_TEXT: tuple[str, ...] = (
    "R1 派生必须经已登记的转换边引用原件；没有入边的采集件视为原件，须有采集见证。",
    "R2 派生件摘要必须与原件一致；摘要相同而设备代次不同的派生件按伪造拦截。",
    "R3 派生时点派生件的控制组织必须等于原件当时的保管组织，否则控制组织来源断裂。",
    "R4 保管期内相邻已登记保管事件间隔超过 custody_window，视为未登记交接，链断裂。",
    "R5 明确更正（correction）可引用原交接，在同一段内补一个保管检查点；"
    "但须在保全截止前签发、不得改变原交接双方、不得超过一个窗口、且每笔交接只能补正一次。",
    "R6 宽限（grace）是事后豁免，不能作为保管证据，也不能给旧链补签。",
    "R7 合流派生件的每个来源必须分别采信；来源之间必须落在互不相交的组织组上。",
    "R8 多条支路共享同一保管组织（或同一组织组）时只计一份独立来源。",
    "R9 查询时点不得超过保全截止；超过即超期，不再采信。",
)

#: ``RULE_TEXT`` 的别名，便于 ``from evidencepedigree.model import RULES``
RULES = RULE_TEXT


# ---------------------------------------------------------------------------
# 组织组
# ---------------------------------------------------------------------------

_GROUP_SPLIT = re.compile(r"[/\\]")


def _norm_org(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TypeMismatch(f"{what} 必须为非空字符串，得到 {value!r}")
    return value.strip()


def _default_group(org: str) -> str:
    return _GROUP_SPLIT.split(org.casefold(), maxsplit=1)[0]


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class Manifest:
    """规范化后的 evidence manifest（不可变、可复现）。"""

    devices: tuple[Device, ...]
    edges: tuple[Edge, ...]
    witnesses: tuple[Witness, ...]
    queries: tuple[Query, ...]
    rules: Rules
    org_groups: Mapping[str, str]
    frozen_version: str
    content_hash: str

    _dev: Mapping[str, Device] = field(repr=False, compare=False)
    _wit: Mapping[str, Witness] = field(repr=False, compare=False)
    _out_edges: Mapping[str, tuple[Edge, ...]] = field(repr=False, compare=False)
    _in_edges: Mapping[str, tuple[Edge, ...]] = field(repr=False, compare=False)
    _groups: Mapping[str, str] = field(repr=False, compare=False)

    # 只读访问器 ---------------------------------------------------------
    def device(self, device_id: str) -> Device:
        try:
            return self._dev[device_id]
        except KeyError:
            raise EvidenceError(f"未知采集件 {device_id!r}") from None

    def witness(self, witness_id: str) -> Witness:
        try:
            return self._wit[witness_id]
        except KeyError:
            raise EvidenceError(f"未知见证 {witness_id!r}") from None

    def edges_from(self, device_id: str) -> tuple[Edge, ...]:
        return self._out_edges.get(device_id, ())

    def edges_into(self, device_id: str) -> tuple[Edge, ...]:
        return self._in_edges.get(device_id, ())

    def group_of(self, org: str) -> str:
        """组织所属组；显式声明优先，否则按 ``/`` 之前的部分归组。"""
        key = org.strip().casefold()
        return self._groups.get(key, _default_group(key))


# ---------------------------------------------------------------------------
# 规范化辅助
# ---------------------------------------------------------------------------

def _req_str(value: object, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TypeMismatch(f"{what} 必须为非空字符串，得到 {value!r}")
    return value.strip()


def _req_int(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeMismatch(f"{what} 必须为整数，得到 {value!r}")
    return value


def _req_digest(value: object, what: str) -> str:
    d = _req_str(value, what)
    if any(c.isspace() for c in d):
        raise TypeMismatch(f"{what} 摘要标识不得含空白: {value!r}")
    return d


def _norm_kind(value: object) -> Kind:
    if isinstance(value, Kind):
        return value
    try:
        return Kind(str(value))
    except ValueError:
        raise TypeMismatch(f"未知见证类型 {value!r}") from None


def _norm_device(raw: Mapping[str, object]) -> Device:
    if not isinstance(raw, Mapping):
        raise TypeMismatch(f"device 必须为映射，得到 {type(raw).__name__}")
    return Device(
        device_id=_req_str(raw.get("device_id"), "device.device_id"),
        digest=_req_digest(raw.get("digest"), "device.digest"),
        gen=_req_int(raw.get("gen"), "device.gen"),
        org=_norm_org(raw.get("org"), "device.org"),
        collected=_req_int(raw.get("collected"), "device.collected"),
        attested=_req_str(raw.get("attested"), "device.attested"),
    )


def _norm_edge(raw: Mapping[str, object]) -> Edge:
    if not isinstance(raw, Mapping):
        raise TypeMismatch(f"edge 必须为映射，得到 {type(raw).__name__}")
    return Edge(
        edge_id=_req_str(raw.get("edge_id"), "edge.edge_id"),
        source=_req_str(raw.get("source"), "edge.source"),
        derived=_req_str(raw.get("derived"), "edge.derived"),
        recorded_at=_req_int(raw.get("recorded_at"), "edge.recorded_at"),
        witness=_req_str(raw.get("witness"), "edge.witness"),
    )


def _norm_witness(raw: Mapping[str, object]) -> Witness:
    if not isinstance(raw, Mapping):
        raise TypeMismatch(f"witness 必须为映射，得到 {type(raw).__name__}")
    ref = raw.get("ref")
    return Witness(
        witness_id=_req_str(raw.get("witness_id"), "witness.witness_id"),
        kind=_norm_kind(raw.get("kind")),
        at=_req_int(raw.get("at"), "witness.at"),
        actor=_req_str(raw.get("actor"), "witness.actor"),
        src_org=_norm_org(raw.get("src_org"), "witness.src_org"),
        dst_org=_norm_org(raw.get("dst_org"), "witness.dst_org"),
        device_id=_req_str(raw.get("device_id"), "witness.device_id"),
        ref=(_req_str(ref, "witness.ref") if ref else ""),
    )


def _norm_query(raw: Mapping[str, object]) -> Query:
    if not isinstance(raw, Mapping):
        raise TypeMismatch(f"query 必须为映射，得到 {type(raw).__name__}")
    return Query(
        query_id=_req_str(raw.get("query_id"), "query.query_id"),
        target=_req_str(raw.get("target"), "query.target"),
        as_of=_req_int(raw.get("as_of"), "query.as_of"),
        requester=_norm_org(raw.get("requester"), "query.requester"),
    )


def _dedup(items: Sequence[object], key, what: str) -> None:
    seen: set[object] = set()
    for it in items:
        k = key(it)
        if k in seen:
            raise EvidenceError(f"{what} 标识重复: {k!r}")
        seen.add(k)


def _stable_hash(parts: Iterable[str]) -> str:
    """跨进程稳定的内容哈希（不用内置 hash，避免 PYTHONHASHSEED 影响）。"""
    h = hashlib.sha256()
    for p in parts:
        h.update(p.encode("utf-8"))
        h.update(b"\x1f")
    return h.hexdigest()


def _check_acyclic(devs: Sequence[Device], eds: Sequence[Edge]) -> None:
    adj: dict[str, list[str]] = {d.device_id: [] for d in devs}
    for e in eds:
        adj[e.source].append(e.derived)
    WHITE, GREY, BLACK = 0, 1, 2
    color = {d.device_id: WHITE for d in devs}
    for root in sorted(adj):
        if color[root] != WHITE:
            continue
        stack: list[tuple[str, int]] = [(root, 0)]
        color[root] = GREY
        while stack:
            node, i = stack[-1]
            nxt = adj[node]
            if i < len(nxt):
                stack[-1] = (node, i + 1)
                child = nxt[i]
                if color[child] == GREY:
                    raise EvidenceError(f"转换图存在环，涉及 {child!r}")
                if color[child] == WHITE:
                    color[child] = GREY
                    stack.append((child, 0))
            else:
                color[node] = BLACK
                stack.pop()


def _norm_groups(raw: Mapping[str, str] | None) -> Mapping[str, str]:
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, Mapping):
        raise TypeMismatch("org_groups 必须为映射")
    out: dict[str, str] = {}
    for org, grp in raw.items():
        k = _norm_org(org, "org_groups 键").casefold()
        v = _norm_org(grp, f"org_groups[{org!r}]").casefold()
        if k in out and out[k] != v:
            raise EvidenceError(f"组织 {org!r} 被声明到多个组")
        out[k] = v
    return MappingProxyType(dict(sorted(out.items())))


# ---------------------------------------------------------------------------
# 构建
# ---------------------------------------------------------------------------

def build_manifest(
    devices: Iterable[Mapping[str, object]],
    edges: Iterable[Mapping[str, object]],
    witnesses: Iterable[Mapping[str, object]],
    queries: Iterable[Mapping[str, object]],
    rules: Rules | None = None,
    org_groups: Mapping[str, str] | None = None,
) -> Manifest:
    """把原始字典输入规范化并做结构校验，返回不可变 :class:`Manifest`。

    结构校验包括：字段类型、标识唯一、转换边与见证引用完整、转换图无环、
    规模不超上限。语义（链是否完整、断点在哪）留给
    :func:`evidencepedigree.adjudicate`。规范化会按标识排序，因此输入
    顺序不影响冻结版本。
    """
    if rules is None:
        rules = DEFAULT_RULES
    if not isinstance(rules, Rules):
        raise TypeMismatch("rules 必须为 Rules")

    devs = tuple(_norm_device(d) for d in devices)
    eds = tuple(_norm_edge(e) for e in edges)
    wits = tuple(_norm_witness(w) for w in witnesses)
    qs = tuple(_norm_query(q) for q in queries)

    if len(devs) > MAX_DEVICES:
        raise CapExceeded(f"证物数 {len(devs)} 超过上限 {MAX_DEVICES}")
    if len(wits) > MAX_WITNESSES:
        raise CapExceeded(f"见证数 {len(wits)} 超过上限 {MAX_WITNESSES}")
    if len(eds) > MAX_EDGES:
        raise CapExceeded(f"转换边 {len(eds)} 超过上限 {MAX_EDGES}")
    if len(qs) > MAX_QUERIES:
        raise CapExceeded(f"查询数 {len(qs)} 超过上限 {MAX_QUERIES}")

    _dedup(devs, lambda d: d.device_id, "采集件")
    _dedup(eds, lambda e: e.edge_id, "转换边")
    _dedup(wits, lambda w: w.witness_id, "见证")
    _dedup(qs, lambda q: q.query_id, "查询")

    dev_by_id = {d.device_id: d for d in devs}
    wit_by_id = {w.witness_id: w for w in wits}

    seen_pairs: set[tuple[str, str]] = set()
    for e in eds:
        if e.source not in dev_by_id:
            raise EvidenceError(f"转换边 {e.edge_id} 引用未知原件 {e.source!r}")
        if e.derived not in dev_by_id:
            raise EvidenceError(f"转换边 {e.edge_id} 引用未知派生件 {e.derived!r}")
        if e.source == e.derived:
            raise EvidenceError(f"转换边 {e.edge_id} 自环")
        pair = (e.source, e.derived)
        if pair in seen_pairs:
            raise EvidenceError(f"重复的转换边 {pair!r}")
        seen_pairs.add(pair)

    for w in wits:
        if w.device_id not in dev_by_id:
            raise EvidenceError(f"见证 {w.witness_id} 引用未知采集件 {w.device_id!r}")
        if w.kind in (Kind.CORRECTION, Kind.GRACE):
            if not w.ref:
                raise EvidenceError(f"{w.kind.value} {w.witness_id} 缺少原交接引用")
            if w.ref not in wit_by_id:
                raise EvidenceError(f"{w.witness_id} 引用未知交接 {w.ref!r}")
            target = wit_by_id[w.ref]
            if target.kind is not Kind.HANDOFF:
                raise EvidenceError(
                    f"{w.witness_id} 只能引用 handoff，不能引用 {target.kind.value}"
                )
        elif w.ref:
            raise EvidenceError(f"{w.kind.value} {w.witness_id} 不应带 ref")

    for q in qs:
        if q.target not in dev_by_id:
            raise EvidenceError(f"查询 {q.query_id} 指向未知采集件 {q.target!r}")

    _check_acyclic(devs, eds)

    devs = tuple(sorted(devs, key=lambda d: d.device_id))
    eds = tuple(sorted(eds, key=lambda e: e.edge_id))
    wits = tuple(sorted(wits, key=lambda w: w.witness_id))
    qs = tuple(sorted(qs, key=lambda q: q.query_id))
    groups = _norm_groups(org_groups)

    out_edges: dict[str, list[Edge]] = {}
    in_edges: dict[str, list[Edge]] = {}
    for e in eds:
        out_edges.setdefault(e.source, []).append(e)
        in_edges.setdefault(e.derived, []).append(e)
    out_edges_t = {k: tuple(v) for k, v in out_edges.items()}
    in_edges_t = {k: tuple(v) for k, v in in_edges.items()}

    parts: list[str] = ["evidencepedigree/v1"]
    parts.append("G\t" + ";".join(f"{k}={v}" for k, v in groups.items()))
    parts.append("R\t" + ";".join(f"{k}={v}" for k, v in rules.frozen()))
    for d in devs:
        parts.append(
            f"D\t{d.device_id}\t{d.digest}\t{d.gen}\t{d.org}\t{d.collected}\t{d.attested}"
        )
    for e in eds:
        parts.append(f"E\t{e.edge_id}\t{e.source}\t{e.derived}\t{e.recorded_at}\t{e.witness}")
    for w in wits:
        parts.append(
            f"W\t{w.witness_id}\t{w.kind.value}\t{w.at}\t{w.actor}\t"
            f"{w.src_org}\t{w.dst_org}\t{w.device_id}\t{w.ref}"
        )
    for q in qs:
        parts.append(f"Q\t{q.query_id}\t{q.target}\t{q.as_of}\t{q.requester}")
    content_hash = _stable_hash(parts)

    return Manifest(
        devices=devs,
        edges=eds,
        witnesses=wits,
        queries=qs,
        rules=rules,
        org_groups=groups,
        frozen_version=f"v1-{content_hash[:16]}",
        content_hash=content_hash,
        _dev=MappingProxyType(dev_by_id),
        _wit=MappingProxyType(wit_by_id),
        _out_edges=MappingProxyType(out_edges_t),
        _in_edges=MappingProxyType(in_edges_t),
        _groups=groups,
    )
