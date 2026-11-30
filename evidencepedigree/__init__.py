"""evidencepedigree -- 合成数字证物的可采信保管链核验。

入口
----
``build_manifest(...)``  规范化 + 结构校验 + 生成冻结版本
``adjudicate(manifest)`` 逐查询裁决 -> Report

典型用法::

    from evidencepedigree import build_manifest, adjudicate, Rules

    man = build_manifest(devices, edges, witnesses, queries,
                         rules=Rules(custody_window=10, preservation_deadline=100))
    rep = adjudicate(man)
    for v in rep.verdicts:
        print(v.to_row())
"""

from .model import (
    DEFAULT_RULES,
    RULES as RULE_TEXT,
    CapExceeded,
    Device,
    Edge,
    EvidenceError,
    Kind,
    Manifest,
    Query,
    Rules,
    SMALL_ORACLE_MAX,
    TypeMismatch,
    Witness,
    build_manifest,
)
from .adjudicate import (
    Break,
    BreakReason,
    Chain,
    Checkpoint,
    ForgeCode,
    Forgery,
    Need,
    RejectedRepair,
    Report,
    Status,
    Step,
    Verdict,
    adjudicate,
)

__all__ = [
    "Break",
    "BreakReason",
    "CapExceeded",
    "Chain",
    "Checkpoint",
    "DEFAULT_RULES",
    "Device",
    "Edge",
    "EvidenceError",
    "ForgeCode",
    "Forgery",
    "Kind",
    "Manifest",
    "Need",
    "Query",
    "RejectedRepair",
    "Report",
    "RULES",
    "Rules",
    "SMALL_ORACLE_MAX",
    "Status",
    "Step",
    "TypeMismatch",
    "Verdict",
    "Witness",
    "adjudicate",
    "build_manifest",
]

RULES = RULE_TEXT
