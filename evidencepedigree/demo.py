"""演示：一次虚构终端安全事件的 evidence manifest 裁决。

运行::

    python -m evidencepedigree.demo

场景（全部为程序内生成的有界合成数据，无真实日志）
--------------------------------------------------
原件与采集
    ``EV-1``   alpha/forensics 于 0 采集；4 时刻移交 beta/ir。
    ``EV-1-b`` gamma/soc 于 1 采集；4 时刻移交 beta/ir。
    ``EV-4``   eta/archive 于 92 采集（用于测试保全截止端点）。

派生与合流
    ``EV-1-a`` 由 ``EV-1`` 于 4 派生，控制组织 beta/ir。
    ``EV-2``   于 9 由 ``EV-1-a`` 与 ``EV-1-b`` 合流，控制组织 beta/ir；
               同一时刻移交给 delta/legal。

补正与伪造面
    ``w-fix1``（14 时刻，引用 ``w-h2``）是 delta 在保全截止前签发的明确更正，
    把 9 之后那段保管空白补成一个可核验的检查点。
    ``w-gr1``（30 时刻）是宽限，``w-fix2``（101 时刻）是保全截止之后才签发的
    更正——两者都不能给旧链补签，全部记为被拒绝的补正。
"""

from __future__ import annotations

from .adjudicate import Report, adjudicate
from .model import Manifest, Rules, build_manifest

WINDOW = 8
DEADLINE = 100


def scenario() -> tuple[Manifest, Report]:
    devices = [
        {"device_id": "EV-1", "digest": "sha256:aaaa", "gen": 3,
         "org": "alpha/forensics", "collected": 0, "attested": "w-c1"},
        {"device_id": "EV-1-a", "digest": "sha256:aaaa", "gen": 3,
         "org": "beta/ir", "collected": 4, "attested": "w-h1"},
        {"device_id": "EV-1-b", "digest": "sha256:aaaa", "gen": 3,
         "org": "gamma/soc", "collected": 1, "attested": "w-c3"},
        {"device_id": "EV-2", "digest": "sha256:aaaa", "gen": 3,
         "org": "beta/ir", "collected": 9, "attested": "w-h2"},
        {"device_id": "EV-4", "digest": "sha256:dddd", "gen": 1,
         "org": "eta/archive", "collected": 92, "attested": "w-c4"},
    ]
    edges = [
        {"edge_id": "X1", "source": "EV-1", "derived": "EV-1-a",
         "recorded_at": 4, "witness": "w-h1"},
        {"edge_id": "X2", "source": "EV-1-a", "derived": "EV-2",
         "recorded_at": 9, "witness": "w-h2"},
        {"edge_id": "X3", "source": "EV-1-b", "derived": "EV-2",
         "recorded_at": 9, "witness": "w-h2"},
    ]
    witnesses = [
        {"witness_id": "w-c1", "kind": "collect", "at": 0, "actor": "t.alpha",
         "src_org": "alpha/forensics", "dst_org": "alpha/forensics", "device_id": "EV-1"},
        {"witness_id": "w-c3", "kind": "collect", "at": 1, "actor": "t.gamma",
         "src_org": "gamma/soc", "dst_org": "gamma/soc", "device_id": "EV-1-b"},
        {"witness_id": "w-c4", "kind": "collect", "at": 92, "actor": "t.eta",
         "src_org": "eta/archive", "dst_org": "eta/archive", "device_id": "EV-4"},
        {"witness_id": "w-h1", "kind": "handoff", "at": 4, "actor": "t.alpha",
         "src_org": "alpha/forensics", "dst_org": "beta/ir", "device_id": "EV-1"},
        {"witness_id": "w-h3", "kind": "handoff", "at": 4, "actor": "t.gamma",
         "src_org": "gamma/soc", "dst_org": "beta/ir", "device_id": "EV-1-b"},
        {"witness_id": "w-h2", "kind": "handoff", "at": 9, "actor": "t.beta",
         "src_org": "beta/ir", "dst_org": "delta/legal", "device_id": "EV-2"},
        # 保全截止前签发的明确更正：确认 w-h2 之后 delta 继续持有到 14
        {"witness_id": "w-fix1", "kind": "correction", "at": 14, "actor": "t.delta",
         "src_org": "beta/ir", "dst_org": "delta/legal", "device_id": "EV-2",
         "ref": "w-h2"},
        # 宽限：事后豁免，不构成保管证据
        {"witness_id": "w-gr1", "kind": "grace", "at": 30, "actor": "t.beta",
         "src_org": "beta/ir", "dst_org": "delta/legal", "device_id": "EV-2",
         "ref": "w-h2"},
        # 保全截止之后才签发的更正：不能给旧链补签
        {"witness_id": "w-fix2", "kind": "correction", "at": 101, "actor": "t.delta",
         "src_org": "beta/ir", "dst_org": "delta/legal", "device_id": "EV-2",
         "ref": "w-h2"},
    ]
    queries = [
        # 14..20 的空白由更正 w-fix1 补上 -> 采信
        {"query_id": "Q1", "target": "EV-2", "as_of": 20, "requester": "delta/legal"},
        # 更正不能无限延长：14..25 又超过窗口 -> 断点
        {"query_id": "Q2", "target": "EV-2", "as_of": 25, "requester": "delta/legal"},
        # 采集后 8 个时间单位（恰为保管窗口）-> 采信，保全截止端点
        {"query_id": "Q3", "target": "EV-4", "as_of": 100, "requester": "eta/archive"},
        # 超过保全截止 1 个时间单位 -> 超期
        {"query_id": "Q4", "target": "EV-4", "as_of": 101, "requester": "eta/archive"},
        # 派生后无任何交接，21 > 窗口 -> 断点
        {"query_id": "Q5", "target": "EV-1-a", "as_of": 25, "requester": "beta/ir"},
        # 合流后由 delta 持有的短期查询
        {"query_id": "Q6", "target": "EV-2", "as_of": 12, "requester": "delta/legal"},
    ]
    man = build_manifest(
        devices, edges, witnesses, queries,
        rules=Rules(custody_window=WINDOW, preservation_deadline=DEADLINE),
    )
    return man, adjudicate(man)


def main() -> None:
    _man, rep = scenario()
    print(rep.summary())
    print()
    for v in rep.verdicts:
        print(f"--- {v.query_id}  target={v.target}  as_of={v.as_of}  requester={v.requester}")
        print(f"    状态        : {v.status.value}")
        if v.chain is not None:
            for dev_id, seg in zip(v.chain.devices, v.chain.segments):
                print(f"    {dev_id:<8}: {' > '.join(s.ref for s in seg)}")
            print(f"    审计依据    : {v.basis_hash}  (冻结版本 {v.frozen_version})")
        if v.first_break is not None:
            print(f"    首个断点    : {v.first_break.reason.value} "
                  f"@{v.first_break.at} after={v.first_break.after or '-'}")
            print(f"    还需证据    : {', '.join(n.value for n in v.needs)}")
        print(f"    独立来源    : {v.independent_sources}/{v.required_sources}"
              f"  组织组={list(v.evidence_groups)}")
    for qid, chains in rep.listed_chains.items():
        print(f"\n{qid} 的全部短链（小 oracle）：")
        for c in chains:
            print("  -", " > ".join(c.refs()))


if __name__ == "__main__":
    main()
