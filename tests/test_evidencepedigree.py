"""evidencepedigree 的内存测试。

只用标准库 unittest；全部数据在进程内生成，无文件、无网络、无子进程。
"""

from __future__ import annotations

import itertools
import unittest

from evidencepedigree import (
    BreakReason,
    CapExceeded,
    EvidenceError,
    ForgeCode,
    Kind,
    Rules,
    Status,
    TypeMismatch,
    adjudicate,
    build_manifest,
)
from evidencepedigree.model import MAX_DEVICES, MAX_EDGES, MAX_QUERIES, MAX_WITNESSES

WINDOW = 6
DEADLINE = 100
DIGEST = "sha256:aaaa"


def dev(device_id, org, collected, gen=3, digest=DIGEST, attested="w-c"):
    return {
        "device_id": device_id,
        "digest": digest,
        "gen": gen,
        "org": org,
        "collected": collected,
        "attested": attested,
    }


def edge(edge_id, source, derived, recorded_at, witness="w-x"):
    return {
        "edge_id": edge_id,
        "source": source,
        "derived": derived,
        "recorded_at": recorded_at,
        "witness": witness,
    }


def wit(witness_id, kind, at, src, dst, device_id, ref=""):
    return {
        "witness_id": witness_id,
        "kind": kind,
        "at": at,
        "actor": "t." + src.split("/")[0],
        "src_org": src,
        "dst_org": dst,
        "device_id": device_id,
        "ref": ref,
    }


def collect(witness_id, at, org, device_id):
    return wit(witness_id, "collect", at, org, org, device_id)


def handoff(witness_id, at, src, dst, device_id):
    return wit(witness_id, "handoff", at, src, dst, device_id)


def correction(witness_id, at, ref, src, dst, device_id):
    return wit(witness_id, "correction", at, src, dst, device_id, ref=ref)


def grace(witness_id, at, ref, src, dst, device_id):
    return wit(witness_id, "grace", at, src, dst, device_id, ref=ref)


def query(query_id, target, as_of, requester):
    return {"query_id": query_id, "target": target, "as_of": as_of, "requester": requester}


def make(devices, edges, witnesses, queries, window=WINDOW, deadline=DEADLINE, **kw):
    man = build_manifest(
        devices,
        edges,
        witnesses,
        queries,
        rules=Rules(custody_window=window, preservation_deadline=deadline),
        **kw,
    )
    return adjudicate(man)


class SimpleChainTests(unittest.TestCase):
    """最小链的构成与长度。"""

    def test_direct_collection_is_shortest_chain(self):
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [collect("w-c1", 0, "alpha/ir", "E1")],
            [query("Q", "E1", 3, "alpha/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.ADMITTED)
        self.assertEqual(v.chain.refs(), ("w-c1",))
        self.assertEqual(v.independent_sources, 1)
        self.assertEqual(v.required_sources, 1)

    def test_minimal_chain_drops_redundant_handoffs(self):
        # 链上共有 4 个检查点；末端只需在窗口内确定当前保管方 -> 3 个点足够
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 4, "alpha/ir", "alpha/ir", "E1"),
                handoff("w-h2", 8, "alpha/ir", "beta/ir", "E1"),
                handoff("w-h3", 12, "beta/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 14, "beta/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.ADMITTED)
        self.assertEqual(v.chain.refs(), ("w-c0", "w-h1", "w-h2"))

    def test_chain_shorter_than_full_timeline(self):
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                handoff("w-h2", 7, "beta/ir", "beta/ir", "E1"),
                handoff("w-h3", 10, "beta/ir", "delta/legal", "E1"),
            ],
            [query("Q", "E1", 12, "delta/legal")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.ADMITTED)
        self.assertEqual(v.chain.refs(), ("w-c0", "w-h1", "w-h3"))


class GapTests(unittest.TestCase):
    """未登记交接 = 断点。"""

    def test_gap_inside_window_is_broken(self):
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 22, "beta/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertIs(v.first_break.reason, BreakReason.UNREGISTERED_TRANSFER)
        self.assertEqual(v.first_break.after, "w-h1")
        self.assertEqual(v.first_break.gap, (5, 22))
        self.assertIn("registered_handoff", [n.value for n in v.needs])

    def test_gap_right_after_collection(self):
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [collect("w-c0", 0, "alpha/ir", "E1")],
            [query("Q", "E1", 9, "alpha/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertEqual(v.first_break.after, "w-c0")
        self.assertEqual(v.first_break.gap, (0, 9))

    def test_exactly_at_window_is_ok(self):
        """窗口含端点：间隔正好等于 custody_window 不算断裂。"""
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [collect("w-c0", 0, "alpha/ir", "E1")],
            [query("Q", "E1", WINDOW, "alpha/ir")],
        )
        self.assertIs(rep.verdict("Q").status, Status.ADMITTED)

    def test_one_past_window_is_broken(self):
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [collect("w-c0", 0, "alpha/ir", "E1")],
            [query("Q", "E1", WINDOW + 1, "alpha/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertEqual(v.first_break.gap, (0, WINDOW + 1))


class CorrectionTests(unittest.TestCase):
    """明确更正可补链；宽限不能。"""

    def test_timely_correction_repairs_gap(self):
        # 5 -> 12 空白 7 > 窗口 6；更正 9 把空白切成 5->9->12 两段
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                correction("w-k1", 9, "w-h1", "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 12, "beta/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.ADMITTED)
        self.assertEqual(v.chain.refs(), ("w-c0", "w-h1", "w-k1"))

    def test_late_correction_cannot_backfill(self):
        """更正签发于保全截止之后 -> 不能补签旧链。"""
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                correction("w-k1", 120, "w-h1", "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 12, "beta/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertEqual(v.first_break.gap, (5, 12))
        codes = [r.code for r in rep.rejected_repairs]
        self.assertIn(ForgeCode.LATE_CORRECTION, codes)

    def test_correction_beyond_one_window_rejected(self):
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                correction("w-k1", 20, "w-h1", "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 22, "beta/ir")],
        )
        self.assertIn(
            ForgeCode.CORRECTION_OUT_OF_WINDOW, [r.code for r in rep.rejected_repairs]
        )

    def test_correction_cannot_change_parties(self):
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                correction("w-k1", 9, "w-h1", "gamma/soc", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 11, "beta/ir")],
        )
        self.assertIn(
            ForgeCode.CORRECTION_PARTY_CHANGE, [r.code for r in rep.rejected_repairs]
        )

    def test_duplicate_repair_is_forgery(self):
        """同一笔交接被两条更正补签 -> 验证器拦截。"""
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                correction("w-k1", 9, "w-h1", "alpha/ir", "beta/ir", "E1"),
                correction("w-k2", 10, "w-h1", "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 11, "beta/ir")],
        )
        self.assertIn(ForgeCode.DUPLICATE_REPAIR, {f.code for f in rep.forgeries})
        self.assertIn(
            ForgeCode.DUPLICATE_REPAIR, {r.code for r in rep.rejected_repairs}
        )

    def test_correction_signed_after_as_of_still_repairs(self):
        """题面允许的补正：更正可在 as_of 之后签发，只要不晚于保全截止。"""
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                correction("w-k1", 11, "w-h1", "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 12, "beta/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.ADMITTED)
        self.assertEqual(v.chain.refs(), ("w-c0", "w-h1", "w-k1"))
        self.assertNotIn(
            ForgeCode.LATE_CORRECTION, {r.code for r in rep.rejected_repairs}
        )

    def test_correction_signed_far_after_as_of_is_rejected(self):
        """更正相对原交接的跨度超过一个窗口 -> 不能补链。"""
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                correction("w-k1", 30, "w-h1", "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 12, "beta/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertNotIn("w-k1", v.basis)
        self.assertIn(
            ForgeCode.CORRECTION_OUT_OF_WINDOW, {r.code for r in rep.rejected_repairs}
        )

    def test_covering_chain_records_all_repairs(self):
        """同一笔交接的两条更正：第二条按"重复补正"拦截。"""
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                correction("w-k1", 9, "w-h1", "alpha/ir", "beta/ir", "E1"),
                correction("w-k2", 10, "w-h1", "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 12, "beta/ir")],
        )
        self.assertIn(
            ForgeCode.DUPLICATE_REPAIR, {f.code for f in rep.forgeries}
        )

    def test_correction_beyond_window_of_its_handoff_is_rejected(self):
        """更正跨度超过一个窗口：不能作为检查点，也拦不住断点。"""
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                correction("w-k1", 30, "w-h1", "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 20, "beta/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertIn(
            ForgeCode.CORRECTION_OUT_OF_WINDOW, {r.code for r in rep.rejected_repairs}
        )

    def test_correction_after_deadline_never_repairs(self):
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                correction("w-k1", 101, "w-h1", "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 12, "beta/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertIn(ForgeCode.LATE_CORRECTION, {r.code for r in rep.rejected_repairs})

    def test_grace_never_repairs(self):
        rep = make(
            [dev("E1", "alpha/ir", 0)],
            [],
            [
                collect("w-c0", 0, "alpha/ir", "E1"),
                handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
                grace("w-g1", 8, "w-h1", "alpha/ir", "beta/ir", "E1"),
            ],
            [query("Q", "E1", 12, "beta/ir")],
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertEqual(v.first_break.gap, (5, 12))
        self.assertIn(ForgeCode.GRACE_UNUSABLE, {r.code for r in rep.rejected_repairs})
        self.assertEqual(rep.rejected_repairs[-1].witness_id, "w-g1")


class PreservationEndpointTests(unittest.TestCase):
    """保全截止的端点行为：含端点。"""

    BASE = dict(
        devices=[dev("E1", "alpha/ir", 0)],
        edges=[],
        witnesses=[
            collect("w-c0", 0, "alpha/ir", "E1"),
            handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
        ],
    )

    def test_as_of_exactly_deadline_is_allowed(self):
        rep = make(
            self.BASE["devices"], self.BASE["edges"], self.BASE["witnesses"],
            [query("Q", "E1", DEADLINE, "beta/ir")],
            window=200, deadline=DEADLINE,
        )
        self.assertIs(rep.verdict("Q").status, Status.ADMITTED)

    def test_as_of_past_deadline_is_expired(self):
        rep = make(
            self.BASE["devices"], self.BASE["edges"], self.BASE["witnesses"],
            [query("Q", "E1", DEADLINE + 1, "beta/ir")],
            window=200, deadline=DEADLINE,
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.EXPIRED)
        self.assertIs(v.first_break.reason, BreakReason.PRESERVATION_EXPIRED)
        self.assertIsNone(v.chain)

    def test_handoff_after_deadline_not_used(self):
        """保全截止之后才登记的交接不可见：无法用它证明截止时点的保管方。"""
        devices = [dev("E1", "alpha/ir", 0)]
        witnesses = [
            collect("w-c0", 0, "alpha/ir", "E1"),
            handoff("w-h1", 98, "alpha/ir", "beta/ir", "E1"),
            handoff("w-h2", 104, "beta/ir", "gamma/soc", "E1"),
        ]
        rep = make(
            devices, [], witnesses,
            [query("Q", "E1", DEADLINE, "gamma/soc")],
            window=12, deadline=DEADLINE,
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertEqual(v.first_break.reason, BreakReason.UNREGISTERED_TRANSFER)
        self.assertEqual(v.first_break.gap, (0, 98))

    def test_handoff_after_deadline_cannot_extend_chain(self):
        """截止之后登记的交接不能把链延到截止之后（截止时点仍由 alpha 持有）。"""
        devices = [dev("E1", "alpha/ir", 0)]
        witnesses = [
            collect("w-c0", 0, "alpha/ir", "E1"),
            handoff("w-h1", 9, "alpha/ir", "beta/ir", "E1"),
            handoff("w-h2", 104, "beta/ir", "gamma/soc", "E1"),
        ]
        rep = make(
            devices, [], witnesses,
            [query("Q", "E1", DEADLINE, "gamma/soc")],
            window=12, deadline=DEADLINE,
        )
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        # 9 -> 100 之间有 91 个时间单位无凭证：以未登记交接为断点
        self.assertIs(v.first_break.reason, BreakReason.UNREGISTERED_TRANSFER)
        self.assertNotIn("w-h2", v.basis)


class BranchMergeTests(unittest.TestCase):
    """分支合流与独立来源。"""

    def _two_branch(self, org_a, org_b, org_merge="beta/ir"):
        # 两条支路各自从采集组织 hold 到移交前；采集见证登记采集方。
        devices = [
            dev("E1", org_a, 0),
            dev("E2", org_b, 0),
            dev("M", org_merge, 6),
        ]
        edges = [
            edge("X1", "E1", "M", 6),
            edge("X2", "E2", "M", 6),
        ]
        witnesses = [
            collect("w-c1", 0, org_a, "E1"),
            collect("w-c2", 0, org_b, "E2"),
            handoff("w-h1", 6, org_a, org_merge, "E1"),
            handoff("w-h2", 6, org_b, org_merge, "E2"),
        ]
        return devices, edges, witnesses

    def test_independent_groups_are_admitted(self):
        devices, edges, witnesses = self._two_branch("alpha/ir", "gamma/soc")
        rep = make(devices, edges, witnesses, [query("Q", "M", 10, "beta/ir")])
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.ADMITTED, msg=v.first_break)
        self.assertEqual(v.independent_sources, 2)
        self.assertEqual(v.required_sources, 2)
        self.assertIn("X1+X2", v.chain.refs())

    def test_shared_org_group_counts_as_one_source(self):
        """两条支路共享同一保管组织：只计一份来源，不判为伪造。"""
        devices = [
            dev("E1", "alpha/soc", 0),
            dev("E2", "alpha/soc", 0),
            dev("M", "beta/ir", 6),
        ]
        edges = [edge("X1", "E1", "M", 6), edge("X2", "E2", "M", 6)]
        witnesses = [
            collect("w-c1", 0, "alpha/soc", "E1"),
            collect("w-c2", 0, "alpha/soc", "E2"),
            handoff("w-h1", 6, "alpha/soc", "beta/ir", "E1"),
            handoff("w-h2", 6, "alpha/soc", "beta/ir", "E2"),
        ]
        rep = make(devices, edges, witnesses, [query("Q", "M", 10, "beta/ir")])
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertIs(v.first_break.reason, BreakReason.INSUFFICIENT_INDEPENDENCE)
        self.assertEqual(v.independent_sources, 1)
        self.assertEqual(v.required_sources, 2)
        self.assertIn("independent_source", [n.value for n in v.needs])
        self.assertNotIn(ForgeCode.RELATED_ORGS, {f.code for f in rep.forgeries})

    def test_related_orgs_as_independent_is_forgery(self):
        devices, edges, witnesses = self._two_branch("alpha/ir", "alpha/forensics")
        rep = make(devices, edges, witnesses, [query("Q", "M", 10, "beta/ir")])
        self.assertIn(ForgeCode.RELATED_ORGS, {f.code for f in rep.forgeries})

    def test_explicit_org_groups_can_be_declared(self):
        """显式把两个不同名的组织归入同一组 = 声明它们相关 -> 按伪装独立拦截。"""
        devices, edges, witnesses = self._two_branch("alpha/ir", "zeta/lab")
        rep = make(
            devices, edges, witnesses, [query("Q", "M", 10, "beta/ir")],
            org_groups={"alpha/ir": "common", "zeta/lab": "common"},
        )
        v = rep.verdict("Q")
        self.assertIs(v.first_break.reason, BreakReason.FORGED_INDEPENDENCE)
        self.assertEqual(v.independent_sources, 1)
        self.assertIn(ForgeCode.RELATED_ORGS, {f.code for f in rep.forgeries})

    def test_branch_merging_below_also_branches(self):
        """两段合流共享上游同一原件：仍然是同一来源（只计一份）。"""
        devices = [
            dev("E1", "alpha/ir", 0),
            dev("A", "alpha/ir", 3),
            dev("B", "gamma/soc", 4),
            dev("M", "beta/ir", 8),
        ]
        edges = [
            edge("X1", "E1", "A", 3),
            edge("X2", "E1", "B", 4),
            edge("X3", "A", "M", 8),
            edge("X4", "B", "M", 8),
        ]
        witnesses = [
            collect("w-c1", 0, "alpha/ir", "E1"),
            handoff("w-h1", 4, "alpha/ir", "gamma/soc", "E1"),
            handoff("w-h3", 8, "alpha/ir", "beta/ir", "A"),
            handoff("w-h4", 8, "gamma/soc", "beta/ir", "B"),
        ]
        rep = make(devices, edges, witnesses, [query("Q", "M", 8, "beta/ir")])
        v = rep.verdict("Q")
        # A 与 B 都来自 alpha -> 只算一份
        self.assertIs(v.status, Status.BROKEN)
        self.assertIs(v.first_break.reason, BreakReason.INSUFFICIENT_INDEPENDENCE)


class ForgeryGateTests(unittest.TestCase):
    """验证器拦截的其余伪造类型。"""

    def test_same_digest_different_generation(self):
        devices = [dev("E1", "alpha/ir", 0, gen=3), dev("E2", "alpha/ir", 4, gen=4)]
        edges = [edge("X1", "E1", "E2", 4)]
        witnesses = [collect("w-c1", 0, "alpha/ir", "E1")]
        rep = make(devices, edges, witnesses, [query("Q", "E2", 5, "alpha/ir")])
        v = rep.verdict("Q")
        self.assertIs(v.status, Status.BROKEN)
        self.assertIs(v.first_break.reason, BreakReason.GENERATION_MISMATCH)
        self.assertIn(ForgeCode.GENERATION, {f.code for f in rep.forgeries})

    def test_generation_forgery_detected_even_unqueries(self):
        devices = [
            dev("E1", "alpha/ir", 0, gen=3),
            dev("E9", "alpha/ir", 4, gen=7),
        ]
        rep = make(devices, [], [collect("w-c1", 0, "alpha/ir", "E1")], [])
        self.assertIn(ForgeCode.GENERATION, {f.code for f in rep.forgeries})

    def test_digest_mismatch_breaks(self):
        devices = [
            dev("E1", "alpha/ir", 0, digest="sha256:aaaa"),
            dev("E2", "alpha/ir", 4, digest="sha256:bbbb"),
        ]
        edges = [edge("X1", "E1", "E2", 4)]
        witnesses = [collect("w-c1", 0, "alpha/ir", "E1")]
        rep = make(devices, edges, witnesses, [query("Q", "E2", 5, "alpha/ir")])
        v = rep.verdict("Q")
        self.assertIs(v.first_break.reason, BreakReason.DIGEST_MISMATCH)


class ArchitectureTests(unittest.TestCase):
    """结构校验与上限。"""

    def test_limits_are_enforced(self):
        too_many = [dev(f"E{i}", "alpha/ir", 0) for i in range(MAX_DEVICES + 1)]
        with self.assertRaises(CapExceeded):
            build_manifest(too_many, [], [], [])
        with self.assertRaises(CapExceeded):
            build_manifest(
                [dev("E1", "alpha/ir", 0)], [],
                [collect(f"w{i}", 0, "alpha/ir", "E1") for i in range(MAX_WITNESSES + 1)],
                [],
            )

    def test_cycle_rejected(self):
        devices = [dev("A", "alpha/ir", 0), dev("B", "alpha/ir", 1)]
        edges = [edge("X1", "A", "B", 1), edge("X2", "B", "A", 2)]
        with self.assertRaises(EvidenceError):
            build_manifest(devices, edges, [], [])

    def test_unknown_reference_rejected(self):
        with self.assertRaises(EvidenceError):
            build_manifest(
                [dev("A", "alpha/ir", 0)], [],
                [handoff("w-h", 1, "alpha/ir", "beta/ir", "ghost")], [],
            )
        with self.assertRaises(EvidenceError):
            build_manifest(
                [dev("A", "alpha/ir", 0)], [edge("X1", "A", "ghost", 1)], [], [],
            )
        with self.assertRaises(EvidenceError):
            build_manifest([dev("A", "alpha/ir", 0)], [], [], [query("Q", "ghost", 1, "x")])

    def test_duplicate_ids_rejected(self):
        with self.assertRaises(EvidenceError):
            build_manifest(
                [dev("A", "alpha/ir", 0), dev("A", "alpha/ir", 1)], [], [], [],
            )

    def test_type_errors(self):
        with self.assertRaises(TypeMismatch):
            build_manifest([{"device_id": "", "digest": "d", "gen": 1, "org": "o",
                             "collected": 0, "attested": "w"}], [], [], [])
        with self.assertRaises(TypeMismatch):
            build_manifest([dev("A", "alpha/ir", 0)], [], [],
                           [query("Q", "A", "not-an-int", "alpha/ir")])

    def test_duplicate_edge_rejected(self):
        devices = [dev("A", "alpha/ir", 0), dev("B", "alpha/ir", 1)]
        with self.assertRaises(EvidenceError):
            build_manifest(devices, [edge("X1", "A", "B", 1), edge("X2", "A", "B", 2)], [], [])

    def test_derivation_org_mismatch(self):
        devices = [dev("A", "alpha/ir", 0), dev("B", "gamma/soc", 4)]
        edges = [edge("X1", "A", "B", 4)]
        witnesses = [collect("w-c1", 0, "alpha/ir", "A")]
        rep = make(devices, edges, witnesses, [query("Q", "B", 5, "gamma/soc")])
        self.assertIs(rep.verdict("Q").first_break.reason,
                      BreakReason.DERIVATION_ORG_MISMATCH)

    def test_derivation_after_query(self):
        devices = [dev("A", "alpha/ir", 0), dev("B", "alpha/ir", 5)]
        edges = [edge("X1", "A", "B", 5)]
        witnesses = [collect("w-c1", 0, "alpha/ir", "A")]
        rep = make(devices, edges, witnesses, [query("Q", "B", 3, "alpha/ir")])
        self.assertIs(rep.verdict("Q").first_break.reason,
                      BreakReason.DERIVATION_AFTER_QUERY)


class AuditFieldTests(unittest.TestCase):
    """裁决字段与审计依据的稳定性。"""

    DEVICES = [dev("E1", "alpha/ir", 0)]
    WITNESSES = [
        collect("w-c0", 0, "alpha/ir", "E1"),
        handoff("w-h1", 5, "alpha/ir", "beta/ir", "E1"),
    ]

    def test_frozen_version_is_input_order_independent(self):
        a = build_manifest(self.DEVICES, [], self.WITNESSES, [query("Q", "E1", 5, "beta/ir")])
        b = build_manifest(
            list(reversed(self.DEVICES)), [],
            list(reversed(self.WITNESSES)), [query("Q", "E1", 5, "beta/ir")],
        )
        self.assertEqual(a.frozen_version, b.frozen_version)
        self.assertEqual(a.content_hash, b.content_hash)

    def test_frozen_version_changes_with_content(self):
        a = build_manifest(self.DEVICES, [], self.WITNESSES, [])
        b = build_manifest(self.DEVICES, [], self.WITNESSES,
                           [], rules=Rules(custody_window=99))
        self.assertNotEqual(a.frozen_version, b.frozen_version)

    def test_row_contains_required_fields(self):
        rep = make(self.DEVICES, [], self.WITNESSES,
                   [query("Q", "E1", 5, "beta/ir")])
        row = rep.verdict("Q").to_row()
        for key in ("query", "target", "as_of", "requester", "status",
                    "minimal_chain", "first_break", "frozen_version",
                    "basis_hash", "independent_sources", "required_sources", "needs"):
            self.assertIn(key, row)
        self.assertEqual(row["status"], "admitted")
        self.assertEqual(row["minimal_chain"], ["w-c0", "w-h1"])

    def test_basis_hash_is_stable_and_distinct(self):
        r1 = make(self.DEVICES, [], self.WITNESSES, [query("Q", "E1", 5, "beta/ir")])
        r2 = make(self.DEVICES, [], self.WITNESSES, [query("Q", "E1", 5, "beta/ir")])
        self.assertEqual(r1.verdict("Q").basis_hash, r2.verdict("Q").basis_hash)
        r3 = make(self.DEVICES, [], self.WITNESSES, [query("Q", "E1", 4, "beta/ir")])
        self.assertNotEqual(r1.verdict("Q").basis_hash, r3.verdict("Q").basis_hash)

    def test_small_oracle_lists_all_chains(self):
        devices = [dev("E1", "alpha/ir", 0)]
        witnesses = [
            collect("w-c0", 0, "alpha/ir", "E1"),
            handoff("w-h1", 3, "alpha/ir", "alpha/ir", "E1"),
            handoff("w-h2", 6, "alpha/ir", "beta/ir", "E1"),
        ]
        rep = make(devices, [], witnesses, [query("Q", "E1", 8, "beta/ir")])
        chains = rep.listed_chains["Q"]
        self.assertTrue(chains)
        # 4 件以内应当穷举：{w-c0,w-h1,w-h2}、{w-c0,w-h2}、{w-c0,w-h1}
        refs = {c.refs() for c in chains}
        self.assertIn(("w-c0", "w-h2"), refs)
        self.assertIn(("w-c0", "w-h1", "w-h2"), refs)
        shortest = chains[0]
        self.assertEqual(shortest.length, 2)

    def test_large_manifest_skips_exhaustive_listing(self):
        devices = [dev(f"E{i}", "alpha/ir", 0) for i in range(5)]
        witnesses = [collect(f"w-c{i}", 0, "alpha/ir", f"E{i}") for i in range(5)]
        rep = make(devices, [], witnesses, [query("Q", "E0", 1, "alpha/ir")])
        self.assertEqual(rep.listed_chains, {})

    def test_small_oracle_enumeration_is_exhaustive_against_bruteforce(self):
        """与暴力枚举所有子序列逐一比对，确认短链清单完整。"""
        devices = [dev("E1", "alpha/ir", 0)]
        witnesses = [
            collect("w-c0", 0, "alpha/ir", "E1"),
            handoff("w-h1", 2, "alpha/ir", "beta/ir", "E1"),
            handoff("w-h2", 4, "beta/ir", "alpha/ir", "E1"),
            handoff("w-h3", 7, "alpha/ir", "beta/ir", "E1"),
        ]
        rep = make(devices, [], witnesses, [query("Q", "E1", 8, "beta/ir")])
        chains = rep.listed_chains["Q"]

        ids = ["w-c0", "w-h1", "w-h2", "w-h3"]
        at = {"w-c0": 0, "w-h1": 2, "w-h2": 4, "w-h3": 7}
        org = {"w-c0": "alpha/ir", "w-h1": "beta/ir",
               "w-h2": "alpha/ir", "w-h3": "beta/ir"}
        src = {"w-c0": "alpha/ir", "w-h1": "alpha/ir",
               "w-h2": "beta/ir", "w-h3": "alpha/ir"}
        upto = 8

        legal = []
        n = len(ids)
        for mask in range(1, 1 << n):
            sub = [ids[i] for i in range(n) if mask >> i & 1]
            if sub[0] != "w-c0":
                continue
            ok = True
            for a, b in zip(sub, sub[1:]):
                if at[b] - at[a] > WINDOW:
                    ok = False
                    break
                if org[b] != org[a] and not (b.startswith("w-h") and src[b] == org[a]):
                    ok = False
                    break
            if ok and org[sub[-1]] == "beta/ir" and upto - at[sub[-1]] <= WINDOW:
                legal.append(tuple(sub))
        self.assertEqual({c.refs() for c in chains}, set(legal))


class ChainInvariantTests(unittest.TestCase):
    """对每一条被判采信的链复核其自洽性（与实现独立地验算）。"""

    def assert_chain_sound(self, rep, window=WINDOW):
        for v in rep.verdicts:
            if v.status is not Status.ADMITTED:
                continue
            steps = v.chain.steps
            self.assertTrue(steps, msg=f"{v.query_id} 采信却无链")
            # 每个链段都在自己的采集件内闭合：原件段起于采集见证，派生段起于
            # 已登记的转换；段内相邻检查点不得超窗，换组织必须是交接。
            self.assertEqual(v.chain.segments[0][0].kind, "collect")
            for seg in v.chain.segments:
                self.assertIn(seg[0].kind, ("collect", "derivation"))
                for a, b in zip(seg, seg[1:]):
                    self.assertLessEqual(b.at - a.at, window,
                                         msg=f"{v.query_id}: {a.ref}->{b.ref} 超窗")
                    if a.org != b.org:
                        self.assertEqual(b.kind, "handoff",
                                         msg=f"{v.query_id}: 非交接却换组织")
            # 末端必须终止在查询方
            self.assertEqual(v.chain.segments[-1][-1].org, v.requester)
            self.assertLessEqual(v.as_of - v.chain.segments[-1][-1].at, window)
            self.assertEqual(len(v.basis), len(steps))

    def test_demo_manifest_chains_are_sound(self):
        from evidencepedigree.demo import scenario

        man, rep = scenario()
        self.assert_chain_sound(rep, man.rules.custody_window)

    def test_every_admitted_query_terminates_at_requester(self):
        """所有被采信的裁决，其链末端确实由查询方持有。"""
        devices = [dev("E1", "alpha/ir", 0)]
        witnesses = [
            collect("w-c0", 0, "alpha/ir", "E1"),
            handoff("w-h1", 4, "alpha/ir", "beta/ir", "E1"),
            handoff("w-h2", 8, "beta/ir", "gamma/soc", "E1"),
        ]
        for requester in ("alpha/ir", "beta/ir", "gamma/soc", "delta/legal"):
            for as_of in (0, 4, 8, 12):
                rep = make(devices, [], witnesses,
                           [query("Q", "E1", as_of, requester)])
                v = rep.verdict("Q")
                if v.admitted:
                    self.assertEqual(v.chain.segments[-1][-1].org, requester)
                else:
                    self.assertIsNotNone(v.first_break)

    def test_random_small_manifests_chains_are_sound(self):
        import random

        rng = random.Random(20261201)
        for _ in range(40):
            n_wit = rng.randint(1, 5)
            window = rng.randint(1, 6)
            deadline = rng.randint(8, 20)
            orgs = ["alpha/x", "beta/x", "gamma/x"]
            start_org = rng.choice(orgs)
            witnesses = [collect("w-c0", 0, start_org, "E1")]
            t = 0
            org = start_org
            for i in range(1, n_wit):
                t += rng.randint(1, 4)
                nxt = rng.choice(orgs)
                witnesses.append(handoff(f"w-h{i}", t, org, nxt, "E1"))
                org = nxt
            as_of = min(t + rng.randint(0, 4), deadline)
            rep = make(
                [dev("E1", start_org, 0)], [], witnesses,
                [query("Q", "E1", as_of, org)],
                window=window, deadline=deadline,
            )
            self.assert_chain_sound(rep, window)
    """题面上限内不放大压测。"""

    def test_full_scale_manifest_runs(self):
        devices = [dev(f"E{i:02d}", f"g{i}/ir", 0) for i in range(MAX_DEVICES)]
        witnesses = [collect(f"w-c{i}", 0, f"g{i}/ir", f"E{i:02d}") for i in range(MAX_DEVICES)]
        queries = [
            query(f"Q{i}", f"E{i:02d}", 4, f"g{i}/ir") for i in range(MAX_QUERIES)
        ]
        rep = make(devices, [], witnesses, queries, window=5, deadline=100)
        self.assertEqual(len(rep.verdicts), MAX_QUERIES)

    def test_full_scale_edges_manifest_runs(self):
        devices = [dev(f"E{i:02d}", "alpha/ir", 0) for i in range(MAX_DEVICES)]
        edges = [
            edge(f"X{i}", f"E{i:02d}", f"E{i + 1:02d}", 1)
            for i in range(MAX_DEVICES - 1)
        ]
        witnesses = [collect("w-c0", 0, "alpha/ir", "E00")]
        queries = [query("Q", "E07", 2, "alpha/ir")]
        rep = make(devices, edges, witnesses, queries, window=5, deadline=100)
        self.assertEqual(len(rep.verdicts), 1)

    def test_zero_queries_ok(self):
        rep = make([dev("E1", "alpha/ir", 0)], [], [collect("w-c0", 0, "alpha/ir", "E1")], [])
        self.assertEqual(rep.verdicts, ())


if __name__ == "__main__":
    unittest.main()
