from campusguard import checkup, codec, exchange, wire
from campusguard.control import inventory, narrowing, reports, snapshot, triage, watch
from campusguard.gateway import delivery, inspection, restriction
from campusguard.storage import Storage

from support import DEST, KEYS, NORTH, SEGMENT, SOUTH, START, Lab, fixture, flow, proposal


def incident(name="incident-alpha", *, targets=None, scopes=None):
    return {
        "narrowing": name,
        "note": "合作服务出现异常，临时收窄指定通讯",
        "targets": targets if targets is not None else [NORTH],
        "scopes": scopes if scopes is not None else [{"segment": SEGMENT, "endpoint": DEST}],
    }


def two_site_incident(name="incident-both"):
    return incident(name, targets=[NORTH, SOUTH], scopes=[
        {"segment": "north-lab", "endpoint": DEST},
        {"segment": "south-lab", "endpoint": DEST},
    ])


class Narrowing(Lab):
    def issue(self, item=incident(), now=START + 5):
        with self.control.transact(now) as tx:
            return narrowing.issue(tx, item)

    def narrow_packet(self, name, code=NORTH, now=START + 5):
        with self.control.transact(now, writable=False) as tx:
            return narrowing.narrow_packet(tx, name, code, KEYS[code])

    def apply_narrow(self, name, now=START + 6, code=NORTH):
        with self.nodes[code].transact(now) as tx:
            return restriction.apply_narrowing(tx, self.narrow_packet(name, code, now - 1), KEYS[code])

    def enforce(self, item=incident(), now=START + 6):
        name = item["narrowing"]
        self.issue(item, now - 1)
        result = self.apply_narrow(name, now)
        self.flush(now)
        return name, result

    def prepare_lift(self, name, code=NORTH, now=START + 40):
        with self.control.transact(now) as tx:
            narrowing.request_lift(tx, {
                "narrowing": name, "gateway": code,
                "reviewer": "值班主管", "rationale": "服务恢复，正式解除",
            })
            return narrowing.lift_packet(tx, name, code, KEYS[code])

    def lift(self, name, code=NORTH, now=START + 41):
        packet = self.prepare_lift(name, code, now - 1)
        with self.nodes[code].transact(now) as tx:
            result = restriction.apply_lifting(tx, packet, KEYS[code])
        self.flush(now, code)
        return result

    def test_narrowing_overrides_approved_lesson_and_is_recorded_on_gateway(self):
        self.deploy()
        name, result = self.enforce()
        self.assertEqual(result["result"], "enforced")
        decisions = self.sample(START + 7, [flow()])["decisions"]
        self.assertEqual(decisions[0]["reason"], "emergency_restriction")
        self.assertEqual(decisions[0]["narrowing"], name)
        self.assertFalse(decisions[0]["allow"])
        with self.nodes[NORTH].transact(START + 7, writable=False) as tx:
            self.assertEqual(restriction.view(tx)["active"], [name])

    def test_board_separates_exposed_gateways_from_isolated_gateways(self):
        self.deploy()
        item = two_site_incident()
        self.issue(item)
        self.apply_narrow(item["narrowing"], code=NORTH)
        self.flush(START + 6)
        with self.control.transact(START + 7, writable=False) as tx:
            board = narrowing.board(tx, item["narrowing"])
        self.assertEqual([d["gateway"] for d in board["isolated_enforced"]], [NORTH])
        self.assertEqual([d["gateway"] for d in board["exposed_pending"]], [SOUTH])
        self.assertTrue(board["isolated_enforced"][0]["confirmed"])
        self.assertFalse(board["exposed_pending"][0]["confirmed"])

    def test_controller_without_ack_must_keep_gateway_exposed(self):
        self.deploy()
        item = incident()
        self.issue(item)
        # 指令已导出但网关应答尚未收录
        packet = self.narrow_packet(item["narrowing"])
        with self.nodes[NORTH].transact(START + 6) as tx:
            restriction.apply_narrowing(tx, packet, KEYS[NORTH])
        with self.control.transact(START + 7, writable=False) as tx:
            row = narrowing.delivery_row(tx, item["narrowing"], NORTH)
            self.assertEqual(row["state"], "pending")
            board = narrowing.board(tx)
        self.assertEqual([d["gateway"] for d in board["exposed_pending"]], [NORTH])

    def test_later_manifest_cannot_reopen_an_emergency_decision(self):
        self.deploy()
        name, _ = self.enforce()
        self.freeze(proposal("second-week", start=START + 8, end=START + 4000), START + 8)
        generation = self.plan("second-week", START + 8)[0]["generation"]
        self.node_apply(self.packet(START + 8, generation=generation), START + 8)
        self.flush(START + 8)
        decision = self.sample(START + 9, [flow()])["decisions"][0]
        self.assertEqual(decision["reason"], "emergency_restriction")
        self.assertEqual(decision["narrowing"], name)

    def test_narrowing_saved_before_any_grant_and_constrains_later_policy(self):
        # 网关先收到收窄，当时没有任何已许可会话
        name = "early-block"
        self.issue(incident(name), START + 2)
        self.apply_narrow(name, START + 3)
        self.flush(START + 3)
        self.deploy(proposal(), START + 4)
        decision = self.sample(START + 5, [flow()])["decisions"][0]
        self.assertEqual(decision["reason"], "emergency_restriction")
        self.assertEqual(decision["narrowing"], name)

    def test_narrowing_works_without_any_installed_policy(self):
        # 网关尚未应用任何课程策略时也要保存收窄
        name = "pre-policy-block"
        self.issue(incident(name), START + 2)
        result = self.apply_narrow(name, START + 3)
        self.assertEqual(result["result"], "enforced")
        self.flush(START + 3)
        decision = self.sample(START + 4, [flow()])["decisions"][0]
        self.assertEqual(decision["reason"], "emergency_restriction")
        with self.nodes[NORTH].transact(START + 4, writable=False) as tx:
            self.assertEqual(restriction.active_codes(tx), [name])

    def test_narrowing_constrains_policy_that_was_already_in_use(self):
        # 普通计划先在网关生效，之后到达的收窄必须约束正在使用的策略
        self.deploy()
        self.assertTrue(self.sample(START + 15, [flow()])["decisions"][0]["allow"])
        name, _ = self.enforce(incident("late-block"), now=START + 16)
        decision = self.sample(START + 17, [flow()])["decisions"][0]
        self.assertEqual((decision["reason"], decision["narrowing"]), ("emergency_restriction", name))

    def test_narrowing_survives_restart_generation_change_and_finding_closure(self):
        self.deploy()
        name, _ = self.enforce()
        reopened = Storage(self.nodes[NORTH].path, "gateway")
        with reopened.transact(START + 20, writable=False) as tx:
            self.assertEqual(restriction.active_codes(tx), [name])
        self.external(START + 21, "allow", flow())
        self.flush(START + 21)
        with self.control.transact(START + 22) as tx:
            queue = triage.queue(tx, site=None, limit=10, after_rank=0, after_id=0)
            finding = next(item for item in queue["open"] if item["code"] == "unexpected_allow")
            reports.close(tx, finding["id"], "异常已处置", gateway=NORTH)
        decision = self.sample(START + 23, [flow()])["decisions"][0]
        self.assertEqual((decision["reason"], decision["narrowing"]), ("emergency_restriction", name))

    def test_overlapping_narrowings_and_selective_lifting(self):
        self.deploy()
        first, _ = self.enforce(incident("block-one"))
        second_item = incident("block-two", scopes=[{"segment": SEGMENT, "endpoint": "course-files"}])
        second, _ = self.enforce(second_item, now=START + 10)
        with self.nodes[NORTH].transact(START + 11, writable=False) as tx:
            self.assertEqual(sorted(restriction.view(tx)["active"]), [first, second])
        self.lift(first, now=START + 12)
        with self.nodes[NORTH].transact(START + 13, writable=False) as tx:
            self.assertEqual(restriction.view(tx)["active"], [second])
        # 第一次收窄的流量恢复，第二次范围仍拒绝
        allowed = self.sample(START + 14, [flow()])["decisions"][0]
        self.assertTrue(allowed["allow"])
        other = self.sample(START + 14, [flow(host="files.training.example", address="198.51.100.17", pin="b" * 64)])
        self.assertEqual(other["decisions"][0]["reason"], "emergency_restriction")
        self.assertEqual(other["decisions"][0]["narrowing"], second)

    def test_lift_requires_acknowledged_enforcement_and_is_traceable(self):
        self.deploy()
        name, _ = self.enforce()
        # 未执行的网关不能办理解除
        self.issue(two_site_incident("incident-both"), START + 20)
        self.failure("lift_not_ready", self._lift_pending_gateway)
        self.assertEqual(self.lift(name)["result"], "lifted")
        with self.control.transact(START + 42, writable=False) as tx:
            row = narrowing.delivery_row(tx, name, NORTH)
            self.assertEqual(row["state"], "lifted")
            self.assertIsNotNone(row["lift_receipt_sequence"])
            lift = tx.one("SELECT * FROM narrow_lift WHERE narrowing=? AND gateway=?", (name, NORTH))
            self.assertEqual(lift["reviewer"], "值班主管")
            self.assertEqual(lift["receipt_sequence"], row["lift_receipt_sequence"])
            history = tx.rows("SELECT action FROM history WHERE subject=? ORDER BY id", (NORTH,))
        self.assertIn(("narrow_lift_prepared",), [(r["action"],) for r in history])

    def _lift_pending_gateway(self, *args):
        with self.control.transact(START + 21) as tx:
            narrowing.request_lift(tx, {
                "narrowing": "incident-both", "gateway": SOUTH,
                "reviewer": "主管", "rationale": "尝试提前解除",
            })

    def test_lift_only_removes_the_confirmed_narrowing_not_other_denials(self):
        self.deploy()
        name, _ = self.enforce()
        self.lift(name)
        # 课程本来不允许的通讯在解除后继续拒绝
        outside = self.sample(START + 42, [flow(address="198.51.100.99")])["decisions"][0]
        self.assertEqual(outside["reason"], "destination_not_authorized")
        # 原许可恢复
        self.assertTrue(self.sample(START + 42, [flow()])["decisions"][0]["allow"])

    def test_gateway_rejects_lift_for_unknown_or_conflicting_narrowing(self):
        self.deploy()
        name, _ = self.enforce()
        packet = self.prepare_lift(name)
        fresh = Storage(self.root / "spare.sqlite", "gateway")
        fresh.initialize()
        with fresh.transact(START + 40) as tx:
            delivery.enroll(tx, NORTH, KEYS[NORTH])
        with fresh.transact(START + 41) as tx:
            self.failure("narrow_unknown", restriction.apply_lifting, tx, packet, KEYS[NORTH])
        # 同编号不同内容触发冲突
        with self.control.transact(START + 50) as tx:
            self.failure("narrow_conflict", self._reissue_same_name, tx)

    def _reissue_same_name(self, tx):
        narrowing.issue(tx, incident("incident-alpha", scopes=[
            {"segment": SEGMENT, "endpoint": "course-files"},
        ]))

    def test_signed_packets_reject_tampering_and_wrong_gateway(self):
        self.deploy()
        item = incident()
        self.issue(item)
        packet = self.narrow_packet(item["narrowing"])
        tampered = {**packet, "tag": "0" * 64}
        self.failure("bad_signature", self.apply_signed, tampered)
        other = wire.send(packet["payload"], "controller", KEYS[SOUTH])
        self.failure("wrong_gateway", self.apply_signed, other, code=SOUTH)

    def apply_signed(self, signed, code=NORTH):
        with self.nodes[code].transact(START + 6) as tx:
            return restriction.apply_narrowing(tx, signed, KEYS[code])

    def test_replay_returns_same_state_without_duplicate_ack(self):
        self.deploy()
        item = incident()
        self.issue(item)
        packet = self.narrow_packet(item["narrowing"])
        first = self.apply_signed(packet)
        second = self.apply_signed(packet)
        self.assertFalse(first["replayed"])
        self.assertTrue(second["replayed"])
        self.assertEqual(second["result"], first["result"])
        queued = self.queued(START + 7)
        self.assertEqual(len([q for q in queued if q["payload"]["kind"] == "narrow_ack"]), 1)

    def test_controller_flags_restriction_drift_when_gateway_report_disagrees(self):
        self.deploy()
        name, _ = self.enforce()
        # 外部执行端上报了收窄范围的实际放行，形成 critical 异常
        self.external(START + 30, "allow", flow())
        receipts = self.flush(START + 30)["receipts"]
        entry = next(row for row in receipts if row["kind"] == "flow")
        self.assertEqual(entry["expected"]["reason"], "emergency_restriction")
        self.assertTrue(any(code == "unexpected_allow" for code in self._finding_codes(entry)))
        with self.control.transact(START + 31, writable=False) as tx:
            queue = triage.queue(tx, site=None, limit=20, after_rank=0, after_id=0)
        self.assertIn("unexpected_allow", [item["code"] for item in queue["open"]])

    def _finding_codes(self, receipt):
        with self.control.transact(START + 31, writable=False) as tx:
            rows = tx.rows(
                "SELECT code FROM finding WHERE gateway=? AND id IN (%s)" %
                ",".join("?" * len(receipt["findings"])),
                (NORTH, *receipt["findings"]),
            )
        return [row["code"] for row in rows]

    def test_review_collects_policy_denials_acks_and_actual_allows_for_one_narrowing(self):
        self.deploy()
        name, _ = self.enforce()
        self.sample(START + 8, [flow()])
        self.external(START + 9, "allow", flow())
        self.flush(START + 9)
        self.lift(name, now=START + 12)
        with self.control.transact(START + 13, writable=False) as tx:
            review = narrowing.review_evidence(tx, name, NORTH, 50)
        kinds = {(row["kind"], row["response"].get("stage", row["response"].get("state")))
                 for row in review["receipts"]}
        self.assertIn(("narrow_ack", "enforced"), kinds)
        self.assertIn(("narrow_ack", "lifted"), kinds)
        self.assertTrue(any(row["kind"] == "flow" for row in review["receipts"]))
        self.assertEqual(review["delivery"]["state"], "lifted")

    def test_checkup_reports_independent_restriction_state(self):
        self.deploy()
        name, _ = self.enforce()
        with self.control.transact(START + 30) as tx:
            request = checkup.request(tx, NORTH, KEYS[NORTH], "delivery", 120)
        with self.nodes[NORTH].transact(START + 31) as tx:
            proof = checkup.respond(tx, request, KEYS[NORTH])
        with self.control.transact(START + 32) as tx:
            verdict = checkup.verify(tx, proof, KEYS[NORTH])
        self.assertEqual(verdict["restriction_status"], "same_restrictions")
        self.assertEqual(verdict["gateway_narrowings"], [name])

    def test_file_exchange_carries_narrowing_and_lifting_with_named_files(self):
        self.deploy()
        item = incident()
        self.issue(item)
        folder = self.root / "handoff"
        folder.mkdir()
        key = KEYS[NORTH]
        exported = exchange.outbound_narrow(self.control, folder, key, START + 6, item["narrowing"], NORTH)
        self.assertEqual(exported["path"].split("/")[-1], "narrow.north-edge.incident-alpha.json")
        applied = exchange.inbound_narrow(self.nodes[NORTH], folder / exported["path"].split("/")[-1], key, START + 7)
        self.assertEqual(applied["result"], "enforced")
        self.flush(START + 7)
        with self.control.transact(START + 8) as tx:
            narrowing.request_lift(tx, {
                "narrowing": item["narrowing"], "gateway": NORTH,
                "reviewer": "主管", "rationale": "解除",
            })
        lift_file = exchange.outbound_lift(self.control, folder, key, START + 9, item["narrowing"], NORTH)
        self.assertEqual(lift_file["path"].split("/")[-1], "lift.north-edge.incident-alpha.json")
        lifted = exchange.inbound_lift(self.nodes[NORTH], folder / lift_file["path"].split("/")[-1], key, START + 10)
        self.assertEqual(lifted["result"], "lifted")
        self.flush(START + 10)

    def test_fleet_surface_shows_active_and_unconfirmed_narrowings(self):
        self.deploy()
        item = two_site_incident()
        self.issue(item)
        self.apply_narrow(item["narrowing"], code=NORTH)
        self.flush(START + 6)
        with self.control.transact(START + 7, writable=False) as tx:
            rows = {row["code"]: row for row in watch.fleet(
                tx, site=None, after="", limit=10, include_retired=True)["gateways"]}
        self.assertEqual(rows[NORTH]["active_narrowings"], 1)
        self.assertEqual(rows[SOUTH]["unconfirmed_narrowings"], 1)

    def test_issue_validates_approved_catalog_and_target_scope_coverage(self):
        self.deploy()
        bad = incident("bad-scope", targets=[NORTH], scopes=[
            {"segment": "south-lab", "endpoint": DEST},
        ])
        with self.control.transact(START + 5) as tx:
            self.failure("scope_outside_targets", narrowing.issue, tx, bad)
        missing = incident("missing-scope", targets=[NORTH, SOUTH], scopes=[
            {"segment": SEGMENT, "endpoint": DEST},
        ])
        with self.control.transact(START + 5) as tx:
            self.failure("narrow_without_scope", narrowing.issue, tx, missing)
        with self.control.transact(START + 5, writable=False) as tx:
            self.assertIsNone(tx.one("SELECT 1 FROM narrowing WHERE code='bad-scope'"))

    def test_archive_contains_narrowing_ledger_and_consistency_checks(self):
        self.deploy()
        name, _ = self.enforce()
        target = self.root / "archive.sqlite"
        report = snapshot.backup(self.control, target)
        self.assertEqual(report["counts"]["narrow_delivery"], 1)
        inspected = snapshot.inspect(target)
        self.assertEqual(inspected["counts"]["narrowing"], 1)
        self.assertIn("narrow_lift", inspected["counts"])

    def test_narrowing_scope_is_limited_to_its_own_segment_and_endpoint(self):
        self.deploy()
        name, _ = self.enforce(incident("scoped-block"))
        # 其他服务不受影响：课程未许可时按普通原因拒绝，而不是紧急收窄
        other_service = self.sample(START + 7, [
            flow(host="files.training.example", address="198.51.100.17", pin="b" * 64),
        ])["decisions"][0]
        self.assertEqual(other_service["reason"], "destination_not_authorized")
        self.assertIsNone(other_service["narrowing"])
        # 本网段但源地址落在另一个网段时不收窄
        outside = self.sample(START + 7, [flow(source="192.0.2.200")])["decisions"][0]
        self.assertEqual(outside["reason"], "unknown_source")

    def test_lift_replay_is_idempotent_and_keeps_other_restrictions(self):
        self.deploy()
        first, _ = self.enforce(incident("lift-one"))
        second, _ = self.enforce(
            incident("lift-two", scopes=[{"segment": SEGMENT, "endpoint": "course-files"}]),
            now=START + 10,
        )
        packet = self.prepare_lift(first, now=START + 12)
        with self.nodes[NORTH].transact(START + 13) as tx:
            once = restriction.apply_lifting(tx, packet, KEYS[NORTH])
            again = restriction.apply_lifting(tx, packet, KEYS[NORTH])
        self.assertFalse(once["replayed"])
        self.assertTrue(again["replayed"])
        self.assertEqual(again["active_restrictions"], [second])
