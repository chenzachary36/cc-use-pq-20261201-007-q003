from __future__ import annotations

import hmac
import ipaddress

from .. import codec as c, policy, wire
from ..storage import Tx, unpack
from . import inventory, ledger

NARROW_STATES = ("pending", "enforced", "lift_pending", "lifted")


def record(tx: Tx, name: str):
    row = tx.one("SELECT * FROM narrowing WHERE code=?", (name,))
    if row is None:
        raise c.missing("紧急收窄")
    return row


def delivery_row(tx: Tx, name: str, gateway: str):
    row = tx.one("SELECT * FROM narrow_delivery WHERE narrowing=? AND gateway=?", (name, gateway))
    if row is None:
        raise c.missing("该网关的收窄交付")
    return row


def scope_targets(tx: Tx, scopes: list[dict]) -> list[dict]:
    resolved = []
    seen = set()
    for scope in scopes:
        subnet = inventory.segment_record(tx, scope["segment"])
        if not subnet["active"]:
            raise c.Rejected("segment_retired", "收窄网段已停用，不能作为紧急收窄对象")
        endpoint_row = inventory.endpoint_record(tx, scope["endpoint"])
        if not endpoint_row["active"]:
            raise c.Rejected("endpoint_retired", "收窄服务已停用，不能作为紧急收窄对象")
        endpoint = inventory.endpoint_view(tx, endpoint_row)
        key = (scope["segment"], scope["endpoint"])
        if key in seen:
            raise c.bad("收窄范围重复")
        seen.add(key)
        resolved.append({
            "segment": scope["segment"], "cidr": subnet["cidr"], "gateway": subnet["gateway"],
            "endpoint": scope["endpoint"], "revision": endpoint["revision"],
            "target": endpoint["target"],
        })
    return resolved


def issue(tx: Tx, raw: dict) -> dict:
    request = policy.narrow_request(raw)
    name = request["narrowing"]
    if tx.one("SELECT 1 FROM narrowing WHERE code=?", (name,)):
        raise c.Rejected("narrow_conflict", "同编号的紧急收窄已经冻结")
    targets = sorted(request["targets"])
    resolved = scope_targets(tx, request["scopes"])
    grouped = {}
    for item in resolved:
        grouped.setdefault(item["gateway"], []).append(item)
    for gateway in grouped:
        if gateway not in targets:
            raise c.Rejected("scope_outside_targets", "收窄范围的网关不在本次目标清单")
    for code in targets:
        node = inventory.gateway_record(tx, code)
        if not node["active"]:
            raise c.Rejected("gateway_retired", "待收窄网关已停用")
        if code not in grouped:
            raise c.Rejected("narrow_without_scope", "每个目标网关至少需要一个本网段的收窄范围")
    until = c.stamp(tx.now + policy.NARROW_TTL)
    scopes_view = [{key: item[key] for key in ("segment", "cidr", "endpoint", "revision", "target")}
                   for item in sorted(resolved, key=lambda row: (row["segment"], row["endpoint"]))]
    full_digest = c.digest({
        "narrowing": name, "issued_at": tx.now, "until": until, "scopes": scopes_view,
    })
    tx.run(
        "INSERT INTO narrowing(code,recorded_at,issued_at,until_stamp,note,digest,scopes) "
        "VALUES (?,?,?,?,?,?,?)",
        (name, tx.now, tx.now, until, request["note"], full_digest, c.dump(scopes_view)),
    )
    deliveries = []
    for code in targets:
        local = {row["segment"]: row for row in grouped[code]}
        bundle = [
            {key: item[key] for key in ("segment", "cidr", "endpoint", "revision", "target")}
            for item in scopes_view if item["segment"] in local
        ]
        packet = policy.narrow_packet({
            "kind": "narrowing", "narrowing": name, "gateway": code,
            "issued_at": tx.now, "until": until, "scopes": bundle,
            "digest": c.digest({
                "kind": "narrowing", "narrowing": name, "gateway": code,
                "issued_at": tx.now, "until": until, "scopes": bundle,
            }),
        })
        tx.run(
            "INSERT INTO narrow_delivery(narrowing,gateway,digest,state,planned_at) VALUES (?,?,?, 'pending', ?)",
            (name, code, packet["digest"], tx.now),
        )
        deliveries.append({"gateway": code, "state": "pending", "digest": packet["digest"]})
    ledger.write(tx, "narrow_issued", name, {"targets": targets, "scopes": len(scopes_view)})
    return narrow_view(tx, name)


def narrow_packet(tx: Tx, name: str, code: str, key: bytes) -> dict:
    inventory.verified_gateway(tx, code, key)
    row = delivery_row(tx, name, code)
    if row["state"] not in {"pending", "enforced"}:
        raise c.Rejected("narrow_not_deliverable", "该收窄已进入解除流程，不能再次下发")
    saved = record(tx, name)
    scopes = [item for item in unpack(saved["scopes"])
              if inventory.segment_record(tx, item["segment"])["gateway"] == code]
    body = {
        "kind": "narrowing", "narrowing": name, "gateway": code,
        "issued_at": saved["issued_at"], "until": saved["until_stamp"],
        "scopes": scopes, "digest": row["digest"],
    }
    expected = c.digest({key: body[key] for key in
                         ("kind", "narrowing", "gateway", "issued_at", "until", "scopes")})
    if expected != row["digest"]:
        raise c.Rejected("narrow_mismatch", "收窄摘要与范围内容不一致")
    return wire.send(body, "controller", key)


def mark_exported(tx: Tx, name: str, code: str, *, lift: bool = False) -> None:
    column = "lift_exported_at" if lift else "exported_at"
    tx.run(
        f"UPDATE narrow_delivery SET {column}=? WHERE narrowing=? AND gateway=? AND {column} IS NULL",
        (tx.now, name, code),
    )


def lift_packet(tx: Tx, name: str, code: str, key: bytes) -> dict:
    inventory.verified_gateway(tx, code, key)
    row = delivery_row(tx, name, code)
    if row["state"] not in {"enforced", "lift_pending"}:
        raise c.Rejected("lift_not_ready", "只有已执行收窄的网关可以导出解除指令")
    if row["lift_digest"] is None or row["lift_issued_at"] is None:
        raise c.Rejected("lift_not_ready", "该网关尚未登记解除复核")
    body = {
        "kind": "lifting", "narrowing": name, "gateway": code,
        "issued_at": row["lift_issued_at"], "digest": row["lift_digest"],
    }
    if c.digest({key: body[key] for key in ("kind", "narrowing", "gateway", "issued_at")}) != row["lift_digest"]:
        raise c.Rejected("narrow_mismatch", "解除摘要与指令内容不一致")
    return wire.send(body, "controller", key)


def request_lift(tx: Tx, raw: dict) -> dict:
    item = c.object_of(raw, {
        "narrowing": c.identifier, "gateway": c.identifier,
        "reviewer": c.text(60), "rationale": c.text(180),
    })
    name, code = item["narrowing"], item["gateway"]
    record(tx, name)
    row = delivery_row(tx, name, code)
    if row["state"] == "lifted":
        return {"narrowing": name, "gateway": code, "state": "lifted", "replayed": True}
    if row["state"] != "enforced":
        raise c.Rejected("lift_not_ready", "网关尚未确认执行收窄，不能办理解除")
    saved = tx.one(
        "SELECT id FROM narrow_lift WHERE narrowing=? AND gateway=? ORDER BY id DESC LIMIT 1",
        (name, code),
    )
    if saved is None:
        digest = c.digest({
            "kind": "lifting", "narrowing": name, "gateway": code, "issued_at": tx.now,
        })
        cursor = tx.run(
            "INSERT INTO narrow_lift(narrowing,gateway,lift_digest,reviewer,rationale,created_at) "
            "VALUES (?,?,?,?,?,?)",
            (name, code, digest, item["reviewer"], item["rationale"], tx.now),
        ).lastrowid
        tx.run(
            "UPDATE narrow_delivery SET state='lift_pending',lift_planned_at=?,lift_issued_at=?,"
            "lift_digest=? WHERE narrowing=? AND gateway=?",
            (tx.now, tx.now, digest, name, code),
        )
        ledger.write(tx, "narrow_lift_prepared", code, {"narrowing": name, "id": cursor})
    return {"narrowing": name, "gateway": code, "state": "lift_pending", "replayed": False}


def delivery_card(tx: Tx, row) -> dict:
    card = {key: row[key] for key in (
        "gateway", "state", "planned_at", "exported_at", "claimed_at", "receipt_sequence",
        "lift_issued_at", "lift_planned_at", "lift_exported_at", "lift_claimed_at", "lift_receipt_sequence",
    )}
    card["narrowing"] = row["narrowing"]
    card["confirmed"] = row["state"] in {"enforced", "lift_pending", "lifted"}
    card["lift_confirmed"] = row["state"] == "lifted"
    return card


def narrow_view(tx: Tx, name: str) -> dict:
    saved = record(tx, name)
    rows = tx.rows("SELECT * FROM narrow_delivery WHERE narrowing=? ORDER BY gateway", (name,))
    return {
        "narrowing": name, "note": saved["note"], "issued_at": saved["issued_at"],
        "until": saved["until_stamp"], "digest": saved["digest"],
        "scopes": unpack(saved["scopes"]),
        "deliveries": [delivery_card(tx, row) for row in rows],
    }


def board(tx: Tx, name: str | None = None) -> dict:
    if name is not None:
        record(tx, name)
    clause = "WHERE n.code=?" if name is not None else ""
    params = (name,) if name is not None else ()
    rows = tx.rows(
        "SELECT n.code AS narrowing, n.issued_at, n.until_stamp, n.scopes, d.* "
        "FROM narrowing n JOIN narrow_delivery d ON d.narrowing=n.code " + clause +
        " ORDER BY n.issued_at DESC, n.code, d.gateway",
        params,
    )
    exposed, isolated, lifting = [], [], []
    for row in rows:
        card = delivery_card(tx, row)
        card["scopes"] = unpack(row["scopes"])
        if row["state"] == "pending":
            exposed.append(card)
        elif row["state"] == "enforced":
            isolated.append(card)
        else:
            lifting.append(card)
    return {
        "sampled_at": tx.now,
        "exposed_pending": exposed,
        "isolated_enforced": isolated,
        "lift_in_progress": lifting,
    }


def active_for_gateway(tx: Tx, code: str, at: int) -> list[dict]:
    rows = tx.rows(
        "SELECT n.code, n.scopes FROM narrowing n JOIN narrow_delivery d ON d.narrowing=n.code "
        "WHERE d.gateway=? AND d.state='enforced' AND d.claimed_at<=? AND n.issued_at<=? AND n.until_stamp>? "
        "ORDER BY n.code",
        (code, at, at, at),
    )
    answer = []
    for row in rows:
        scopes = []
        for scope in unpack(row["scopes"]):
            if inventory.segment_record(tx, scope["segment"])["gateway"] == code:
                scopes.append(scope)
        answer.append({"narrowing": row["code"], "scopes": scopes})
    return answer


def resolve_segment(tx: Tx, code: str, observation: dict) -> str | None:
    source = ipaddress.ip_address(observation["source"])
    for subnet in inventory.gateway_segments(tx, code):
        if source in ipaddress.ip_network(subnet["cidr"]):
            return subnet["code"]
    return None


def matching_narrowing(tx: Tx, code: str, at: int, segment: str | None, observation: dict) -> str | None:
    if segment is None:
        segment = resolve_segment(tx, code, observation)
    for item in active_for_gateway(tx, code, at):
        if any(policy.scope_match(scope, segment, observation) for scope in item["scopes"]):
            return item["narrowing"]
    return None


def acknowledge(tx: Tx, gateway, event: dict) -> dict:
    name = event["narrowing"]
    row = delivery_row(tx, name, gateway["code"])
    if not hmac.compare_digest(row["digest"], event["digest"]):
        raise c.Rejected("narrow_mismatch", "确认的收窄摘要与原下发不同")
    if event["at"] > tx.now + 30:
        raise c.Rejected("time_outside_ingest", "报文时间超出可收录范围")
    if event["stage"] == "enforced":
        if row["state"] == "enforced":
            return {"state": "enforced", "replayed": True, "narrowing": name, "stage": "enforced"}
        if row["state"] != "pending":
            raise c.Rejected("narrow_stage_conflict", "该收窄不在待生效状态")
        tx.run(
            "UPDATE narrow_delivery SET state='enforced',claimed_at=?,receipt_sequence=? "
            "WHERE narrowing=? AND gateway=?",
            (event["at"], event["sequence"], name, gateway["code"]),
        )
        ledger.write(tx, "narrow_enforced", gateway["code"],
                     {"narrowing": name, "sequence": event["sequence"]})
        return {"state": "enforced", "replayed": False, "narrowing": name, "stage": "enforced"}
    if row["lift_digest"] is None or not hmac.compare_digest(row["lift_digest"], event["lift_digest"]):
        raise c.Rejected("narrow_mismatch", "解除确认引用的指令摘要与控制端记录不同")
    if row["state"] == "lifted":
        return {"state": "lifted", "replayed": True, "narrowing": name, "stage": "lifted"}
    if row["state"] != "lift_pending":
        raise c.Rejected("narrow_stage_conflict", "该收窄未处于解除流程")
    tx.run(
        "UPDATE narrow_lift SET receipt_sequence=? WHERE narrowing=? AND gateway=? AND lift_digest=?",
        (event["sequence"], name, gateway["code"], event["lift_digest"]),
    )
    tx.run(
        "UPDATE narrow_delivery SET state='lifted',lift_claimed_at=?,lift_receipt_sequence=? "
        "WHERE narrowing=? AND gateway=?",
        (event["at"], event["sequence"], name, gateway["code"]),
    )
    ledger.write(tx, "narrow_lifted", gateway["code"],
                 {"narrowing": name, "sequence": event["sequence"]})
    return {"state": "lifted", "replayed": False, "narrowing": name, "stage": "lifted"}


def review_evidence(tx: Tx, name: str, code: str, limit: int) -> dict:
    saved = record(tx, name)
    delivery_row(tx, name, code)
    rows = tx.rows(
        "SELECT gateway,sequence,claimed_at,kind,response FROM receipt "
        "WHERE gateway=? AND sequence<=? ORDER BY sequence DESC LIMIT ?",
        (code, inventory.gateway_record(tx, code)["stream_head"], c.integer(1, 100)(limit)),
    )
    receipts = []
    for row in reversed(rows):
        response = unpack(row["response"])
        if row["kind"] == "narrow_ack" and response.get("narrowing") == name:
            receipts.append({"sequence": row["sequence"], "claimed_at": row["claimed_at"],
                             "kind": row["kind"], "response": response})
        elif row["kind"] == "flow":
            expected = response.get("expected") or {}
            if expected.get("narrowing") == name or response.get("actual_narrowing") == name:
                receipts.append({"sequence": row["sequence"], "claimed_at": row["claimed_at"],
                                 "kind": row["kind"], "response": response})
    return {
        "narrowing": name, "gateway": code, "issued_at": saved["issued_at"],
        "until": saved["until_stamp"], "delivery": delivery_card(tx, delivery_row(tx, name, code)),
        "receipts": receipts,
    }
