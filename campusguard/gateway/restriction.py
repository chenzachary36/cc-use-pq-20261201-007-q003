from __future__ import annotations

import hmac

from .. import codec as c, policy, wire
from ..storage import Tx, unpack
from . import delivery


def packet(message, key: bytes, expected: str) -> tuple[dict, str]:
    signed = wire.receive(message, "controller", key)
    kind = signed.get("kind")
    if kind != expected:
        raise c.bad("紧急指令类型不匹配")
    if expected == "narrowing":
        packet_body = policy.narrow_packet(signed)
        covered = ("kind", "narrowing", "gateway", "issued_at", "until", "scopes")
    else:
        packet_body = policy.lifting_packet(signed)
        covered = ("kind", "narrowing", "gateway", "issued_at")
    if c.canonical(packet_body) != c.canonical(signed):
        raise c.bad("紧急指令须使用规范格式")
    fingerprint = c.digest({field: packet_body[field] for field in covered})
    if not hmac.compare_digest(fingerprint, packet_body["digest"]):
        raise c.Rejected("narrow_mismatch", "紧急指令内容与随附摘要不一致")
    return packet_body, fingerprint


def load_set(tx: Tx, now: int) -> policy.RestrictionSet:
    rows = tx.rows("SELECT * FROM restriction WHERE state='active' ORDER BY narrowing")
    items = []
    for row in rows:
        item = {
            "narrowing": row["narrowing"], "digest": row["digest"],
            "issued_at": row["issued_at"], "until": row["until_stamp"],
            "scopes": unpack(row["scopes"]),
        }
        if now < row["until_stamp"]:
            items.append(item)
    return policy.RestrictionSet(items)


def active_codes(tx: Tx) -> list[str]:
    rows = tx.rows(
        "SELECT narrowing FROM restriction WHERE state='active' AND until_stamp>? ORDER BY narrowing",
        (tx.now,),
    )
    return [row["narrowing"] for row in rows]


def view(tx: Tx) -> dict:
    node = delivery.appliance(tx)
    rows = tx.rows("SELECT narrowing,state,applied_at,lifted_at,until_stamp FROM restriction ORDER BY narrowing")
    restrictions = []
    for row in rows:
        restrictions.append({
            "narrowing": row["narrowing"], "state": row["state"],
            "applied_at": row["applied_at"], "lifted_at": row["lifted_at"],
            "in_force": row["state"] == "active" and tx.now < row["until_stamp"],
        })
    return {
        "gateway": node["code"],
        "active": active_codes(tx),
        "restrictions": restrictions,
    }


def apply_narrowing(tx: Tx, signed, key: bytes) -> dict:
    node = delivery.verify_appliance(tx, key)
    body, fingerprint = packet(signed, key, "narrowing")
    if body["gateway"] != node["code"]:
        raise c.Rejected("wrong_gateway", "紧急收窄不属于该网关")
    name = body["narrowing"]
    existing = tx.one("SELECT * FROM restriction WHERE narrowing=?", (name,))
    if existing is not None:
        if existing["digest"] != fingerprint:
            raise c.Rejected("narrow_conflict", "同一编号的收窄已经保存了不同内容")
        return {
            "narrowing": name, "result": "enforced" if existing["state"] == "active" else "lifted",
            "replayed": True, "active_restrictions": active_codes(tx),
        }
    if body["issued_at"] > tx.now:
        raise c.Rejected("narrow_in_future", "紧急收窄的签发时间晚于本机当前时间")
    if tx.now >= body["until"]:
        raise c.Rejected("narrow_expired", "紧急收窄送达时已经失效")
    if len(active_codes(tx)) >= policy.MAX_RESTRICTIONS:
        raise c.Rejected("restriction_capacity", "本地生效中的紧急收窄达到上限")
    tx.run(
        "INSERT INTO restriction(narrowing,digest,issued_at,until_stamp,scopes,state,applied_at) "
        "VALUES (?,?,?,?,?, 'active', ?)",
        (name, fingerprint, body["issued_at"], body["until"], c.dump(body["scopes"]), tx.now),
    )
    ack = delivery.append(tx, node, key, "narrow_ack", {
        "narrowing": name, "digest": fingerprint, "stage": "enforced",
        "result": "applied", "reason": "restriction_installed",
    })
    return {
        "narrowing": name, "result": "enforced", "replayed": False,
        "active_restrictions": active_codes(tx), "outbox_sequence": ack["payload"]["sequence"],
    }


def apply_lifting(tx: Tx, signed, key: bytes) -> dict:
    node = delivery.verify_appliance(tx, key)
    body, fingerprint = packet(signed, key, "lifting")
    if body["gateway"] != node["code"]:
        raise c.Rejected("wrong_gateway", "解除指令不属于该网关")
    name = body["narrowing"]
    existing = tx.one("SELECT * FROM restriction WHERE narrowing=?", (name,))
    if existing is None:
        # 收窄尚在途中：登记解除意图无法核验，明确拒绝以便控制端继续暴露该网关
        raise c.Rejected("narrow_unknown", "本机尚未保存该次紧急收窄，不能解除")
    if existing["state"] == "lifted":
        if existing["lift_digest"] != fingerprint:
            raise c.Rejected("narrow_conflict", "该收窄已有不同内容的解除记录")
        return {"narrowing": name, "result": "lifted", "replayed": True,
                "active_restrictions": active_codes(tx)}
    tx.run(
        "UPDATE restriction SET state='lifted',lifted_at=?,lift_digest=? WHERE narrowing=?",
        (tx.now, fingerprint, name),
    )
    ack = delivery.append(tx, node, key, "narrow_ack", {
        "narrowing": name, "digest": existing["digest"], "stage": "lifted",
        "result": "applied", "reason": "restriction_lifted", "lift_digest": fingerprint,
    })
    return {
        "narrowing": name, "result": "lifted", "replayed": False,
        "active_restrictions": active_codes(tx), "outbox_sequence": ack["payload"]["sequence"],
    }
