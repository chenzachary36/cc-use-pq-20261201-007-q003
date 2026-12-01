from __future__ import annotations

import ipaddress

from .. import codec as c, policy
from ..storage import Tx, unpack
from . import delivery, restriction


def snapshot(tx: Tx, node) -> tuple[int, str | None, dict | None]:
    plan = delivery.current(tx, node)
    if plan is None:
        return 0, None, None
    return plan["generation"], plan["digest"], unpack(plan["body"])


def resolve_segment(body: dict | None, observation: dict,
                    extra_networks: list[tuple[str, str]] | None = None) -> str | None:
    networks = list(extra_networks or [])
    if body is not None:
        networks = [(item["code"], item["cidr"]) for item in body["segments"]] + networks
    if not networks:
        return None
    source = ipaddress.ip_address(observation["source"])
    return next((code for code, cidr in networks if source in ipaddress.ip_network(cidr)), None)


def enforcement(tx: Tx, node, body: dict | None, observed: dict,
                limits: policy.RestrictionSet | None = None) -> policy.Decision:
    if node["hold"]:
        return policy.Decision(False, "local_hold")
    if limits is None:
        limits = restriction.load_set(tx, tx.now)
    segment = resolve_segment(body, observed, limits.segment_networks(tx.now))
    blocked = limits.match(tx.now, segment, observed)
    if blocked is not None:
        return policy.Decision(False, "emergency_restriction", segment, narrowing=blocked)
    if body is None:
        return policy.Decision(False, "no_installed_policy")
    return policy.CompiledPolicy(body).decide(observed, tx.now)


def capture(tx: Tx, key: bytes, observations) -> dict:
    node = delivery.verify_appliance(tx, key)
    batch = c.many(policy.flow, 1, 80)(observations)
    generation, digest, body = snapshot(tx, node)
    limits = restriction.load_set(tx, tx.now)
    reports = []
    for item in batch:
        decision = enforcement(tx, node, body, item, limits)
        segment = decision.segment or resolve_segment(body, item, limits.segment_networks(tx.now))
        packet = delivery.append(tx, node, key, "flow", {
            "generation": generation, "digest": digest, "flow": item,
            "actual": "allow" if decision.allow else "deny",
            "narrowing": decision.narrowing, "segment": segment,
        })
        reports.append({"sequence": packet["payload"]["sequence"], **decision.payload()})
        node = delivery.appliance(tx)
    return {"gateway": node["code"], "decisions": reports}


def ingest_decisions(tx: Tx, key: bytes, observations) -> dict:
    def observed(value):
        return c.object_of(value, {"flow": policy.flow, "actual": c.choice("allow", "deny")})

    node = delivery.verify_appliance(tx, key)
    batch = c.many(observed, 1, 80)(observations)
    generation, digest, body = snapshot(tx, node)
    limits = restriction.load_set(tx, tx.now)
    sequences = []
    for record in batch:
        segment = resolve_segment(body, record["flow"], limits.segment_networks(tx.now))
        blocked = limits.match(tx.now, segment, record["flow"])
        packet = delivery.append(tx, node, key, "flow", {
            "generation": generation, "digest": digest, **record,
            "narrowing": blocked, "segment": segment,
        })
        sequences.append(packet["payload"]["sequence"])
        node = delivery.appliance(tx)
    return {"gateway": node["code"], "sequences": sequences}


def evaluate(tx: Tx, key: bytes, raw) -> dict:
    node = delivery.verify_appliance(tx, key)
    flow = policy.flow(raw)
    generation, digest, body = snapshot(tx, node)
    choice = enforcement(tx, node, body, flow)
    return {"gateway": node["code"], "generation": generation, "digest": digest, **choice.payload()}


def heartbeat(tx: Tx, key: bytes) -> dict:
    node = delivery.verify_appliance(tx, key)
    generation, digest, _ = snapshot(tx, node)
    packet = delivery.append(tx, node, key, "heartbeat", {
        "generation": generation, "digest": digest,
        "state": "local_hold" if node["hold"] else "healthy",
    })
    return {"sequence": packet["payload"]["sequence"]}


def enter_hold(tx: Tx, key: bytes) -> dict:
    node = delivery.verify_appliance(tx, key)
    if node["hold"]:
        return {**delivery.view(node), "replayed": True}
    tx.run("UPDATE appliance SET hold=1 WHERE id=1")
    marker = heartbeat(tx, key)
    return {**delivery.view(delivery.appliance(tx)), "replayed": False, "outbox_sequence": marker["sequence"]}
