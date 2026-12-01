from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from . import codec as c

DAY = 86_400
RULE_WINDOW = 31 * DAY
TTL_MAX = 7 * DAY
MAX_RULES = 160
MAX_NARROW_SCOPES = 80
MAX_RESTRICTIONS = 200
NARROW_TTL = 30 * DAY


def destination(value):
    fields = c.object_of(value, {
        "host": c.host,
        "addresses": c.many(c.ip, 1, 24, distinct=True),
        "ports": c.many(c.port, 1, 12, distinct=True),
        "pins": c.many(c.hexdigest, 1, 8, distinct=True),
    })
    return {**fields, **{key: sorted(fields[key]) for key in ("addresses", "ports", "pins")}}


def segment(value):
    return c.object_of(value, {"code": c.identifier, "cidr": c.network})


def window(value):
    result = c.object_of(value, {
        "segment": c.identifier,
        "endpoint": c.identifier,
        "from": c.stamp,
        "until": c.stamp,
    })
    c.span(result["from"], result["until"], maximum=RULE_WINDOW)
    return result


def rule(value):
    result = c.object_of(value, {
        "segment": c.identifier,
        "endpoint": c.identifier,
        "from": c.stamp,
        "until": c.stamp,
        "revision": c.seq,
        "target": destination,
    })
    c.span(result["from"], result["until"], maximum=RULE_WINDOW)
    return result


def training_request(value):
    result = c.object_of(value, {
        "release": c.identifier,
        "note": c.text(180),
        "targets": c.many(c.identifier, 1, 24, distinct=True),
        "from": c.stamp,
        "until": c.stamp,
        "grants": c.many(window, 0, MAX_RULES, distinct=True),
    })
    c.span(result["from"], result["until"], maximum=TTL_MAX)
    for grant in result["grants"]:
        if not result["from"] <= grant["from"] < grant["until"] <= result["until"]:
            raise c.bad("课程许可超出下发策略期限")
    return result


def sorted_rules(items: list[dict]) -> list[dict]:
    return sorted(items, key=lambda x: (x["segment"], x["endpoint"], x["from"], x["until"]))


def check_rules(rules: list[dict]) -> None:
    previous = None
    for grant in sorted_rules(rules):
        scope = (grant["segment"], grant["endpoint"])
        if previous and previous[:2] == scope and previous[2] > grant["from"]:
            raise c.Rejected("overlapping_grants", "同网段、同服务的课期重叠")
        previous = (*scope, grant["until"])
    by_segment = {}
    for grant in rules:
        by_segment.setdefault(grant["segment"], []).append(grant)
    for entries in by_segment.values():
        for index, left in enumerate(entries):
            for right in entries[index + 1:]:
                if left["endpoint"] == right["endpoint"]:
                    continue
                if left["until"] <= right["from"] or right["until"] <= left["from"]:
                    continue
                first, second = left["target"], right["target"]
                if first["host"] != second["host"]:
                    continue
                if set(first["addresses"]) & set(second["addresses"]) and set(first["ports"]) & set(second["ports"]):
                    raise c.Rejected("ambiguous_destination", "同一课期的服务主机、地址和端口无法唯一归属")


def check_segments(segments: list[dict]) -> None:
    ids = set()
    networks = []
    for subnet in segments:
        if subnet["code"] in ids:
            raise c.bad("网段编号重复")
        ids.add(subnet["code"])
        target = ipaddress.ip_network(subnet["cidr"])
        if any(target.overlaps(existing) for existing in networks):
            raise c.Rejected("overlapping_segments", "同一网关的网段不能重叠")
        networks.append(target)


def manifest(value):
    body = c.object_of(value, {
        "gateway": c.identifier,
        "release": c.identifier,
        "generation": c.seq,
        "parent": c.integer(0, c.MAX_INT),
        "created_at": c.stamp,
        "from": c.stamp,
        "until": c.stamp,
        "segments": c.many(segment, 0, 100),
        "rules": c.many(rule, 0, MAX_RULES),
    })
    c.span(body["from"], body["until"], maximum=TTL_MAX)
    if body["parent"] >= body["generation"] or body["created_at"] >= body["until"]:
        raise c.bad("策略代际或签发时间无效")
    check_segments(body["segments"])
    ids = {row["code"] for row in body["segments"]}
    for grant in body["rules"]:
        if grant["segment"] not in ids:
            raise c.bad("课程许可引用其他网关的网段")
        if not body["from"] <= grant["from"] < grant["until"] <= body["until"]:
            raise c.bad("课程许可超出策略时间范围")
    check_rules(body["rules"])
    body["segments"].sort(key=lambda row: row["code"])
    body["rules"] = sorted_rules(body["rules"])
    return body


def flow(value):
    return c.object_of(value, {
        "source": c.ip,
        "address": c.ip,
        "port": c.port,
        "host": c.Optional(c.nullable(c.host), None),
        "transport": c.choice("tls", "tcp", "udp"),
        "tls_verified": c.Optional(c.boolean, False),
        "pin": c.Optional(c.nullable(c.hexdigest), None),
    })


def narrow_scope(value):
    return c.object_of(value, {"segment": c.identifier, "endpoint": c.identifier})


def narrow_scope_target(value):
    return c.object_of(value, {
        "segment": c.identifier,
        "cidr": c.network,
        "endpoint": c.identifier,
        "revision": c.seq,
        "target": destination,
    })


def narrow_request(value):
    result = c.object_of(value, {
        "narrowing": c.identifier,
        "note": c.text(180),
        "targets": c.many(c.identifier, 1, 24, distinct=True),
        "scopes": c.many(narrow_scope, 1, MAX_NARROW_SCOPES, distinct=True),
    })
    return result


def narrow_packet(value):
    body = c.object_of(value, {
        "kind": c.choice("narrowing"),
        "narrowing": c.identifier,
        "gateway": c.identifier,
        "issued_at": c.stamp,
        "until": c.stamp,
        "scopes": c.many(narrow_scope_target, 1, MAX_NARROW_SCOPES, distinct=True),
        "digest": c.hexdigest,
    })
    if not body["issued_at"] < body["until"] <= body["issued_at"] + NARROW_TTL:
        raise c.bad("紧急收窄的有效期为空或超出上限")
    return body


def lifting_packet(value):
    return c.object_of(value, {
        "kind": c.choice("lifting"),
        "narrowing": c.identifier,
        "gateway": c.identifier,
        "issued_at": c.stamp,
        "digest": c.hexdigest,
    })


def scope_match(scope: dict, segment: str | None, observation: dict) -> bool:
    if segment is None or scope["segment"] != segment:
        return False
    target = scope["target"]
    return (
        target["host"] == observation["host"]
        and observation["address"] in target["addresses"]
        and observation["port"] in target["ports"]
    )


class RestrictionSet:
    """紧急收窄的独立裁决层，与课程策略代际分开保存。"""

    def __init__(self, restrictions: list[dict]):
        self.restrictions = restrictions

    def active(self, now: int) -> list[dict]:
        return [item for item in self.restrictions if item["issued_at"] <= now < item["until"]]

    def segment_networks(self, now: int) -> list[tuple[str, str]]:
        seen = {}
        for item in self.active(now):
            for scope in item["scopes"]:
                seen.setdefault(scope["segment"], scope["cidr"])
        return list(seen.items())

    def match(self, now: int, segment: str | None, observation: dict) -> str | None:
        for item in self.active(now):
            if any(scope_match(scope, segment, observation) for scope in item["scopes"]):
                return item["narrowing"]
        return None


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str
    segment: str | None = None
    endpoint: str | None = None
    revision: int | None = None
    narrowing: str | None = None

    def payload(self) -> dict:
        return {
            "allow": self.allow, "reason": self.reason,
            "segment": self.segment, "endpoint": self.endpoint, "revision": self.revision,
            "narrowing": self.narrowing,
        }


class CompiledPolicy:
    def __init__(self, body: dict):
        self.body = body
        self.networks = [(item["code"], ipaddress.ip_network(item["cidr"])) for item in body["segments"]]
        self.by_segment: dict[str, list[dict]] = {}
        for grant in body["rules"]:
            self.by_segment.setdefault(grant["segment"], []).append(grant)

    def decide(self, observation: dict, now: int) -> Decision:
        source = ipaddress.ip_address(observation["source"])
        segment = next((code for code, network in self.networks if source in network), None)
        if segment is None:
            return Decision(False, "unknown_source")
        if not self.body["from"] <= now < self.body["until"]:
            return Decision(False, "policy_outside_window", segment)
        if observation["transport"] != "tls":
            return Decision(False, "tls_required", segment)
        candidates = [
            row for row in self.by_segment.get(segment, [])
            if row["target"]["host"] == observation["host"]
            and observation["address"] in row["target"]["addresses"]
            and observation["port"] in row["target"]["ports"]
        ]
        if not candidates:
            return Decision(False, "destination_not_authorized", segment)
        grant = next((row for row in candidates if row["from"] <= now < row["until"]), None)
        if grant is None:
            return Decision(False, "lesson_outside_window", segment)
        scope = (segment, grant["endpoint"], grant["revision"])
        if not observation["tls_verified"]:
            return Decision(False, "unverified_tls", *scope)
        if observation["pin"] not in grant["target"]["pins"]:
            return Decision(False, "pin_mismatch", *scope)
        return Decision(True, "approved", *scope)
