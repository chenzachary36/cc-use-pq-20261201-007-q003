from __future__ import annotations

from .. import codec as c, policy

ACK_REASONS = ("installed", "operator_refusal", "expired")
HEARTBEAT_STATES = ("healthy", "local_hold")
NARROW_REASONS = ("restriction_installed", "restriction_lifted")
NARROW_STAGES = ("enforced", "lifted")


def ack(value):
    result = c.object_of(value, {
        "kind": c.choice("ack"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.seq,
        "parent": c.integer(0, c.MAX_INT),
        "digest": c.hexdigest,
        "result": c.choice("applied", "rejected"),
        "reason": c.choice(*ACK_REASONS),
    })
    if (result["result"] == "applied") != (result["reason"] == "installed"):
        raise c.bad("确认结果与原因不一致")
    return result


def observed(value):
    result = c.object_of(value, {
        "kind": c.choice("flow"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.integer(0, c.MAX_INT),
        "digest": c.nullable(c.hexdigest),
        "actual": c.choice("allow", "deny"),
        "flow": policy.flow,
        "narrowing": c.Optional(c.nullable(c.identifier), None),
        "segment": c.Optional(c.nullable(c.identifier), None),
    })
    verify_generation(result)
    return result


def heartbeat(value):
    result = c.object_of(value, {
        "kind": c.choice("heartbeat"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "generation": c.integer(0, c.MAX_INT),
        "digest": c.nullable(c.hexdigest),
        "state": c.choice(*HEARTBEAT_STATES),
    })
    verify_generation(result)
    return result


def verify_generation(result):
    if (result["generation"] == 0) != (result["digest"] is None):
        raise c.bad("策略代际与摘要缺省状态不一致")


def narrow_ack(value):
    result = c.object_of(value, {
        "kind": c.choice("narrow_ack"),
        "gateway": c.identifier,
        "sequence": c.seq,
        "at": c.stamp,
        "narrowing": c.identifier,
        "digest": c.hexdigest,
        "stage": c.choice(*NARROW_STAGES),
        "result": c.choice("applied"),
        "reason": c.choice(*NARROW_REASONS),
        "lift_digest": c.Optional(c.nullable(c.hexdigest), None),
    })
    if (result["stage"] == "lifted") != (result["reason"] == "restriction_lifted"):
        raise c.bad("收窄确认阶段与原因不一致")
    if result["stage"] == "lifted" and result["lift_digest"] is None:
        raise c.bad("解除确认需要携带解除指令摘要")
    if result["stage"] == "enforced" and result["lift_digest"] is not None:
        raise c.bad("生效确认不能携带解除指令摘要")
    return result


def parse(payload):
    kind = payload.get("kind")
    if type(kind) is not str:
        raise c.bad("需要网关报文类型")
    variants = {"ack": ack, "flow": observed, "heartbeat": heartbeat, "narrow_ack": narrow_ack}
    if kind not in variants:
        raise c.bad("无法识别的网关报文类型")
    validated = variants[kind](payload)
    normalized = {key: validated[key] for key in payload}
    if c.canonical(normalized) != c.canonical(payload):
        raise c.bad("网关正文须使用规范格式")
    return validated
