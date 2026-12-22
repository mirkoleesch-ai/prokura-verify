"""Offline checks for ACP approved-state binding and x402 signed delivery receipts.

These documents are synthetic interop vectors. The checks recompute RFC 8785
canonical bytes, SHA-256 hashes, Ed25519 signatures and hash-chain links.
They do not charge, settle, or decide a checkout.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional, Set, Union

from . import GENESIS, canonicalize, did_key_to_ed25519, ed25519_ok

PinnedKeys = Union[str, List[str], None]

RECEIPT_SIGN_FIELDS = (
    "kind", "payment_payload_hash", "response_body_hash", "resource_url", "timestamp", "reason", "prev_hash",
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _prefixed(hex_digest: str) -> str:
    return "sha256:" + hex_digest


def _is_obj(v: Any) -> bool:
    return isinstance(v, dict)


def _pub_of(did: Any) -> Optional[bytes]:
    if not isinstance(did, str):
        return None
    try:
        return did_key_to_ed25519(did)
    except (ValueError, TypeError):
        return None


def _pinned_set(p: PinnedKeys) -> Optional[Set[str]]:
    if p is None or p == []:
        return None
    keys = [p] if isinstance(p, str) else list(p)
    return {k.split("#", 1)[0] for k in keys}


def _pin_check(did: Any, pinned: Optional[Set[str]], role: str) -> Optional[str]:
    if not pinned:
        return None
    if not isinstance(did, str) or did.split("#", 1)[0] not in pinned:
        return f"FAIL ({did} is not a pinned {role} key)"
    return None


def _without_sigs(obj: Dict[str, Any], keys: List[str]) -> Dict[str, Any]:
    return {k: v for k, v in obj.items() if k not in keys}


def _hash_state(state: Any) -> Optional[Dict[str, str]]:
    try:
        canonical = canonicalize(state)
    except (TypeError, ValueError):
        return None
    return {"canonical": canonical, "hash": _prefixed(_sha256_hex(canonical.encode("utf-8")))}


def _verify_jcs_sig(did: Any, sig: Any, value: Any) -> bool:
    pub = _pub_of(did)
    if pub is None:
        return False
    try:
        msg = canonicalize(value).encode("utf-8")
    except (TypeError, ValueError):
        return False
    return ed25519_ok(pub, sig if isinstance(sig, str) else None, msg)


def verify_acp_approved_state_binding(doc: Any, server_key: PinnedKeys = None) -> Dict[str, Any]:
    """Recompute the approved-state digest and check buyer and seller signatures."""
    warnings: List[str] = []
    pinned = _pinned_set(server_key)
    doc = doc if isinstance(doc, dict) else {}
    vector = doc.get("vector")
    approved = _hash_state(doc.get("approved_state"))
    canonical_ok = bool(approved) and doc.get("canonical") == approved["canonical"]
    hash_ok = bool(approved) and doc.get("approved_state_hash") == approved["hash"]

    buyer_signature = "NOT_CHECKED"
    live_session_hash = "NOT_CHECKED"
    binding = "NOT_CHECKED"
    outcome = "NOT_CHECKED"
    seller_signature = "NOT_CHECKED"
    charged = None
    recalculated = None

    if vector != "canonical-state":
        buyer_signature = "OK" if _verify_jcs_sig(doc.get("buyer"), doc.get("buyer_signature"), doc.get("approved_state")) else "FAIL"
        live = _hash_state(doc.get("live_session"))
        live_stored_ok = bool(live) and doc.get("live_session_canonical") == live["canonical"] and doc.get("live_session_hash") == live["hash"]
        live_session_hash = "OK" if live_stored_ok else "FAIL"
        hashes_match = bool(approved) and bool(live) and approved["hash"] == live["hash"]
        binding = "MATCH" if hashes_match else "MISMATCH"

        if vector == "match":
            complete = doc.get("complete") if _is_obj(doc.get("complete")) else None
            charged = complete.get("charged") if complete and isinstance(complete.get("charged"), bool) else None
            recalculated = complete.get("recalculated") if complete and isinstance(complete.get("recalculated"), bool) else None
            fields_ok = bool(complete) and complete.get("charged") is True and complete.get("recalculated") is False \
                and complete.get("approved_state_hash") == doc.get("approved_state_hash") \
                and complete.get("live_session_hash") == doc.get("live_session_hash") and hashes_match
            outcome = "OK" if fields_ok else "FAIL"
            seller_signature = "OK" if complete and _verify_jcs_sig(doc.get("seller"), complete.get("signature"), _without_sigs(complete, ["signature"])) else "FAIL"
        elif vector == "refusal":
            refusal = doc.get("refusal") if _is_obj(doc.get("refusal")) else None
            complete = doc.get("complete") if _is_obj(doc.get("complete")) else {}
            charged = refusal.get("charged") if refusal and isinstance(refusal.get("charged"), bool) else complete.get("charged")
            recalculated = refusal.get("recalculated") if refusal and isinstance(refusal.get("recalculated"), bool) else complete.get("recalculated")
            fields_ok = bool(refusal) and refusal.get("charged") is False and refusal.get("recalculated") is False \
                and refusal.get("approved_state_hash") == (approved["hash"] if approved else doc.get("approved_state_hash")) \
                and refusal.get("live_session_hash") == (live["hash"] if live else doc.get("live_session_hash")) \
                and refusal.get("approved_state_hash") != refusal.get("live_session_hash") \
                and not hashes_match \
                and complete.get("charged") is False and complete.get("recalculated") is False
            outcome = "OK" if fields_ok else "FAIL"
            seller_signature = "OK" if refusal and _verify_jcs_sig(doc.get("seller"), refusal.get("signature"), _without_sigs(refusal, ["signature"])) else "FAIL"
        elif vector == "claimed-match":
            complete = doc.get("complete") if _is_obj(doc.get("complete")) else None
            charged = complete.get("charged") if complete and isinstance(complete.get("charged"), bool) else None
            recalculated = complete.get("recalculated") if complete and isinstance(complete.get("recalculated"), bool) else None
            outcome = "OK" if hashes_match and complete and complete.get("charged") is True else "FAIL"
            seller_signature = "OK" if complete and _verify_jcs_sig(doc.get("seller"), complete.get("signature"), _without_sigs(complete, ["signature"])) else "FAIL"
            if not hashes_match:
                binding = "MISMATCH"
        else:
            outcome = "FAIL"
            warnings.append(f"unknown vector {vector!r}")

    seller_did = doc.get("seller", doc.get("server"))
    seller_pin = None if seller_did is None else _pin_check(seller_did, pinned, "seller")
    if pinned and isinstance(seller_did, str) and seller_did.split("#", 1)[0] not in pinned:
        warnings.append("seller key is not in the pinned set")

    checks = [canonical_ok, hash_ok]
    if vector != "canonical-state":
        checks.extend([
            buyer_signature == "OK",
            live_session_hash == "OK",
            outcome == "OK",
            seller_signature == "OK",
        ])
        if vector == "match":
            checks.append(binding == "MATCH")
        if vector in ("refusal", "claimed-match"):
            checks.append(binding == "MISMATCH")
        if vector == "claimed-match":
            checks.append(False)
    if seller_pin:
        checks.append(False)

    ok = all(checks)
    report: Dict[str, Any] = {
        "kind": "acp-approved-state-binding",
        "format": doc.get("format"),
        "vector": vector,
        "ok": ok,
        "verdict": "verified" if ok else "not_verified",
        "canonical": "OK" if canonical_ok else "FAIL",
        "approvedStateHash": "OK" if hash_ok else "FAIL",
        "buyerSignature": buyer_signature,
        "liveSessionHash": live_session_hash,
        "binding": binding,
        "outcome": outcome,
        "sellerSignature": seller_signature,
        "charged": charged,
        "recalculated": recalculated,
        "warnings": warnings,
    }
    if seller_pin:
        report["serverKey"] = seller_pin
    return report


def _receipt_sign_body(r: Dict[str, Any]) -> Dict[str, Any]:
    return {k: r.get(k) for k in RECEIPT_SIGN_FIELDS}


def _payload_hash(payload: Any) -> Optional[str]:
    if payload is None:
        return None
    try:
        return _prefixed(_sha256_hex(canonicalize(payload).encode("utf-8")))
    except (TypeError, ValueError):
        return None


def _body_hash(body: Any) -> Optional[str]:
    if body is None:
        return None
    if not isinstance(body, str):
        return None
    return _prefixed(_sha256_hex(body.encode("utf-8")))


def verify_x402_signed_delivery_receipt(doc: Any, server_key: PinnedKeys = None) -> Dict[str, Any]:
    """Verify an append-only hash-chained log of seller-signed delivery and refusal receipts."""
    warnings: List[str] = []
    doc = doc if isinstance(doc, dict) else {}
    pinned = _pinned_set(server_key)
    seller_pin = _pin_check(doc.get("seller", doc.get("server")), pinned, "seller")
    lst = doc.get("receipts") if isinstance(doc.get("receipts"), list) else []
    receipts: List[Dict[str, Any]] = []
    prev = GENESIS
    chain_ok = len(lst) > 0
    if not lst:
        warnings.append("receipt log is empty")

    for i, raw in enumerate(lst):
        r = raw if isinstance(raw, dict) else {}
        expected_payload = _payload_hash(r.get("payment_payload"))
        body = r.get("response_body")
        expected_body = None if body is None else _body_hash(body)
        payload_ok = expected_payload is not None and r.get("payment_payload_hash") == expected_payload
        if body is None:
            body_ok = r.get("response_body_hash") is None
        else:
            body_ok = expected_body is not None and r.get("response_body_hash") == expected_body
        sign_body = _receipt_sign_body(r)
        chain_body = {**sign_body, "seller_signature": r.get("seller_signature"), "buyer_signature": r.get("buyer_signature")}
        try:
            recomputed = _sha256_hex(canonicalize(chain_body).encode("utf-8"))
        except (TypeError, ValueError):
            recomputed = ""
        hash_ok = isinstance(r.get("hash"), str) and r.get("hash") == recomputed
        prev_ok = r.get("prev_hash") == prev
        seller_ok = _verify_jcs_sig(doc.get("seller"), r.get("seller_signature"), sign_body)
        buyer_ok = "ABSENT"
        if r.get("buyer_signature") is not None:
            buyer_ok = "OK" if _verify_jcs_sig(doc.get("buyer"), r.get("buyer_signature"), sign_body) else "FAIL"
        kind_ok = r.get("kind") in ("delivery", "refusal")
        refusal_ok = r.get("kind") != "refusal" or r.get("reason") in ("timeout", "payload_mismatch", "policy_block")
        delivery_ok = r.get("kind") != "delivery" or (isinstance(r.get("response_body"), str) and r.get("reason") is None)
        if not prev_ok or not hash_ok:
            chain_ok = False
        receipts.append({
            "index": i,
            "kind": r.get("kind"),
            "hash": "OK" if hash_ok else "FAIL",
            "prevHash": "OK" if prev_ok else "FAIL",
            "paymentPayloadHash": "OK" if payload_ok else "FAIL",
            "responseBodyHash": "OK" if body_ok else "FAIL",
            "sellerSignature": "OK" if seller_ok else "FAIL",
            "buyerSignature": buyer_ok,
        })
        if not kind_ok or not refusal_ok or not delivery_ok or not payload_ok or not body_ok or not seller_ok or buyer_ok == "FAIL":
            chain_ok = False
        prev = r.get("hash") if isinstance(r.get("hash"), str) else ""

    ok = chain_ok and not seller_pin
    report: Dict[str, Any] = {
        "kind": "x402-signed-delivery-receipt",
        "format": doc.get("format"),
        "ok": ok,
        "verdict": "verified" if ok else "not_verified",
        "chain": "OK" if chain_ok else "FAIL",
        "receipts": receipts,
        "warnings": warnings,
    }
    if seller_pin:
        report["serverKey"] = seller_pin
    return report
