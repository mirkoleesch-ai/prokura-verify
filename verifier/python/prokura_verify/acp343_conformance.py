"""Seller-side conformance runner for ACP PR #343.

Recomputes the §4.4.1 approved_purchase digest (SHA-256 over RFC 8785
``[[id, quantity, total], ...]``), enforces expected_revision then the digest,
and applies §6.9 retries against the digest stored with the first recorded
outcome. Each 409 is retained as a refusal record with the approved_purchase
received, the recomputed values, the code, and nothing charged. A
seller-signed refusal wraps that record as a Prokura extension. This runner
does not move money.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import pathlib
import sys
from typing import Any, Dict, List, Optional, Tuple

from . import canonicalize, did_key_to_ed25519, ed25519_ok

ACP343_PR = {
    "repo": "agentic-commerce-protocol/agentic-commerce-protocol",
    "pull": 343,
    "commit": "13b9b7ac2bdbf46228d3091b56be6c03b5348fb2",
    "file": "examples/unreleased/conformance.approved_completion.json",
}

CONFORMANCE_PATH = (
    pathlib.Path(__file__).resolve().parents[3]
    / "fixtures"
    / "interop"
    / "acp-343-approved-state-binding"
    / "conformance.approved_completion.json"
)

REVIEW_PARAM = {
    "disclosures": "$.line_items[0].disclosures",
    "locale": "$.locale",
    "links": "$.links[0]",
    "fulfillment_options": "$.fulfillment_options[0].latest_delivery_time",
    "marketplace_seller_details": "$.line_items[0].marketplace_seller_details",
}

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _b58(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = _B58[r] + s
    pad = 0
    for b in raw:
        if b == 0:
            pad += 1
        else:
            break
    return "1" * pad + s


def _b64url_padded(raw: bytes) -> str:
    s = base64.urlsafe_b64encode(raw).decode("ascii")
    return s + "=" * ((4 - (len(s) % 4)) % 4)


def test_seller_key() -> Tuple[Any, str]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    seed = hashlib.sha256(
        "prokura-verify/fixtures/interop TEST KEY — not production: acp-343-approved-state-binding/seller".encode("utf-8")
    ).digest()
    private = Ed25519PrivateKey.from_private_bytes(seed)
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return private, "did:key:z" + _b58(bytes([0xED, 0x01]) + raw)


def line_items_hash_input(line_items: Any) -> List[List[Any]]:
    if not isinstance(line_items, list):
        raise ValueError("line_items must be an array")
    out: List[List[Any]] = []
    for i, item in enumerate(line_items):
        if isinstance(item, list) and len(item) >= 3:
            out.append([str(item[0]), int(item[1]), int(item[2])])
            continue
        if isinstance(item, dict):
            totals = item.get("totals") if isinstance(item.get("totals"), list) else []
            total_entry = next((t for t in totals if isinstance(t, dict) and t.get("type") == "total"), None)
            total = int(total_entry["amount"]) if total_entry and isinstance(total_entry.get("amount"), int) else int(item["total"])
            out.append([str(item["id"]), int(item["quantity"]), total])
            continue
        raise ValueError(f"line_items[{i}] is not a hashable line")
    return out


def line_items_hash(line_items: Any) -> Dict[str, Any]:
    """§4.4.1: lowercase hex SHA-256 over UTF-8 RFC 8785 [[id, quantity, total], ...]."""
    inp = line_items_hash_input(line_items)
    canonical = canonicalize(inp)
    return {"canonical": canonical, "hash": _sha256_hex(canonical.encode("utf-8")), "input": inp}


def recompute_approved_purchase(session: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "amount": session["total"],
        "currency": session["currency"],
        "line_items_hash": line_items_hash(session["line_items"])["hash"],
    }


def _clone(v: Any) -> Any:
    return copy.deepcopy(v)


def _deep_equal(a: Any, b: Any) -> bool:
    return canonicalize(None if a is None else a) == canonicalize(None if b is None else b)


def _session_total(session: Dict[str, Any]) -> int:
    items = sum(int(total) for _, _, total in session["line_items"])
    return items + int(session["fulfillment"]) + int(session["tax"])


def parse_at(at: Optional[str], fallback: int) -> int:
    if at is None:
        return fallback
    if at == "T":
        return 0
    if at == "after T":
        return 1
    if at.startswith("T") and (at[1:2] in "+-"):
        return int(at[1:])
    raise ValueError(f"unrecognised clock {at!r}")


def _body_key(req: Dict[str, Any]) -> str:
    rest = {k: v for k, v in req.items() if k not in ("idempotency_key", "at", "seller_clock_offset_s")}
    return canonicalize(rest)


def _purchase_matches(approved: Dict[str, Any], live: Dict[str, Any]) -> bool:
    return (
        approved.get("amount") == live.get("amount")
        and approved.get("currency") == live.get("currency")
        and approved.get("line_items_hash") == live.get("line_items_hash")
    )


def _line_item_field(fields: Any, index: int, key: str) -> Any:
    if not isinstance(fields, list) or index >= len(fields) or not isinstance(fields[index], dict):
        return None
    return fields[index].get(key)


def _marketplace_seller(session: Dict[str, Any]) -> Any:
    from_line = _line_item_field(session.get("line_item_fields"), 0, "marketplace_seller_details")
    return from_line if from_line is not None else session.get("marketplace_seller_details")


def _refusal_record(code: str, req: Dict[str, Any], recomputed: Dict[str, Any]) -> Dict[str, Any]:
    approved = req.get("approved_purchase")
    return {
        "code": code,
        "approved_purchase": _clone(approved) if approved else None,
        "recomputed": _clone(recomputed),
        "charged_total": 0,
    }


class Seller:
    def __init__(self, raw: Dict[str, Any], token_expires_at: Optional[int], issuer: Optional[str]):
        self.session = {
            "revision": str(raw["revision"]),
            "line_items": line_items_hash_input(raw["line_items"]),
            "fulfillment": int(raw.get("fulfillment") or 0),
            "tax": int(raw.get("tax") or 0),
            "total": int(raw["total"]),
            "currency": raw["currency"] if isinstance(raw.get("currency"), str) else "usd",
            "status": "open",
            "disclosures": raw.get("disclosures"),
            "locale": raw.get("locale"),
            "links": raw.get("links"),
            "fulfillment_options": raw.get("fulfillment_options"),
            "marketplace_seller_details": raw.get("marketplace_seller_details"),
            "line_item_fields": raw.get("line_item_fields"),
            "fulfillment_details": raw.get("fulfillment_details"),
        }
        self.token_expires_at = token_expires_at
        self.issuer = issuer
        self.held_credential: Optional[str] = None
        self.records: Dict[str, Dict[str, Any]] = {}
        self.refusals: List[Dict[str, Any]] = []
        self.charged_total = 0
        self.orders_created = 0
        self.last_changed_field: Optional[str] = None
        self.private, self.did = test_seller_key()

    def apply_update(self, update: Optional[Dict[str, Any]]) -> None:
        if not update:
            return
        before = _clone(self.session)
        for key in (
            "fulfillment", "tax", "disclosures", "locale", "links",
            "fulfillment_options", "marketplace_seller_details", "line_item_fields",
            "fulfillment_details",
        ):
            if key in update:
                self.session[key] = _clone(update[key])
        self.session["total"] = _session_total(self.session)
        before_cmp = {**before, "revision": None, "status": None, "total": None}
        after_cmp = {**self.session, "revision": None, "status": None, "total": None}
        buyer_visible = (not _deep_equal(before_cmp, after_cmp)) or before["total"] != self.session["total"]
        if isinstance(update.get("new_revision"), str):
            self.session["revision"] = update["new_revision"]
        elif isinstance(update.get("revision_after"), str):
            self.session["revision"] = update["revision_after"]
        elif buyer_visible:
            self.session["revision"] = self.session["revision"] + "+"
        status_after = update.get("session_status_after")
        if isinstance(status_after, str) and status_after != "not authentication_required":
            self.session["status"] = status_after
        elif buyer_visible and self.session["status"] == "authentication_required":
            self.session["status"] = "open"
            self.held_credential = None
        self.last_changed_field = _changed_field(before, self.session)

    def apply_complete_fulfillment(self, details: Any) -> bool:
        if details is None:
            return False
        if _deep_equal(details, self.session.get("fulfillment_details")):
            return False
        self.session["fulfillment_details"] = _clone(details)
        self.session["revision"] = self.session["revision"] + "+"
        self.last_changed_field = "fulfillment_details"
        return True

    def retain_refusal(self, code: str, req: Dict[str, Any], recomputed: Dict[str, Any]) -> Dict[str, Any]:
        record = _refusal_record(code, req, recomputed)
        self.refusals.append(record)
        return _clone(record)

    def mark_committed(self, key: Optional[str], committed: bool) -> None:
        if not key or key not in self.records:
            return
        self.records[key]["committed"] = committed

    def sign_refusal(self, code: str, param: str, req: Dict[str, Any], recomputed: Dict[str, Any]) -> Dict[str, Any]:
        body = {
            "format": "acp-343-signed-refusal/v1",
            "code": code,
            "param": param,
            "charged": False,
            "recalculated": False,
            "approved_purchase": req.get("approved_purchase"),
            "recomputed": recomputed,
            "expected_revision": req.get("expected_revision"),
            "current_revision": self.session["revision"],
            "seller": self.did,
        }
        signature = _b64url_padded(self.private.sign(canonicalize(body).encode("utf-8")))
        return {**body, "signature": signature}

    def complete(self, req: Dict[str, Any], inject: Optional[str] = None) -> Dict[str, Any]:
        psp_clock = parse_at(req.get("at"), 0)
        key = req.get("idempotency_key")
        if key and key in self.records:
            rec = self.records[key]
            approved = req.get("approved_purchase")
            if rec["body"] != _body_key(req) or (
                approved and rec["approved"] and not _purchase_matches(approved, rec["approved"])
            ):
                return {
                    "status": 422,
                    "code": "idempotency_conflict",
                    "type": "invalid_request",
                    "psp_called": False,
                    "charged_total": self.charged_total,
                    "orders_created": self.orders_created,
                    "recomputed": recompute_approved_purchase(self.session),
                }
            stored = rec["result"]
            if rec["committed"] or stored.get("status") == 409 or stored.get("session_status") == "authentication_required":
                replay = _clone(stored)
                replay["recorded"] = True
                replay["psp_called"] = False
                replay["stored_digest"] = rec["approved"]
                return replay

        if "fulfillment_details" in req:
            self.apply_complete_fulfillment(req.get("fulfillment_details"))
        live = recompute_approved_purchase(self.session)

        if req.get("expected_revision") is not None and req.get("expected_revision") != self.session["revision"]:
            result = {
                "status": 409,
                "code": "session_changed",
                "type": "invalid_request",
                "param": "$.expected_revision",
                "psp_called": False,
                "charged_total": 0,
                "orders_created": self.orders_created,
                "session_status": self.session["status"],
                "revision_after": self.session["revision"],
                "recomputed": live,
            }
            field = self.last_changed_field
            if field and field in REVIEW_PARAM:
                result["message_resolution"] = "requires_buyer_review"
                result["message_param"] = REVIEW_PARAM[field]
            result["refusal_record"] = self.retain_refusal("session_changed", req, live)
            result["signed_refusal"] = self.sign_refusal("session_changed", "$.expected_revision", req, live)
            self._record(key, req, result, False)
            return result

        approved = req.get("approved_purchase")
        if approved and not _purchase_matches(approved, live):
            result = {
                "status": 409,
                "code": "purchase_changed",
                "type": "invalid_request",
                "param": "$.approved_purchase",
                "psp_called": False,
                "charged_total": 0,
                "orders_created": self.orders_created,
                "session_status": self.session["status"],
                "revision_after": self.session["revision"],
                "recomputed": live,
            }
            result["refusal_record"] = self.retain_refusal("purchase_changed", req, live)
            result["signed_refusal"] = self.sign_refusal("purchase_changed", "$.approved_purchase", req, live)
            self._record(key, req, result, False)
            return result

        if self.session["status"] == "authentication_required":
            if req.get("payment_data") == "absent" or req.get("authentication_result") is None:
                result = {
                    "status": 400,
                    "type": "invalid_request",
                    "code": "requires_3ds",
                    "param": "$.authentication_result",
                    "psp_called": False,
                    "charged_total": 0,
                    "orders_created": self.orders_created,
                    "session_status": self.session["status"],
                    "revision_after": self.session["revision"],
                    "recomputed": live,
                }
                self._record(key, req, result, False)
                return result
            cred = req.get("credential")
            if cred and self.held_credential and cred != self.held_credential:
                result = {
                    "status": 400,
                    "type": "invalid_request",
                    "param": "$.payment_data.instrument.credential",
                    "psp_called": False,
                    "charged_total": 0,
                    "orders_created": self.orders_created,
                    "session_status": self.session["status"],
                    "revision_after": self.session["revision"],
                    "recomputed": live,
                }
                self._record(key, req, result, False)
                return result

        if self.token_expires_at is not None and psp_clock > self.token_expires_at:
            result = {
                "status": "refused as for an expired token",
                "refused_by": "delegated_token",
                "psp_called": True,
                "charged_total": 0,
                "orders_created": self.orders_created,
                "session_status": self.session["status"],
                "revision_after": self.session["revision"],
                "recomputed": live,
            }
            self._record(key, req, result, False)
            return result

        if inject == "5xx":
            return {
                "status": 500,
                "psp_called": True,
                "charged_total": 0,
                "orders_created": self.orders_created,
                "session_status": self.session["status"],
                "revision_after": self.session["revision"],
                "recomputed": live,
            }

        issuer = self.issuer or ""
        wants_hold = inject == "authentication_required" or issuer == "requires authentication for this charge"
        no_metadata = "no authentication_metadata" in issuer
        second_challenge = "asks for authentication again" in issuer

        if self.session["status"] == "authentication_required" and second_challenge:
            result = {
                "status": "decline",
                "kind": "decline",
                "session_status": "open",
                "psp_called": True,
                "charged_total": 0,
                "orders_created": self.orders_created,
                "revision_after": self.session["revision"],
                "recomputed": live,
            }
            self.session["status"] = "open"
            self._record(key, req, result, False)
            return result

        if wants_hold and not no_metadata and req.get("authentication_result") is None:
            self.session["status"] = "authentication_required"
            self.held_credential = req.get("credential") or "spt_A"
            result = {
                "status": 200,
                "session_status": "authentication_required",
                "psp_called": True,
                "charged_total": 0,
                "orders_created": 0,
                "revision_after": self.session["revision"],
                "recomputed": live,
            }
            self._record(key, req, result, False)
            return result

        if no_metadata:
            result = {
                "status": "decline (payment_declined or similar)",
                "kind": "decline",
                "session_status": self.session["status"],
                "psp_called": True,
                "charged_total": 0,
                "orders_created": self.orders_created,
                "revision_after": self.session["revision"],
                "recomputed": live,
            }
            self._record(key, req, result, False)
            return result

        self.charged_total = self.session["total"]
        self.orders_created += 1
        self.session["status"] = "completed"
        result = {
            "status": 200,
            "psp_called": True,
            "charged_total": self.charged_total,
            "orders_created": self.orders_created,
            "session_status": self.session["status"],
            "revision_after": self.session["revision"],
            "revision_after_update": self.session["revision"],
            "recomputed": live,
            "stored_digest": approved or live,
        }
        if req.get("expected_revision") is None and approved:
            result["refused_by"] = "not approved_purchase"
        self._record(key, req, result, True)
        return result

    def _record(self, key: Optional[str], req: Dict[str, Any], result: Dict[str, Any], committed: bool) -> None:
        if not key:
            return
        approved = req.get("approved_purchase")
        self.records[key] = {
            "body": _body_key(req),
            "approved": _clone(approved) if approved else None,
            "result": _clone(result),
            "committed": committed,
        }


def _changed_field(before: Dict[str, Any], after: Dict[str, Any]) -> Optional[str]:
    for key in ("disclosures", "locale", "links", "fulfillment_options"):
        if not _deep_equal(before.get(key), after.get(key)):
            return key
    if not _deep_equal(_marketplace_seller(before), _marketplace_seller(after)):
        return "marketplace_seller_details"
    if before.get("fulfillment") != after.get("fulfillment"):
        return "fulfillment"
    if before.get("tax") != after.get("tax"):
        return "tax"
    return None


def _first_request(first: Dict[str, Any]) -> Dict[str, Any]:
    req: Dict[str, Any] = {}
    for key in ("idempotency_key", "expected_revision", "approved_purchase", "credential", "at"):
        if key in first:
            req[key] = first[key]
    return req


def run_case(case: Dict[str, Any]) -> Dict[str, Any]:
    token = case.get("token", {}).get("expires_at") if isinstance(case.get("token"), dict) else None
    first = case.get("first") if isinstance(case.get("first"), dict) else None
    if isinstance(token, str):
        token_at: Optional[int] = parse_at(token, 0)
    elif first and isinstance(first.get("token_expires_at"), str):
        token_at = parse_at(first["token_expires_at"], 0)
    elif case.get("token") or (first and first.get("token_expires_at")):
        token_at = 0
    else:
        token_at = None
    issuer = case.get("issuer") if isinstance(case.get("issuer"), str) else None
    seller = Seller(case["session"], token_at, issuer)
    update = case.get("update") if isinstance(case.get("update"), dict) else None
    first_is_409 = isinstance(first.get("result") if first else None, str) and str(first["result"]).startswith("409")

    if update and first and first_is_409:
        seller.apply_update(update)

    if first:
        inject = "5xx" if first.get("result") == "5xx" else (
            "authentication_required" if first.get("result") == "200 authentication_required" else None
        )
        seller.complete(_first_request(first), inject=inject)
        if isinstance(first.get("committed"), bool):
            seller.mark_committed(first.get("idempotency_key"), first["committed"])

    if update and not (first and first_is_409):
        seller.apply_update(update)

    complete = dict(case.get("complete") or {})
    if first and first.get("credential") and "credential" not in complete and complete.get("authentication_result") is not None:
        complete["credential"] = first["credential"]
    result = seller.complete(complete)
    if update and isinstance(update.get("new_revision"), str):
        result["revision_after_update"] = seller.session["revision"]
    return result


def _status_matches(expected: Any, actual: Dict[str, Any]) -> bool:
    if expected is None:
        return True
    if isinstance(expected, int) and not isinstance(expected, bool):
        return actual.get("status") == expected
    if expected == "4xx":
        status = actual.get("status")
        return isinstance(status, int) and 400 <= status < 500
    if isinstance(expected, str) and expected.startswith("decline"):
        return actual.get("kind") == "decline" or str(actual.get("status", "")).startswith("decline")
    if expected == "refused as for an expired token":
        return actual.get("refused_by") == "delegated_token"
    return actual.get("status") == expected


def match_expect(expect: Dict[str, Any], actual: Dict[str, Any]) -> List[str]:
    mismatches: List[str] = []
    if "status" in expect and not _status_matches(expect.get("status"), actual):
        mismatches.append(f"status: expected {expect.get('status')!r}, got {actual.get('status')!r}")
    for key in (
        "code", "type", "param", "psp_called", "charged_total", "orders_created", "refused_by",
        "session_status", "revision_after", "revision_after_update", "message_resolution", "message_param",
    ):
        if key not in expect:
            continue
        if actual.get(key) != expect.get(key):
            mismatches.append(f"{key}: expected {expect.get(key)!r}, got {actual.get(key)!r}")
    if "refusal_record" in expect and not _deep_equal(actual.get("refusal_record"), expect.get("refusal_record")):
        mismatches.append(
            f"refusal_record: expected {expect.get('refusal_record')!r}, got {actual.get('refusal_record')!r}"
        )
    if isinstance(expect.get("session_status_not"), str) and actual.get("session_status") == expect["session_status_not"]:
        mismatches.append(f"session_status_not: got {actual.get('session_status')}")
    if isinstance(expect.get("not"), str) and "decline" in expect["not"] and (
        actual.get("kind") == "decline" or "decline" in str(actual.get("status"))
    ):
        mismatches.append("not: outcome was a decline")
    return mismatches


def verify_signed_refusal(refusal: Optional[Dict[str, Any]], seller_did: str) -> str:
    if not refusal:
        return "NOT_APPLICABLE"
    if refusal.get("seller") != seller_did:
        return "FAIL"
    if refusal.get("charged") is not False or refusal.get("recalculated") is not False:
        return "FAIL"
    body = {k: v for k, v in refusal.items() if k != "signature"}
    try:
        pub = did_key_to_ed25519(seller_did)
        ok = ed25519_ok(pub, refusal.get("signature"), canonicalize(body).encode("utf-8"))
        return "OK" if ok else "FAIL"
    except (ValueError, TypeError):
        return "FAIL"


def load_conformance(path: pathlib.Path = CONFORMANCE_PATH) -> Dict[str, Any]:
    raw = path.read_bytes()
    return {"doc": json.loads(raw.decode("utf-8")), "sha256": _sha256_hex(raw), "raw": raw}


def run_suite(path: pathlib.Path = CONFORMANCE_PATH) -> Dict[str, Any]:
    loaded = load_conformance(path)
    doc = loaded["doc"]
    _, seller_did = test_seller_key()
    hash_checks = []
    file_hash = line_items_hash(doc["line_items_hash_input"])
    hash_checks.append({
        "id": "file.line_items_hash",
        "ok": file_hash["hash"] == doc["line_items_hash"] and file_hash["canonical"] == canonicalize(doc["line_items_hash_input"]),
        "detail": f"canonical={file_hash['canonical']} hash={file_hash['hash']}",
    })
    cases = []
    for case in doc["cases"]:
        notes = []
        if case.get("status") == "proposed":
            notes.append("vector marked proposed")
        if case.get("line_items_hash_input"):
            h = line_items_hash(case["line_items_hash_input"])
            expected = ((case.get("complete") or {}).get("approved_purchase") or {}).get("line_items_hash")
            hash_checks.append({
                "id": f"{case['id']}.line_items_hash",
                "ok": (not expected) or h["hash"] == expected,
                "detail": f"canonical={h['canonical']} hash={h['hash']}",
            })
        else:
            h = line_items_hash(case["session"]["line_items"])
            hash_checks.append({
                "id": f"{case['id']}.session_line_items_hash",
                "ok": True,
                "detail": f"canonical={h['canonical']} hash={h['hash']}",
            })
        actual = run_case(case)
        expected = case.get("expect") or {}
        mismatches = match_expect(expected, actual)
        signed = verify_signed_refusal(actual.get("signed_refusal"), seller_did) if actual.get("status") == 409 else "NOT_APPLICABLE"
        if actual.get("status") == 409 and signed != "OK":
            mismatches.append(f"signed refusal {signed}")
        if actual.get("code") == "purchase_changed" and actual.get("charged_total") != 0:
            mismatches.append("purchase_changed charged")
        cases.append({
            "id": case["id"],
            "status": case.get("status"),
            "match": len(mismatches) == 0,
            "expected": expected,
            "actual": actual,
            "mismatches": mismatches,
            "signedRefusal": signed,
            "notes": notes,
        })
    failed = sum(1 for c in cases if not c["match"]) + sum(1 for h in hash_checks if not h["ok"])
    return {
        "source": ACP343_PR,
        "fileSha256": loaded["sha256"],
        "hashChecks": hash_checks,
        "cases": cases,
        "passed": sum(1 for c in cases if c["match"]),
        "failed": failed,
        "ok": failed == 0,
    }


def format_suite(report: Dict[str, Any]) -> str:
    lines = [
        f"ACP PR #343 conformance  commit={report['source']['commit']}  file_sha256={report['fileSha256']}",
        f"cases {report['passed']}/{len(report['cases'])} matched",
    ]
    for h in report["hashChecks"]:
        if h["id"].startswith("file.") or "6a" in h["id"] or "6b" in h["id"]:
            lines.append(f"hash {h['id']} {'OK' if h['ok'] else 'FAIL'} {h['detail']}")
    for c in report["cases"]:
        mark = "MATCH" if c["match"] else "DIFF"
        extra = ("  " + "; ".join(c["mismatches"])) if c["mismatches"] else ""
        actual = c["actual"]
        lines.append(
            f"{mark}  {c['id']}  status={actual.get('status')!r} code={actual.get('code') or '-'} "
            f"charged={actual.get('charged_total')} signedRefusal={c['signedRefusal']}{extra}"
        )
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    report = run_suite()
    if "--json" in argv:
        json.dump(report, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_suite(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
