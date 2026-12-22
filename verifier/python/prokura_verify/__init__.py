"""Offline verifier for Prokura Nachweis exports, payment authorisation evidence,
signed daily roots, hourly checkpoints and Merkle inclusion proofs.

Every rule is specified in docs/nachweis-format.md; section numbers in the
comments below (§n) refer to that document.

The only third-party dependency is `cryptography` (for Ed25519).
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from decimal import Decimal
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Union

__all__ = [
    "GENESIS",
    "canonicalize",
    "record_hash",
    "intent_hash",
    "merkle_leaf",
    "merkle_node",
    "record_leaf",
    "merkle_root",
    "inclusion_proof",
    "verify_inclusion",
    "server_key_at",
    "did_key_to_ed25519",
    "ed25519_ok",
    "verify_nachweis",
    "verify_root",
    "verify_proof",
    "verify_authorisation_evidence",
    "verify_acp_approved_state_binding",
    "verify_x402_signed_delivery_receipt",
    "verify_any",
    "RECEIPT_PROFILE",
    "resolve_receipt",
]

GENESIS = "0" * 64

# §3.2: the remaining stored fields, in the object that closes the hashed array.
RECORD_FIELDS = [
    "id", "kind", "refId", "mandateId", "agentId", "principalId", "intentHash",
    "stepUp", "gateState", "rail", "railStatus", "amount", "currency", "payee",
]

# §2.4: optional receipt and submission fields. A present key is hashed, including
# null. An absent key is left out, so records written before these fields still match.
_OPTIONAL_HASH_FIELDS = (
    "requestedBy", "receivedAt", "receivedAtClock", "revocationSeq", "statusAtSubmission",
)


# ---------------------------------------------------------------------------
# RFC 8785 (JSON Canonicalization Scheme)
# ---------------------------------------------------------------------------

def _jcs_string(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20 or 0xD800 <= o <= 0xDFFF:  # control chars, lone surrogates
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_number(x: Any) -> str:
    """ECMAScript Number.prototype.toString, as RFC 8785 requires."""
    if isinstance(x, int):
        if abs(x) <= 2**53:
            return str(x)
        x = float(x)
    if not math.isfinite(x):
        raise ValueError("RFC 8785 forbids NaN and Infinity")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    t = Decimal(repr(abs(x))).normalize().as_tuple()
    digits = "".join(str(d) for d in t.digits)
    k = len(digits)
    n = t.exponent + k  # value = 0.digits * 10^n
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        s = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + s


def _utf16_key(s: str) -> bytes:
    return s.encode("utf-16-be", "surrogatepass")


def canonicalize(value: Any) -> str:
    """Serialize a JSON value per RFC 8785."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, (int, float)):
        return _jcs_number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=_utf16_key)
        return "{" + ",".join(_jcs_string(k) + ":" + canonicalize(value[k]) for k in keys) + "}"
    raise TypeError(f"not a JSON value: {type(value).__name__}")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Hashes
# ---------------------------------------------------------------------------

def record_hash(record: Dict[str, Any]) -> str:
    """§3.2: SHA-256 over the RFC 8785 canonical JSON array
    [prevHash, intent, decision, reasons, railRef, createdAt, remaining-fields].
    Version 2 records add v, mandateSeq, mandatePrevHash and agentName to the
    remaining fields. A field missing from a v1 record is left out (as JavaScript
    drops `undefined`); the v2 fields are null when missing. §2.4 keys are included
    only when present on the record."""
    rest = {k: record[k] for k in RECORD_FIELDS if k in record}
    v = record.get("v")
    if v == 2 and not isinstance(v, bool):
        rest["v"] = 2
        rest["mandateSeq"] = record.get("mandateSeq")
        rest["mandatePrevHash"] = record.get("mandatePrevHash")
        rest["agentName"] = record.get("agentName")
    for k in _OPTIONAL_HASH_FIELDS:
        if k in record:
            rest[k] = record[k]
    arr = [
        record.get("prevHash"),
        record.get("intent"),
        record.get("decision"),
        record.get("reasons"),
        record.get("railRef"),
        record.get("createdAt"),
        rest,
    ]
    return _sha256_hex(canonicalize(arr).encode("utf-8"))


def intent_hash(intent: Dict[str, Any]) -> str:
    """§3.4: "sha256:" + hex SHA-256 of the canonical intent, agentSignature included."""
    return "sha256:" + _sha256_hex(canonicalize(intent).encode("utf-8"))


def merkle_leaf(leaf: bytes) -> bytes:
    """§5: RFC 9162 leaf hash, SHA-256(0x00 || data)."""
    return hashlib.sha256(b"\x00" + leaf).digest()


def merkle_node(left: bytes, right: bytes) -> bytes:
    """§5: RFC 9162 node hash, SHA-256(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def record_leaf(record_hash_hex: str) -> bytes:
    """§5: the leaf of an evidence record is its 32-byte hash (raw bytes of the hex `hash`)."""
    return merkle_leaf(bytes.fromhex(record_hash_hex))


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """§5: Merkle Tree Hash over leaf hashes (RFC 9162 §2.1.1). Empty tree = SHA-256("")."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return merkle_node(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(m: int, leaves: Sequence[bytes]) -> List[bytes]:
    """§5: audit path for leaf m (RFC 9162 §2.1.3.1)."""
    if m < 0 or m >= len(leaves):
        raise IndexError("leaf index out of range")
    if len(leaves) == 1:
        return []
    k = _split(len(leaves))
    if m < k:
        return inclusion_proof(m, leaves[:k]) + [merkle_root(leaves[k:])]
    return inclusion_proof(m - k, leaves[k:]) + [merkle_root(leaves[:k])]


def verify_inclusion(leaf: bytes, index: Any, tree_size: Any, path: Sequence[bytes], root: bytes) -> bool:
    """§5: verify an audit path (RFC 9162 §2.1.3.2)."""
    if isinstance(index, bool) or isinstance(tree_size, bool) or not isinstance(index, int) or not isinstance(tree_size, int):
        return False
    if index < 0 or index >= tree_size:
        return False
    fn, sn, r = index, tree_size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            r = merkle_node(p, r)
            if fn % 2 == 0:
                while fn % 2 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = merkle_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


# ---------------------------------------------------------------------------
# Keys and signatures
# ---------------------------------------------------------------------------

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        i = _B58.find(c)
        if i < 0:
            raise ValueError("invalid base58 character")
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + raw


def did_key_to_ed25519(did: str) -> bytes:
    """did:key:z6Mk... -> 32-byte Ed25519 public key (multicodec 0xed01)."""
    did = did.split("#", 1)[0]
    if not did.startswith("did:key:z"):
        raise ValueError("not a base58btc did:key")
    raw = _b58decode(did[len("did:key:z"):])
    if len(raw) != 34 or raw[0] != 0xED or raw[1] != 0x01:
        raise ValueError("not an Ed25519 did:key")
    return raw[2:]


def _b64url(s: str) -> bytes:
    s = s.strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# RFC 8032: p = 2**255 - 19; L is the prime order of the base point.
_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493

# The eight points of order 1, 2, 4 or 8 on edwards25519, compressed.
# RFC 8032 §8: implementations disagree on signatures that use these as A or R.
# Both verifiers reject them. Encodings also appear in fixtures/ed25519-strict-vectors.json.
_ED25519_SMALL_ORDER = frozenset({
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),  # identity
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),  # order 2
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),  # order 4
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000080"),  # order 4
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),  # order 8
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),  # order 8
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),  # order 8
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),  # order 8
})


# y-coordinates of the small-order points (sign bit cleared). Matching on y alone also
# catches the non-canonical "x = 0 but sign bit set" encodings 01..80 and ec..ff.
_ED25519_SMALL_ORDER_Y = frozenset(e[:31] + bytes([e[31] & 0x7F]) for e in _ED25519_SMALL_ORDER)


def _ed25519_point_rejected(pt: bytes) -> bool:
    """True if the 32-byte encoding is unusable as A or R: wrong length, y >= p, or small-order
    (in any sign-bit variant)."""
    if len(pt) != 32:
        return True
    y = int.from_bytes(pt, "little") & ((1 << 255) - 1)
    return y >= _ED25519_P or (pt[:31] + bytes([pt[31] & 0x7F])) in _ED25519_SMALL_ORDER_Y


def ed25519_ok(pub: bytes, sig_b64url: Optional[str], msg: bytes) -> bool:
    """§3.5: Ed25519 verification as both verifiers implement it.

    RFC 8032 §5.1.3 (reject a point with y >= p), §5.1.7 (reject S >= L), plus
    rejection of the eight small-order points as A or R, then the RFC 8032
    verification equation. Python's `cryptography` library alone accepts some
    torsion forgeries; this wrapper does not.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(sig_b64url, str) or not sig_b64url:
        return False
    if not isinstance(pub, (bytes, bytearray)) or len(pub) != 32:
        return False
    try:
        sig = _b64url(sig_b64url)
    except (ValueError, base64.binascii.Error):
        return False
    if len(sig) != 64:
        return False
    if int.from_bytes(sig[32:], "little") >= _ED25519_L:
        return False
    if _ed25519_point_rejected(bytes(pub)) or _ed25519_point_rejected(sig[:32]):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes(pub)).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# Kept as an alias so older local patches that import _ed25519_ok still work.
_ed25519_ok = ed25519_ok


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

PinnedKeys = Union[None, str, Iterable[str]]

_SELF_ASSERTED = (
    "server key taken from the file itself (self-asserted). Pin it with --server-key: the 'evidence' key "
    "from GET https://api.prokura.network/v1/public/keys, or the 'server' of a signed daily root"
)
# Missing or null top-level proof. Not used for a proof that is present (that stays OK or FAIL).
_EXPORT_PROOF_ABSENT = (
    "export has no top-level proof: subject, credential and the other top-level fields "
    "are not bound by a signature (§3.7)"
)


def _bare(did: str) -> str:
    return did.split("#", 1)[0]


def _pinned_set(pinned: PinnedKeys) -> Optional[Set[str]]:
    if pinned is None:
        return None
    keys = [pinned] if isinstance(pinned, str) else list(pinned)
    keys = [_bare(k.strip()) for k in keys if k and k.strip()]
    return set(keys) or None


def _parse_time(s: Any) -> Optional[float]:
    from datetime import datetime

    if not isinstance(s, str):
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


# §2.4 / §3.8. Integer sequences fit in a IEEE-754 safe integer so both verifiers agree.
_MAX_SEQ = 2**53 - 1
_OFFSET_TIME = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,3})?(Z|[+-](\d{2}):(\d{2}))$"
)
_MONTH_DAYS = (0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
_RECEIPT_KEYS = ("requestedBy", "receivedAt", "receivedAtClock", "revocationSeq")


def _is_seq(n: Any, lo: int) -> bool:
    """A JSON integer in [lo, 2^53-1]. Integral floats are accepted so 1 and 1.0 agree with JavaScript."""
    if isinstance(n, bool) or not isinstance(n, (int, float)):
        return False
    if isinstance(n, float):
        if not math.isfinite(n) or n != math.trunc(n):
            return False
        n = int(n)
    return lo <= n <= _MAX_SEQ


def _leap(year: int) -> bool:
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def _days_from_civil(year: int, month: int, day: int) -> int:
    """Days since 1970-01-01 (Howard Hinnant). year/month/day are a real civil date."""
    year -= 1 if month <= 2 else 0
    era = (year if year >= 0 else year - 399) // 400
    yoe = year - era * 400
    mp = month - 3 if month > 2 else month + 9
    doy = (153 * mp + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _epoch_ms(value: Any) -> Optional[int]:
    """§2.4 time as UTC milliseconds, or None. An offset is applied; the text is not ordered as a string."""
    if not isinstance(value, str):
        return None
    m = _OFFSET_TIME.match(value)
    if not m:
        return None
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    hour, minute, second = int(m.group(4)), int(m.group(5)), int(m.group(6))
    if not 1 <= month <= 12 or not 0 <= hour <= 23 or not 0 <= minute <= 59 or not 0 <= second <= 59:
        return None
    dim = 29 if month == 2 and _leap(year) else _MONTH_DAYS[month]
    if not 1 <= day <= dim:
        return None
    frac = m.group(7)
    millis = int(frac[1:].ljust(3, "0")) if frac else 0
    tz = m.group(8)
    if tz == "Z":
        offset = 0
    else:
        off_h, off_m = int(m.group(9)), int(m.group(10))
        if off_h > 23 or off_m > 59:
            return None
        offset = (1 if tz[0] == "+" else -1) * (off_h * 60 + off_m) * 60 * 1000
    local = _days_from_civil(year, month, day) * 86400000 + ((hour * 60 + minute) * 60 + second) * 1000 + millis
    return local - offset


def _requested_by_ok(value: Any) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= 512 and all(ord(ch) >= 0x20 for ch in value)


def _revocation_shape(record: Dict[str, Any], duplicate: bool) -> str:
    if "requestedBy" in record and not _requested_by_ok(record.get("requestedBy")):
        return "FAIL (requestedBy must be a non-empty string)"
    if "receivedAt" in record:
        received = _epoch_ms(record.get("receivedAt"))
        if received is None:
            return "FAIL (receivedAt is not an ISO 8601 time with an offset)"
        written = _epoch_ms(record.get("createdAt"))
        if written is None:
            return "FAIL (receivedAt cannot be ordered against createdAt)"
        if received > written:
            return "FAIL (receivedAt is after createdAt)"
    if "receivedAtClock" in record and record.get("receivedAtClock") != "operator":
        return 'FAIL (receivedAtClock must be "operator")'
    if "revocationSeq" in record and not _is_seq(record.get("revocationSeq"), 1):
        return "FAIL (revocationSeq must be an integer >= 1)"
    if duplicate:
        return "FAIL (duplicate revocationSeq for this mandate)"
    return "OK"


def _submission_shape(value: Any) -> str:
    if not isinstance(value, dict):
        return "FAIL (statusAtSubmission must be an object)"
    if "readAt" not in value or "revocationSeq" not in value:
        return "FAIL (statusAtSubmission needs readAt and revocationSeq)"
    if _epoch_ms(value.get("readAt")) is None:
        return "FAIL (statusAtSubmission.readAt is not an ISO 8601 time with an offset)"
    if not _is_seq(value.get("revocationSeq"), 0):
        return "FAIL (statusAtSubmission.revocationSeq must be an integer >= 0)"
    return "OK"


def _id_sort(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _omitted_timing(rev: Dict[str, Any]) -> Optional[str]:
    """Absent timing keys, or None when both receivedAt and revocationSeq are present."""
    missing = []
    if "receivedAt" not in rev:
        missing.append("receivedAt")
    if "revocationSeq" not in rev:
        missing.append("revocationSeq")
    return " and ".join(missing) if missing else None


def _apply_revocation_checks(records: Sequence[Any], results: List[Dict[str, Any]]) -> int:
    """§3.8. Shape of optional fields, then LAG when a revocation was received before
    the execution's status read, or at the same instant with a higher sequence.
    A same-mandate revocation that omits receivedAt or revocationSeq is NOT_COMPARED
    when nothing qualifies as LAG. Returns how many execution records are LAG.
    LAG and NOT_COMPARED do not fail the export. An execution's createdAt is not
    compared with readAt."""
    seqs: Dict[Any, List[Any]] = {}
    for record in records:
        if not isinstance(record, dict) or record.get("kind") != "revocation":
            continue
        if not any(k in record for k in _RECEIPT_KEYS):
            continue
        seq = record.get("revocationSeq")
        mandate = record.get("mandateId")
        if _is_seq(seq, 1) and (mandate is None or isinstance(mandate, str)):
            seqs.setdefault(mandate, []).append(seq)
    usable: List[Dict[str, Any]] = []
    for i, record in enumerate(records):
        if not isinstance(record, dict):
            continue
        if record.get("kind") == "revocation" and any(k in record for k in _RECEIPT_KEYS):
            seq = record.get("revocationSeq")
            mandate = record.get("mandateId")
            duplicate = bool(_is_seq(seq, 1) and seqs.get(mandate, []).count(seq) > 1)
            shape = _revocation_shape(record, duplicate)
            results[i]["revocation"] = shape
            if shape == "OK" and "receivedAt" in record and "revocationSeq" in record:
                usable.append(record)
        if record.get("kind") == "execution" and "statusAtSubmission" in record:
            results[i]["revocationRead"] = _submission_shape(record.get("statusAtSubmission"))
    for i, record in enumerate(records):
        if not isinstance(record, dict) or results[i].get("revocationRead") != "OK":
            continue
        status = record["statusAtSubmission"]
        read_at = _epoch_ms(status.get("readAt"))
        seen = status.get("revocationSeq")
        mandate = record.get("mandateId")
        if not isinstance(mandate, str) or read_at is None or not _is_seq(seen, 0):
            continue
        lagged = []
        for rev in usable:
            if rev.get("mandateId") != mandate:
                continue
            got = _epoch_ms(rev.get("receivedAt"))
            seq = rev.get("revocationSeq")
            if got is None or not _is_seq(seq, 1):
                continue
            if got <= read_at and seq > seen:
                lagged.append(rev)
        if lagged:
            lagged.sort(key=lambda rev: (int(rev.get("revocationSeq")), _id_sort(rev.get("id"))))
            rev = lagged[0]
            got = _epoch_ms(rev.get("receivedAt"))
            rid = rev.get("id") if isinstance(rev.get("id"), str) else "?"
            if got == read_at:
                detail = f"equals readAt {status.get('readAt')} and is above revocationSeq {int(seen)}"
            else:
                detail = f"is before readAt {status.get('readAt')} and above revocationSeq {int(seen)}"
            results[i]["revocationRead"] = (
                f"LAG (revocation {rid} seq {int(rev.get('revocationSeq'))} receivedAt {rev.get('receivedAt')} "
                f"{detail})"
            )
            continue
        incomparable = []
        for rev in records:
            if not isinstance(rev, dict) or rev.get("kind") != "revocation" or rev.get("mandateId") != mandate:
                continue
            if _omitted_timing(rev) is not None:
                incomparable.append(rev)
        if not incomparable:
            continue
        incomparable.sort(key=lambda rev: _id_sort(rev.get("id")))
        rev = incomparable[0]
        rid = rev.get("id") if isinstance(rev.get("id"), str) else "?"
        results[i]["revocationRead"] = f"NOT_COMPARED (revocation {rid} omits {_omitted_timing(rev)})"
    return sum(1 for rec in results if str(rec.get("revocationRead", "")).startswith("LAG"))


def server_key_at(keys: Any, created_at: Any, fallback: str) -> str:
    """§4: the key that signed a record: the serverKeys window containing its createdAt, else `server`."""
    t = _parse_time(created_at)
    if not isinstance(keys, list) or t is None:
        return fallback
    for w in keys:
        if not isinstance(w, dict) or not isinstance(w.get("id"), str):
            continue
        start, end = _parse_time(w.get("validFrom")), _parse_time(w.get("validUntil"))
        if start is not None and start <= t and (w.get("validUntil") is None or (end is not None and t < end)):
            return w["id"]
    return fallback


def _key_bytes(did: str) -> Optional[bytes]:
    try:
        return did_key_to_ed25519(did)
    except ValueError:
        return None


def verify_nachweis(doc: Any, server_key: PinnedKeys = None) -> Dict[str, Any]:
    """Verify a Nachweis export ({"format": "nachweis/v1", "records": [...], ...})
    or a bare list of records. `server_key` is one did:key or a list (the published
    key ring). Returns a report; report["ok"] is the verdict.

    An export whose top-level proof is missing or null reports exportProof "ABSENT"
    and a warning, and ok is false even when every record check passed: subject,
    credential and the other top-level fields are not bound. A proof that is present
    is unchanged ("OK" or "FAIL"). A bare list of records is not an export and has
    no exportProof.

    A global prevHash that names no record in this file is link "GAP" when the
    mandate link is intact, and that does not fail ok. The report then carries
    verdict "verified_session" and globalLinksNotCheckable. A contiguous slice
    stays verdict "verified". A prevHash that names a record in the file but is
    not the preceding one, a broken mandate link, and any hash or signature
    failure stay verdict "not_verified".

    Optional §2.4 fields are accepted when absent. When present, a revocation
    record is checked as "revocation" and an execution's statusAtSubmission as
    "revocationRead" (§3.8). A revocation received before that read, or at the
    same instant with a higher revocationSeq, is "LAG". A same-mandate revocation
    that omits receivedAt or revocationSeq is "NOT_COMPARED" when nothing is LAG.
    LAG and NOT_COMPARED do not fail ok. revocationReadsLagging counts LAG only.
    NOT_COMPARED is not the receipt resolver's NOT_CHECKED (§8.4).
    """
    warnings: List[str] = []
    # A bare list is not an export: it has no proof slot. Only a JSON object can be ABSENT.
    is_export = isinstance(doc, dict)
    if isinstance(doc, list):
        records, doc = doc, {}
    else:
        records = doc.get("records")
    if not isinstance(records, list) or not records:
        raise ValueError("no records found")
    if doc and doc.get("format") not in (None, "nachweis/v1"):
        warnings.append(f"unknown format {doc.get('format')!r}")

    pinned = _pinned_set(server_key)
    if isinstance(doc.get("server"), str):
        server: Optional[str] = _bare(doc["server"])
    else:  # a bare list of records: a single pinned key stands in for `server`
        server = next(iter(pinned)) if pinned and len(pinned) == 1 else None
    if server is None:
        warnings.append("no server key: record signatures not checked")
    elif pinned is None:
        warnings.append(_SELF_ASSERTED)

    subject_id = None
    cred = doc.get("credential")
    if isinstance(cred, dict):
        subject_id = (cred.get("credentialSubject") or {}).get("id")

    report: Dict[str, Any] = {}
    failures = 0
    if pinned and server and server not in pinned:
        report["serverKey"] = f"FAIL ({server} is not a pinned key)"
        failures += 1
    if "serverKeys" in doc:
        sk = doc.get("serverKeys")
        listed = isinstance(sk, list) and any(isinstance(k, dict) and k.get("id") == doc.get("server") for k in sk)
        report["serverKeys"] = "OK" if listed else "FAIL (serverKeys does not list the export's server key)"
        if not listed:
            failures += 1

    results = []
    prev_hash: Optional[str] = None
    last_by_mandate: Dict[str, Dict[str, Any]] = {}
    # Hashes present in this file. A prevHash that is not among them leaves the export.
    hashes_in_file = {h for h in (rec.get("hash") for rec in records) if isinstance(h, str)}

    for i, r in enumerate(records):
        res: Dict[str, Any] = {"id": r.get("id"), "kind": r.get("kind"), "decision": r.get("decision")}

        # §3.2: hash
        try:
            res["hash"] = "OK" if record_hash(r) == r.get("hash") else "FAIL"
        except (TypeError, ValueError) as e:
            res["hash"] = f"FAIL ({e})"

        # §3.3: v2 per-mandate chain. Computed first: a global gap is only
        # allowed when this link is intact.
        if r.get("v") == 2 and not isinstance(r.get("v"), bool):
            m = r.get("mandateId")
            last = last_by_mandate.get(m)
            if last is not None:
                ok = r.get("mandatePrevHash") == last.get("hash") and r.get("mandateSeq") == (last.get("mandateSeq") or 0) + 1
                res["mandateLink"] = "OK" if ok else "FAIL"
            elif r.get("mandateSeq") == 1:
                res["mandateLink"] = "OK (genesis)" if r.get("mandatePrevHash") == GENESIS else "FAIL"
            else:
                res["mandateLink"] = "EXTERNAL (earlier records of this mandate are not in this file)"
            last_by_mandate[m] = r

        # §3.3: global chain. The first record of a slice is EXTERNAL, as before.
        # A later prevHash that names no record in this file is GAP when the
        # mandate link is intact, and FAIL when it is not. A prevHash that names
        # a record in this file but is not the preceding record is FAIL.
        prev = r.get("prevHash")
        mandate_ok = str(res.get("mandateLink", "")).startswith("OK")
        if i == 0:
            res["link"] = "OK (genesis)" if prev == GENESIS else "EXTERNAL (chain starts before this file)"
        elif prev == prev_hash:
            res["link"] = "OK"
        elif prev in hashes_in_file:
            res["link"] = "FAIL"
        elif mandate_ok:
            res["link"] = "GAP (global prevHash is not in this export)"
        else:
            res["link"] = "FAIL"
        prev_hash = r.get("hash")

        # §3.5 and §4: Ed25519 over the raw 32-byte hash, by the key valid at createdAt
        if server is not None:
            key = server_key_at(doc.get("serverKeys"), r.get("createdAt"), server)
            if pinned and key not in pinned:
                res["signature"] = f"FAIL (signed by {key}, which is not pinned)"
            else:
                pub = _key_bytes(key)
                try:
                    raw = bytes.fromhex(r.get("hash", ""))
                    res["signature"] = "OK" if pub and len(raw) == 32 and _ed25519_ok(pub, r.get("signature"), raw) else "FAIL"
                except (TypeError, ValueError):
                    res["signature"] = "FAIL"

        # §3.4 and §3.6: intentHash and the agent's own signature over the intent
        intent = r.get("intent")
        if isinstance(intent, dict) and "intentHash" in r:
            res["intentHash"] = "OK" if intent_hash(intent) == r["intentHash"] else "FAIL"
        if isinstance(intent, dict) and intent.get("agentSignature") and intent.get("agentId"):
            unsigned = {k: v for k, v in intent.items() if k != "agentSignature"}
            try:
                agent_pub = did_key_to_ed25519(intent["agentId"])
                res["agentSignature"] = "OK" if _ed25519_ok(agent_pub, intent["agentSignature"], canonicalize(unsigned).encode("utf-8")) else "FAIL"
            except ValueError:
                res["agentSignature"] = "UNSUPPORTED (agentId is not an Ed25519 did:key)"
            if subject_id:
                res["agentIsCredentialSubject"] = "OK" if intent["agentId"] == subject_id else "FAIL"

        results.append(res)

    # §3.8. Counted with the other record failures below, once per record.
    report["revocationReadsLagging"] = _apply_revocation_checks(records, results)
    for res in results:
        if any(str(v).startswith("FAIL") for k, v in res.items() if k not in ("id", "kind", "decision")):
            failures += 1

    report["records"] = results

    # §3.7: export proof = Ed25519 by `server` over JCS(document without "proof").
    # A present proof object is OK or FAIL, exactly as before. Missing or null is
    # ABSENT, and that fails the verdict: the binding is not there to check.
    proof = doc.get("proof") if doc else None
    if isinstance(proof, dict) and isinstance(doc.get("server"), str):
        body = {k: v for k, v in doc.items() if k != "proof"}
        pub = _key_bytes(_bare(doc["server"]))
        ok = bool(pub) and _ed25519_ok(pub, proof.get("signature"), canonicalize(body).encode("utf-8"))
        vm = proof.get("verificationMethod")
        by_server = not isinstance(vm, str) or _bare(vm) == _bare(doc["server"])
        if ok and by_server:
            report["exportProof"] = "OK"
        else:
            report["exportProof"] = "FAIL" if by_server else "FAIL (proof.verificationMethod is not the server key)"
            failures += 1
    elif is_export and proof is None:
        report["exportProof"] = "ABSENT"
        warnings.append(_EXPORT_PROOF_ABSENT)
        failures += 1

    report["warnings"] = warnings
    report["ok"] = failures == 0
    gaps = sum(1 for rec in results if str(rec.get("link", "")).startswith("GAP"))
    report["globalLinksNotCheckable"] = gaps
    if not report["ok"]:
        report["verdict"] = "not_verified"
    elif gaps:
        report["verdict"] = "verified_session"
    else:
        report["verdict"] = "verified"
    return report


_TREE_HEADS = ("merkle-root/v1", "merkle-checkpoint/v1")
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")  # \Z, not $: Python $ matches before a trailing newline, JS $ does not — ports must agree (SEP #329 / prokura-verify#17)


def verify_root(doc: Dict[str, Any], server_key: PinnedKeys = None) -> Dict[str, Any]:
    """§6: a signed daily root (merkle-root/v1) or hourly checkpoint (merkle-checkpoint/v1):
    Ed25519 by `server` over the canonical JSON of the document without "signature"."""
    if not isinstance(doc, dict):
        raise ValueError("not a JSON object")
    warnings: List[str] = []
    if doc.get("format") not in (None,) + _TREE_HEADS:
        warnings.append(f"unknown format {doc.get('format')!r}")
    pinned = _pinned_set(server_key)
    if isinstance(doc.get("server"), str):
        server: Optional[str] = _bare(doc["server"])
    else:
        server = next(iter(pinned)) if pinned and len(pinned) == 1 else None
    if server is None:
        raise ValueError("no server key")
    if pinned is None:
        warnings.append(_SELF_ASSERTED)
    if pinned and server not in pinned:
        sig = f"FAIL ({server} is not a pinned key)"
    else:
        pub = _key_bytes(server)
        body = {k: v for k, v in doc.items() if k != "signature"}
        sig = "OK" if pub and _ed25519_ok(pub, doc.get("signature"), canonicalize(body).encode("utf-8")) else "FAIL"
    return {"format": doc.get("format"), "date": doc.get("date"), "id": doc.get("id"), "root": doc.get("root"),
            "treeSize": doc.get("treeSize"), "signature": sig, "warnings": warnings, "ok": sig == "OK"}


def verify_proof(doc: Dict[str, Any], server_key: PinnedKeys = None, record_hash: Optional[str] = None) -> Dict[str, Any]:
    """§5: an inclusion proof (merkle-proof/v1 with `root`, or merkle-checkpoint-proof/v1 with
    `checkpoint`): the signed tree head verifies and the record's leaf is in it. Pass
    `record_hash` (the `hash` of the record in your Nachweis) to bind the proof to it."""
    if not isinstance(doc, dict):
        raise ValueError("not a JSON object")
    checkpoint = doc.get("format") == "merkle-checkpoint-proof/v1"
    head = doc.get("checkpoint" if checkpoint else "root")
    head_format = "merkle-checkpoint/v1" if checkpoint else "merkle-root/v1"
    if not isinstance(head, dict):
        raise ValueError(f"proof has no {head_format} document")
    signed = verify_root(head, server_key)
    warnings = list(signed["warnings"])
    path = doc.get("auditPath")
    rh = doc.get("recordHash")
    if head.get("format") != head_format:
        inclusion = f"FAIL (expected a {head_format} document)"
    elif not isinstance(rh, str) or not _HEX64.match(rh):
        inclusion = "FAIL (recordHash is not 64 hex)"
    elif not isinstance(head.get("root"), str) or not _HEX64.match(head["root"]):
        inclusion = "FAIL (root is not 64 hex)"
    elif not isinstance(path, list) or not all(isinstance(h, str) and _HEX64.match(h) for h in path):
        inclusion = "FAIL (auditPath must be a list of 64-hex hashes)"
    else:
        ok = verify_inclusion(record_leaf(rh), doc.get("leafIndex"), head.get("treeSize"),
                              [bytes.fromhex(h) for h in path], bytes.fromhex(head["root"]))
        inclusion = "OK" if ok else "FAIL"
    report: Dict[str, Any] = {"format": doc.get("format"), "recordId": doc.get("recordId"), "recordHash": rh,
                              "leafIndex": doc.get("leafIndex"), "treeSize": head.get("treeSize"),
                              "signature": signed["signature"], "inclusion": inclusion}
    if record_hash is not None:
        report["record"] = "OK" if record_hash == rh else "FAIL (proof is for a different record hash)"
    else:
        warnings.append("proof not bound to a record: pass the record's hash (--record-hash) to check it is the one in your Nachweis")
    report["warnings"] = warnings
    report["ok"] = signed["ok"] and inclusion == "OK" and report.get("record", "OK") == "OK"
    return report


_VIEW_TITLE = {"en": "Payment authorisation evidence", "de": "Nachweis der Zahlungsfreigabe"}
_VIEW_FOOTER = {
    "en": "This page is a readable view; the signed record is the evidence.",
    "de": "Diese Seite ist eine Leseansicht; der signierte Datensatz ist der Beleg.",
}
_VIEW_ABSENT = "view is absent; the signed record is the evidence"
_NO_DECISION = object()


def _nested_fail(prefix: str, result: str) -> str:
    if result == "FAIL":
        return f"FAIL ({prefix})"
    if result.startswith("FAIL (") and result.endswith(")"):
        return f"FAIL ({prefix}: {result[6:-1]})"
    return f"FAIL ({prefix})"


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float) and math.isfinite(value):
        return str(value)
    return ""


def _json_or_null(record: Dict[str, Any], key: str) -> Any:
    return record[key] if key in record else None


def _evidence_record(record: Dict[str, Any], server: Optional[str], pinned: Optional[Set[str]],
                     subject_id: Optional[str], decision_id: Any = _NO_DECISION) -> Dict[str, Any]:
    """§9.2: one evidence record inside an authorisation-evidence document."""
    res: Dict[str, Any] = {
        "id": _json_or_null(record, "id"),
        "kind": _json_or_null(record, "kind"),
        "decision": _json_or_null(record, "decision"),
    }
    try:
        res["hash"] = "OK" if record_hash(record) == record.get("hash") else "FAIL"
    except ValueError as exc:
        res["hash"] = f"FAIL ({exc})"
    if not server:
        res["signature"] = "FAIL (no server key)"
    elif pinned and server not in pinned:
        res["signature"] = f"FAIL (signed by {server}, which is not pinned)"
    else:
        pub = _key_bytes(server)
        stored = record.get("hash")
        raw = bytes.fromhex(stored) if isinstance(stored, str) and _HEX64.match(stored) else None
        res["signature"] = "OK" if pub and raw and ed25519_ok(pub, record.get("signature"), raw) else "FAIL"
    intent = record.get("intent")
    intent_obj = isinstance(intent, dict)
    if intent_obj and "intentHash" in record:
        res["intentHash"] = "OK" if intent_hash(intent) == record.get("intentHash") else "FAIL"
    if intent_obj and intent.get("agentSignature") and intent.get("agentId"):
        unsigned = {k: v for k, v in intent.items() if k != "agentSignature"}
        try:
            ok = ed25519_ok(did_key_to_ed25519(str(intent["agentId"])), intent.get("agentSignature"),
                            canonicalize(unsigned).encode("utf-8"))
            res["agentSignature"] = "OK" if ok else "FAIL"
        except ValueError:
            res["agentSignature"] = "UNSUPPORTED (agentId is not an Ed25519 did:key)"
        if subject_id:
            res["agentIsCredentialSubject"] = "OK" if intent.get("agentId") == subject_id else "FAIL"
    if decision_id is not _NO_DECISION:
        ref = _json_or_null(record, "refId")
        res["refId"] = "OK" if ref == decision_id else "FAIL (approval does not refer to this decision)"
    return res


def _chain_result(record: Dict[str, Any], chain: Any) -> str:
    """§9.2: the chain object against the record. The predecessor itself is not in the file."""
    if not isinstance(chain, dict):
        return "FAIL (chain is not an object)"

    def field(key: str) -> Any:
        return chain[key] if key in chain else None

    prev = _json_or_null(record, "prevHash")
    hashed = _json_or_null(record, "hash")
    seq = _json_or_null(record, "mandateSeq")
    mprev = _json_or_null(record, "mandatePrevHash")
    if field("prevHash") != prev:
        return "FAIL (chain.prevHash does not match the record)"
    if field("hash") != hashed:
        return "FAIL (chain.hash does not match the record)"
    version = record.get("v")
    v2 = version == 2 and not isinstance(version, bool)
    if not v2:
        if field("mandateSeq") is not None:
            return "FAIL (chain.mandateSeq is set on a hash version 1 record)"
        if field("mandatePrevHash") is not None:
            return "FAIL (chain.mandatePrevHash is set on a hash version 1 record)"
    else:
        if field("mandateSeq") != seq:
            return "FAIL (chain.mandateSeq does not match the record)"
        if field("mandatePrevHash") != mprev:
            return "FAIL (chain.mandatePrevHash does not match the record)"
        if isinstance(seq, int) and not isinstance(seq, bool) and seq == 1 and mprev != GENESIS:
            return "FAIL (first record of a mandate must link to genesis)"
    stored_prev = field("prevHash")
    if not isinstance(stored_prev, str) or not _HEX64.match(stored_prev):
        return "FAIL (chain.prevHash is not 64 hex)"
    stored_mprev = field("mandatePrevHash")
    if v2 and (not isinstance(stored_mprev, str) or not _HEX64.match(stored_mprev)):
        return "FAIL (chain.mandatePrevHash is not 64 hex)"
    return "OK"


def _mandate_result(credential: Any, record: Dict[str, Any]) -> str:
    if not isinstance(credential, dict):
        return "FAIL (mandate credential is absent)"
    cid = credential.get("id")
    mandate_id = record.get("mandateId")
    if not isinstance(cid, str) or not isinstance(mandate_id, str):
        return "FAIL (mandate is not the one on the record)"
    if cid.startswith("urn:ulid:"):
        cid = cid[len("urn:ulid:"):]
    return "OK" if cid == mandate_id else "FAIL (mandate is not the one on the record)"


def _expect_reason(intent: Any) -> str:
    ref = intent.get("reference") if isinstance(intent, dict) else None
    desc = ref.get("description") if isinstance(ref, dict) else None
    return desc if isinstance(desc, str) and desc.strip() else ""


def _payee_text(payee: Any) -> str:
    if not isinstance(payee, dict):
        return ""
    kind = "IBAN" if payee.get("type") == "iban" else "domain"
    value = payee.get("value") if isinstance(payee.get("value"), str) else ""
    name = payee.get("name")
    suffix = f" ({name})" if isinstance(name, str) and name else ""
    return f"{kind} {value}{suffix}"


def _chain_position(record: Dict[str, Any], lang: str) -> str:
    seq = _json_or_null(record, "mandateSeq")
    mph = _json_or_null(record, "mandatePrevHash")
    prev = _as_text(_json_or_null(record, "prevHash"))
    if seq and mph:
        if lang == "de":
            return (f"Datensatz {_as_text(seq)} dieser Vollmacht. Vorheriger Datensatz {_as_text(mph)}. "
                    f"Ketten-Vorgänger {prev}.")
        return f"Record {_as_text(seq)} of this mandate. Previous record {_as_text(mph)}. Chain previous {prev}."
    if lang == "de":
        return f"Vorgänger {prev}. Dieser Datensatz hat keine laufende Nummer innerhalb der Vollmacht."
    return f"Previous hash {prev}. This record has no per-mandate sequence."


def _daily_sentence(daily: Any, lang: str) -> str:
    no = ("Kein signiertes Tages-Root deckt diesen Datensatz ab." if lang == "de"
          else "No signed daily root covers this record.")
    if not isinstance(daily, dict):
        return no
    root = daily.get("root")
    if not isinstance(root, dict):
        return no
    leaf = _as_text(daily.get("leafIndex"))
    if lang == "de":
        return (f"Signiertes Tages-Root {_as_text(root.get('root'))} für {_as_text(root.get('date'))}, "
                f"Blatt {leaf} von {_as_text(root.get('treeSize'))}.")
    return (f"Signed daily root {_as_text(root.get('root'))} for {_as_text(root.get('date'))}, "
            f"leaf {leaf} of {_as_text(root.get('treeSize'))}.")


def _read_path(obj: Any, parts: Sequence[str]) -> Any:
    cur = obj
    for part in parts:
        if not isinstance(cur, dict) or part not in cur:
            return _MISSING
        cur = cur[part]
    return cur


def _view_result(doc: Dict[str, Any], record: Dict[str, Any]) -> str:
    """§9.3: compare the view fields we recompute. The first difference wins."""
    if "view" not in doc or doc.get("view") is None:
        return "ABSENT"
    view = doc.get("view")
    if not isinstance(view, dict):
        return "DISAGREES (view)"
    credential = doc.get("credential")
    issuer = credential.get("issuer") if isinstance(credential, dict) and isinstance(credential.get("issuer"), str) else ""
    server_key = doc.get("serverKey") if isinstance(doc.get("serverKey"), str) else ""
    verify = f"How to verify yourself: prokura-verify <file> --server-key {server_key}"
    intent = record.get("intent") if isinstance(record.get("intent"), dict) else None
    daily = doc.get("dailyRoot") if "dailyRoot" in doc else None
    for lang in ("en", "de"):
        block = view.get(lang)
        if not isinstance(block, dict):
            return f"DISAGREES ({lang})"
        expect: List[tuple] = [
            (f"{lang}.title", _VIEW_TITLE[lang], ("title",)),
            (f"{lang}.footer", _VIEW_FOOTER[lang], ("footer",)),
            (f"{lang}.mandate.issuer", issuer, ("mandate", "issuer")),
        ]
        if intent is None:
            expect.append((f"{lang}.intent", None, ("intent",)))
        else:
            reason = _expect_reason(intent)
            agent_id = intent.get("agentId") if isinstance(intent.get("agentId"), str) else ""
            agent_name = record.get("agentName") if isinstance(record.get("agentName"), str) else ""
            reference = intent.get("reference") if isinstance(intent.get("reference"), dict) else None
            po = reference.get("po") if reference and isinstance(reference.get("po"), str) else ""
            amount = (f"{intent.get('amount')} {intent.get('currency')}"
                      if isinstance(intent.get("amount"), str) and isinstance(intent.get("currency"), str) else "")
            purpose = intent.get("purpose") if isinstance(intent.get("purpose"), str) else ""
            label = ("Begründung des Agenten:" if lang == "de" else "From your agent:") if reason else ""
            agent = f"{agent_name} ({agent_id})" if agent_name else agent_id
            expect.extend([
                (f"{lang}.intent.agent", agent, ("intent", "agent")),
                (f"{lang}.intent.payee", _payee_text(intent.get("payee")), ("intent", "payee")),
                (f"{lang}.intent.amount", amount, ("intent", "amount")),
                (f"{lang}.intent.purpose", purpose, ("intent", "purpose")),
                (f"{lang}.intent.reasonLabel", label, ("intent", "reasonLabel")),
                (f"{lang}.intent.reason", reason, ("intent", "reason")),
                (f"{lang}.intent.po", po, ("intent", "po")),
            ])
        expect.extend([
            (f"{lang}.recordHash", record.get("hash") if isinstance(record.get("hash"), str) else "", ("recordHash",)),
            (f"{lang}.chainPosition", _chain_position(record, lang), ("chainPosition",)),
            (f"{lang}.dailyRoot", _daily_sentence(daily, lang), ("dailyRoot",)),
            (f"{lang}.verify", verify, ("verify",)),
        ])
        for path, expected, parts in expect:
            got = _read_path(block, parts)
            if got is _MISSING or got != expected:
                return f"DISAGREES ({path})"
    return "OK"


def _view_warning(result: str) -> Optional[str]:
    if result == "OK":
        return None
    if result == "ABSENT":
        return _VIEW_ABSENT
    if result.startswith("DISAGREES (") and result.endswith(")"):
        return f"view {result[11:-1]} does not match the signed record; the signed record is the evidence"
    return f"view {result} does not match the signed record; the signed record is the evidence"


def _check_daily(daily: Any, record: Dict[str, Any], server_key: PinnedKeys) -> Dict[str, Any]:
    if not isinstance(daily, dict):
        return {"result": "FAIL (daily root is not an object)", "warnings": []}
    if daily.get("format") != "merkle-proof/v1":
        return {"result": "FAIL (daily root proof is not a signed daily root)", "warnings": []}
    if daily.get("recordId") != record.get("id"):
        return {"result": "FAIL (daily root proof is for a different record)", "warnings": []}
    if daily.get("recordHash") != record.get("hash"):
        return {"result": "FAIL (daily root proof is for a different record hash)", "warnings": []}
    try:
        proof = verify_proof(daily, server_key, record.get("hash") if isinstance(record.get("hash"), str) else None)
    except ValueError as exc:
        return {"result": f"FAIL ({exc})", "warnings": []}
    warnings = [w for w in proof["warnings"] if w != _SELF_ASSERTED]
    if proof["signature"] != "OK":
        return {"result": _nested_fail("daily root signature", proof["signature"]), "warnings": warnings}
    if proof["inclusion"] != "OK":
        return {"result": _nested_fail("inclusion", proof["inclusion"]), "warnings": warnings}
    return {"result": "OK", "warnings": warnings}


def _evidence_failed(report: Dict[str, Any]) -> bool:
    def bad(value: Any) -> bool:
        return isinstance(value, str) and value.startswith("FAIL")

    record = report["record"]
    if any(bad(v) for k, v in record.items() if k not in ("id", "kind", "decision")):
        return True
    if bad(report["chain"]) or bad(report["dailyRoot"]) or bad(report["mandate"]) or bad(report.get("serverKey")):
        return True
    approval = report["approval"]
    if isinstance(approval, str):
        return bad(approval)
    if isinstance(approval, dict) and any(bad(v) for k, v in approval.items() if k not in ("id", "kind", "decision")):
        return True
    return False


def verify_authorisation_evidence(doc: Any, server_key: PinnedKeys = None) -> Dict[str, Any]:
    """§9: an authorisation-evidence/v1 document. The ``verification`` hint is ignored.

    ``dailyRoot: null`` is NOT_COMPARED and does not fail the document. A view that
    disagrees with the signed record is reported and does not fail it either.
    """
    if not isinstance(doc, dict):
        raise ValueError("not a JSON object")
    record = doc.get("record")
    if not isinstance(record, dict):
        raise ValueError("authorisation evidence has no record")
    warnings: List[str] = []
    pinned = _pinned_set(server_key)
    server = _bare(doc["serverKey"]) if isinstance(doc.get("serverKey"), str) else None
    if server and pinned is None:
        warnings.append(_SELF_ASSERTED)
    credential = doc.get("credential")
    subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
    subject_id = subject.get("id") if isinstance(subject, dict) and isinstance(subject.get("id"), str) else None
    approval_in = doc.get("approval") if "approval" in doc else None
    if approval_in is None:
        approval: Any = None
    elif not isinstance(approval_in, dict):
        approval = "FAIL (approval is not a record)"
    else:
        approval = _evidence_record(approval_in, server, pinned, subject_id, record.get("id"))
    if "dailyRoot" not in doc or doc.get("dailyRoot") is None:
        daily = {"result": "NOT_COMPARED", "warnings": []}
    else:
        daily = _check_daily(doc.get("dailyRoot"), record, server_key)
    for warning in daily["warnings"]:
        if warning not in warnings:
            warnings.append(warning)
    view = _view_result(doc, record)
    view_warning = _view_warning(view)
    if view_warning:
        warnings.append(view_warning)
    report: Dict[str, Any] = {
        "kind": "authorisation-evidence",
        "format": "authorisation-evidence/v1",
        "ok": False,
        "verdict": "not_verified",
        "id": record.get("id"),
        "record": _evidence_record(record, server, pinned, subject_id),
        "chain": _chain_result(record, doc.get("chain")),
        "approval": approval,
        "dailyRoot": daily["result"],
        "view": view,
        "mandate": _mandate_result(credential, record),
        "credentialProof": "NOT_CHECKED",
        "warnings": warnings,
    }
    if pinned and server and server not in pinned:
        report["serverKey"] = f"FAIL ({server} is not a pinned key)"
    report["ok"] = not _evidence_failed(report)
    report["verdict"] = "verified" if report["ok"] else "not_verified"
    return report


def verify_any(doc: Any, server_key: PinnedKeys = None, record_hash: Optional[str] = None) -> Dict[str, Any]:
    """Dispatch on `format`: authorisation evidence, a Nachweis export, a signed root or checkpoint, an inclusion proof, or an interop fixture."""
    f = doc.get("format") if isinstance(doc, dict) else None
    if f == "authorisation-evidence/v1":
        return verify_authorisation_evidence(doc, server_key)
    if f in _TREE_HEADS:
        return {"kind": "tree-head", **verify_root(doc, server_key)}
    if f in ("merkle-proof/v1", "merkle-checkpoint-proof/v1"):
        return {"kind": "proof", **verify_proof(doc, server_key, record_hash)}
    if f == "acp-approved-state-binding/v1":
        from .interop import verify_acp_approved_state_binding
        return verify_acp_approved_state_binding(doc, server_key)
    if f == "x402-signed-delivery-receipt/v1":
        from .interop import verify_x402_signed_delivery_receipt
        return verify_x402_signed_delivery_receipt(doc, server_key)
    return {"kind": "nachweis", **verify_nachweis(doc, server_key)}


# ---------------------------------------------------------------------------
# §8: resolving a receipt_id (VAR/1 `profile: "nachweis/v1"`)
# ---------------------------------------------------------------------------

RECEIPT_PROFILE = "nachweis/v1"
_RECEIPT_BOUNDARY = (
    "recomputes every record reached from the id and derives the intent hash; "
    "no signature, credential, revocation or gate check (run verify_nachweis with a pinned key for signatures)"
)
_DRIFT_FIELDS = ("amount", "currency", "rail")
# §8.2: the kinds that are a decision. The gate writes its decisions as `check` and `pay`
# records; approval, rejection, execution, rail_status, revocation, delegation and expiry
# are events (§2), so an execution whose refId names one of those does not reach a decision.
_DECISION_KINDS = ("check", "pay")
_MISSING = object()


def _same(a: Any, b: Any) -> bool:
    """§8.4: two JSON values are the same when both are absent or their RFC 8785 forms are equal."""
    if a is _MISSING or b is _MISSING:
        return a is _MISSING and b is _MISSING
    return canonicalize(a) == canonicalize(b)


def _payee_value(record: Any) -> Any:
    payee = record.get("payee", _MISSING) if isinstance(record, dict) else _MISSING
    return payee.get("value", _MISSING) if isinstance(payee, dict) else _MISSING


def _derived_intent_matches(record: Dict[str, Any], intent: Any) -> bool:
    stored = record.get("intentHash")
    return isinstance(stored, str) and isinstance(intent, dict) and intent_hash(intent) == stored


def resolve_receipt(export: Any, receipt_id: Any, drift: bool = True) -> Dict[str, Any]:
    """§8: resolve a VAR/1 `receipt_id` against a Nachweis export the holder supplies.

    The id names an execution record. Its hash is recomputed, `refId` is followed to the
    decision and on through every further `refId` inside the export, and each record reached
    is recomputed too (`REF_HASH_MISMATCH`). The intent hash is derived from `decision.intent`
    with §3.4, never taken from a stored string. Drift (§8.4) compares the execution with the
    approved intent; pass `drift=False` to skip that optional layer.

    This does not check server signatures: a record rewritten together with its own `hash`
    recomputes. `verify_nachweis` with a pinned server key catches that."""
    out: Dict[str, Any] = {
        "profile": RECEIPT_PROFILE,
        "receiptId": receipt_id,
        "ok": False,
        "codes": [],
        "record": None,
        "decision": None,
        "reached": [],
        "intent": "NOT_CHECKED",
        "drift": [] if drift else "NOT_CHECKED",
        "boundary": _RECEIPT_BOUNDARY,
    }
    codes: List[str] = out["codes"]
    records = export if isinstance(export, list) else (export.get("records") if isinstance(export, dict) else None)
    if not isinstance(records, list) or not records:
        codes.append("NO_RECORDS")
        return out
    if not isinstance(receipt_id, str) or not _HEX64.match(receipt_id):
        codes.append("INVALID_RECEIPT_ID")
        return out
    objs = [r for r in records if isinstance(r, dict)]
    named = [r for r in objs if r.get("hash") == receipt_id]
    if not named:
        codes.append("RECORD_NOT_FOUND")
        return out
    if len(named) > 1:
        codes.append("AMBIGUOUS_RECORD")
        return out
    ex = named[0]

    # §8.1: the record the id names.
    ex_ok = record_hash(ex) == receipt_id
    out["record"] = {"id": ex.get("id"), "kind": ex.get("kind"), "hash": "MATCH" if ex_ok else "MISMATCH"}
    if not ex_ok:
        codes.append("HASH_MISMATCH")
    if ex.get("kind") != "execution":
        codes.append("UNEXPECTED_KIND")

    # §8.2: every record reached from the id, each one recomputed.
    ref = ex.get("refId")
    hits = [r for r in objs if isinstance(ref, str) and r.get("id") == ref]
    if not hits:
        codes.append("REF_MISSING")
        return out
    if len(hits) > 1:
        codes.append("AMBIGUOUS_REF")
        return out
    dec = hits[0]
    # §8.2: the record the execution's refId names must be a decision.
    ref_kind_ok = dec.get("kind") in _DECISION_KINDS
    ref_mismatch = False
    seen = {ex["id"]} if isinstance(ex.get("id"), str) else set()
    cur: Optional[Dict[str, Any]] = dec
    while cur is not None:
        cur_ok = record_hash(cur) == cur.get("hash")
        ref_mismatch = ref_mismatch or not cur_ok
        out["reached"].append({"id": cur.get("id"), "kind": cur.get("kind"), "hash": "MATCH" if cur_ok else "MISMATCH"})
        if isinstance(cur.get("id"), str):
            seen.add(cur["id"])
        nxt = cur.get("refId")
        if not isinstance(nxt, str):
            break
        if nxt in seen:
            codes.append("REF_CYCLE")
            break
        found = [r for r in objs if r.get("id") == nxt]
        if len(found) > 1:
            codes.append("AMBIGUOUS_REF")
            break
        if not found:
            out["reached"].append({"id": nxt, "kind": None, "hash": "EXTERNAL"})
            break
        cur = found[0]
    if not ref_kind_ok:
        codes.append("UNEXPECTED_REF_KIND")
    if ref_mismatch:
        codes.append("REF_HASH_MISMATCH")
    out["decision"] = {
        "id": dec.get("id"), "kind": dec.get("kind"), "decision": dec.get("decision"),
        "reasons": dec.get("reasons") if isinstance(dec.get("reasons"), list) else [],
        "hash": out["reached"][0]["hash"],
    }

    # §8.3: derive the intent hash from decision.intent; never compare two stored strings.
    approved = dec.get("intent")
    if not isinstance(approved, dict):
        codes.append("INTENT_MISSING")
        out["intent"] = "MISMATCH"
    else:
        intent_ok = _derived_intent_matches(ex, approved) and _derived_intent_matches(dec, approved)
        # §8.3: "intent": null is the absence form (§2), not an intent object to derive from.
        if ex.get("intent") is not None:
            intent_ok = intent_ok and _derived_intent_matches(ex, ex.get("intent"))
        out["intent"] = "MATCH" if intent_ok else "MISMATCH"
        if not intent_ok:
            codes.append("INTENT_HASH_MISMATCH")

    # §8.4: optional drift layer, only against an intent whose hash was derived and matched.
    if drift and out["intent"] == "MATCH":
        for field in _DRIFT_FIELDS:
            if not _same(ex.get(field, _MISSING), approved.get(field, _MISSING)):
                codes.append(field.upper() + "_DRIFT")
                out["drift"].append(field)
        if not _same(_payee_value(ex), _payee_value(approved)):
            codes.append("PAYEE_DRIFT")
            out["drift"].append("payee")

    out["ok"] = not codes
    return out


from .interop import verify_acp_approved_state_binding, verify_x402_signed_delivery_receipt  # noqa: E402
