import hashlib
import json
import pathlib

from prokura_verify import canonicalize
from prokura_verify.acp343_conformance import (
    ACP343_PR,
    CONFORMANCE_PATH,
    line_items_hash,
    load_conformance,
    run_case,
    run_suite,
    test_seller_key as seller_key,
    verify_signed_refusal,
)

FIX = pathlib.Path(__file__).resolve().parents[3] / "fixtures" / "interop" / "acp-343-approved-state-binding"


def test_acp343_conformance_file_is_the_pr_head_vector_set():
    loaded = load_conformance()
    assert ACP343_PR["commit"] == "fcc0bfa825e0e8c9b40a7d783d2e1ab298da5b30"
    assert loaded["sha256"] == hashlib.sha256(CONFORMANCE_PATH.read_bytes()).hexdigest()
    assert len(loaded["doc"]["cases"]) == 30
    assert loaded["doc"]["line_items_hash"] == "ebad893fef0800e76ca809a7fad2ef14f37aba1ab54876d1efbcda88e4fe0cba"


def test_acp343_line_items_hash_is_jcs_sha256():
    cap = line_items_hash([["cap", 1, 3000]])
    assert cap["canonical"] == '[["cap",1,3000]]'
    assert cap["hash"] == "ebad893fef0800e76ca809a7fad2ef14f37aba1ab54876d1efbcda88e4fe0cba"
    two = line_items_hash([["li_café/1", 1, 3000], ["li_2", 2, 500]])
    assert two["canonical"] == '[["li_café/1",1,3000],["li_2",2,500]]'
    assert two["hash"] == "786e4006c1b8b8d3f66914975e37286d698de73566fde5a5d798008300a2be8a"
    ascii_hash = hashlib.sha256(b'[["li_caf\\u00e9/1",1,3000],["li_2",2,500]]').hexdigest()
    assert ascii_hash == "73f38c0ee400682513e79d4d9263289ded3b9f6b938b435425a808a9da1ad729"
    assert two["hash"] != ascii_hash


def test_acp343_every_conformance_vector_matches():
    report = run_suite()
    assert len(report["cases"]) == 30
    failed = [{"id": c["id"], "mismatches": c["mismatches"]} for c in report["cases"] if not c["match"]]
    assert failed == []
    assert report["ok"] is True
    assert report["passed"] == 30


def test_acp343_purchase_changed_wraps_signed_refusal():
    doc = load_conformance()["doc"]
    partial = next(c for c in doc["cases"] if c["id"] == "1-partial-amount")
    actual = run_case(partial)
    assert actual["status"] == 409
    assert actual["code"] == "purchase_changed"
    assert actual["charged_total"] == 0
    assert actual["psp_called"] is False
    refusal = actual["signed_refusal"]
    assert refusal["charged"] is False and refusal["recalculated"] is False
    assert refusal["approved_purchase"]["amount"] == 3000
    assert refusal["recomputed"]["amount"] == 3490
    _, did = seller_key()
    assert verify_signed_refusal(refusal, did) == "OK"
    tampered = dict(refusal)
    tampered["charged"] = True
    assert verify_signed_refusal(tampered, did) == "FAIL"


def test_acp343_retry_compares_stored_digest_not_live_session():
    doc = load_conformance()["doc"]
    retry = next(c for c in doc["cases"] if c["id"] == "3a-retry-after-commit")
    actual = run_case(retry)
    assert actual["status"] == 200
    assert actual["charged_total"] == 3490
    assert actual["psp_called"] is False
    assert actual["recorded"] is True
    assert actual["stored_digest"]["amount"] == 3490
    # After the lost response the live session gained tax (3490 + 276). A live
    # recompute would refuse; the retry returns the recorded 3490 instead.
    assert retry["update"]["tax"] == 276
    assert retry["session"]["total"] + retry["update"]["tax"] == 3766


def test_acp343_expected_revision_before_digest():
    doc = load_conformance()["doc"]
    both = next(c for c in doc["cases"] if c["id"] == "2a-shipping-changed-both-stale")
    actual = run_case(both)
    assert actual["status"] == 409
    assert actual["code"] == "session_changed"
    assert actual["param"] == "$.expected_revision"


def test_existing_acp343_signed_state_fixtures_use_the_earlier_digest():
    canonical = json.loads((FIX / "canonical-approved-state.json").read_text(encoding="utf-8"))
    spec_hash = line_items_hash(canonical["approved_state"]["line_items"])["hash"]
    assert canonical["approved_state_hash"] != "sha256:" + spec_hash
    assert canonicalize(canonical["approved_state"]) == canonical["canonical"]
