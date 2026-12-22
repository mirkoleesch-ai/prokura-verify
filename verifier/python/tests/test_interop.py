import json
import pathlib

from prokura_verify import verify_nachweis
from prokura_verify.__main__ import main

FIX = pathlib.Path(__file__).resolve().parents[3] / "fixtures" / "interop"


def fx(directory, name):
    return json.loads((FIX / directory / name).read_text(encoding="utf-8"))


def text(directory, name):
    return (FIX / directory / name).read_text(encoding="utf-8")


def _assert_cli_matches(directory, bundle, verify_file, expect_ok, capsys):
    doc = fx(directory, bundle)
    committed = text(directory, verify_file)
    path = FIX / directory / bundle
    rc = main([str(path), "--server-key", doc["server"], "--json"])
    assert rc == (0 if expect_ok else 1)
    assert json.loads(capsys.readouterr().out) == json.loads(committed)
    report = verify_nachweis(doc, doc["server"])
    assert json.loads(json.dumps({"kind": "nachweis", **report})) == json.loads(committed)


def test_ap2_trucehq_allow_verifies(capsys):
    d = fx("ap2-trucehq-ambiguous-description", "bundle-allow.json")
    assert d["records"][0]["decision"] == "allow"
    assert d["records"][0]["reasons"] == ["OK"]
    assert d["records"][0]["intent"]["reference"]["description"] == "running shoes, size 42, not white, under $120"
    assert d["records"][0]["intent"]["reference"]["item"] == "cream running shoes, size 42"
    assert d["records"][0]["amount"] == "95.00" and d["records"][0]["currency"] == "USD"
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    assert r["exportProof"] == "OK" and r["records"][0]["intentHash"] == "OK"
    _assert_cli_matches("ap2-trucehq-ambiguous-description", "bundle-allow.json", "verify-allow.json", True, capsys)


def test_ap2_trucehq_tampered_description_fails(capsys):
    original = fx("ap2-trucehq-ambiguous-description", "bundle-allow.json")
    d = fx("ap2-trucehq-ambiguous-description", "bundle-tampered-description.json")
    assert d["records"][0]["intent"]["reference"]["description"] == "running shoes, size 42, white or cream, under $120"
    assert d["records"][0]["hash"] == original["records"][0]["hash"]
    assert d["records"][0]["signature"] == original["records"][0]["signature"]
    r = verify_nachweis(d, d["server"])
    assert r["ok"] is False and r["verdict"] == "not_verified"
    assert r["records"][0]["hash"] == "FAIL"
    assert r["records"][0]["intentHash"] == "FAIL"
    assert r["records"][0]["agentSignature"] == "FAIL"
    assert r["exportProof"] == "FAIL"
    _assert_cli_matches(
        "ap2-trucehq-ambiguous-description",
        "bundle-tampered-description.json",
        "verify-tampered-description.json",
        False,
        capsys,
    )


def test_ossf66_signed_refusal_verifies(capsys):
    d = fx("ossf-66-signed-refusal-replay", "refusal-original.json")
    assert d["records"][0]["decision"] == "deny"
    assert d["records"][0]["reasons"] == ["CAP_PER_TX_EXCEEDED"]
    assert d["records"][0]["intent"]["amount"] == "150.00"
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    _assert_cli_matches("ossf-66-signed-refusal-replay", "refusal-original.json", "verify-original.json", True, capsys)


def test_ossf66_mutated_amount_replay_fails(capsys):
    original = fx("ossf-66-signed-refusal-replay", "refusal-original.json")
    d = fx("ossf-66-signed-refusal-replay", "refusal-mutated-amount.json")
    assert d["records"][0]["intent"]["amount"] == "15.00"
    assert d["records"][0]["signature"] == original["records"][0]["signature"]
    assert d["records"][0]["intentHash"] == original["records"][0]["intentHash"]
    assert d["proof"]["signature"] == original["proof"]["signature"]
    r = verify_nachweis(d, d["server"])
    assert r["ok"] is False
    assert r["records"][0]["intentHash"] == "FAIL"
    assert r["records"][0]["signature"] == "FAIL"
    assert r["records"][0]["agentSignature"] == "FAIL"
    _assert_cli_matches(
        "ossf-66-signed-refusal-replay",
        "refusal-mutated-amount.json",
        "verify-mutated-amount.json",
        False,
        capsys,
    )


def test_ossf61_pair_a_same_instant_with_seq_is_lag(capsys):
    d = fx("ossf-61-revocation-tie", "bundle-revocation-tie-a.json")
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    for rec in r["records"]:
        assert rec["hash"] == "OK" and rec["signature"] == "OK"
    assert d["records"][1]["receivedAt"] == d["records"][2]["statusAtSubmission"]["readAt"]
    assert d["records"][1]["revocationSeq"] == 1
    assert r["records"][2]["revocationRead"].startswith("LAG")
    assert r["revocationReadsLagging"] == 1
    _assert_cli_matches("ossf-61-revocation-tie", "bundle-revocation-tie-a.json", "verify-revocation-tie-a.json", True, capsys)


def test_ossf61_pair_b_same_instant_without_seq_is_not_compared(tmp_path, capsys):
    d = fx("ossf-61-revocation-tie", "bundle-revocation-tie-b.json")
    r = verify_nachweis(d, d["server"])
    assert r["ok"], json.dumps(r, indent=2)
    for rec in r["records"]:
        assert rec["hash"] == "OK" and rec["signature"] == "OK"
    assert "revocationSeq" not in d["records"][1]
    assert r["records"][2]["revocationRead"] == "NOT_COMPARED (revocation M1-REVOKE omits revocationSeq)"
    assert r["revocationReadsLagging"] == 0
    _assert_cli_matches("ossf-61-revocation-tie", "bundle-revocation-tie-b.json", "verify-revocation-tie-b.json", True, capsys)
    path = tmp_path / "tie-b.json"
    path.write_text(json.dumps(d), encoding="utf-8")
    assert main([str(path), "--server-key", d["server"]]) == 0
    out = capsys.readouterr().out
    assert "revocationRead=NOT_COMPARED" in out
    assert out.strip().splitlines()[-1] == "VERIFIED"
