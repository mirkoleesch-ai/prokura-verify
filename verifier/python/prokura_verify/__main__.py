"""Command line: python -m prokura_verify FILE [--server-key did:key:...[,did:key:...]] [--record-hash HEX] [--json]"""
from __future__ import annotations

import argparse
import json
import sys

from . import verify_any


def _lag_clause(n: int) -> str:
    noun = "read" if n == 1 else "reads"
    verb = "lags" if n == 1 else "lag"
    return f"{n} revocation {noun} {verb} a revocation received earlier"


def verdict_line(report: dict) -> str:
    """Plain VERIFIED, a session-chain or revocation-read qualification, or NOT VERIFIED.

    Both verified forms are a passing result. The session qualification counts
    global prevHash links whose target is not in this file. The revocation-read
    qualification (§3.8) counts execution records whose recorded status read lags
    a revocation already received. That clause does not change ok.
    """
    lags = report.get("revocationReadsLagging") or 0
    lag = _lag_clause(lags) if isinstance(lags, int) and not isinstance(lags, bool) and lags > 0 else ""
    if report.get("verdict") == "verified_session":
        n = report.get("globalLinksNotCheckable") or 0
        noun = "link" if n == 1 else "links"
        base = f"VERIFIED (session chain; {n} global {noun} not checkable in this export"
        return f"{base}; {lag})" if lag else base + ")"
    if report.get("ok"):
        return f"VERIFIED ({lag})" if lag else "VERIFIED"
    return "NOT VERIFIED"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="prokura-verify",
        description="Verify a Prokura Nachweis, authorisation evidence, signed daily root, hourly checkpoint or inclusion proof offline.",
    )
    p.add_argument("file", help="nachweis/v1, authorisation-evidence/v1, merkle-root/v1, merkle-checkpoint/v1, merkle-proof/v1, merkle-checkpoint-proof/v1, acp-approved-state-binding/v1 or x402-signed-delivery-receipt/v1 JSON")
    p.add_argument("--server-key", help="pin the server key (did:key:z6Mk...); after a rotation, the key ring comma-separated")
    p.add_argument("--record-hash", help="for an inclusion proof: the hash of the record in your Nachweis")
    p.add_argument("--json", action="store_true", help="print the full report as JSON")
    a = p.parse_args(argv)
    keys = [k.strip() for k in a.server_key.split(",") if k.strip()] if a.server_key else None
    try:
        with open(a.file, encoding="utf-8") as f:
            doc = json.load(f)
        report = verify_any(doc, keys, a.record_hash)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(report, indent=2))
    else:
        for w in report.get("warnings", []):
            print(f"warning: {w}")
        if report["kind"] == "nachweis":
            for r in report["records"]:
                checks = " ".join(f"{k}={v.split(' ')[0]}" for k, v in r.items() if k not in ("id", "kind", "decision"))
                print(f"{r['id']}  {r['kind']:<9} {str(r['decision']):<8} {checks}")
            for label, key in (("server key", "serverKey"), ("server keys", "serverKeys"), ("export proof", "exportProof")):
                if key in report:
                    print(f"{label}: {report[key]}")
        elif report["kind"] == "authorisation-evidence":
            def line(r):
                checks = " ".join(f"{k}={str(v).split(' ')[0]}" for k, v in r.items() if k not in ("id", "kind", "decision"))
                cell = lambda v: "null" if v is None else str(v)
                return f"{cell(r.get('id'))}  {cell(r.get('kind')):<9} {cell(r.get('decision')):<8} {checks}"

            print(line(report["record"]))
            print(f"chain: {report['chain']}")
            approval = report["approval"]
            if approval is None:
                print("approval: none")
            elif isinstance(approval, str):
                print(f"approval: {approval}")
            else:
                print(f"approval: {line(approval)}")
            print(f"daily root: {report['dailyRoot']}")
            print(f"view: {report['view']}")
            print(f"mandate: {report['mandate']}")
            print(f"credential proof: {report['credentialProof']}")
            if "serverKey" in report:
                print(f"server key: {report['serverKey']}")
        elif report["kind"] == "proof":
            rec = f" record={report['record']}" if "record" in report else ""
            print(f"proof {report['format']} record={report['recordId']} leaf={report['leafIndex']}/{report['treeSize']} "
                  f"signature={report['signature']} inclusion={report['inclusion']}{rec}")
        elif report["kind"] == "acp-approved-state-binding":
            print(f"{report['format']} vector={report['vector']} canonical={report['canonical']} "
                  f"approvedStateHash={report['approvedStateHash']} buyerSignature={report['buyerSignature']} "
                  f"liveSessionHash={report['liveSessionHash']} binding={report['binding']} outcome={report['outcome']} "
                  f"sellerSignature={report['sellerSignature']}")
            if "serverKey" in report:
                print(f"server key: {report['serverKey']}")
        elif report["kind"] == "x402-signed-delivery-receipt":
            for r in report["receipts"]:
                print(f"receipt {r['index']}  {str(r['kind']):<9} hash={r['hash']} prevHash={r['prevHash']} "
                      f"paymentPayloadHash={r['paymentPayloadHash']} responseBodyHash={r['responseBodyHash']} "
                      f"sellerSignature={r['sellerSignature']} buyerSignature={r['buyerSignature']}")
            print(f"chain: {report['chain']}")
            if "serverKey" in report:
                print(f"server key: {report['serverKey']}")
        else:
            print(f"{report['format'] or 'root'} {report['id'] or report['date']} treeSize={report['treeSize']} signature={report['signature']}")
        print(verdict_line(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
