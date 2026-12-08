#!/usr/bin/env python3
"""Parse an email's raw headers and summarise SPF, DKIM and DMARC results.

Usage:
    python check_auth.py samples/pass.eml
    cat message.eml | python check_auth.py --json
    python check_auth.py message.eml --verify-dkim --pubkey keys/s1.public.txt
"""
import argparse
import json
import re
import sys
from email import policy
from email.parser import BytesHeaderParser

# Common two-label public suffixes. For production use the full Public Suffix List.
TWO_LABEL_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "com.au", "co.in", "co.jp", "com.br"}


def org_domain(domain: str) -> str:
    labels = domain.lower().strip(".").split(".")
    n = 3 if ".".join(labels[-2:]) in TWO_LABEL_SUFFIXES else 2
    return ".".join(labels[-n:])


def aligned(a: str, b: str, strict=False) -> bool:
    if not a or not b:
        return False
    a, b = a.lower(), b.lower()
    return a == b if strict else org_domain(a) == org_domain(b)


def domain_of(address: str) -> str:
    m = re.search(r"@([A-Za-z0-9.-]+)", address or "")
    return m.group(1).lower() if m else ""


def parse_authentication_results(value: str) -> dict:
    """Parse one Authentication-Results header (RFC 8601) into {method: {result, props}}."""
    value = re.sub(r"\([^)]*\)", "", " ".join(value.split()))  # drop comments, unfold
    authserv, *resinfos = [p.strip() for p in value.split(";")]
    out = {"authserv_id": authserv.split()[0] if authserv else ""}
    for info in resinfos:
        m = re.match(r"(\w+)=(\w+)(.*)", info)
        if not m:
            continue
        method, result, rest = m.groups()
        props = dict(re.findall(r"([\w.-]+)=([^\s;]+)", rest))
        out.setdefault(method.lower(), {"result": result.lower(), "props": props})
    return out


def published_policy(msg) -> str:
    """DMARC policy is usually only in a comment, e.g. 'dmarc=pass (p=REJECT sp=NONE)'."""
    for h in msg.get_all("Authentication-Results", []):
        m = re.search(r"dmarc=\w+\s*\([^)]*\bp=(\w+)", str(h), re.I)
        if m:
            return m.group(1).lower()
    return ""


def analyse(raw: bytes) -> dict:
    msg = BytesHeaderParser(policy=policy.default).parsebytes(raw)
    from_domain = domain_of(str(msg.get("From", "")))
    return_path = domain_of(str(msg.get("Return-Path", "")))

    ar = {}
    for h in msg.get_all("Authentication-Results", []):
        for method, data in parse_authentication_results(str(h)).items():
            ar.setdefault(method, data)

    spf, dkim, dmarc = ar.get("spf"), ar.get("dkim"), ar.get("dmarc")
    spf_domain = domain_of(spf["props"].get("smtp.mailfrom", "")) if spf else return_path
    dkim_domain = (dkim["props"].get("header.d", "") if dkim else "").lower()
    if not dkim_domain:
        sig = str(msg.get("DKIM-Signature", ""))
        dkim_domain = (re.search(r"\bd=([^;\s]+)", sig) or [None, ""])[1].lower()

    spf_res = spf["result"] if spf else "none"
    dkim_res = dkim["result"] if dkim else "none"
    spf_ok = spf_res == "pass" and aligned(spf_domain, from_domain)
    dkim_ok = dkim_res == "pass" and aligned(dkim_domain, from_domain)
    computed = "pass" if (spf_ok or dkim_ok) else "fail"

    findings = []
    if not ar:
        findings.append("No Authentication-Results header: this message was not checked by the receiving server.")
    if spf_res == "pass" and not aligned(spf_domain, from_domain):
        findings.append(f"SPF passed for {spf_domain or '?'} but does not align with From domain {from_domain}.")
    if dkim_res == "pass" and not aligned(dkim_domain, from_domain):
        findings.append(f"DKIM passed for d={dkim_domain or '?'} but does not align with From domain {from_domain}.")
    if dmarc and dmarc["result"] != computed:
        findings.append(f"Server reported dmarc={dmarc['result']} but alignment analysis gives {computed}.")
    if from_domain and return_path and not aligned(return_path, from_domain):
        findings.append(f"Return-Path domain ({return_path}) differs from From domain ({from_domain}): possible spoofing or third-party sender.")
    if not msg.get("DKIM-Signature"):
        findings.append("Message carries no DKIM-Signature header.")

    return {
        "from_domain": from_domain,
        "return_path_domain": return_path,
        "authserv_id": next((d["authserv_id"] for d in [ar] if "authserv_id" in d), ""),
        "spf": {"result": spf_res, "domain": spf_domain, "aligned": aligned(spf_domain, from_domain)},
        "dkim": {"result": dkim_res, "domain": dkim_domain, "aligned": aligned(dkim_domain, from_domain)},
        "dmarc": {"reported": dmarc["result"] if dmarc else "none",
                  "policy": published_policy(msg),
                  "computed": computed},
        "received_spf": str(msg.get("Received-SPF", "")).split(" ")[0] or None,
        "hops": len(msg.get_all("Received", [])),
        "findings": findings,
    }


def render(r: dict) -> str:
    mark = lambda ok: "ALIGNED" if ok else "not aligned"
    lines = [
        f"From domain        : {r['from_domain']}",
        f"Return-Path domain : {r['return_path_domain'] or '-'}",
        f"Received hops      : {r['hops']}",
        "",
        f"SPF   {r['spf']['result']:<10} domain={r['spf']['domain'] or '-':<24} {mark(r['spf']['aligned'])}",
        f"DKIM  {r['dkim']['result']:<10} d={r['dkim']['domain'] or '-':<26} {mark(r['dkim']['aligned'])}",
        f"DMARC reported={r['dmarc']['reported']} computed={r['dmarc']['computed']} policy={r['dmarc']['policy'] or '-'}",
        "",
    ]
    lines += ([f"! {f}" for f in r["findings"]] or ["No issues found."])
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("file", nargs="?", help="raw email / header file (default: stdin)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--verify-dkim", action="store_true", help="re-verify the DKIM signature locally")
    p.add_argument("--pubkey", help="base64 public key file (otherwise DNS is queried via dig)")
    a = p.parse_args(argv)

    raw = open(a.file, "rb").read() if a.file else sys.stdin.buffer.read()
    report = analyse(raw)
    if a.verify_dkim:
        import base64
        from dkim_sign import verify
        der = base64.b64decode(open(a.pubkey).read().strip()) if a.pubkey else None
        report["dkim_local_verification"] = dict(zip(("result", "detail"), verify(raw, der)))
    print(json.dumps(report, indent=2) if a.json else render(report))
    if a.verify_dkim and not a.json:
        v = report["dkim_local_verification"]
        print(f"Local DKIM check   : {v['result']} ({v['detail']})")


if __name__ == "__main__":
    main()
