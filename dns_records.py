#!/usr/bin/env python3
"""Generate SPF, DKIM and DMARC DNS records, and DKIM key pairs.

Usage:
    python dns_records.py spf   --domain example.com --ip4 203.0.113.10 --include _spf.google.com
    python dns_records.py dkim  --domain example.com --selector s1
    python dns_records.py dmarc --domain example.com --policy none --rua dmarc@example.com
"""
import argparse
import base64
import os
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

TXT_CHUNK = 255  # a single DNS TXT string may not exceed 255 bytes


def txt_value(value: str) -> str:
    """Split a long TXT value into quoted 255-byte strings (as DNS zone files expect)."""
    chunks = [value[i:i + TXT_CHUNK] for i in range(0, len(value), TXT_CHUNK)]
    return " ".join(f'"{c}"' for c in chunks)


def zone_line(name: str, value: str) -> str:
    return f"{name}. IN TXT {txt_value(value)}"


def build_spf(ip4=(), ip6=(), include=(), mx=False, policy="softfail") -> str:
    qualifier = {"fail": "-all", "softfail": "~all", "neutral": "?all"}[policy]
    terms = ["v=spf1"]
    terms += ["mx"] if mx else []
    terms += [f"ip4:{ip}" for ip in ip4]
    terms += [f"ip6:{ip}" for ip in ip6]
    terms += [f"include:{d}" for d in include]
    terms.append(qualifier)
    record = " ".join(terms)
    # RFC 7208 §4.6.4: at most 10 DNS-querying terms (include, mx, a, ptr, exists, redirect)
    lookups = len(include) + (1 if mx else 0)
    if lookups > 10:
        raise ValueError(f"SPF would need {lookups} DNS lookups; the limit is 10")
    return record


def build_dmarc(policy="none", rua=None, ruf=None, pct=100, adkim="r", aspf="r",
                subdomain_policy=None) -> str:
    parts = ["v=DMARC1", f"p={policy}"]
    if subdomain_policy:
        parts.append(f"sp={subdomain_policy}")
    if rua:
        parts.append("rua=" + ",".join(f"mailto:{a}" for a in rua))
    if ruf:
        parts.append("ruf=" + ",".join(f"mailto:{a}" for a in ruf))
    parts += [f"pct={pct}", f"adkim={adkim}", f"aspf={aspf}"]
    return "; ".join(parts)


def generate_dkim_keypair(out_dir: str, selector: str, bits: int = 2048):
    """Create an RSA key pair; return (private_path, public_b64)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    os.makedirs(out_dir, exist_ok=True)

    private_path = os.path.join(out_dir, f"{selector}.private.pem")
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    # 0o600: the private key must never be readable by other users
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)

    public_der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    public_b64 = base64.b64encode(public_der).decode()
    with open(os.path.join(out_dir, f"{selector}.public.txt"), "w") as f:
        f.write(public_b64 + "\n")
    return private_path, public_b64


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("spf", help="build an SPF record")
    s.add_argument("--domain", required=True)
    s.add_argument("--ip4", action="append", default=[])
    s.add_argument("--ip6", action="append", default=[])
    s.add_argument("--include", action="append", default=[])
    s.add_argument("--mx", action="store_true")
    s.add_argument("--policy", choices=["fail", "softfail", "neutral"], default="softfail")

    d = sub.add_parser("dkim", help="generate a DKIM key pair and its DNS record")
    d.add_argument("--domain", required=True)
    d.add_argument("--selector", default="s1")
    d.add_argument("--bits", type=int, default=2048, choices=[1024, 2048, 4096])
    d.add_argument("--out", default="keys")

    m = sub.add_parser("dmarc", help="build a DMARC record")
    m.add_argument("--domain", required=True)
    m.add_argument("--policy", choices=["none", "quarantine", "reject"], default="none")
    m.add_argument("--sp", choices=["none", "quarantine", "reject"])
    m.add_argument("--rua", action="append", default=[])
    m.add_argument("--ruf", action="append", default=[])
    m.add_argument("--pct", type=int, default=100)
    m.add_argument("--adkim", choices=["r", "s"], default="r")
    m.add_argument("--aspf", choices=["r", "s"], default="r")

    a = p.parse_args(argv)

    if a.cmd == "spf":
        print(zone_line(a.domain, build_spf(a.ip4, a.ip6, a.include, a.mx, a.policy)))
    elif a.cmd == "dkim":
        path, pub = generate_dkim_keypair(a.out, a.selector, a.bits)
        print(f"Private key: {path} (keep secret, mode 600)", file=sys.stderr)
        print(zone_line(f"{a.selector}._domainkey.{a.domain}", f"v=DKIM1; k=rsa; p={pub}"))
    else:
        print(zone_line(f"_dmarc.{a.domain}", build_dmarc(
            a.policy, a.rua, a.ruf, a.pct, a.adkim, a.aspf, a.sp)))


if __name__ == "__main__":
    main()
