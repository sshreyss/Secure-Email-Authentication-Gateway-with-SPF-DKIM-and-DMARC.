#!/usr/bin/env python3
"""Sign and verify emails with DKIM (RFC 6376, rsa-sha256, relaxed/relaxed).

Usage:
    python dkim_sign.py sign   --domain example.com --selector s1 --key keys/s1.private.pem < msg.eml > signed.eml
    python dkim_sign.py verify --pubkey keys/s1.public.txt < signed.eml     # offline key
    python dkim_sign.py verify < signed.eml                                  # looks up DNS via `dig`
"""
import argparse
import base64
import hashlib
import re
import subprocess
import sys
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

DEFAULT_SIGNED = ["from", "to", "subject", "date", "message-id", "mime-version"]


# ---------- message handling ----------
def split_message(raw: bytes):
    """Return ([(name, raw_value_with_folds)], body_bytes). Normalises line endings to CRLF."""
    raw = re.sub(rb"\r?\n", b"\r\n", raw)
    head, _, body = raw.partition(b"\r\n\r\n")
    headers, current = [], None
    for line in head.split(b"\r\n"):
        if line[:1] in (b" ", b"\t") and current:
            current[1] += b"\r\n" + line
        else:
            name, _, value = line.partition(b":")
            current = [name.decode("ascii"), value]
            headers.append(current)
    return [(n, v) for n, v in headers], body


# ---------- relaxed canonicalisation (RFC 6376 §3.4) ----------
def canon_header(name: str, value: bytes) -> bytes:
    value = re.sub(rb"\r\n(?=[ \t])", b"", value)          # unfold
    value = re.sub(rb"[ \t]+", b" ", value).strip(b" \t")   # collapse + trim WSP
    return name.lower().encode() + b":" + value + b"\r\n"


def canon_body(body: bytes) -> bytes:
    lines = [re.sub(rb"[ \t]+", b" ", l).rstrip(b" ") for l in body.split(b"\r\n")]
    while lines and lines[-1] == b"":
        lines.pop()
    return b"\r\n".join(lines) + b"\r\n" if lines else b""


def body_hash(body: bytes) -> str:
    return base64.b64encode(hashlib.sha256(canon_body(body)).digest()).decode()


def select_headers(headers, names):
    """Pick headers for the h= list, bottom-up, one instance per repeated name (RFC 6376 §5.4.2)."""
    pool = list(headers)
    chosen = []
    for want in names:
        for i in range(len(pool) - 1, -1, -1):
            if pool[i][0].lower() == want.lower():
                chosen.append(pool.pop(i))
                break
    return chosen


def signing_input(chosen, sig_name: str, sig_value: bytes) -> bytes:
    data = b"".join(canon_header(n, v) for n, v in chosen)
    return data + canon_header(sig_name, sig_value).rstrip(b"\r\n")  # last header: no trailing CRLF


def fold(tag_string: str, width: int = 70) -> str:
    out, line = [], ""
    for token in re.findall(r"[^ ]+ ?", tag_string):
        if len(line) + len(token) > width:
            out.append(line)
            line = ""
        line += token
    out.append(line)
    return "\r\n\t".join(out)


# ---------- sign ----------
def sign(raw: bytes, domain: str, selector: str, private_pem: bytes, signed=DEFAULT_SIGNED) -> bytes:
    headers, body = split_message(raw)
    present = [h for h in signed if any(n.lower() == h for n, _ in headers)]
    if "from" not in present:
        raise ValueError("message has no From header; DKIM requires it to be signed")
    # Over-sign (list a header one extra time) so nobody can append a second Subject/From later.
    h_list = present + [h for h in ("from", "subject") if h in present]

    tags = (f"v=1; a=rsa-sha256; c=relaxed/relaxed; d={domain}; s={selector}; "
            f"t={int(time.time())}; h={':'.join(h_list)}; bh={body_hash(body)}; b=")
    chosen = select_headers(headers, h_list)
    key = serialization.load_pem_private_key(private_pem, password=None)
    sig = key.sign(signing_input(chosen, "DKIM-Signature", b" " + tags.encode()),
                   padding.PKCS1v15(), hashes.SHA256())
    value = fold(tags + base64.b64encode(sig).decode())
    return b"DKIM-Signature: " + value.encode() + b"\r\n" + raw_crlf(raw)


def raw_crlf(raw: bytes) -> bytes:
    return re.sub(rb"\r?\n", b"\r\n", raw)


# ---------- verify ----------
def parse_tags(value: str) -> dict:
    tags = {}
    for part in re.sub(r"\s+", " ", value).split(";"):
        if "=" in part:
            k, _, v = part.partition("=")
            tags[k.strip()] = v.strip().replace(" ", "")
    return tags


def lookup_public_key(selector: str, domain: str) -> bytes:
    name = f"{selector}._domainkey.{domain}"
    out = subprocess.run(["dig", "+short", "TXT", name], capture_output=True, text=True, timeout=10).stdout
    record = "".join(re.findall(r'"([^"]*)"', out))
    p = parse_tags(record).get("p")
    if not p:
        raise LookupError(f"no DKIM key found at {name}")
    return base64.b64decode(p)


def verify(raw: bytes, pubkey_der: bytes = None):
    """Return (result, detail). Verifies the first DKIM-Signature header."""
    headers, body = split_message(raw)
    sigs = [(n, v) for n, v in headers if n.lower() == "dkim-signature"]
    if not sigs:
        return "none", "no DKIM-Signature header"
    name, value = sigs[0]
    tags = parse_tags(value.decode())
    if tags.get("a") != "rsa-sha256" or tags.get("c", "simple/simple") != "relaxed/relaxed":
        return "neutral", f"unsupported a={tags.get('a')} c={tags.get('c')}"
    if body_hash(body) != tags.get("bh"):
        return "fail", "body hash mismatch (body was modified)"
    if pubkey_der is None:
        try:
            pubkey_der = lookup_public_key(tags["s"], tags["d"])
        except (LookupError, OSError, subprocess.SubprocessError) as e:
            return "temperror", str(e)
    key = serialization.load_der_public_key(pubkey_der)
    stripped = re.sub(rb"(\bb=)[^;]*", rb"\1", value)  # blank the b= value only
    chosen = select_headers([h for h in headers if h[0].lower() != "dkim-signature" or h[1] != value],
                            tags["h"].split(":"))
    try:
        key.verify(base64.b64decode(tags["b"]), signing_input(chosen, name, stripped),
                   padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return "fail", "signature mismatch (signed headers were modified)"
    return "pass", f"valid signature for d={tags['d']} s={tags['s']}"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--domain", required=True)
    s.add_argument("--selector", required=True)
    s.add_argument("--key", required=True, help="private key PEM")
    v = sub.add_parser("verify")
    v.add_argument("--pubkey", help="file with base64 public key (skips DNS lookup)")
    a = p.parse_args(argv)

    raw = sys.stdin.buffer.read()
    if a.cmd == "sign":
        with open(a.key, "rb") as f:
            sys.stdout.buffer.write(sign(raw, a.domain, a.selector, f.read()))
    else:
        der = base64.b64decode(open(a.pubkey).read().strip()) if a.pubkey else None
        result, detail = verify(raw, der)
        print(f"dkim={result} ({detail})")
        sys.exit(0 if result == "pass" else 1)


if __name__ == "__main__":
    main()
