# Email Authentication Gateway: SPF, DKIM, DMARC

Toolkit for publishing, signing and verifying email authentication for a domain, plus an analyzer for received headers.

| File | Purpose |
|---|---|
| `dns_records.py` | Builds SPF and DMARC records; generates a DKIM RSA key pair and its DNS record |
| `dkim_sign.py` | Signs outgoing mail and verifies signatures (RFC 6376, `rsa-sha256`, relaxed/relaxed) |
| `check_auth.py` | CLI: parses headers into an SPF/DKIM/DMARC summary with alignment analysis |
| `header_analyzer.html` | Web version of the analyzer (runs fully in the browser) |
| `test_toolkit.py` | 10 unit tests (`python -m unittest -v`) |

Requires Python 3.9+ and `pip install -r requirements.txt`. `dig` is only needed for live DNS lookups.

## 1. SPF: who may send
```bash
python dns_records.py spf --domain example.com --ip4 203.0.113.10 --include _spf.google.com --policy softfail
```
Publish the output as a TXT record on the domain. Start with `~all` (softfail), move to `-all` once reports show no legitimate sender is missing. SPF is limited to 10 DNS-lookup terms; the generator enforces this.

## 2. DKIM: tamper-proof signature
```bash
python dns_records.py dkim --domain example.com --selector s1      # writes keys/s1.private.pem (mode 600)
python dkim_sign.py sign --domain example.com --selector s1 --key keys/s1.private.pem < samples/test.eml > signed.eml
python dkim_sign.py verify --pubkey keys/s1.public.txt < signed.eml   # offline
python dkim_sign.py verify < signed.eml                               # after DNS publishes (uses dig)
```
Publish the printed record at `s1._domainkey.example.com`. Never commit or share the private key (`keys/` is git-ignored). Rotate keys by publishing a new selector (`s2`), switching signing, then retiring `s1` after about 7 days.

## 3. DMARC: policy and reporting
Roll out in stages; do not jump to reject.

| Stage | Record | Duration | Goal |
|---|---|---|---|
| Monitor | `p=none; rua=mailto:...` | 2 to 4 weeks | Read aggregate reports, find every legitimate sender, fix alignment |
| Partial | `p=quarantine; pct=10`, then 50, then 100 | 2 to 4 weeks | Catch breakage with limited blast radius |
| Enforce | `p=reject; pct=100` | ongoing | Spoofed mail is rejected |

```bash
python dns_records.py dmarc --domain example.com --policy none --rua dmarc@example.com
python dns_records.py dmarc --domain example.com --policy reject --rua dmarc@example.com
```
Publish at `_dmarc.example.com`. DMARC passes when **SPF or DKIM passes *and* the passing domain aligns with the From domain**. That alignment requirement is what stops an attacker who passes SPF for their own domain while forging your From address (see `samples/spoof.eml`).

## 4. Verify end to end
```bash
dig +short TXT example.com | grep spf1
dig +short TXT s1._domainkey.example.com
dig +short TXT _dmarc.example.com
```
Send a signed test message to a Gmail or Outlook mailbox, open "Show original", paste the headers into `header_analyzer.html` or:
```bash
python check_auth.py received.eml
python check_auth.py received.eml --verify-dkim     # also re-verifies the signature locally
```

## How the layers fit together
SPF validates the **sending IP** (envelope domain). DKIM validates the **message content** and signer domain, surviving forwarding. DMARC ties both to the visible **From** domain and tells receivers what to do on failure, and reports back to you.

## Limitations
- Organizational-domain matching uses a short suffix list; use the Public Suffix List in production.
- The CLI reads results recorded by the receiving server and does not evaluate SPF itself. Local DKIM re-verification is supported.
- Only `rsa-sha256` with relaxed/relaxed canonicalisation is implemented; use a production library such as `dkimpy` or OpenDKIM in a real MTA.
