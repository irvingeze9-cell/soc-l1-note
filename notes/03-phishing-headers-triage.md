# Triage Drill: Phishing Email Headers

A quick L1 SOC checklist for checking whether an email actually came from the sender it claims and spotting spoofing or relay anomalies.

## Key Headers to Check
- **From:** What the recipient sees in their inbox (easy to spoof on its own).
- **Return-Path:** Where bounce messages go; often reveals the actual sending domain.
- **Reply-To:** Where replies are routed; flag mismatches with `From` on sensitive requests.
- **Received:** Hop-by-hop routing trail—read from **bottom to top** (earliest hop first, newest at the top).
- **Authentication-Results:** Summarizes SPF, DKIM, and DMARC checks performed by the receiving mail server.
- **Message-ID:** Unique identifier; watch for missing IDs or domains that don't match the sender.
** Auth Checks (SPF, DKIM, DMARC)
- **SPF:** Confirms the sending server IP is authorized by the domain's DNS record.
- **DKIM:** Confirms cryptographic signature integrity over headers/body.
- **DMARC:** Ties SPF/DKIM alignment to `From` and sets policy (`none`, `quarantine`, `reject`).

** Step-by-Step Triage
1. **Compare sender fields:** Check `From`, `Reply-To`, and `Return-Path` for domain mismatches or lookalike domains.
2. **Verify auth results:** Look for `fail` or `softfail` on SPF/DKIM/DMARC, or missing alignment.
3. **Trace `Received` hops:** Confirm the first external IP matches a legitimate mail provider and check for implausible timestamps.
4. **Check content & links:** Inspect urgent/credential lures, QR codes, attachments, and URL destinations (defang IOCs before sharing).
5. **Decide action:**
   - *Clear spoof / failed auth + lure:* Quarantine/purge (if authorized), block sender/IP/domain per policy, notify user.
   - *Legitimate newsletter / forwarding quirk:* Document why auth failed (e.g., mailing list/forwarder) and close as benign/false positive.
   - *Clicked link or entered credentials:* Escalate immediately to L2/IR (password reset, session revoke, mailbox rule audit).

**Evidence to Attach to Ticket
- Message-ID, UTC timestamp, recipient, and subject
- `Authentication-Results` summary and originating IP
- Defanged URLs, domains, or attachment hashes (SHA-256)
- User impact (delivered, quarantined, opened, clicked, credentials submitted)
