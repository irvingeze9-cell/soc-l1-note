# Triage Drill: Failed RDP Logins (Port 3389)

A quick L1 SOC runbook for distinguishing harmless internet noise from targeted credential attacks against Windows RDP.

## Alert Context
- **Source:** Firewall / EDR / Windows Security logs
- **Key Indicator:** Spike in failed authentication attempts targeting TCP/3389
- **Primary Risk:** Brute-force compromise leading to lateral movement or ransomware staging

## Step-by-Step Triage
1. **Verify exposure:** Confirm whether RDP is supposed to be reachable from the internet or only via VPN/bastion.
2. **Check source reputation:** Look up source IP ownership, ASN, geolocation, and threat intelligence hits.
3. **Inspect auth patterns:** Compare failed vs. successful logons (Event ID 4625 vs. 4624), targeted usernames, and time windows.
4. **Correlate host state:** Check for new local accounts, scheduled tasks, PowerShell/LOLBin execution, or outbound C2 connections.
5. **Decide action:**
   - *Noise / external scanner:* Document, confirm block policy, close as low/benign if no hits.
   - *Targeted internal/anomalous hit:* Isolate host, disable/reset targeted account, escalate to L2/IR with IOCs.

## Evidence to Attach to Ticket
- Time range (UTC) and affected hostnames/IPs
- Top source IPs and targeted accounts
- Screenshot or query export of failed/success correlation
- Containment recommendation
