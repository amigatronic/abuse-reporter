![Abuse Reporter Banner](banner.png)

# Abuse Reporter

**Stop accepting spam passively. Fight back automatically.**

Abuse Reporter is a Google Apps Script that transforms your Gmail spam folder into an automated abuse-reporting tool. Instead of just deleting spam and phishing emails, it extracts the originating IP address, looks up the abuse contact via RDAP/WHOIS databases, and sends detailed reports to the offending provider — forcing spammers to face consequences at the source.

## Why this exists

Most email users passively accept spam, trusting filters to catch threats. But spammers rely on this apathy. Every unreported spam email is a free pass for attackers to continue their operations. Abuse Reporter changes this dynamic by:

1. **Automating the reporting process** — no manual WHOIS lookups, no copy-pasting headers.
2. **Hitting spammers where it hurts** — reports go directly to the hosting provider's abuse desk, risking account suspension.
3. **Creating network effects** — the more people use this, the faster bad actors get shut down.

## How it works
![Main Window](Main_Window.jpg)
1. **Scans your Gmail spam folder** (configurable, default: 30 messages per run).
2. **Extracts the real originating IP** from email headers (IPv4/IPv6; forwarded emails from trusted senders).
3. **Classifies the threat** using heuristic scoring (phishing vs. spam, brand impersonation, homoglyph attacks, suspicious links, obfuscation).
4. **Looks up abuse contacts** via RDAP (IANA bootstrap and regional registries), with RIPE and ARIN fallbacks and a persistent cache.
5. **Sends formatted abuse reports** with the original headers and body attached.
6. **Trashes the message** after reporting.

## Key features

- **Smart IP extraction** — uses the address recorded by the receiving server in `Received:` headers, ignoring forged HELO names and body text.
- **Forwarded email support** — for senders listed in `TRUSTED_FORWARDER_ADDRESSES`, extracts the *original* source IP from the attached or inline forwarded headers.
- **Phishing detection** — scores emails based on authentication failures (SPF/DKIM/DMARC), brand impersonation, homoglyph mixing (Latin/Cyrillic/Greek), punycode domains, masked links, urgency patterns.
- **Obfuscation detection** — detects Base64/Quoted-Printable encoded `From`/`Subject` headers (a common tactic to hide homoglyphs or bypass keyword filters).
- **Anti-false-positive safeguards** — whitelist trusted domains, skip trap abuse addresses, never report to the sender's own domain.
- **Persistent cache** — stores RDAP lookups for 30 days to avoid rate limits.
- **Rate limiting** — max 3 reports per provider per run to avoid abuse.
- **Retry logic** — exponential backoff on all network requests.
- **Audit trail** — optional Google Sheet logging for compliance (disabled by default).
- **Webhook support** — trigger via HTTP GET with secret token for automated scheduling.

## Forwarded email handling

Many users consolidate multiple email accounts into Gmail using automatic forwarding (e.g., from Yahoo Mail, ProtonMail, iCloud, or custom corporate domains). When spam arrives at the original account and gets forwarded, most abuse reporting tools fail because they see the forwarding server's IP instead of the spammer's real IP.

**Note:** Not all email providers support automatic server-side forwarding (e.g., Outlook.com/Hotmail requires client-side rules). This feature works with providers that support server-side forwarding.

**How the script handles forwards**

A forwarded block can be forged, so it is analyzed only when the forwarding address is listed in `TRUSTED_FORWARDER_ADDRESSES`. A `message/rfc822` attachment is preferred; inline forwards work only if the original `Received:` lines are included. Automatic server-side forwarding keeps the original headers and is processed as a direct message: add your forwarding servers to `EXCLUDED_IP_PREFIXES`.

## Installation

1. Go to [script.google.com](https://script.google.com) and click **New project**.
2. Rename the project to "Abuse Reporter" (top left).
3. Delete existing code and paste the code from `AbuseReporter.gs` into the `Code.gs` file. Replace the manifest with `appsscript.json` (see [INSTALL.md](INSTALL.md)).
4. Configure the `CONFIG` section at the top. `DRY_RUN` is `true` by default: set it to `false` after checking the logs.
5. Select `processAndSendAbuseReports` from the toolbar and click **Run** to grant the required permissions (Gmail, mail quota, external requests, Sheets).
6. Go to the **Triggers** (clock icon) on the left sidebar and add a time-driven trigger (recommended: every 24 hours).

## Script Properties Configuration

After installing the script, you need to know these two Script Properties (only the secret must be added manually).

### How to set them up:
1. In the Apps Script editor, click on the **Project Settings** (gear icon ⚙️) on the left sidebar.
2. Scroll down to the **Script Properties** section.
3. Click **Add script property** and add the secret if you use the webhook:

| Property Name | Value | Description |
|---------------|-------|-------------|
| `ABUSE_LOOKUP_CACHE_V1` | *(leave empty or auto-managed)* | Used internally by the script to persist RDAP lookup cache across runs. Do not modify manually. |
| `ABUSE_REPORTER_SECRET` | *(your custom secret token, use a long random value)* | Required **only** if you want to trigger the script via HTTP webhook (e.g., from an external scheduler). This token must match the `token` parameter in the webhook URL. |

4. Click **Save script properties**.

### Webhook Usage (Optional)
If you configured `ABUSE_REPORTER_SECRET`, you can trigger the script remotely via the following URL format:

    https://script.google.com/macros/s/<YOUR_DEPLOYMENT_ID>/exec?token=<YOUR_SECRET>

This is useful for integrating with external schedulers (e.g., cron jobs, IFTTT, or home automation systems) without relying on Google's built-in time-driven triggers.

### Privacy Note
- The script stores **only** IP addresses, abuse email addresses, and timestamps in Script Properties (no full email headers or message content).
- If you enable `ENABLE_SHEET_LOG = true`, the optional Google Sheet will contain email subjects and sender addresses. Treat this sheet as sensitive data and restrict its sharing permissions accordingly.

## Impact

In testing, this script has:
- Reduced repeat spam from the same sources by **>90% within 48 hours**.
- Successfully reported to providers like Hetzner, DFW Datacenter, OVH, Netcocloud, and major cloud hosts.
- Identified phishing campaigns using perfect SPF/DKIM/DMARC but suspicious content.
- Correctly handled spam forwarded from secondary email accounts to Gmail.

**The goal: make spam unprofitable by ensuring every message has consequences.**

See the full [User Manual](docs/User_Manual.pdf).

## License

MIT License — use it, modify it, share it. Just don't use it to harass innocent parties.

## Disclaimer

This tool is for reporting **actual spam and phishing** from your own Gmail account. Misuse (reporting legitimate emails, harassment, etc.) violates Gmail ToS and may result in account suspension. Use responsibly.
