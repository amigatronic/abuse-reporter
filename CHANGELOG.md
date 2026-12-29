# Changelog

All notable changes to this project will be documented in this file.

## [1.6.2] - 2026-12-29

### Fixed
- Encoded words in headers (e.g. accented subjects) no longer add to the score.
- A different `Return-Path` domain no longer adds to the score when DMARC passes.
- Replies to previous abuse reports are held in `Abuse/NeedsReview` instead of being reported.

## [1.6.1] - 2026-12-28

### Changed
- `netcocloud.com` removed from `DEAD_END_ABUSE_DOMAINS`: reports are sent to the registered abuse contact.
- Added a `netcocloud` escalation rule that sends a BCC copy to BGD e-GOV CIRT (`cirt@cirt.gov.bd`).

## [1.6.0] - 2026-12-27

### Changed
- `DRY_RUN` now defaults to `true` and no longer adds labels.
- Forwarded messages are analyzed only for `TRUSTED_FORWARDER_ADDRESSES`.
- Hard-coded excluded IP prefixes moved to `EXCLUDED_IP_PREFIXES` (default: `209.85.`).
- Daily quota uses `MailApp.getRemainingDailyQuota()`.
- Processed or unresolvable threads are labeled and excluded from later searches.

### Fixed
- IANA RDAP bootstrap was parsed with wrong array indexes.
- RDAP role filtering also collected contacts of non-abuse roles.
- IPv6 addresses were truncated or kept the `IPv6:` prefix.
- The lookup cache was written but never read, and could exceed the property size limit.
- IPs could be taken from message bodies or forged HELO names.
- Incorrect APNIC fallback for `104.` and `105.` addresses.
- `ip-api.com` fallback used HTTPS, not available on the free tier.
- Wrong ISP field for `ipwho.is`.
- Brand names matched inside unrelated words; other regular expression errors.
- Masked-link detection now scans the HTML body.
- Formula injection in the Google Sheet log.
- "Full headers attached" text when headers were included inline.
- Messages marked as "skipped" forwards were still reported.

### Removed
- Unsupported `headers` option of `GmailApp.sendEmail`.
- Public IP lookup (it returned a Google server address, not yours).
- Unreachable header-based abuse address fallback.

## [1.4.3] - 2026-10-20

### Added
- **Opaque Gaming/VIP Lure Detection (Rule 17)**: New heuristic to catch vague, generic domains (e.g., containing "vip", "board", "club", "elite", "premium") combined with gaming or deposit-related lures (e.g., "welcome offer", "first deposit", "players"). This specifically targets sophisticated "clean spam" campaigns that intentionally avoid traditional high-risk keywords.
- **Enhanced Tracking Domain Detection (Rule 7)**: Expanded the tracking/redirect domain regex to explicitly include `link.` subdomains (e.g., `link.example.com`), which are increasingly used by spam campaigns to mask final destination URLs while appearing brand-consistent.

## [1.4.2] - 2026-09-14

### Fixed
- **Critical Fix for HTML Attachment Detection (Rule 16b)**: Resolved a blind spot where malicious HTML attachments containing Base64-obfuscated redirects (`window.atob`) were not being detected. In Google Apps Script, `message.getPlainBody()` does not include raw attachment data. Updated the `evaluateMessage` function signature to accept `rawContent` and modified the regex evaluation to scan the full raw email payload, ensuring evasive attachment-based phishing is now correctly flagged and penalized.

## [1.4.0] - 2026-09-07

### Added
- **Advanced Bayesian Poisoning Detection**: Now detects and penalizes massive blocks of randomized alphanumeric strings (gibberish) used to bypass spam filters.
- **Cloud Hosting Abuse Detection**: Added specific rules to flag legitimate cloud storage domains (e.g., `storage.googleapis.com`, `drive.google.com`, `sites.google.com`, `github.io`) when used to host random `.html` phishing pages.
- **Expanded Brand Impersonation List**: Added detection for "State Farm", "State-Farm", "Enterprise", "YNAB", "Tim", "Vodafone", "Enel", "Eni", "Ebay", "Subito", "Sda", "Brt", and "Gls".
- **Urgency + Gift Pattern Recognition**: New heuristic that triggers a high penalty when urgency triggers (e.g., "final notice", "expires in") are combined with free gift/bonus claims.
- **Outgoing Email Sanitization**: The report body now automatically obscures active malicious URLs (`[LINK REMOVED FOR SAFETY]`) to prevent Gmail's outbound filters from blocking the abuse report itself, while keeping the full headers attached as proof.

### Fixed
- Resolved `ReferenceError: isSafeAbuseTarget is not defined` by ensuring the function is properly declared and scoped.
- Fixed cross-provider escalation contamination by replacing global `ESCALATION_PROVIDERS` arrays with a strict `ESCALATION_RULES` mapping object. This ensures OVH escalation emails are never accidentally sent to Alibaba, and vice versa.
- Updated `validateConfiguration` to explicitly check for the presence of `ESCALATION_RULES`.
- Improved logging clarity for escalation triggers, now specifying which keyword matched the provider.

## [1.3.1] - 2026-08-30

### Fixed
- **Critical IP Extraction Fix**: Strict bracketed IP matching in `Received:` headers to prevent reverse-DNS hostname false positives (e.g., ignoring `247.166.9.5` in favor of `[5.9.166.247]`).
- **Reserved IP Exclusion**: Added blocking for multicast/reserved IP ranges (octet >= 224) to prevent futile RDAP lookups.
- **Operational Safety**: Added `DRY_RUN` mode for risk-free testing, `validateConfiguration()` to prevent silent setup errors, and modularized `buildEmailBody()` for cleaner payload generation.
- Fixed UTF-8 encoding artifacts in regex patterns.

## [1.3.0] - 2026-08-25

### Added
- Unified universal detection & critical safeguards.
- Structural bulk spam detection.
- Sophisticated phishing hooks.
- Strict zero-score false-positive prevention (critical safeguard: never report an email with a score of 0).

## [1.2.0] - 2026-08-20

### Added
- Universal classifieds bot detection (burner email patterns + generic marketplace queries in DE/IT/EN/FR).
- Detection of short message bodies typical of automated templates.

## [1.1.2] - 2026-08-15

### Fixed
- Reliability hardening: retry logic before trashing.
- Added `CACHE_DIRTY` flag for quota optimization.
- 30s network timeouts.
- Message ID logging for better traceability.

## [1.1.1] - 2026-08-10

### Added
- Base64/Quoted-Printable obfuscation detection in `From`/`Subject` headers.
- Increased scoring for mixed-character-set attacks (homoglyphs).

## [1.1.0] - 2026-08-05

### Fixed
- Fixed IPv4-mapped IPv6 handling.
- Replaced `ip-api.com` with HTTPS-compatible `ipwho.is`.
- Removed false-positive override for authenticated spam.

## [1.0.0] - 2026-08-01

### Added
- Initial release.
- Basic IP extraction from email headers.
- Automated abuse reporting to provider contacts.
- RDAP/WHOIS lookup integration.
