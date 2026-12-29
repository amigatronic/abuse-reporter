/**
 * ============================================================
 * ABUSE REPORTER - v1.6.2
 * Reports messages found in the Gmail Spam folder to the abuse contact
 * of the network that sent them. License: MIT.
 * ============================================================
 */

// ============================================================
// CONFIGURATION
// ============================================================
// Maximum number of spam threads to process in a single execution run.
var MAX_THREADS_PER_RUN = 30;

// Maximum number of abuse reports to send to the same provider in a single run (prevents rate limiting).
var MAX_PER_PROVIDER = 3;

// Domains that should NEVER be reported, even if they appear in spam (e.g., internal company domains).
var TRUSTED_SENDER_DOMAINS = [];

// Addresses whose forwards (attached or inline) are trusted. Only for these senders the
// script reads the IP from the forwarded original; otherwise a spammer could forge a
// "forwarded" block and make you report an innocent network.
var TRUSTED_FORWARDER_ADDRESSES = [];

// IP prefixes that must never be reported (your mail provider, your ISP, your relays).
var EXCLUDED_IP_PREFIXES = ["209.85."];

// Minimum score required to send a report. Lower scores go to Abuse/NeedsReview.
var MIN_SCORE_TO_REPORT = 1;

// Recipients left unused in the daily Gmail quota as a safety margin.
var QUOTA_RESERVE = 20;

// Stop before the Apps Script execution limit (6 minutes).
var MAX_RUNTIME_MS = 5 * 60 * 1000;

// Domains confirmed to be dead, bouncing, or intentional sinkholes.
var DEAD_END_ABUSE_DOMAINS = ["bulkmaily.com"];

// Map of overrides for known typos or reliable operational domains.
var ABUSE_DOMAIN_OVERRIDES = {
  "elasticemail.net": "abuse@elasticemail.com"
};

// Known abuse trap domains that should be ignored to prevent false reporting.
var KNOWN_TRAP_ABUSE_DOMAINS = [];

// If true, attaches a plain-text summary using RFC 5965 (ARF) field names.
// Note: this is NOT a full multipart/report ARF message.
var USE_ARF_ATTACHMENT = false;

// If true, logs evaluation results (score, category, subject, sender) to a Google Sheet.
var ENABLE_SHEET_LOG = false;

// The ID of the Google Sheet used for logging (required only if ENABLE_SHEET_LOG is true).
var LOG_SHEET_ID = "";

// The Script Property key used to store the secret token for webhook authentication.
var DOGET_SECRET_PROPERTY = "ABUSE_REPORTER_SECRET";

// Time-to-live for the persistent RDAP lookup cache (default: 30 days in milliseconds).
var CACHE_TTL_MS = 30 * 24 * 60 * 60 * 1000;

// The Script Property key used to store the persistent RDAP lookup cache.
var CACHE_PROPERTY_KEY = "ABUSE_LOOKUP_CACHE_V1";

// Maximum number of entries to keep in the persistent cache to avoid quota limits.
var CACHE_MAX_ENTRIES = 80;

// Script Properties accept at most 9 KB per value.
var CACHE_MAX_BYTES = 8500;

// Internal variable: holds the loaded IPv4 RDAP bootstrap data. Do not modify.
var RDAP_BOOTSTRAP = null;

// Internal variable: holds the in-memory cache during execution. Do not modify.
var PERSISTENT_CACHE = {};

// Internal variable: flag to prevent unnecessary Script Property writes if the cache hasn't changed. Do not modify.
var CACHE_DIRTY = false;

// If true, the script will evaluate and log actions but will NOT send emails, add labels or move messages to trash.
var DRY_RUN = true;

// --- ESCALATION CONFIGURATION ---
// Maps provider keywords to additional escalation addresses (sent in BCC).
// Keys are lowercase substrings of the provider name. The object may be empty.
var ESCALATION_RULES = {
  "ovh": ["hostmaster@ovh.net", "security@ovh.net"],
  "kimsufi": ["hostmaster@ovh.net", "security@ovh.net"],
  "soyoustart": ["hostmaster@ovh.net", "security@ovh.net"],
  "alibaba": ["abuse-report@alibabacloud.com", "security@alibaba-inc.com"],
  "aliyun": ["abuse-report@alibabacloud.com", "security@alibaba-inc.com"],
  "netcocloud": ["cirt@cirt.gov.bd"]
};


// ============================================================
// MAIN LOOP
// ============================================================
function processAndSendAbuseReports() {
  var lock = LockService.getScriptLock();
  try {
    lock.waitLock(5000);
  } catch (e) {
    Logger.log("Could not acquire lock (another run may be in progress). Aborting.");
    return;
  }
  try {
    runAbuseReportPass();
  } finally {
    lock.releaseLock();
  }
}

function runAbuseReportPass() {
  if (!validateConfiguration()) {
    Logger.log("Aborting execution due to configuration issues. Please check CONFIG variables.");
    return;
  }
  if (!checkDailyQuota()) return;

  // Already labeled threads are excluded so they do not fill the processing window.
  var query = "in:spam -label:abuse-reported -label:abuse-needsreview -label:abuse-likelyfalsepositive";
  var threads = GmailApp.search(query, 0, MAX_THREADS_PER_RUN);
  if (threads.length === 0) {
    Logger.log("No unprocessed emails found in spam.");
    return;
  }

  PERSISTENT_CACHE = loadPersistentCache();
  var startTime = Date.now();
  var sentToProvider = {};
  var labels = {
    review: getOrCreateLabel("Abuse/NeedsReview"),
    falsePositive: getOrCreateLabel("Abuse/LikelyFalsePositive"),
    reported: getOrCreateLabel("Abuse/Reported")
  };

  for (var i = 0; i < threads.length; i++) {
    if (Date.now() - startTime > MAX_RUNTIME_MS || !checkDailyQuota()) break;
    var messages = threads[i].getMessages();
    for (var j = 0; j < messages.length; j++) {
      if (messages[j].isDraft() || messages[j].isInTrash()) continue;
      try {
        // Stop at the first message that settles the outcome of the thread.
        if (processOneMessage(threads[i], messages[j], sentToProvider, labels)) break;
      } catch (msgErr) {
        Logger.log("--> ERROR processing message, skipped | " + msgErr.toString());
      }
    }
  }
  savePersistentCache(PERSISTENT_CACHE);
}

function processOneMessage(thread, message, sentToProvider, labels) {
  var messageId = message.getId();
  var rawContent = message.getRawContent();
  var rawHeader = unfoldHeaders(rawContent.split(/\r?\n\r?\n/)[0]);
  var bodyText = getMessageBodyText(message);
  var subject = message.getSubject() || "";
  var fromDecoded = message.getFrom();
  var fromRawMatch = rawHeader.match(/^From:[^\n]*/mi);
  var fromRaw = fromRawMatch ? fromRawMatch[0].replace(/^From:\s*/i, "") : "";

  var evalResult = evaluateMessage(rawHeader, bodyText, subject, fromDecoded, fromRaw, rawContent, message.getBody());

  if (evalResult.category === "likely-false-positive") {
    applyLabel(thread, labels.falsePositive);
    Logger.log("--> LIKELY FALSE POSITIVE | msgId=" + messageId + " | " + evalResult.reasons.join("; "));
    return true;
  }

  // Log to sheet ONLY after passing the false-positive filter
  logToSheet([new Date(), messageId, thread.getId(), evalResult.category, evalResult.score, subject, fromDecoded]);

  if (evalResult.holdForReview || evalResult.score < MIN_SCORE_TO_REPORT) {
    applyLabel(thread, labels.review);
    Logger.log("--> HELD FOR REVIEW | msgId=" + messageId + " | score=" + evalResult.score);
    return true;
  }

  var result = analyzeAbuseHeader(rawHeader, bodyText, message);
  var targets = getSafeAbuseTargets(result.ip, result.abuseEmails, evalResult.fromDomain);
  if (targets.length === 0) {
    applyLabel(thread, labels.review);
    Logger.log("--> NO USABLE ABUSE ADDRESS | msgId=" + messageId + " | Provider: " + result.provider + " | IP: " + (result.ip || "N/A"));
    return true;
  }
  var finalToAddress = targets[0];

  var providerKey = (result.provider && result.provider !== "Unknown") ? result.provider : finalToAddress;
  if ((sentToProvider[providerKey] || 0) >= MAX_PER_PROVIDER) {
    // Not labeled: it will be retried in a later run.
    Logger.log("--> PER-PROVIDER LIMIT REACHED | msgId=" + messageId + " | " + providerKey);
    return true;
  }

  var bccAddresses = "";
  var providerLower = (result.provider || "").toLowerCase();
  for (var keyword in ESCALATION_RULES) {
    if (providerLower.indexOf(keyword) !== -1) {
      bccAddresses = ESCALATION_RULES[keyword].join(",");
      Logger.log("--> ESCALATION TRIGGERED for provider: " + result.provider + " (matched keyword: '" + keyword + "') | BCCing: " + bccAddresses);
      break;
    }
  }

  // Some providers (e.g. Mailgun/Sinch) want headers in the body, without attachments.
  var inlineEvidence = providerLower.indexOf("mailgun") !== -1 || providerLower.indexOf("sinch") !== -1;
  var emailData = buildEmailBody(evalResult, result, subject, inlineEvidence);
  var sendOptions = { name: "Abuse Reporter" };

  if (inlineEvidence) {
    emailData.body += "\n\n--- FULL RAW HEADERS ---\n" + result.evidenceHeader + "\n\n--- ORIGINAL BODY ---\n" + result.evidenceBody;
  } else {
    sendOptions.attachments = [Utilities.newBlob(result.evidenceHeader + "\n\n" + result.evidenceBody, "text/plain", "original_message.txt")];
    if (USE_ARF_ATTACHMENT) {
      var arfBlob = buildArfBlob(result, evalResult, subject, message.getDate());
      if (arfBlob) sendOptions.attachments.push(arfBlob);
    }
  }
  if (bccAddresses) sendOptions.bcc = bccAddresses;

  var summary = " to=" + finalToAddress + (bccAddresses ? " bcc=" + bccAddresses : "") +
                " provider=" + result.provider + " ip=" + result.ip + " score=" + evalResult.score;

  if (DRY_RUN) {
    sentToProvider[providerKey] = (sentToProvider[providerKey] || 0) + 1;
    Logger.log("--> DRY RUN: report not sent |" + summary);
  } else if (sendEmailWithRetry(finalToAddress, emailData.subject, emailData.body, sendOptions, 3)) {
    sentToProvider[providerKey] = (sentToProvider[providerKey] || 0) + 1;
    thread.addLabel(labels.reported);
    message.moveToTrash();
    Logger.log("--> REPORT SENT | msgId=" + messageId + summary + " | MESSAGE TRASHED");
  } else {
    thread.addLabel(labels.review);
    Logger.log("--> SEND FAILED after retries | msgId=" + messageId + summary + " | Email KEPT in spam for manual review.");
  }
  return true;
}

// ============================================================
// HELPER FUNCTIONS
// ============================================================
function buildEmailBody(evalResult, result, subject, inlineEvidence) {
  var subjectPrefix = evalResult.category === "phishing" ? "PHISHING Notice" : "SPAM Notice";
  var truncatedSubject = subject.length > 80 ? subject.substring(0, 80) + "..." : subject;

  var body = "Dear Network Abuse Department,\n\n";
  if (evalResult.category === "phishing") {
    body += "WARNING: This email appears to be a PHISHING attempt.\n\n";
  }
  body += "Reporting spam/abusive activity from your network.\n";
  body += "Source IP: " + result.ip + "\n";
  body += "Forward type: " + (result.forwardType || "direct") + "\n";
  body += "Original Subject: " + truncatedSubject + "\n";
  body += "\nDetailed Reasons:\n" + evalResult.reasons.join("\n") + "\n";
  body += "\nOriginal headers and body are " + (inlineEvidence ? "included below." : "attached.");
  body += "\n\nRegards,\nAutomated Abuse Reporter";

  return { subject: subjectPrefix + " - " + truncatedSubject, body: body };
}

function checkDailyQuota() {
  // Real remaining recipient quota (BCC recipients count too).
  var remaining = MailApp.getRemainingDailyQuota();
  if (remaining <= QUOTA_RESERVE) {
    Logger.log("--> DAILY QUOTA RESERVE REACHED (" + remaining + " recipients left). Aborting.");
    return false;
  }
  return true;
}


function sendEmailWithRetry(to, subject, body, options, maxRetries) {
  maxRetries = maxRetries || 3;
  var attempt = 0;
  while (attempt < maxRetries) {
    try {
      GmailApp.sendEmail(to, subject, body, options);
      return true;
    } catch (e) {
      Logger.log("sendEmail attempt " + (attempt + 1) + " failed: " + e.toString());
      Utilities.sleep(Math.pow(2, attempt) * 1000);
      attempt++;
    }
  }
  return false;
}

function validateConfiguration() {
  var issues = [];
  if (ENABLE_SHEET_LOG && !LOG_SHEET_ID) {
    issues.push("ENABLE_SHEET_LOG is true but LOG_SHEET_ID is empty.");
  }
  if (!ESCALATION_RULES || typeof ESCALATION_RULES !== "object") {
    issues.push("ESCALATION_RULES must be an object (it may be empty).");
  }
  if (issues.length > 0) {
    Logger.log("CONFIGURATION ISSUES DETECTED: " + issues.join(" | "));
    return false;
  }
  return true;
}


function doGet(e) {
  var expected = PropertiesService.getScriptProperties().getProperty(DOGET_SECRET_PROPERTY);
  var provided = e && e.parameter ? e.parameter.token : null;
  
  if (!expected) return HtmlService.createHtmlOutput("Web trigger disabled: no secret set in Script Properties.");
  if (!provided) return HtmlService.createHtmlOutput("Unauthorized.");
  
  // Compare every character (the length check still reveals the token length)
  if (provided.length !== expected.length) return HtmlService.createHtmlOutput("Unauthorized.");
  var isValid = true;
  for (var i = 0; i < provided.length; i++) {
    if (provided.charCodeAt(i) !== expected.charCodeAt(i)) {
      isValid = false;
    }
  }
  if (!isValid) return HtmlService.createHtmlOutput("Unauthorized.");

  try {
    processAndSendAbuseReports();
    return HtmlService.createHtmlOutput('<html><body style="font-family: Arial; padding: 20px;"><h2>Execution completed</h2><p>Check the logs for details.</p></body></html>');
  } catch (err) {
    Logger.log("Web trigger error: " + err.toString());
    return HtmlService.createHtmlOutput('<html><body style="font-family: Arial; padding: 20px;"><h2>Execution failed</h2><p>Check the logs for details.</p></body></html>');
  }
}

function unfoldHeaders(headerText) {
  return String(headerText || "").replace(/\r?\n[ \t]+/g, " ");
}

function getMessageBodyText(message) {
  var body = message.getPlainBody();
  if (body && body.trim() !== "") return body;
  var html = message.getBody();
  if (!html) return "";
  return html.replace(/<style[^>]*>[\s\S]*?<\/style>/gi, "")
    .replace(/<script[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace(/<br\s*\/?>/gi, "\n").replace(/<\/p>/gi, "\n")
    .replace(/<[^>]+>/g, "").replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
}

function getOrCreateLabel(name) {
  var label = GmailApp.getUserLabelByName(name);
  return label || GmailApp.createLabel(name);
}

function applyLabel(thread, label) {
  if (!DRY_RUN) thread.addLabel(label);
}

// Prevents spam subjects/senders from being executed as spreadsheet formulas.
function sanitizeCell(value) {
  return (typeof value === "string" && /^[=+\-@]/.test(value)) ? "'" + value : value;
}

function logToSheet(row) {
  if (!ENABLE_SHEET_LOG || !LOG_SHEET_ID) return;
  try {
    SpreadsheetApp.openById(LOG_SHEET_ID).getSheets()[0].appendRow(row.map(sanitizeCell));
  } catch (e) {
    Logger.log("Sheet logging failed: " + e.toString());
  }
}

// ============================================================
// PERSISTENT LOOKUP CACHE
// ============================================================
function loadPersistentCache() {
  try {
    var raw = PropertiesService.getScriptProperties().getProperty(CACHE_PROPERTY_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch (e) { return {}; }
}

function savePersistentCache(cache) {
  if (!CACHE_DIRTY) return;
  try {
    var keys = Object.keys(cache).sort(function(a, b) { return cache[a].ts - cache[b].ts; });
    while (keys.length > 0 && (keys.length > CACHE_MAX_ENTRIES || JSON.stringify(cache).length > CACHE_MAX_BYTES)) {
      delete cache[keys.shift()];
    }
    PropertiesService.getScriptProperties().setProperty(CACHE_PROPERTY_KEY, JSON.stringify(cache));
    CACHE_DIRTY = false;
  } catch (e) {
    Logger.log("Could not persist lookup cache: " + e.toString());
  }
}

function getCachedLookup(ip, cache) {
  var entry = cache[ip];
  if (!entry || (Date.now() - entry.ts > CACHE_TTL_MS)) return null;
  return { provider: entry.provider || "Unknown", abuseEmails: entry.emails };
}

function setCachedLookup(ip, provider, emails, cache) {
  cache[ip] = { provider: provider, emails: emails, ts: Date.now() };
  CACHE_DIRTY = true;
}

// ============================================================
// DIRECT VS FORWARDED EMAIL DETECTION
// ============================================================
function analyzeAbuseHeader(headerText, bodyText, message) {
  var subject = message.getSubject() || "";
  var from = String(message.getFrom() || "").toLowerCase();
  var sender = (from.match(/<([^>]+)>/) || [null, from])[1].trim();
  var trusted = TRUSTED_FORWARDER_ADDRESSES.some(function(a) { return a.toLowerCase() === sender; });
  var forwardType = "direct";
  var evidenceHeader = headerText;
  var evidenceBody = bodyText || "";
  var ip = null;

  if (trusted) {
    var fwd = detectForwardType(message, subject);
    if (fwd.type === "attachment") {
      var parts = fwd.raw.split(/\r?\n\r?\n/);
      forwardType = "attachment";
      evidenceHeader = unfoldHeaders(parts[0]);
      evidenceBody = parts.slice(1).join("\n\n");
      ip = extractIpFromHeader(evidenceHeader);
    } else {
      var inlineBlock = extractInlineForwardedHeaderBlock(bodyText);
      if (inlineBlock) {
        forwardType = "inline";
        // Never fall back to the outer header: it belongs to the forwarder.
        ip = extractIpFromHeader(bodyText);
      }
    }
  }
  if (forwardType === "direct") ip = extractIpFromHeader(headerText);

  var data = ip ? getAbuseFromIp(ip, evidenceHeader) : { provider: "Source IP not found", abuseEmails: [] };
  data.ip = ip;
  data.forwardType = forwardType;
  data.evidenceHeader = evidenceHeader;
  data.evidenceBody = evidenceBody;
  return data;
}

function detectForwardType(message, subject) {
  var attRaw = extractForwardedAttachmentRaw(message);
  if (attRaw) return { type: "attachment", raw: attRaw };
  var subjPrefix = /^\s*(fwd|fw|i|rif)\s*:/i.test(subject || "");
  return { type: subjPrefix ? "maybe-inline" : "direct", raw: null };
}

function extractForwardedAttachmentRaw(message) {
  try {
    var atts = message.getAttachments({ includeInlineImages: false, includeAttachments: true });
    for (var i = 0; i < atts.length; i++) {
      if ((atts[i].getContentType() || "").toLowerCase().indexOf("message/rfc822") !== -1) {
        return atts[i].getDataAsString();
      }
    }
  } catch (e) { Logger.log("Error reading attachments: " + e.toString()); }
  return null;
}

function extractInlineForwardedHeaderBlock(bodyText) {
  if (!bodyText) return null;
  var markerRegex = /(?:-{2,}\s*(?:Forwarded message|Messaggio inoltrato)\s*-{2,}|-{2,}\s*Original Message\s*-{2,}|-{2,}\s*Messaggio originale\s*-{2,})/i;
  var m = markerRegex.exec(bodyText);
  if (!m) return null;
  var afterMarker = bodyText.slice(m.index + m[0].length);
  var lines = afterMarker.split(/\r?\n/);
  var headerLines = [];
  var headerFieldRegex = /^(From|Date|Subject|To|Cc|Sent|Da|Data|Oggetto|A|Inviato)\s*:/i;
  for (var i = 0; i < lines.length && headerLines.length < 40; i++) {
    var line = lines[i];
    if (line.trim() === "" && headerLines.length > 0) break;
    if (headerFieldRegex.test(line) || (headerLines.length > 0 && /^\s/.test(line))) {
      headerLines.push(line);
    } else if (headerLines.length === 0) {
      continue;
    } else {
      break;
    }
  }
  return headerLines.length > 0 ? headerLines.join("\n") : null;
}

// ============================================================
// IP EXTRACTION (Fixed for Forwarded Emails)
// ============================================================
function extractIpFromHeader(textToScan) {
  if (!textToScan) return null;
  var lines = unfoldHeaders(textToScan).split(/\r?\n/);

  // TRUST BOUNDARY: scan top-to-bottom. The first public IP in a Received header is the
  // hop that handed the message to the receiving MTA; lower headers can be forged.
  for (var i = 0; i < lines.length; i++) {
    if (!/^Received:/i.test(lines[i])) continue;
    if (/javascript:/i.test(lines[i]) || !/\s+by\s+/i.test(lines[i])) continue;

    var fromPart = lines[i].split(/\s+by\s+/i)[0];
    // IPs inside parentheses are recorded by the receiving server; the HELO name is not.
    var inParentheses = (fromPart.match(/\([^)]*\)/g) || []).join(" ");
    var found = firstPublicIp(inParentheses) || firstPublicIp(fromPart);
    if (found) return found;
  }

  // Fallback: X-Originating-IP. Other IPs (body, arbitrary text) are never used.
  for (var j = 0; j < lines.length; j++) {
    if (/^X-Originating-IP:/i.test(lines[j])) return firstPublicIp(lines[j].replace(/^[^:]*:/, ""));
  }
  return null;
}

function firstPublicIp(text) {
  var tokens = String(text).replace(/IPv6:/gi, " ").match(/[0-9A-Fa-f:.]{2,}/g) || [];
  for (var i = 0; i < tokens.length; i++) {
    var ip = tokens[i].replace(/^\.+|\.+$/g, "").replace(/([^:]):$/, "$1");
    if (isValidIpFormat(ip) && !isExcludedIp(ip)) return ip;
  }
  return null;
}

function isIPv4(ip) {
  return /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/.test(ip);
}

function isIPv6(ip) {
  var text = String(ip);
  var mapped = text.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) {
    if (!isIPv4(mapped[2])) return false;
    text = mapped[1] + "0:0";
  }
  var halves = text.split("::");
  if (halves.length > 2) return false;
  var groups = halves.join(":").split(":").filter(function(g) { return g !== ""; });
  if (!groups.every(function(g) { return /^[0-9a-f]{1,4}$/i.test(g); })) return false;
  if (halves.length === 2) return groups.length <= 7;
  return text.split(":").length === 8 && groups.length === 8;
}

function isValidIpFormat(str) {
  return !!str && (isIPv4(str) || isIPv6(str));
}

function isExcludedIp(ip) {
  if (!ip) return true;
  var lower = ip.toLowerCase();
  if (lower.indexOf("::ffff:") === 0) return isExcludedIp(lower.substring(7));
  if (EXCLUDED_IP_PREFIXES.some(function(p) { return lower.indexOf(p.toLowerCase()) === 0; })) return true;

  if (lower.indexOf(":") === -1) {
    var o = lower.split(".").map(Number);
    return o[0] === 0 || o[0] === 10 || o[0] === 127 || o[0] >= 224 ||
      (o[0] === 100 && o[1] >= 64 && o[1] <= 127) ||          // CGNAT
      (o[0] === 169 && o[1] === 254) ||                       // Link-local
      (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
      (o[0] === 192 && (o[1] === 168 || (o[1] === 0 && o[2] === 2))) ||
      (o[0] === 198 && (o[1] === 18 || o[1] === 19 || (o[1] === 51 && o[2] === 100))) ||
      (o[0] === 203 && o[1] === 0 && o[2] === 113);
  }
  // Only global unicast (2000::/3) is reportable; skip 6to4 and documentation ranges.
  return !/^[23][0-9a-f]{3}:/.test(lower) || lower.indexOf("2002:") === 0 || /^2001:0?db8:/.test(lower);
}

// ============================================================
// PHISHING / SPAM / FALSE POSITIVE CLASSIFICATION
// ============================================================
function evaluateMessage(headerText, bodyText, subject, fromDecoded, fromRaw, rawContent, htmlBody) {
  var reasons = [];
  var holdForReview = false;
  var score = 0;
  var signalCategories = {};
  
  headerText = unfoldHeaders(headerText);
  var bodyLower = (bodyText || "").toLowerCase();
  
  var fromMatch = fromDecoded && fromDecoded.match(/"?([^"<]*)"?\s*<([^>]+)>/);
  var displayName = fromMatch ? fromMatch[1].trim() : (fromDecoded || "").trim();
  var fromEmail = (fromMatch ? fromMatch[2] : (fromDecoded || "")).trim().toLowerCase();
  var fromDomain = (fromEmail.split("@")[1] || "").toLowerCase();
  var emailLocalPart = fromEmail.split('@')[0];

  // 1. Trusted Domain Check
  if (fromDomain && TRUSTED_SENDER_DOMAINS.indexOf(fromDomain) !== -1) {
    return { category: "likely-false-positive", score: 0, reasons: ["Sender domain is in TRUSTED_SENDER_DOMAINS whitelist"], fromDomain: fromDomain };
  }

  // 2. Replies to our own reports are never reported again
  if (/^In-Reply-To:/mi.test(headerText) && /\b(SPAM|PHISHING) Notice - /i.test(subject || "")) {
    return { category: "spam", score: 0, reasons: ["Reply to a previous abuse report"], fromDomain: fromDomain, holdForReview: true };
  }

    // 3. Authentication signals (UPDATED)
  var authResults = headerText.match(/Authentication-Results:[^\n]*/gi) || [];
  var receivedSpf = headerText.match(/Received-SPF:[^\n]*/gi) || [];
  var allAuthLines = authResults.concat(receivedSpf).join(" ").toLowerCase();
  var spfFail = /spf=(fail|softfail)/.test(allAuthLines);
  // permerror (missing or invalid key) and temperror are treated as failures too
  var dkimFail = /dkim=(fail|permerror|temperror)/.test(allAuthLines);
  var dmarcFail = /dmarc=fail/.test(allAuthLines);
  if (spfFail || dkimFail || dmarcFail) {
    score += 3;
    signalCategories.auth = true;
    reasons.push("Authentication failed (" + [spfFail && "SPF", dkimFail && "DKIM", dmarcFail && "DMARC"].filter(Boolean).join("/") + ")");
  }

  // 4. Display name impersonating a brand/institution
  var brandNames = ["decathlon", "state farm", "state-farm", "enterprise", "ynab", "novapay", "paypal", "amazon", "poste", "posteitaliane", "intesa", "unicredit", "microsoft", "google", "apple", "netflix", "dhl", "fedex", "ups", "agenzia delle entrate", "inps", "aruba", "bancoposta", "tim", "vodafone", "enel", "eni", "ebay", "subito", "sda", "brt", "gls"];
  brandNames.forEach(function(brand) {
    var wholeWord = new RegExp("(^|[^a-z])" + brand + "([^a-z]|$)", "i");
    if (wholeWord.test(displayName) && fromDomain.indexOf(brand.replace(/[\s-]/g, "")) === -1) {
      score += 3;
      signalCategories.brand = true;
      reasons.push("Display name imitates '" + brand + "' but real domain is '" + fromDomain + "'");
    }
  });

  // 4b. Fake Financial Authority Detection
  // Catches display names impersonating regulations/authorities from non-official domains.
  var fakeAuthorityKeywords = /\b(regulation|authority|consob|mica|sec|fca|recovery|recupero|claim|finance)\b/i;
  var officialDomainPattern = /(\.gov(\.[a-z]{2})?|\.gouv\.fr|\.gc\.ca|(^|\.)(europa\.eu|italia\.it|parlamento\.it))$/i;
  
  if (fakeAuthorityKeywords.test(displayName) && !officialDomainPattern.test(fromDomain)) {
    score += 3;
    signalCategories.brand = true;
    reasons.push("Display name impersonates a financial authority/regulation but uses a non-official commercial domain ('" + fromDomain + "')");
  }

    // 5. Reply-To different from From
  var replyToMatch = headerText.match(/Reply-To:\s*.*?<?([^\s<>]+@[^\s<>]+)>?/i);
  if (replyToMatch) {
    var replyDomain = (replyToMatch[1].split("@")[1] || "").toLowerCase();
    if (replyDomain && fromDomain && replyDomain !== fromDomain) {
      score += 2;
      signalCategories.replyto = true;
      reasons.push("Reply-To (" + replyDomain + ") differs from From (" + fromDomain + ")");
    }
  }

  // 5b. Return-Path Domain Mismatch (NEW)
  var returnPathMatch = headerText.match(/Return-Path:\s*<?([^>\s]+)>?/i);
  if (returnPathMatch) {
    var returnPathDomain = (returnPathMatch[1].split("@")[1] || "").toLowerCase();
    // Only the topmost Authentication-Results header (added by the receiving server) is trusted
    var topAuth = (headerText.match(/^Authentication-Results:.*$/mi) || [""])[0];
    var dmarcPass = /^Authentication-Results:\s*mx\.google\.com;/i.test(topAuth) && /dmarc=pass/i.test(topAuth);
    if (!dmarcPass && returnPathDomain && fromDomain && returnPathDomain !== fromDomain) {
      score += 3;
      signalCategories.auth = true;
      reasons.push("Return-Path domain ('" + returnPathDomain + "') differs from From domain ('" + fromDomain + "')");
    }
  }

  // 6. Standard keywords (multi-language, including Italian casino/gambling spam)
  var highRiskKeywords = ["verify your account", "account suspended", "account locked", "urgent action required", "confirm your identity", "welcome bonus", "free spins", "exclusive bonus", "giri gratuiti", "giri gratis", "bonus di benvenuto"];
  var mediumRiskKeywords = ["password", "bank", "credit card", "iban", "casino", "slots", "125%", "upto", "up to", "versamento", "ricarica", "senza deposito", "primo versamento", "prelievo"];
  
  var hrHits = highRiskKeywords.filter(function(k) { return bodyLower.indexOf(k) !== -1; });
  var mrHits = mediumRiskKeywords.filter(function(k) { return bodyLower.indexOf(k) !== -1; });
  
  if (hrHits.length > 0 || mrHits.length > 0) {
    score += 1;
    signalCategories.keywords = true;
    if (hrHits.length > 0) reasons.push("High-risk phrases: " + hrHits.join(", "));
    if (mrHits.length > 0) reasons.push("Sensitive terms: " + mrHits.join(", "));
  }

  // 7. Universal Bulk Spam / Marketing Abuse Detection
  var bulkSpamScore = 0;
  var bulkSpamReasons = [];
  if (/[a-z]+\.(?=[a-z]*\d)[a-z0-9]{6,}@/i.test(fromEmail)) {
    bulkSpamScore += 2;
    bulkSpamReasons.push("Randomized string in sender email local part");
  }
  if (/https?:\/\/(track|click|redirect|go|mail|link)\.[a-z0-9-]+\.(net|com|org|info|biz|io)/i.test(bodyText || "")) {
    bulkSpamScore += 2;
    bulkSpamReasons.push("Contains tracking or redirect link domain");
  }
  if (/\d{3,5}\s+[A-Z][a-z]+\s+(Dr|St|Ave|Blvd|Rd|Ln|Way|Ct|Street|Avenue|Boulevard),?\s+(Ste|Suite|Unit|Apt|#)\s+\d+/i.test(bodyText || "")) {
    bulkSpamScore += 2;
    bulkSpamReasons.push("Suspicious fake physical address pattern (CAN-SPAM template)");
  }
  var spamActionKeywords = /\b(vincitore|winner|gewinner|gagnant|spedizione|shipping|livraison|consegna|pacco|package|paket|colis|trapano|dexeter|account|sospeso|suspended)\b/i;
  if (spamActionKeywords.test(subject + " " + bodyLower) && /=\?(?:utf-8|iso-8859-1|windows-1252)\?[bq]\?/i.test(headerText)) {
    bulkSpamScore += 2;
    bulkSpamReasons.push("Spam action keywords combined with encoded subject");
  }
  if (bulkSpamScore >= 3) {
    score += bulkSpamScore;
    signalCategories.structural = true;
    reasons = reasons.concat(bulkSpamReasons);
  }

  // 8. Sophisticated Marketing / Phishing Spam Detection
  var sophisticatedSpamKeywords = /\b(reward awaits|exclusive reward|surprise waiting|ready to be claimed|just a click away|claim your reward|account has a surprise|special just for you)\b/i;
  if (sophisticatedSpamKeywords.test(subject + " " + bodyLower)) {
    score += 3;
    signalCategories.keywords = true;
    reasons.push("Generic 'reward' or 'claim' marketing spam pattern detected");
  }

  // 8b. Urgency + Free Gift Pattern
  var urgencyWords = ["final notice", "expires in", "confirm within", "reserved for", "act now", "urgent", "suspended"];
  var giftWords = ["free kit", "bonus", "reward", "claim yours", "complimentary", "free spins", "exclusive bonus"];
  var hasUrgency = urgencyWords.some(function(w) { return bodyLower.indexOf(w) !== -1; });
  var hasGift = giftWords.some(function(w) { return bodyLower.indexOf(w) !== -1; });
  if (hasUrgency && hasGift) {
    score += 3;
    signalCategories.keywords = true;
    reasons.push("Combination of urgency triggers and 'free gift/bonus' claims detected");
  }

    // 9. Universal Classifieds Bot Detection (EXPANDED)
  // Expanded free providers to include major European free email services heavily abused by marketplace bots
  var isFreeProvider = /(^|\.)(gmail|yahoo|outlook|hotmail|icloud|aol)\.com$/.test(fromDomain) || 
                       /(^|\.)(web\.de|gmx\.de|tiscali\.it|libero\.it|virgilio\.it|alice\.it)$/.test(fromDomain);
                       
  // Added underscore+numbers pattern to catch more burner variations
  var isBurnerEmail = /^[a-z]{6,}[0-9]{2,}@/.test(fromEmail) || /^[a-z_]+\d+@/.test(fromEmail);
  
  // Added "noch da", "ancora disponibile", "ancora da", "is this still available"
  var genericQueryRegex = /\b(available|still have|pick up|interested|noch zu haben|noch da|verfügbar|abholen|interesse|disponibile|ritiro|interessato|ancora disponibile|ancora da|encore disponible|encore dispo|récupérer|is this still available)\b/i;
  var hasGenericQuery = genericQueryRegex.test(subject + " " + bodyLower);
  var isVeryShortBody = bodyText && bodyText.replace(/\s/g, '').length < 150;
  
  if (isFreeProvider && hasGenericQuery && isVeryShortBody) {
    score += 4;
    signalCategories.structural = true;
    reasons.push("Matched universal classifieds bot pattern (free provider + generic short query + very short body)");
  } else if (isFreeProvider && isBurnerEmail && hasGenericQuery) {
    score += 4;
    signalCategories.structural = true;
    reasons.push("Matched universal classifieds bot pattern (burner email + generic short query)");
    if (isVeryShortBody) {
      score += 1;
      reasons.push("Suspiciously short message body typical of automated templates");
    }
  }

  // 10. Suspicious Domain Structure & Display Name Mismatch (UPDATED)
  var domainParts = fromDomain.split('.');
  if (domainParts.length >= 5) {
    score += 3;
    signalCategories.structural = true;
    reasons.push("Suspiciously deep subdomain structure (typical of burner domains)");
  }
  if (displayName && emailLocalPart) {
    var nameClean = displayName.toLowerCase().replace(/[^a-z\s-]/g, '');
    var localClean = emailLocalPart.toLowerCase();
    if (/^[a-z\s-]+$/.test(nameClean) && /[0-9]|alert|no-reply|info|support|admin|careers|hr|contact|digest|newsletter|marketing/i.test(localClean)) {
      if (!nameClean.includes(localClean.replace(/[^a-z]/g, '')) && !localClean.includes(nameClean.replace(/[^a-z]/g, ''))) {
        score += 2;
        signalCategories.structural = true;
        reasons.push("Display name does not match email username (impersonation attempt)");
      }
    }
  }

  // 11. Expanded Payment/Account Phishing Keywords
  var extendedPhishingKeywords = /\b(payment failed|update payment|subscription renewal|cloud storage|account suspended|verify your identity|urgent action|required action|deposit successful|funds available|transaction id|order confirmed|rendimento|investimento|investitori|guadagno|profitto|return|profit|bonus|freespins|free spins|jackpot|real money|casino|casinò|slot|wager)\b/i;
  if (extendedPhishingKeywords.test(subject + " " + bodyLower)) {
    score += 3;
    signalCategories.keywords = true;
    reasons.push("Contains financial/transactional keywords often abused in phishing");
  }

  // 12. Punycode/IDN detection
  if (/xn--/i.test(fromDomain)) {
    score += 3;
    signalCategories.structural = true;
    reasons.push("Punycode/IDN sender domain: " + fromDomain);
  }
  var punycodeLinks = (bodyText || "").match(/https?:\/\/[^\s"'<>]*xn--[^\s"'<>]*/gi);
  if (punycodeLinks && punycodeLinks.length > 0) {
    score += 3;
    signalCategories.structural = true;
    reasons.push("Punycode/IDN link(s) in body");
  }

  // 13. Homoglyph mixing detection
  var hasLatin = /[a-z]/i;
  var hasCyrillicOrGreek = /[\u0400-\u04FF\u0370-\u03FF]/;
  if (fromDomain && hasLatin.test(fromDomain) && hasCyrillicOrGreek.test(fromDomain)) {
    score += 3;
    signalCategories.structural = true;
    reasons.push("Mixed Latin/Cyrillic-Greek characters in sender domain (homoglyph attack)");
  }
  if (displayName && hasLatin.test(displayName) && hasCyrillicOrGreek.test(displayName)) {
    score += 3;
    signalCategories.structural = true;
    reasons.push("Mixed Latin/Cyrillic-Greek characters in display name");
  }

  // 14. Urgency patterns
  if (bodyText) {
    var exclamationRuns = bodyText.match(/!{2,}/g) || [];
    var capsWords = bodyText.match(/\b[A-Z]{4,}\b/g) || [];
    if (exclamationRuns.length >= 2 || capsWords.length >= 5) {
      score += 1;
      signalCategories.structural = true;
      reasons.push("Excessive urgency punctuation or ALL-CAPS shouting");
    }
  }

  // 15. Suspicious links
  if (bodyText && /https?:\/\/\d{1,3}(\.\d{1,3}){3}/.test(bodyText)) {
    score += 2;
    signalCategories.links = true;
    reasons.push("Direct link to an IP address");
  }
  if (bodyText && /https?:\/\/[a-z0-9-]+\.(tk|ml|ga|cf|gq|top|xyz|click|zip|country|kim)\b/i.test(bodyText)) {
    score += 2;
    signalCategories.links = true;
    reasons.push("Link on a high-abuse TLD");
  }
  var hrefTextMismatch = /href\s*=\s*["']https?:\/\/([^"'\/]+)[^"']*["'][^>]*>\s*(?:https?:\/\/)?([a-z0-9.-]+\.[a-z]{2,})/gi;
  var mismatchMatch;
  while ((mismatchMatch = hrefTextMismatch.exec(htmlBody || "")) !== null) {
    var hrefDomain = mismatchMatch[1].toLowerCase();
    var visibleDomain = mismatchMatch[2].toLowerCase();
    if (hrefDomain !== visibleDomain && hrefDomain.indexOf(visibleDomain) === -1) {
      score += 3;
      signalCategories.links = true;
      reasons.push("Masked link: text '" + visibleDomain + "' points to '" + hrefDomain + "'");
      break;
    }
  }

  // 15b. Legitimate Domain Hosting Phishing Pages
  var suspiciousHostingPattern = /(storage\.googleapis\.com|drive\.google\.com|sites\.google\.com|github\.io)\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+\.html/i;
  if (suspiciousHostingPattern.test(bodyText || "")) {
    score += 4;
    signalCategories.links = true;
    reasons.push("Suspicious use of legitimate cloud storage to host random .html phishing pages");
  }

  // 15c. Bayesian Poisoning / Gibberish Block
  var gibberishMatches = (bodyText || "").match(/[a-zA-Z0-9]{60,}/g) || [];
  if (gibberishMatches.length >= 3) {
    score += 3;
    signalCategories.structural = true;
    reasons.push("Large blocks of randomized alphanumeric strings detected (Bayesian poisoning attempt)");
  }

  // 16. Contextual Anomaly Detection
  var financialKeywords = /\b(order confirmed|transaction id|invoice|payment|usd|eur|amount|refund)\b/i;
  var nonFinancialSenders = /^(careers|hr|jobs|info|newsletter|marketing|noreply|no-reply)$/i;
  if (financialKeywords.test(bodyLower) && nonFinancialSenders.test(emailLocalPart)) {
    score += 4;
    signalCategories.structural = true;
    reasons.push("Contextual anomaly: Financial/transactional content sent from a non-financial address ('" + emailLocalPart + "')");
  }

  // 16b. Evasive HTML Attachment Redirect Detection
  if (rawContent) {
    if (/\.html/i.test(rawContent) && /window\.atob\s*\(/i.test(rawContent) && /document\.location\.href/i.test(rawContent)) {
      score += 5;
      signalCategories.structural = true;
      reasons.push("Malicious HTML attachment detected with Base64 obfuscated redirect (window.atob)");
    }
  }

  // 17. Opaque Gaming/VIP Lure Detection (FIXED)
  var opaqueDomainPattern = /(vip|board|club|elite|premium|global|prime)/i;
  var gamingLurePattern = /\b(deposit|players|welcome offer|first deposit|jackpot|spins|cashier|welcome package|payouts)\b/i;
  
  if (opaqueDomainPattern.test(fromDomain) && gamingLurePattern.test(bodyLower)) {
    score += 4;
    signalCategories.keywords = true;
    reasons.push("Opaque/generic domain ('" + fromDomain + "') combined with gaming/deposit lure");
  }

    // 18. List Validation / Ping Spam Detection (UPDATED with Forwarding Safeguard)
  var validationPhrases = /\b(reply to confirm|confirm you received|quick hello|are you there|is this email active|please reply|confirm receipt|rispondi per confermare|just a quick hello)\b/i;
  var hasNoLinks = !/https?:\/\//i.test(bodyText || "");
  var isVeryShort = (bodyText || "").replace(/\s/g, '').length < 250;
  
  // SAFEGUARD: Do not auto-report if the email shows signs of being forwarded (SRS) 
  // to avoid penalizing the forwarding infrastructure instead of the original spammer.
  var isForwarded = /SRS0=|forwarded message|messaggio inoltrato/i.test(headerText);
  
  if (validationPhrases.test(subject + " " + bodyLower) && hasNoLinks && isVeryShort && !isForwarded) {
    score += 4;
    signalCategories.keywords = true;
    reasons.push("List validation/ping spam detected (requests reply confirmation without legitimate content or links)");
  } else if (validationPhrases.test(subject + " " + bodyLower) && hasNoLinks && isVeryShort && isForwarded) {
    // Flag it, but never auto-report: the forwarder would be penalized
    holdForReview = true;
    score += 2;
    signalCategories.keywords = true;
    reasons.push("Ping spam detected with SRS/forwarding headers: held for manual review");
  }

  // 19. Universal Recovery Scam Detection (Structural & Multi-language)
  // Targets the invariant core: claiming to recover lost funds + requesting personal/financial details.
  var recoveryConcept = /\b(recovery|recupero|reclaim|claim|pers[ou]|perdu|verloren|lost|trading|crypto|fondi|fonds|gelder|investment)\b/i;
  var dataRequestConcept = /\b(nome|cognome|telefono|phone|somma|amount|perdit|loss|perte|verlust|valutazione|assessment|evaluation)\b/i;
  
  var hasRecoveryConcept = recoveryConcept.test(subject + " " + bodyLower);
  var hasDataRequest = dataRequestConcept.test(bodyLower);
  
  if (hasRecoveryConcept && hasDataRequest) {
    score += 4;
    signalCategories.keywords = true;
    reasons.push("Universal recovery scam pattern detected (claims to recover lost funds + requests personal/financial details)");
  }

  // CRITICAL SAFEGUARD
  if (score === 0) {
    return { category: "likely-false-positive", score: 0, reasons: ["No risk signals detected (score 0)"], fromDomain: fromDomain };
  }

  // Final Classification
  var categoryCount = Object.keys(signalCategories).length;
  var category = (score >= 7 && categoryCount >= 2) ? "phishing" : "spam";
  return { category: category, score: score, reasons: reasons, fromDomain: fromDomain, holdForReview: holdForReview };
}

function getSafeAbuseTargets(ip, abuseEmails, senderDomain) {
  if (!ip || isExcludedIp(ip)) return [];
  return (abuseEmails || []).filter(function(email) {
    var domain = email.split("@")[1];
    if (!domain || KNOWN_TRAP_ABUSE_DOMAINS.indexOf(domain) !== -1) return false;
    // Never report to the sender's own domain
    return !(senderDomain && (domain === senderDomain || domain.endsWith("." + senderDomain)));
  });
}
// ============================================================
// OPTIONAL: ARF-STYLE (RFC 5965 FIELDS) SUMMARY ATTACHMENT
// ============================================================
function buildArfBlob(result, evalResult, subject, messageDate) {
  try {
    var envelope = result.evidenceHeader.match(/^Return-Path:\s*<?([^>\s]*)>?/mi);
    var arf = "Feedback-Type: " + (evalResult.category === "phishing" ? "fraud" : "abuse") + "\n" +
              "User-Agent: AppsScriptAbuseReporter/1.6.2\nVersion: 1\n" +
              "Original-Mail-From: " + (envelope ? envelope[1] : "") + "\n" +
              "Source-IP: " + result.ip + "\nArrival-Date: " + messageDate.toUTCString() + "\n" +
              "Reported-Domain: " + evalResult.fromDomain + "\nOriginal-Subject: " + subject + "\n";
    return Utilities.newBlob(arf, "text/plain", "feedback-report.txt");
  } catch (e) {
    Logger.log("Could not build ARF blob: " + e.toString());
    return null;
  }
}

// ============================================================
// NETWORK HELPER: RETRY WITH BACKOFF
// ============================================================
function fetchWithRetry(url, options, maxRetries) {
  maxRetries = maxRetries || 3;
  var attempt = 0;
  var lastError = null;
  var fetchOptions = options || { muteHttpExceptions: true, followRedirects: true };
  
  while (attempt < maxRetries) {
    try {
      var res = UrlFetchApp.fetch(url, fetchOptions);
      var code = res.getResponseCode();
      if (code === 200) return res;
      if (code === 429 || code >= 500) {
        Utilities.sleep(Math.pow(2, attempt) * 1000);
        attempt++;
        continue;
      }
      Logger.log("HTTP " + code + " (no retry) | " + url);
      return res;
    } catch (e) {
      lastError = e;
      Utilities.sleep(Math.pow(2, attempt) * 1000);
      attempt++;
    }
  }
  Logger.log("fetchWithRetry: giving up after " + maxRetries + " attempts | " + url + (lastError ? " | " + lastError.toString() : ""));
  return null;
}

// ============================================================
// ABUSE CONTACT LOOKUP (RDAP / RIPE / ARIN)
// ============================================================
function getAbuseFromIp(ipAddress, headerText) {
  var cached = getCachedLookup(ipAddress, PERSISTENT_CACHE);
  if (cached) return cached;

  var info = queryIpApi(ipAddress);
  var providerName = info.org || info.isp || "Unknown";

  // Correction for a known ESP that IP databases may misidentify
  if (headerText && /^Received:.*elasticemail\.com/im.test(headerText)) {
    providerName = "Elastic Email";
  }

  var candidates = searchAbuseFromIp(ipAddress);
  var validEmails = [];
  for (var i = 0; i < candidates.length; i++) {
    var email = candidates[i];
    var domain = email.split("@")[1];
    if (DEAD_END_ABUSE_DOMAINS.indexOf(domain) !== -1) {
      Logger.log("--> SKIPPED DEAD-END: " + domain);
      continue;
    }
    if (ABUSE_DOMAIN_OVERRIDES[domain]) {
      Logger.log("--> OVERRIDE APPLIED: '" + domain + "' replaced with '" + ABUSE_DOMAIN_OVERRIDES[domain] + "'");
      email = ABUSE_DOMAIN_OVERRIDES[domain];
    }
    if (validEmails.indexOf(email) === -1) validEmails.push(email);
  }

  if (validEmails.length > 0) setCachedLookup(ipAddress, providerName, validEmails, PERSISTENT_CACHE);
  return { provider: providerName, abuseEmails: validEmails };
}

function searchAbuseFromIp(ipAddress) {
  var emails = [];
  if (isIPv4(ipAddress)) {
    var base = getRdapBaseUrl(ipAddress);
    if (base) {
      emails = fetchRdapAndExtract(base.replace(/\/+$/, "") + "/ip/" + encodeURIComponent(ipAddress));
      if (emails.length > 0) return emails;
    }
  }
  var fallbackUrls = [
    "https://rdap.org/ip/" + encodeURIComponent(ipAddress),
    "https://rdap.arin.net/registry/ip/" + encodeURIComponent(ipAddress),
    "https://rdap.db.ripe.net/ip/" + encodeURIComponent(ipAddress),
    "https://rdap.apnic.net/ip/" + encodeURIComponent(ipAddress),
    "https://rdap.lacnic.net/rdap/ip/" + encodeURIComponent(ipAddress),
    "https://rdap.afrinic.net/rdap/ip/" + encodeURIComponent(ipAddress)
  ];
  for (var i = 0; i < fallbackUrls.length; i++) {
    emails = fetchRdapAndExtract(fallbackUrls[i]);
    if (emails.length > 0) return emails;
    Utilities.sleep(250);
  }
  if (isIPv4(ipAddress)) {
    emails = searchRipe(ipAddress);
    if (emails.length > 0) return emails;
    emails = searchArin(ipAddress);
  }
  return emails;
}

function getRdapBaseUrl(ip) {
  if (RDAP_BOOTSTRAP === null) RDAP_BOOTSTRAP = loadRdapBootstrap("https://data.iana.org/rdap/ipv4.json");
  return lookupRdapUrl(ip, RDAP_BOOTSTRAP);
}

function loadRdapBootstrap(url) {
  var res = fetchWithRetry(url, { muteHttpExceptions: true, followRedirects: true }, 2);
  if (res && res.getResponseCode() === 200) {
    try { return JSON.parse(res.getContentText()); } catch (e) { Logger.log("RDAP Bootstrap parse error: " + e.toString()); }
  }
  return false;
}

function lookupRdapUrl(ip, bootstrapData) {
  if (!bootstrapData || !bootstrapData.services) return null;
  var bestUrl = null, bestMask = -1;
  var ipLong = ipToLong(ip);
  // RFC 9224: each service is [ [prefixes], [urls] ]
  bootstrapData.services.forEach(function(service) {
    var prefixes = service[0] || [], urls = service[1] || [];
    if (!urls.length) return;
    prefixes.forEach(function(prefix) {
      var parts = prefix.split("/");
      if (parts.length < 2) return;
      var mask = parseInt(parts[1], 10);
      var maskBits = mask === 0 ? 0 : ((~0 << (32 - mask)) >>> 0);
      if (((ipLong & maskBits) >>> 0) === ((ipToLong(parts[0]) & maskBits) >>> 0) && mask > bestMask) {
        bestMask = mask;
        bestUrl = urls[0];
      }
    });
  });
  return bestUrl;
}

function ipToLong(ip) {
  var parts = ip.split(".");
  if (parts.length !== 4) return 0;
  var long = 0;
  for (var i = 0; i < 4; i++) long = long * 256 + parseInt(parts[i], 10);
  return long >>> 0;
}


function fetchRdapAndExtract(url) {
  var options = { muteHttpExceptions: true, followRedirects: true, headers: { "User-Agent": "AbuseReporter/1.6.2" } };
  var res = fetchWithRetry(url, options, 3);
  if (!res) return [];
  var code = res.getResponseCode(), text = res.getContentText();
  if (code !== 200) { Logger.log("RDAP HTTP " + code + " | " + url); return []; }
  
  var emails = [];
  if (text && text.trim().charAt(0) === "{") {
    try {
      var data = JSON.parse(text), visited = new WeakSet();
      emails = findEmailsInRdap(data, ["abuse"], visited);
      if (emails.length === 0) {
        visited = new WeakSet();
        emails = findEmailsInRdap(data, ["noc", "technical", "administrative", "registrant", "abuse-c"], visited);
      }
    } catch (e) {}
  }
  if (emails.length === 0) emails = extractEmailsFromText(text, true);
  return filterValidEmails(emails);
}

function findEmailsInRdap(obj, targetRoles, visitedSet) {
  var emails = [];
  if (!obj || typeof obj !== "object" || visitedSet.has(obj)) return emails;
  visitedSet.add(obj);
  var entities = obj.entities;
  if (entities && !Array.isArray(entities)) entities = [entities];
  if (Array.isArray(entities)) {
    entities.forEach(function(entity) {
      var roles = entity.roles || [];
      if (!Array.isArray(roles)) roles = [roles];
      var roleMatch = roles.some(function(role) { return targetRoles.indexOf(String(role).toLowerCase()) !== -1; });
      if (roleMatch && entity.vcardArray) emails = emails.concat(extractEmailFromVcard(entity.vcardArray));
      emails = emails.concat(findEmailsInRdap(entity, targetRoles, visitedSet));
    });
  }
  return emails;
}

function extractEmailFromVcard(vcardArray) {
  var emails = [];
  if (!Array.isArray(vcardArray) || vcardArray.length < 2) return emails;
  var props = vcardArray[1];
  if (!Array.isArray(props)) return emails;
  props.forEach(function(prop) {
    if (Array.isArray(prop) && prop.length >= 4) {
      var name = String(prop[0]).toLowerCase();
      if (name === "email") {
        var val = prop[prop.length - 1];
        if (typeof val === "string" && val.indexOf("@") !== -1) emails.push(val.replace(/^mailto:/i, ""));
      }
    }
  });
  return emails;
}

function extractEmailsFromText(text, onlyAbuse) {
  if (!text) return [];
  var matches = String(text).match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || [];
  if (onlyAbuse) matches = matches.filter(function(e) { return e.toLowerCase().indexOf("abuse") !== -1; });
  return filterValidEmails(matches);
}

function filterValidEmails(emails) {
  var out = [];
  (emails || []).forEach(function(email) {
    email = String(email).toLowerCase().trim().replace(/^mailto:/i, "");
    if (/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/.test(email) && !isBlockedEmail(email)) out.push(email);
  });
  return removeDuplicates(out);
}

function isBlockedEmail(email) {
  var blocked = ["@example.", "@iana.org", "@icann.org", "@ripe.net", "@arin.net", "@apnic.net", "@lacnic.net", "@afrinic.net", "@ietf.org", "@localhost"];
  for (var i = 0; i < blocked.length; i++) if (email.indexOf(blocked[i]) !== -1) return true;
  return false;
}

function searchRipe(ipAddress) {
  var url = "https://rest.db.ripe.net/search.json?query-string=" + encodeURIComponent(ipAddress) + "&source=ripe";
  var res = fetchWithRetry(url, { muteHttpExceptions: true, followRedirects: true }, 3);
  if (!res || res.getResponseCode() !== 200) return [];
  var text = res.getContentText(), data = safeParse(text);
  var emails = extractRipeAbuseMailboxes(data);
  if (emails.length > 0) return filterValidEmails(emails);
  emails = extractEmailsFromText(text, true);
  if (emails.length > 0) return filterValidEmails(emails);
  
  var handles = extractRipeAbuseHandles(data);
  for (var i = 0; i < handles.length && i < 5; i++) {
    var urlHandle = "https://rest.db.ripe.net/search.json?query-string=" + encodeURIComponent(handles[i]) + "&source=ripe";
    var resHandle = fetchWithRetry(urlHandle, { muteHttpExceptions: true, followRedirects: true }, 3);
    if (!resHandle || resHandle.getResponseCode() !== 200) continue;
    var textHandle = resHandle.getContentText(), dataHandle = safeParse(textHandle);
    emails = extractRipeAbuseMailboxes(dataHandle);
    if (emails.length > 0) return filterValidEmails(emails);
    emails = extractEmailsFromText(textHandle, true);
    if (emails.length > 0) return filterValidEmails(emails);
    Utilities.sleep(250);
  }
  return [];
}

function safeParse(text) { try { return JSON.parse(text); } catch (e) { return null; } }
function extractRipeAbuseMailboxes(data) { return findNamedAttributeValues(data, "abuse-mailbox", new WeakSet()); }
function extractRipeAbuseHandles(data) { return removeDuplicates(findNamedAttributeValues(data, "abuse-c", new WeakSet())); }

function findNamedAttributeValues(obj, attrName, visitedSet) {
  var values = [];
  if (!obj || typeof obj !== "object" || visitedSet.has(obj)) return values;
  visitedSet.add(obj);
  if (Array.isArray(obj)) {
    obj.forEach(function(item) { values = values.concat(findNamedAttributeValues(item, attrName, visitedSet)); });
    return values;
  }
  if (obj[attrName] && typeof obj[attrName] === "string") values.push(obj[attrName]);
  if (obj.name === attrName && typeof obj.value === "string") values.push(obj.value);
  for (var key in obj) { if (obj.hasOwnProperty(key)) values = values.concat(findNamedAttributeValues(obj[key], attrName, visitedSet)); }
  return values;
}

function searchArin(ipAddress) {
  var urls = ["https://whois.arin.net/rest/ip/" + encodeURIComponent(ipAddress) + ".json", "https://whois.arin.net/rest/ip/" + encodeURIComponent(ipAddress) + "/pocs.json"];
  for (var i = 0; i < urls.length; i++) {
    var res = fetchWithRetry(urls[i], { muteHttpExceptions: true, followRedirects: true }, 3);
    if (!res || res.getResponseCode() !== 200) continue;
    var text = res.getContentText();
    var emails = extractEmailsFromText(text, true);
    if (emails.length > 0) return filterValidEmails(emails);
    var pocLinks = text.match(/https:\/\/whois\.arin\.net\/rest\/poc\/[^"<>]+/gi) || [];
    for (var j = 0; j < pocLinks.length && j < 5; j++) {
      var link = pocLinks[j];
      if (link.indexOf(".json") === -1) link += ".json";
      var pocRes = fetchWithRetry(link, { muteHttpExceptions: true, followRedirects: true }, 3);
      if (!pocRes || pocRes.getResponseCode() !== 200) continue;
      emails = extractEmailsFromText(pocRes.getContentText(), true);
      if (emails.length > 0) return filterValidEmails(emails);
      Utilities.sleep(200);
    }
    Utilities.sleep(200);
  }
  return [];
}


function queryIpApi(ipAddress) {
  var res = fetchWithRetry("https://ipwho.is/" + encodeURIComponent(ipAddress), { muteHttpExceptions: true }, 2);
  if (res && res.getResponseCode() === 200) {
    var data = safeParse(res.getContentText());
    if (data && data.success && data.connection) return { org: data.connection.org, isp: data.connection.isp };
  }
  // The free ip-api.com tier supports plain HTTP only (only the spam source IP is sent).
  var fallback = fetchWithRetry("http://ip-api.com/json/" + encodeURIComponent(ipAddress), { muteHttpExceptions: true }, 2);
  if (fallback && fallback.getResponseCode() === 200) return safeParse(fallback.getContentText()) || {};
  return {};
}

function removeDuplicates(arr) { return arr.filter(function(item, pos) { return arr.indexOf(item) === pos; }); }
