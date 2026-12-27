const CORE_RULE_IDS = {
  panicBlock: 1,
  spoofHeaders: 2,
};
const BLOCKLIST_RULE_BASE = 1000;
const MAX_LOGS = 100;
const MAX_PREVIEW = 1200;
const SPOOF_PROFILE = {
  userAgent: "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0",
  referer: "removed",
};

// Serialization: every read-modify-write of background-owned storage keys
// (logs, blocklist, whitelist) and every declarativeNetRequest mutation
// runs through a promise chain, so concurrent events, toggles, and
// blocklist edits cannot interleave a stale read and clobber each other.
let storageChain = Promise.resolve();
function enqueueStorageWork(task) {
  const result = storageChain.then(task, task);
  storageChain = result.catch(() => {});
  return result;
}

let ruleChain = Promise.resolve();
function enqueueRuleWork(task) {
  const result = ruleChain.then(task, task);
  ruleChain = result.catch(() => {});
  return result;
}

// storage.session survives service-worker restarts (unlike an in-memory
// map), so the current-site lookup still works for requests arriving right
// after the worker wakes. Cleared automatically when the browser exits.
async function setNavigationHistory(tabId, hostname) {
  await chrome.storage.session.set({ [`nav_${tabId}`]: hostname });
}

async function getNavigationHistory(tabId) {
  const data = await chrome.storage.session.get(`nav_${tabId}`);
  return data[`nav_${tabId}`] || null;
}

async function clearNavigationHistory(tabId) {
  await chrome.storage.session.remove(`nav_${tabId}`);
}

// Repeated identical cross-domain requests (e.g. a tracker beacon firing
// per page view) should produce one alert, not one notification each.
const recentExfiltrationAlerts = new Map();
function shouldAlertExfiltration(key) {
  const now = Date.now();
  if (now - (recentExfiltrationAlerts.get(key) || 0) < 30000) {
    return false;
  }
  recentExfiltrationAlerts.set(key, now);
  if (recentExfiltrationAlerts.size > 200) {
    for (const [entryKey, entryTime] of recentExfiltrationAlerts) {
      if (now - entryTime > 60000) {
        recentExfiltrationAlerts.delete(entryKey);
      }
    }
  }
  return true;
}

chrome.runtime.onInstalled.addListener(() => {
  reapplySettings();
  chrome.storage.local.get({ logs: [] }, ({ logs }) => updateActionBadge(logs));
});

chrome.runtime.onStartup.addListener(() => {
  reapplySettings();
  chrome.storage.local.get({ logs: [] }, ({ logs }) => updateActionBadge(logs));
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local") {
    return;
  }

  if (changes.logs) {
    updateActionBadge(changes.logs.newValue || []);
  }

  if (changes.shieldEnabled || changes.whitelist || changes.blocklist) {
    chrome.storage.local
      .get({ shieldEnabled: false, whitelist: [], blocklist: [] })
      .then(({ shieldEnabled, whitelist, blocklist }) =>
        toggleKillSwitch(shieldEnabled, whitelist, blocklist),
      )
      .catch(() => {});
  }

  if (changes.spoofEnabled) {
    toggleSpoofing(Boolean(changes.spoofEnabled.newValue)).catch(() => {});
  }
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) {
    return;
  }

  try {
    setNavigationHistory(details.tabId, new URL(details.url).hostname);
  } catch (error) {
    clearNavigationHistory(details.tabId);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  clearNavigationHistory(tabId);
});

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    handlePotentialExfiltration(details);
  },
  { urls: ["<all_urls>"] },
  ["requestBody"],
);

async function handlePotentialExfiltration(details) {
    if (details.tabId < 0) {
      return;
    }

    const currentHost = await getNavigationHistory(details.tabId);
    if (!currentHost) {
      return;
    }

    let parsedUrl;
    try {
      parsedUrl = new URL(details.url);
    } catch (error) {
      return;
    }

    const targetHost = parsedUrl.hostname;
    if (parsedUrl.protocol === "chrome-extension:" && targetHost === chrome.runtime.id) {
      return;
    }

    if (!isCrossDomain(currentHost, targetHost)) {
      return;
    }

    if (!shouldAlertExfiltration(`${currentHost}->${targetHost}`)) {
      return;
    }

    const blocklist = await getStoredBlocklist();
    const wasBlocked = blocklist.includes(targetHost);
    const extensionContext = await getExtensionContext(parsedUrl);
    const eventTitle = wasBlocked
      ? (extensionContext ? "Blocked Extension Transfer" : "Blocked Data Exfiltration")
      : (extensionContext ? "Extension Data Transfer" : "Data Exfiltration");
    const eventDesc = wasBlocked
      ? (extensionContext
          ? `Blocked request to extension: ${extensionContext.label}. Request was not sent.`
          : `Blocked request to: ${targetHost}. Request was not sent.`)
      : (extensionContext
          ? `Data sent to extension: ${extensionContext.label}`
          : `Data sent to: ${targetHost}`);
    const event = {
      severity: "high",
      title: eventTitle,
      desc: eventDesc,
      site: currentHost,
      actions: extensionContext
        ? []
        : [{ type: "block-domain", label: "Add to Blocklist", domain: targetHost }],
      details: {
        kind: "network-request",
        method: details.method,
        url: parsedUrl.origin + parsedUrl.pathname,
        type: details.type,
        initiator: details.initiator || null,
        targetHost,
        targetLabel: extensionContext?.label || targetHost,
        extensionId: extensionContext?.id || null,
        extensionName: extensionContext?.name || null,
        blocked: wasBlocked,
        query: parsedUrl.search ? "[REDACTED]" : "",
        // Only populated for POST/form traffic, where the body is in fact
        // the exfiltrated data. Empty string for GETs.
        payloadPreview: buildPayloadPreview(details),
      },
    };

    persistEvent(event);
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (!request || typeof request.type !== "string") {
    return false;
  }

  // Content scripts (and the injected page, via content.js) report detections.
  // Ingestion only: no state beyond the log is mutated here.
  if (request.type === "LOG_EVENT") {
    persistEvent({
      severity: request.severity,
      title: request.title,
      desc: request.desc,
      site: request.site || getSenderSite(sender),
      actions: request.actions || [],
      details: request.details || null,
    });
    return false;
  }

  // State-mutating actions are only accepted from extension-internal pages
  // (the side panel). Content scripts and web pages are rejected, so a
  // compromised page cannot toggle Panic Mode, wipe a tab, or edit the
  // blocklist. Toggles write storage only; the storage.onChanged listener
  // reapplies declarativeNetRequest rules from the stored whitelist and
  // blocklist, so rules are never rebuilt from a partial payload.
  if (!isInternalSender(sender)) {
    return false;
  }

  switch (request.type) {
    case "TOGGLE_SHIELD":
      chrome.storage.local.set({ shieldEnabled: Boolean(request.enabled) });
      return false;
    case "TOGGLE_SPOOF":
      chrome.storage.local.set({ spoofEnabled: Boolean(request.enabled) });
      return false;
    case "TOGGLE_JS_KILLSWITCH":
      chrome.storage.local.set({ jsKillswitchEnabled: Boolean(request.enabled) });
      return false;
    case "TOGGLE_NOTIFICATIONS":
      chrome.storage.local.set({ notificationsEnabled: Boolean(request.enabled) });
      if (!request.enabled) {
        clearGuardRailNotifications();
      }
      return false;
    case "GET_DYNAMIC_RULES":
      getDynamicRulesSummary().then((rules) => sendResponse({ ok: true, rules }));
      return true;
    case "WIPE_CURRENT_TAB":
      nukeSite();
      return false;
    case "CLEAR_LOGS":
      clearLogs();
      return false;
    case "TRUST_SITE":
      trustSite(request.host);
      return false;
    case "ADD_BLOCKLIST_DOMAIN":
      addDomainToBlocklist(request.domain).then((result) => sendResponse(result));
      return true;
    case "REMOVE_BLOCKLIST_DOMAIN":
      removeDomainFromBlocklist(request.domain).then((result) => sendResponse(result));
      return true;
    case "ADD_BLOCKLIST_BULK":
      addDomainsToBlocklist(request.domains).then((result) => sendResponse(result));
      return true;
    default:
      return false;
  }
});

chrome.notifications.onButtonClicked.addListener((notificationId, buttonIndex) => {
  const parts = notificationId.split(":");
  if (parts[0] !== "guardrail" || parts[1] !== "block" || buttonIndex !== 0) {
    return;
  }

  addDomainToBlocklist(parts.slice(2).join(":"));
  chrome.notifications.clear(notificationId);
});

chrome.notifications.onClicked.addListener(() => {
  chrome.windows.getLastFocused({ populate: true }, (window) => {
    const activeTab = window?.tabs?.find((tab) => tab.active);
    if (!activeTab?.id) {
      return;
    }
    chrome.sidePanel.open({ tabId: activeTab.id });
  });
});

async function reapplySettings() {
  chrome.storage.local.get(
    { shieldEnabled: false, spoofEnabled: false, whitelist: [], blocklist: [] },
    ({ shieldEnabled, spoofEnabled, whitelist, blocklist }) => {
      toggleKillSwitch(shieldEnabled, whitelist, blocklist);
      toggleSpoofing(spoofEnabled);
    },
  );
}

function toggleSpoofing(isEnabled) {
  return enqueueRuleWork(async () => {
    if (isEnabled) {
      await chrome.declarativeNetRequest.updateDynamicRules({
        addRules: [{
          id: CORE_RULE_IDS.spoofHeaders,
          priority: 1,
          action: {
            type: "modifyHeaders",
            requestHeaders: [
              {
                header: "user-agent",
                operation: "set",
                value: SPOOF_PROFILE.userAgent,
              },
              { header: "referer", operation: "remove" },
            ],
          },
          condition: { resourceTypes: ["main_frame", "sub_frame"], domainType: "thirdParty" },
        }],
        removeRuleIds: [CORE_RULE_IDS.spoofHeaders],
      });
      return;
    }

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: [CORE_RULE_IDS.spoofHeaders],
    });
  });
}

function toggleKillSwitch(isEnabled, whitelist = [], blocklist = []) {
  return enqueueRuleWork(async () => {
    const existingRules = await chrome.declarativeNetRequest.getDynamicRules();
    const removableIds = [];
    for (let i = 0; i < existingRules.length; i++) {
      const id = existingRules[i].id;
      if (id === CORE_RULE_IDS.panicBlock || id >= BLOCKLIST_RULE_BASE) {
        removableIds.push(id);
      }
    }
    const addRules = [];

    if (isEnabled) {
      addRules.push({
        id: CORE_RULE_IDS.panicBlock,
        priority: 1,
        action: { type: "block" },
        condition: {
          resourceTypes: ["script", "xmlhttprequest", "sub_frame", "media"],
          domainType: "thirdParty",
          excludedInitiatorDomains: whitelist,
        },
      });
    }

    blocklist.forEach((domain, index) => {
      addRules.push({
        id: BLOCKLIST_RULE_BASE + index,
        priority: 2,
        action: { type: "block" },
        condition: {
          requestDomains: [domain],
          resourceTypes: [
            "main_frame",
            "sub_frame",
            "script",
            "xmlhttprequest",
            "image",
            "media",
            "ping",
          ],
        },
      });
    });

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: removableIds,
      addRules,
    });
  });
}

function nukeSite() {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const currentTab = tabs[0];
    let origin;
    let hostname;
    try {
      const parsed = new URL(currentTab?.url || "");
      // chrome://, about:, edge:// etc. have no http(s) origin to clear.
      if (!["http:", "https:", "ftp:"].includes(parsed.protocol)) {
        return;
      }
      origin = parsed.origin;
      hostname = parsed.hostname;
    } catch (error) {
      return;
    }

    chrome.browsingData.remove(
      { origins: [origin] },
      { cache: true, cookies: true, localStorage: true },
      () => {
        persistEvent({
          severity: "high",
          title: "Site Reset",
          desc: "Cleared local data.",
          site: hostname,
        });
        chrome.tabs.reload(currentTab.id);
      },
    );
  });
}

function persistEvent(eventInput) {
  const event = normalizeEvent(eventInput);
  return enqueueStorageWork(async () => {
    const { logs } = await chrome.storage.local.get({ logs: [] });
    const next = [event, ...logs].slice(0, MAX_LOGS);
    await chrome.storage.local.set({ logs: next });
    updateActionBadge(next);
    chrome.runtime.sendMessage({ type: "UPDATE_UI" }).catch(() => {});
    maybeNotify(event);
  });
}

async function clearLogs() {
  return enqueueStorageWork(async () => {
    await chrome.storage.local.set({ logs: [] });
  });
}

async function trustSite(host) {
  const normalized = normalizeDomain(host);
  if (!normalized) {
    return;
  }
  return enqueueStorageWork(async () => {
    const { whitelist } = await chrome.storage.local.get({ whitelist: [] });
    if (whitelist.includes(normalized)) {
      return;
    }
    await chrome.storage.local.set({ whitelist: [...whitelist, normalized] });
    persistEvent({
      severity: "low",
      title: "Site Trusted",
      desc: `${normalized} added to the trusted sites.`,
      site: normalized,
      details: { kind: "trust-list-update", domain: normalized },
    });
  });
}

function normalizeEvent(eventInput) {
  return {
    id: eventInput.id || crypto.randomUUID(),
    time: eventInput.time || new Date().toLocaleTimeString(),
    timestamp: eventInput.timestamp || Date.now(),
    severity: eventInput.severity || "medium",
    title: eventInput.title || "GuardRail Event",
    desc: eventInput.desc || "",
    site: eventInput.site || "Unknown Site",
    actions: Array.isArray(eventInput.actions) ? eventInput.actions : [],
    details: eventInput.details || null,
  };
}

async function clearGuardRailNotifications() {
  try {
    const ids = await chrome.notifications.getAll();
    for (const id of Object.keys(ids)) {
      if (id.startsWith("guardrail:")) {
        await chrome.notifications.clear(id);
      }
    }
  } catch (error) {
    // Notifications API unavailable; nothing to clear.
  }
}

async function getDynamicRulesSummary() {
  const rules = await chrome.declarativeNetRequest.getDynamicRules();
  return rules.map((rule) => ({
    id: rule.id,
    action: rule.action?.type || "unknown",
    priority: rule.priority ?? 1,
    requestDomains: rule.condition?.requestDomains || [],
    resourceTypes: rule.condition?.resourceTypes || [],
    domainType: rule.condition?.domainType || null,
    excludedInitiatorDomains: rule.condition?.excludedInitiatorDomains || [],
    headers: (rule.action?.requestHeaders || []).map((h) => `${h.header}: ${h.operation}`),
  }));
}

async function maybeNotify(event) {
  if (event.severity !== "high") {
    return;
  }

  // Quiet mode: log and badge only, no OS notification. The check reads
  // storage each time so a toggle takes effect immediately, even for
  // events already queued in the serialized log writer.
  const { notificationsEnabled } = await chrome.storage.local.get({ notificationsEnabled: true });
  if (!notificationsEnabled) {
    return;
  }

  const buttons = [];
  let notificationId = `guardrail:event:${event.id}`;
  const blockAction = event.actions.find((action) => action.type === "block-domain" && action.domain);
  if (blockAction) {
    buttons.push({ title: `Block ${blockAction.domain}` });
    notificationId = `guardrail:block:${blockAction.domain}`;
  }

  chrome.notifications.create(notificationId, {
    type: "basic",
    iconUrl: "icon.png",
    title: event.title,
    message: event.desc,
    buttons,
    priority: 2,
  });
}

async function addDomainToBlocklist(domain) {
  const normalized = normalizeDomain(domain);
  if (!normalized) {
    return { ok: false, error: "Invalid domain." };
  }

  return enqueueStorageWork(async () => {
    const { blocklist } = await chrome.storage.local.get({ blocklist: [] });
    if (blocklist.includes(normalized)) {
      return { ok: true, status: "exists", domain: normalized };
    }

    const next = [...blocklist, normalized].sort();
    await chrome.storage.local.set({ blocklist: next });
    await toggleKillSwitchFromStorage();
    persistEvent({
      severity: "medium",
      title: "Domain Blocked",
      desc: `${normalized} added to the blocklist.`,
      site: normalized,
      details: {
        kind: "blocklist-update",
        domain: normalized,
        source: "user-action",
      },
    });
    return { ok: true, status: "added", domain: normalized };
  });
}

async function removeDomainFromBlocklist(domain) {
  const normalized = normalizeDomain(domain);
  if (!normalized) {
    return { ok: false, error: "Invalid domain." };
  }

  return enqueueStorageWork(async () => {
    const { blocklist } = await chrome.storage.local.get({ blocklist: [] });
    if (!blocklist.includes(normalized)) {
      return { ok: true, status: "missing", domain: normalized };
    }

    const next = blocklist.filter((entry) => entry !== normalized);
    await chrome.storage.local.set({ blocklist: next });
    await toggleKillSwitchFromStorage();
    persistEvent({
      severity: "low",
      title: "Domain Unblocked",
      desc: `${normalized} removed from the blocklist.`,
      site: normalized,
      details: {
        kind: "blocklist-update",
        domain: normalized,
        source: "user-action",
        operation: "remove",
      },
    });
    return { ok: true, status: "removed", domain: normalized };
  });
}

async function addDomainsToBlocklist(domains) {
  if (!Array.isArray(domains) || domains.length === 0) {
    return { ok: false, error: "No domains provided." };
  }

  const normalized = [...new Set(domains.map((domain) => normalizeDomain(domain)).filter(Boolean))];
  if (normalized.length === 0) {
    return { ok: false, error: "No valid domains found." };
  }

  return enqueueStorageWork(async () => {
    const { blocklist } = await chrome.storage.local.get({ blocklist: [] });
    const existing = new Set(blocklist);
    const added = normalized.filter((domain) => !existing.has(domain));
    if (added.length === 0) {
      return { ok: true, status: "exists", added: [], total: blocklist.length };
    }

    const next = [...blocklist, ...added].sort();
    await chrome.storage.local.set({ blocklist: next });
    await toggleKillSwitchFromStorage();
    persistEvent({
      severity: "medium",
      title: "Bulk Blocklist Update",
      desc: `Added ${added.length} domain${added.length === 1 ? "" : "s"} to the blocklist.`,
      site: added[0],
      details: {
        kind: "blocklist-update",
        domains: added,
        source: "bulk-import",
        operation: "add",
      },
    });
    return { ok: true, status: "added", added, total: next.length };
  });
}

async function toggleKillSwitchFromStorage() {
  const { shieldEnabled, whitelist, blocklist } = await chrome.storage.local.get(
    { shieldEnabled: false, whitelist: [], blocklist: [] },
  );
  return toggleKillSwitch(shieldEnabled, whitelist, blocklist);
}

async function getStoredBlocklist() {
  const { blocklist } = await chrome.storage.local.get({ blocklist: [] });
  return blocklist;
}

function getSenderSite(sender) {
  try {
    return sender.tab?.url ? new URL(sender.tab.url).hostname : "Unknown Site";
  } catch (error) {
    return "Unknown Site";
  }
}

function isCrossDomain(currentHost, targetHost) {
  if (!currentHost || !targetHost) {
    return false;
  }

  const normalize = (host) => host.toLowerCase().replace(/\.+$/, "");
  const cur = normalize(currentHost);
  const tgt = normalize(targetHost);

  if (!cur || !tgt || cur === tgt) {
    return false;
  }

  // Same site if either host is a subdomain of the other. The dot boundary
  // keeps `bad-example.com` and `example.com.evil.com` cross-domain, while
  // a subdomain fetching its parent (e.g. `checkout.example.com` ->
  // `example.com`) is not an exfiltration signal. Sibling subdomains and
  // multi-label TLDs (`foo.co.uk` vs `bar.co.uk`) still alert: distinguishing
  // registrable domains needs a Public Suffix List, which is not bundled.
  return !(tgt.endsWith(`.${cur}`) || cur.endsWith(`.${tgt}`));
}

// The preview is stored in the log and exported in audit reports, so
// credential-shaped fields are redacted before anything is persisted.
const SENSITIVE_FIELD = /(pass|pwd|secret|token|api[-_]?key|auth|session|cookie|credit|card|cvv|ssn|private)/i;
function redactField(key, value) {
  return SENSITIVE_FIELD.test(key) ? "[REDACTED]" : value;
}

function buildPayloadPreview(details) {
  if (!details.requestBody) {
    return "";
  }

  if (details.requestBody.formData) {
    const redacted = {};
    for (const [key, values] of Object.entries(details.requestBody.formData)) {
      redacted[key] = Array.isArray(values)
        ? values.map((value) => redactField(key, value))
        : redactField(key, values);
    }
    return truncatePreview(JSON.stringify(redacted, null, 2));
  }

  if (!Array.isArray(details.requestBody.raw)) {
    return "";
  }

  // fatal:true makes invalid UTF-8 throw instead of silently producing
  // replacement characters, so binary bodies hit the fallback below.
  const decoder = new TextDecoder("utf-8", { fatal: true });
  for (const entry of details.requestBody.raw) {
    if (!entry.bytes) {
      continue;
    }

    try {
      const decoded = decoder.decode(entry.bytes);
      if (decoded) {
        return truncatePreview(redactSensitiveValues(decoded));
      }
    } catch (error) {
      return "<binary payload>";
    }
  }

  return "";
}

// Best-effort redaction for raw bodies: JSON keys matching a sensitive
// name get their value replaced; a key=value tail is masked when it
// appears in a URL-encoded body. Non-sensitive text passes through.
function redactSensitiveValues(text) {
  if (/^\s*[\[{]/.test(text)) {
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === "object") {
        return JSON.stringify(redactJsonValue(parsed));
      }
    } catch (error) {
      // Not valid JSON; fall through to the URL-encoded pass.
    }
  }
  return text.replace(
    /([?&;]([^=&\s]+)=)[^&\s]+/g,
    (match, prefix, key) => (SENSITIVE_FIELD.test(key) ? `${prefix}[REDACTED]` : match),
  );
}

function redactJsonValue(value) {
  if (Array.isArray(value)) {
    return value.map(redactJsonValue);
  }
  if (value && typeof value === "object") {
    const redacted = {};
    for (const [key, child] of Object.entries(value)) {
      redacted[key] = SENSITIVE_FIELD.test(key) ? "[REDACTED]" : redactJsonValue(child);
    }
    return redacted;
  }
  return value;
}

function truncatePreview(text) {
  return text.length > MAX_PREVIEW ? `${text.slice(0, MAX_PREVIEW)}...` : text;
}

function isInternalSender(sender) {
  if (!sender?.url || !sender.url.startsWith(chrome.runtime.getURL(""))) {
    return false;
  }
  // sender.id, when present, must be this extension's own id. A message
  // from a content script carries the extension id too, but its URL is the
  // web page it runs on, not a chrome-extension:// URL, so the prefix
  // check above already excludes it. sender.tab is deliberately NOT
  // consulted: extension pages loaded in a normal tab (e.g. the side
  // panel opened via chrome://extensions or a direct URL) legitimately
  // carry a tab object, and rejecting them silently dropped every panel
  // action.
  return !sender.id || sender.id === chrome.runtime.id;
}

function normalizeDomain(domain) {
  if (!domain || typeof domain !== "string") {
    return null;
  }

  const value = domain.trim().toLowerCase();
  if (!value) {
    return null;
  }

  try {
    return new URL(value.includes("://") ? value : `https://${value}`).hostname;
  } catch (error) {
    return null;
  }
}

function updateActionBadge(logs) {
  const actionable = logs
    .slice(0, 20)
    .filter((entry) => entry.severity === "high" || entry.severity === "medium");

  if (actionable.length === 0) {
    chrome.action.setBadgeText({ text: "" });
    chrome.action.setTitle({ title: "Open GuardRail" });
    return;
  }

  const highCount = actionable.filter((entry) => entry.severity === "high").length;
  const badgeText = `${Math.min(highCount > 0 ? highCount : actionable.length, 9)}`;

  chrome.action.setBadgeBackgroundColor({
    color: highCount > 0 ? "#dc2626" : "#d97706",
  });
  chrome.action.setBadgeText({ text: badgeText });
  chrome.action.setTitle({
    title: `GuardRail: ${actionable.length} recent alert${actionable.length === 1 ? "" : "s"}`,
  });
}

async function getExtensionContext(parsedUrl) {
  if (parsedUrl.protocol !== "chrome-extension:") {
    return null;
  }

  const extensionId = parsedUrl.hostname;
  if (!extensionId) {
    return null;
  }

  const name = await lookupExtensionName(extensionId);
  return {
    id: extensionId,
    name,
    label: name ? `${name} (${extensionId})` : extensionId,
  };
}

async function lookupExtensionName(extensionId) {
  if (!chrome.management?.get) {
    return null;
  }

  try {
    const extension = await chrome.management.get(extensionId);
    return extension?.name || null;
  } catch (error) {
    return null;
  }
}

chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
