const script = document.createElement('script');
script.src = chrome.runtime.getURL('inject.js');
(document.head || document.documentElement).appendChild(script);
script.onload = () => script.remove();

syncPageConfig();
chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName === 'local' && changes.jsKillswitchEnabled) {
        syncPageConfig();
    }
});

// 1. Password Leak Checker (HIBP k-Anonymity)
// Keyed by hash, not plaintext: a password blurred repeatedly (autofill,
// password managers, re-focus) triggers one lookup, not one per blur.
const hibpCheckedHashes = new Set();
const hibpInFlight = new Set();
let hibpAbort = null;

async function checkPasswordLeak(pass) {
    if (typeof crypto === 'undefined' || !crypto.subtle || typeof TextEncoder === 'undefined') {
        return;
    }
    let hashHex;
    try {
        const hashBuffer = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(pass));
        hashHex = Array.from(new Uint8Array(hashBuffer))
            .map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    } catch (error) {
        return;
    }
    if (hibpCheckedHashes.has(hashHex) || hibpInFlight.has(hashHex)) {
        return;
    }
    hibpInFlight.add(hashHex);
    hibpAbort?.abort();
    hibpAbort = new AbortController();
    try {
        const response = await fetch(`https://api.pwnedpasswords.com/range/${hashHex.substring(0, 5)}`, {
            signal: hibpAbort.signal
        });
        const body = await response.text();
        hibpCheckedHashes.add(hashHex);
        if (body.includes(hashHex.substring(5))) {
            chrome.runtime.sendMessage({
                type: "LOG_EVENT", severity: "high",
                title: "Leaked Password", desc: "This password was found in a known data breach!",
                details: { kind: 'password-breach' }
            });
        }
    } catch (err) {
        // Aborted or network failure: the hash stays unchecked so a later
        // blur retries instead of silently never checking this password.
    } finally {
        hibpInFlight.delete(hashHex);
    }
}

document.addEventListener('blur', (e) => {
    if (e.target?.type === 'password' && e.target.value.length > 0) {
        checkPasswordLeak(e.target.value);
    }
}, true);

// 2. XSS Scanner
function scanXSS() {
    document.querySelectorAll('a, button, div[onclick]').forEach(el => {
        const s = window.getComputedStyle(el);
        if (parseInt(s.zIndex) > 100 && parseFloat(s.opacity) > 0 && parseFloat(s.opacity) < 0.1) {
            el.style.outline = "4px dashed red";
            chrome.runtime.sendMessage({ type: "LOG_EVENT", severity: "high", title: "XSS Detected", desc: "Invisible overlay found." });
        }
    });
}

window.addEventListener("message", (e) => {
    if (e.source !== window || e.origin !== window.location.origin || !e.data) return;

    if (e.data.type === "GUARDRAIL_MEDIA_INTERNAL") {
        chrome.runtime.sendMessage({
            type: "LOG_EVENT",
            severity: "high",
            title: "Media Access",
            desc: "Hardware request intercepted.",
            details: { kind: 'media-access', constraints: sanitizeForLog(e.data.constraints) }
        });
    }

    if (e.data.type === "GUARDRAIL_JS_EVENT") {
        chrome.runtime.sendMessage({
            type: "LOG_EVENT",
            severity: e.data.severity || "medium",
            title: e.data.title || "Suspicious Background JS",
            desc: e.data.desc || "The page registered suspicious background JavaScript behavior.",
            actions: e.data.domain ? [{ type: "block-domain", label: "Add to Blocklist", domain: e.data.domain }] : [],
            details: sanitizeForLog({
                kind: e.data.kind || 'background-js',
                location: e.data.location || window.location.href,
                target: e.data.target || null,
                note: e.data.note || null
            })
        });
    }
});
setTimeout(scanXSS, 2000);

function syncPageConfig() {
    chrome.storage.local.get({ jsKillswitchEnabled: true }, (data) => {
        window.postMessage({
            type: 'GUARDRAIL_CONFIG_INTERNAL',
            jsKillswitchEnabled: Boolean(data.jsKillswitchEnabled)
        }, window.location.origin);
    });
}

function sanitizeForLog(value) {
    try {
        return JSON.parse(JSON.stringify(value));
    } catch (error) {
        return { note: 'Unable to serialize event details.' };
    }
}
