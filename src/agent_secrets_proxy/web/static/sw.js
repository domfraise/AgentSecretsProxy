// AgentSecretsProxy service worker: shows approval notifications with Approve/Deny buttons
// and signs the tap with this device's non-extractable key (created at enrolment).
"use strict";

const DB_NAME = "asp", STORE = "keys";

function idb() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB_NAME, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function getDeviceKey() {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const req = db.transaction(STORE).objectStore(STORE).get("device");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function b64(buf) {
  let s = "";
  new Uint8Array(buf).forEach((b) => { s += String.fromCharCode(b); });
  return btoa(s);
}

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {
  let d;
  try { d = event.data.json(); } catch (e) { return; }
  const tag = "asp-" + d.request_id;
  if (d.type === "approval") {
    event.waitUntil(self.registration.showNotification(d.title, {
      body: d.body,
      tag,
      renotify: true,
      requireInteraction: true,
      actions: [{ action: "approve", title: "Approve" }, { action: "deny", title: "Deny" }],
      data: d,
    }));
  } else if (d.type === "resolve") {
    // Decided elsewhere or expired: replace the buttons with the outcome.
    event.waitUntil(self.registration.showNotification(`Request ${d.outcome}`, {
      body: "No action needed.", tag, silent: true, data: { url: `/requests/${d.request_id}` },
    }));
  }
});

async function decide(d, decision) {
  let title;
  try {
    const key = await getDeviceKey();
    if (!key) throw new Error("this phone isn't enrolled");
    const msg = new TextEncoder().encode(`asp-approval|${d.request_id}|${decision}|${d.challenge}`);
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key.privateKey, msg);
    const r = await fetch("/push/decide", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        request_id: d.request_id, decision, device_id: key.deviceId, signature: b64(sig),
      }),
    });
    const j = await r.json().catch(() => ({}));
    title = r.ok ? (decision === "approve" ? "Approved" : "Denied")
                 : `Not recorded: ${j.message || r.status}`;
  } catch (e) {
    title = `Not recorded: ${e.message}`;
  }
  await self.registration.showNotification(title, {
    body: d.title, tag: "asp-" + d.request_id, silent: true, data: { url: d.url },
  });
}

self.addEventListener("notificationclick", (event) => {
  const n = event.notification;
  const d = n.data || {};
  n.close();
  if ((event.action === "approve" || event.action === "deny") && d.challenge) {
    event.waitUntil(decide(d, event.action));
  } else if (d.url) {
    event.waitUntil(self.clients.openWindow(d.url));
  }
});
