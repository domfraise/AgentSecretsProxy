// Enrol this browser for push approvals: create a non-extractable signing key, subscribe to
// push, and register the public key and subscription with ASP.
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

async function store(op, value) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const os = db.transaction(STORE, op === "get" ? "readonly" : "readwrite").objectStore(STORE);
    const req = op === "get" ? os.get("device") : os.put(value, "device");
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function b64(buf) {
  let s = "";
  new Uint8Array(buf).forEach((b) => { s += String.fromCharCode(b); });
  return btoa(s);
}

function fromB64url(s) {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const raw = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

(async () => {
  const button = document.getElementById("enrol");
  const status = document.getElementById("enrol-status");
  if (!button) return;
  const say = (t) => { status.textContent = t; };

  if (!window.isSecureContext || !("serviceWorker" in navigator) || !("PushManager" in window)) {
    say("Push needs HTTPS and a browser with push support (Chrome on Android works).");
    button.disabled = true;
    return;
  }
  const reg = await navigator.serviceWorker.register("/sw.js", { scope: "/" });
  const existing = await store("get");
  if (existing) say(`This browser is enrolled as device ${existing.deviceId}. Enrolling again replaces it.`);

  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      if ((await Notification.requestPermission()) !== "granted") {
        throw new Error("notifications weren't allowed");
      }
      await navigator.serviceWorker.ready;
      const keys = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
      const spki = await crypto.subtle.exportKey("spki", keys.publicKey);
      const old = await reg.pushManager.getSubscription();
      if (old) await old.unsubscribe();
      const sub = await reg.pushManager.subscribe({
        userVisibleOnly: true, applicationServerKey: fromB64url(button.dataset.vapidKey),
      });
      const r = await fetch("/devices/enrol", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": button.dataset.csrf },
        body: JSON.stringify({
          name: document.getElementById("device-name").value,
          public_key: b64(spki),
          subscription: sub.toJSON(),
        }),
      });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
      await store("put", { deviceId: j.device_id, privateKey: keys.privateKey });
      say("Enrolled. Try it with Health → Send test via web_push.");
      setTimeout(() => location.reload(), 1500);
    } catch (e) {
      say(`Enrolment failed: ${e.message}`);
      button.disabled = false;
    }
  });
})();
