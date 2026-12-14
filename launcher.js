// Verified Static Admin Portal Launcher
// Embedded configuration must be populated during build/release (no secrets here!).
const LAUNCHER_CONFIG = {
  endpointManifestUrl: "https://abhianand123.github.io/veilchat-endpoints/endpoint.json",
  expectedDeploymentId: "shishtagram-prod",
  // Base64-encoded 32-byte Ed25519 public key (EP_SIGN_PK)
  trustedSigningPublicKeys: {
    "ep-sign-2026-12": "kDzaL/rJI2vUeR4VKGmIdsFL1tQ7q7OM5KWZvwykcUA="
  }
};

const STORAGE_KEY = "veilchat_launcher_watermark_v1";

function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function validateHttpsUrl(rawUrl) {
  const u = new URL(rawUrl);
  if (u.protocol !== "https:") throw new Error("Endpoint must use https://");
  if (u.username || u.password) throw new Error("Credentials disallowed in URL");
  return u.toString();
}

function setStatus(kind, text) {
  const badge = document.getElementById("status-badge");
  badge.className = "badge " + kind;
  badge.textContent = text;
}

async function verifyAndLoad() {
  const openBtn = document.getElementById("open-portal");
  openBtn.classList.add("disabled");
  openBtn.setAttribute("href", "#");
  setStatus("warn", "Fetching and verifying endpoint manifest...");

  try {
    if (!crypto?.subtle) {
      throw new Error("WebCrypto Ed25519 verification unavailable in this browser.");
    }
    const resp = await fetch(LAUNCHER_CONFIG.endpointManifestUrl, { cache: "no-store", redirect: "error" });
    if (!resp.ok) throw new Error(`Manifest fetch failed (${resp.status})`);
    const manifest = await resp.json();

    if (manifest.schema_version !== 1) throw new Error("Unsupported schema_version");
    if (manifest.deployment_id !== LAUNCHER_CONFIG.expectedDeploymentId) {
      throw new Error("Deployment ID mismatch");
    }
    const now = Date.now();
    const expiresAt = Date.parse(manifest.expires_at);
    if (!Number.isFinite(expiresAt) || now >= expiresAt) {
      throw new Error("Endpoint configuration is expired");
    }

    const pubB64 = LAUNCHER_CONFIG.trustedSigningPublicKeys[manifest.signing_key_id];
    if (!pubB64 || pubB64.startsWith("REPLACE_")) {
      throw new Error("Trusted public signing key not configured in launcher build");
    }

    // Anti-rollback watermark check
    const prevRaw = localStorage.getItem(STORAGE_KEY);
    if (prevRaw) {
      const prev = JSON.parse(prevRaw);
      if (manifest.deployment_generation < prev.generation) {
        throw new Error("Rollback rejected: stale deployment_generation");
      }
      if (manifest.deployment_generation === prev.generation && manifest.sequence < prev.sequence) {
        throw new Error("Rollback rejected: stale sequence");
      }
    }

    // Verify Ed25519 signature over canonical payload excluding signature_b64
    const unsigned = { ...manifest };
    const sigB64 = unsigned.signature_b64;
    delete unsigned.signature_b64;
    if (!sigB64) throw new Error("Missing signature_b64");

    const payloadText = "SHISHTAGRAM-ENDPOINT-V1\n" + canonicalJson(unsigned);
    const key = await crypto.subtle.importKey(
      "raw",
      b64ToBytes(pubB64),
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    const verified = await crypto.subtle.verify(
      "Ed25519",
      key,
      b64ToBytes(sigB64),
      new TextEncoder().encode(payloadText)
    );
    if (!verified) throw new Error("Invalid Ed25519 endpoint signature");

    const adminUrl = validateHttpsUrl(manifest.endpoints.admin_portal);
    const healthUrl = validateHttpsUrl(manifest.endpoints.health);

    localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({ generation: manifest.deployment_generation, sequence: manifest.sequence })
    );

    document.getElementById("dep-id").textContent = manifest.deployment_id;
    document.getElementById("dep-gen-seq").textContent = `gen ${manifest.deployment_generation} / seq ${manifest.sequence}`;
    document.getElementById("dep-time").textContent = `${manifest.issued_at} -> ${manifest.expires_at}`;
    document.getElementById("admin-url").textContent = adminUrl;

    setStatus("ok", "Signature verified (Ed25519)");
    openBtn.href = adminUrl;
    openBtn.classList.remove("disabled");

    try {
      const h = await fetch(healthUrl, { cache: "no-store", redirect: "error" });
      document.getElementById("health-status").textContent = h.ok ? `Online (HTTP ${h.status})` : `Degraded (HTTP ${h.status})`;
    } catch {
      document.getElementById("health-status").textContent = "Unreachable (CORS or tunnel offline)";
    }
  } catch (err) {
    setStatus("err", err.message || "Verification failed");
    document.getElementById("health-status").textContent = "Blocked (unverified endpoint)";
  }
}

document.getElementById("refresh-btn").addEventListener("click", verifyAndLoad);
verifyAndLoad();
