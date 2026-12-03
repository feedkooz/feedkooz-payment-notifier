import { createRemoteJWKSet, jwtVerify, SignJWT, importPKCS8 } from "jose";

const FIREBASE_JWKS_URL = new URL(
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
);
const FIREBASE_JWKS = createRemoteJWKSet(FIREBASE_JWKS_URL);

let cachedGoogleAccessToken = null;
let cachedTokenExpiryMs = 0;

/**
 * Escapes HTML special characters for Telegram HTML parse_mode.
 */
function escapeTelegramHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Validates the request Origin against configured ALLOWED_ORIGINS.
 */
function getCorsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowedOrigins = (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);

  const headers = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };

  if (origin && allowedOrigins.includes(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }

  return { headers, isAllowed: Boolean(origin && allowedOrigins.includes(origin)) };
}

function jsonResponse(body, status, corsHeaders) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...corsHeaders
    }
  });
}

/**
 * Cryptographically verifies a Firebase ID Token (signature, iss, aud, exp, uid).
 */
async function verifyFirebaseIdToken(token, projectId) {
  const issuer = `https://securetoken.google.com/${projectId}`;
  const { payload } = await jwtVerify(token, FIREBASE_JWKS, {
    issuer,
    audience: projectId,
    algorithms: ["RS256"]
  });

  if (!payload.sub || typeof payload.sub !== "string" || payload.sub.length > 128) {
    throw new Error("Invalid subject (UID) in Firebase token");
  }

  return {
    uid: payload.sub,
    emailVerified: payload.email_verified === true
  };
}

/**
 * Obtains a Google OAuth2 access token using a Service Account private key
 * so the Worker can securely read Firestore documents via REST API.
 */
async function getFirestoreAccessToken(env) {
  const now = Date.now();
  if (cachedGoogleAccessToken && now < cachedTokenExpiryMs - 60_000) {
    return cachedGoogleAccessToken;
  }

  if (!env.FIREBASE_CLIENT_EMAIL || !env.FIREBASE_PRIVATE_KEY) {
    throw new Error("Missing Firebase service account credentials in Worker secrets");
  }

  const privateKeyPem = env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, "\n");
  const privateKey = await importPKCS8(privateKeyPem, "RS256");

  const assertion = await new SignJWT({
    scope: "https://www.googleapis.com/auth/datastore"
  })
    .setProtectedHeader({ alg: "RS256", typ: "JWT" })
    .setIssuer(env.FIREBASE_CLIENT_EMAIL)
    .setSubject(env.FIREBASE_CLIENT_EMAIL)
    .setAudience("https://oauth2.googleapis.com/token")
    .setIssuedAt()
    .setExpirationTime("55m")
    .sign(privateKey);

  const tokenResp = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion
    })
  });

  if (!tokenResp.ok) {
    throw new Error(`Failed to obtain Google OAuth token: HTTP ${tokenResp.status}`);
  }

  const tokenJson = await tokenResp.json();
  cachedGoogleAccessToken = tokenJson.access_token;
  cachedTokenExpiryMs = now + (Number(tokenJson.expires_in) || 3300) * 1000;
  return cachedGoogleAccessToken;
}

/**
 * Parses a Firestore REST API document field map into plain JS values.
 */
function parseFirestoreFields(fields = {}) {
  const result = {};
  for (const [key, valObj] of Object.entries(fields)) {
    if ("stringValue" in valObj) result[key] = valObj.stringValue;
    else if ("integerValue" in valObj) result[key] = Number(valObj.integerValue);
    else if ("doubleValue" in valObj) result[key] = Number(valObj.doubleValue);
    else if ("booleanValue" in valObj) result[key] = Boolean(valObj.booleanValue);
    else if ("timestampValue" in valObj) result[key] = valObj.timestampValue;
    else if ("nullValue" in valObj) result[key] = null;
  }
  return result;
}

/**
 * Reads a single document from Firestore REST API.
 */
async function getFirestoreDocument(projectId, accessToken, docPath) {
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    projectId
  )}/databases/(default)/documents/${docPath}`;

  const resp = await fetch(url, {
    headers: {
      Authorization: `Bearer ${accessToken}`
    }
  });

  if (resp.status === 404) {
    return null;
  }

  if (!resp.ok) {
    throw new Error(`Firestore read failed for ${docPath}: HTTP ${resp.status}`);
  }

  const docJson = await resp.json();
  return parseFirestoreFields(docJson.fields);
}

/**
 * Sends a formatted HTML message to Telegram Bot API.
 */
async function sendTelegramNotification(env, htmlMessage) {
  if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) {
    throw new Error("Missing Telegram secrets");
  }

  const url = `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`;
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: env.TELEGRAM_CHAT_ID,
      text: htmlMessage,
      parse_mode: "HTML",
      disable_web_page_preview: true
    })
  });

  const data = await resp.json();
  if (!resp.ok || !data.ok) {
    throw new Error(`Telegram API error: ${data.description || resp.status}`);
  }
  return data;
}

export default {
  async fetch(request, env) {
    const { headers: corsHeaders, isAllowed } = getCorsHeaders(request, env);

    if (request.method === "OPTIONS") {
      if (!isAllowed) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (!isAllowed) {
      return jsonResponse({ ok: false, error: "Origin not allowed" }, 403, corsHeaders);
    }

    const url = new URL(request.url);
    if (request.method !== "POST" || url.pathname !== "/notify-balance-request") {
      return jsonResponse({ ok: false, error: "Not found" }, 404, corsHeaders);
    }

    try {
      // 1. Extract & cryptographically verify Firebase ID Token
      const authHeader = request.headers.get("Authorization") || "";
      if (!authHeader.startsWith("Bearer ")) {
        return jsonResponse({ ok: false, error: "Missing Bearer token" }, 401, corsHeaders);
      }

      const idToken = authHeader.slice(7).trim();
      if (!idToken) {
        return jsonResponse({ ok: false, error: "Empty Bearer token" }, 401, corsHeaders);
      }

      const projectId = env.FIREBASE_PROJECT_ID;
      if (!projectId) {
        return jsonResponse({ ok: false, error: "Server misconfiguration" }, 500, corsHeaders);
      }

      let verifiedAuth;
      try {
        verifiedAuth = await verifyFirebaseIdToken(idToken, projectId);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid or expired Firebase token" }, 401, corsHeaders);
      }

      const uid = verifiedAuth.uid;

      // Parse optional client hint for bKash vs Nagad (validated against country below)
      let bodyJson = {};
      try {
        bodyJson = await request.json();
      } catch {
        bodyJson = {};
      }
      const requestedMethod = String(bodyJson.paymentMethod || "").trim().toLowerCase();

      // 2. Authenticate to Firestore and read trusted documents
      const accessToken = await getFirestoreAccessToken(env);

      const [balanceRequest, userDoc] = await Promise.all([
        getFirestoreDocument(projectId, accessToken, `balance_requests/${encodeURIComponent(uid)}`),
        getFirestoreDocument(projectId, accessToken, `users/${encodeURIComponent(uid)}`)
      ]);

      if (!balanceRequest) {
        return jsonResponse({ ok: false, error: "Balance request not found" }, 404, corsHeaders);
      }

      if (!userDoc || userDoc.suspended === true || typeof userDoc.country !== "string") {
        return jsonResponse({ ok: false, error: "User account ineligible" }, 403, corsHeaders);
      }

      // 3. Validate stored Firestore request fields
      const amountBdt = Number(balanceRequest.amount);
      const transactionId = String(balanceRequest.transactionId || "").trim();
      const sendMoneyNumber = String(balanceRequest.sendMoneyNumber || "").trim();
      const createdAt = String(balanceRequest.createdAt || new Date().toISOString());

      if (!Number.isFinite(amountBdt) || amountBdt <= 0 || !transactionId || !sendMoneyNumber) {
        return jsonResponse({ ok: false, error: "Stored balance request is invalid" }, 422, corsHeaders);
      }

      // 4. Determine trusted payment method from user's country
      const normalizedCountry = userDoc.country.trim().toLowerCase();
      const isBangladesh = normalizedCountry === "bangladesh";

      let paymentMethodLabel = "";
      let usdDetailsBlock = "";

      if (isBangladesh) {
        if (amountBdt < 100) {
          return jsonResponse({ ok: false, error: "Amount below minimum threshold" }, 422, corsHeaders);
        }
        paymentMethodLabel = requestedMethod === "nagad" ? "Nagad (Send Money)" : "bKash (Send Money)";
      } else {
        // International user -> must be RedotPay; fetch trusted dollar rate
        const rateDoc = await getFirestoreDocument(projectId, accessToken, "prices/dollarrate");
        const dollarRate = rateDoc ? Number(rateDoc.amount) : NaN;

        if (!Number.isFinite(dollarRate) || dollarRate <= 0) {
          return jsonResponse({ ok: false, error: "Exchange rate unavailable for verification" }, 503, corsHeaders);
        }

        const derivedUsd = Number((amountBdt / dollarRate).toFixed(2));
        if (derivedUsd < 1) {
          return jsonResponse({ ok: false, error: "Converted USD amount below minimum" }, 422, corsHeaders);
        }

        paymentMethodLabel = "RedotPay (Send to UID)";
        usdDetailsBlock =
          `\n<b>Original USD Amount:</b> $${escapeTelegramHtml(derivedUsd.toFixed(2))} USD` +
          `\n<b>Dollar Rate:</b> 1 USD = ${escapeTelegramHtml(dollarRate)} BDT` +
          `\n<b>Converted BDT Amount:</b> ${escapeTelegramHtml(amountBdt)} BDT`;
      }

      // 5. Idempotency check using Cloudflare KV (prevents duplicate Telegram alerts on retries)
      const idempotencyKey = `notified:${uid}:${transactionId}:${createdAt}`;
      if (env.NOTIFIED_REQUESTS) {
        const alreadySent = await env.NOTIFIED_REQUESTS.get(idempotencyKey);
        if (alreadySent) {
          return jsonResponse(
            { ok: true, status: "already_notified", uid },
            200,
            corsHeaders
          );
        }
      }

      // 6. Build HTML-escaped Telegram Notification
      const formattedDate = new Date(createdAt).toUTCString();
      const message =
        `<b>FeedKooz Balance Request</b>\n\n` +
        `<b>User UID:</b> <code>${escapeTelegramHtml(uid)}</code>\n` +
        `<b>Payment Method:</b> ${escapeTelegramHtml(paymentMethodLabel)}\n` +
        `<b>Amount:</b> ${escapeTelegramHtml(amountBdt)} BDT\n` +
        `<b>Currency:</b> BDT\n` +
        `<b>Transaction ID:</b> <code>${escapeTelegramHtml(transactionId)}</code>\n` +
        `<b>Sender Account:</b> <code>${escapeTelegramHtml(sendMoneyNumber)}</code>` +
        `${usdDetailsBlock}\n` +
        `<b>Request Date &amp; Time:</b> ${escapeTelegramHtml(formattedDate)}`;

      await sendTelegramNotification(env, message);

      // Mark as notified for 30 days only AFTER Telegram confirms delivery
      if (env.NOTIFIED_REQUESTS) {
        await env.NOTIFIED_REQUESTS.put(idempotencyKey, "1", {
          expirationTtl: 60 * 60 * 24 * 30
        });
      }

      return jsonResponse(
        { ok: true, status: "notified", uid },
        200,
        corsHeaders
      );
    } catch (err) {
      console.error("Worker error:", err);
      return jsonResponse(
        { ok: false, error: "Failed to process notification request" },
        502,
        corsHeaders
      );
    }
  }
};
