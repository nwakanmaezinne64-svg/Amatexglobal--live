const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Content-Type": "application/json"
};

function respond(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, ...extraHeaders }
  });
}

function base64url(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
}

function randomId() {
  return crypto.randomUUID();
}

async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return base64url(new Uint8Array(digest));
}

async function hashPassword(password, salt) {
  const material = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: new TextEncoder().encode(salt), iterations: 210000, hash: "SHA-256" },
    material, 256
  );
  return base64url(new Uint8Array(bits));
}

function getCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  const item = header.split(";").map(v => v.trim()).find(v => v.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : "";
}

function sessionCookie(token, maxAge) {
  return `zenvora_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}

async function getSession(request, env) {
  if (!env.DB) throw new Error("D1 database binding DB is missing.");
  const token = getCookie(request, "zenvora_session");
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare(
    "SELECT users.id, users.username, users.email, users.role, users.status FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = ? AND sessions.expires_at > CURRENT_TIMESTAMP LIMIT 1"
  ).bind(tokenHash).first();
  if (!row || row.status !== "active") return null;
  return row;
}

async function createLiveKitToken({ apiKey, apiSecret, identity, room, canPublish }) {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "HS256", typ: "JWT" };
  const payload = {
    iss: apiKey, sub: identity, nbf: now - 5, iat: now, exp: now + 3600,
    video: { roomJoin: true, room, canPublish, canSubscribe: true, canPublishData: canPublish }
  };
  const unsigned = base64url(JSON.stringify(header)) + "." + base64url(JSON.stringify(payload));
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(apiSecret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(unsigned));
  return unsigned + "." + base64url(new Uint8Array(signature));
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });

    if (url.pathname === "/health" && request.method === "GET") {
      return respond({
        service: "AmatexGlobal Live", platform: "ZENVORA", version: "2.1",
        status: "online",
        checks: {
          urlPresent: Boolean(env.LIVEKIT_URL),
          apiKeyPresent: Boolean(env.LIVEKIT_API_KEY),
          apiSecretPresent: Boolean(env.LIVEKIT_API_SECRET),
          databaseBound: Boolean(env.DB)
        }
      });
    }

    if ((url.pathname === "/" || url.pathname === "/index.html") && request.method === "GET") {
      return env.ASSETS.fetch(new Request(new URL("/index.html", request.url)));
    }

    if (!env.DB && ["/register", "/login", "/logout", "/me", "/token"].includes(url.pathname)) {
      return respond({ success: false, error: "ZENVORA database is not connected. Check the DB binding." }, 503);
    }

    if (url.pathname === "/register" && request.method === "POST") {
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const username = String(body.username || "").trim();
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) return respond({ success: false, error: "Username must be 3–24 characters and use letters, numbers or underscores." }, 400);
      if (email.length > 254 || !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) return respond({ success: false, error: "Enter a valid email address." }, 400);
      if (password.length < 10 || password.length > 128) return respond({ success: false, error: "Password must be at least 10 characters." }, 400);
      try {
        const exists = await env.DB.prepare("SELECT id FROM users WHERE email = ? OR username = ? LIMIT 1").bind(email, username).first();
        if (exists) return respond({ success: false, error: "That email or username is already registered." }, 409);
        const id = randomId();
        const salt = base64url(crypto.getRandomValues(new Uint8Array(16)));
        const passwordHash = "pbkdf2$210000$" + salt + "$" + await hashPassword(password, salt);
        await env.DB.prepare(
          "INSERT INTO users (id, username, email, password_hash, role, status) VALUES (?, ?, ?, ?, 'viewer', 'active')"
        ).bind(id, username, email, passwordHash).run();
        return respond({ success: true, message: "Account created. You can now sign in." }, 201);
      } catch (error) {
        return respond({ success: false, error: "Unable to create account. Please try again." }, 500);
      }
    }

    if (url.pathname === "/login" && request.method === "POST") {
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!email || !password || password.length > 128) return respond({ success: false, error: "Enter your email and password." }, 400);
      try {
        const user = await env.DB.prepare(
          "SELECT id, username, email, password_hash, role, status FROM users WHERE email = ? LIMIT 1"
        ).bind(email).first();
        if (!user || user.status !== "active") return respond({ success: false, error: "Email or password is incorrect, or the account is not active." }, 401);
        const parts = String(user.password_hash).split("$");
        if (parts.length !== 4 || parts[0] !== "pbkdf2" || parts[1] !== "210000") return respond({ success: false, error: "This account needs a password reset. Please contact support." }, 401);
        const check = await hashPassword(password, parts[2]);
        if (check !== parts[3]) return respond({ success: false, error: "Email or password is incorrect." }, 401);
        const rawToken = base64url(crypto.getRandomValues(new Uint8Array(32)));
        const tokenHash = await sha256(rawToken);
        const sessionId = randomId();
        await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP").run();
        await env.DB.prepare(
          "INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, datetime('now', '+7 days'))"
        ).bind(sessionId, user.id, tokenHash).run();
        return respond({
          success: true,
          user: { id: user.id, username: user.username, email: user.email, role: user.role }
        }, 200, { "Set-Cookie": sessionCookie(rawToken, 604800) });
      } catch (error) {
        return respond({ success: false, error: "Unable to sign in right now." }, 500);
      }
    }

    if (url.pathname === "/me" && request.method === "GET") {
      try {
        const user = await getSession(request, env);
        if (!user) return respond({ success: false, user: null }, 401);
        return respond({ success: true, user });
      } catch (error) {
        return respond({ success: false, error: "Unable to check your session." }, 500);
      }
    }

    if (url.pathname === "/logout" && request.method === "POST") {
      try {
        const token = getCookie(request, "zenvora_session");
        if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
        return respond({ success: true, message: "Signed out." }, 200, { "Set-Cookie": sessionCookie("", 0) });
      } catch (error) {
        return respond({ success: false, error: "Unable to sign out." }, 500);
      }
    }

    if (url.pathname === "/token" && request.method === "POST") {
      if (!env.LIVEKIT_URL || !env.LIVEKIT_API_KEY || !env.LIVEKIT_API_SECRET) {
        return respond({ success: false, error: "LiveKit service is not fully configured." }, 503);
      }
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const requestedRole = body.role === "creator" ? "creator" : "viewer";
      const room = String(body.room || "amatexglobal-main-live").trim();
      if (!room || room.length > 100 || !/^[a-zA-Z0-9_-]+$/.test(room)) return respond({ success: false, error: "A valid room name is required." }, 400);
      let identity;
      let canPublish = false;
      if (requestedRole === "creator") {
        try {
          const user = await getSession(request, env);
          if (!user || !["creator", "admin"].includes(user.role)) return respond({ success: false, error: "Sign in with an approved creator account to go live." }, 403);
          identity = "ZENVORA-" + user.username;
          canPublish = true;
        } catch (error) {
          return respond({ success: false, error: "Unable to verify creator access." }, 500);
        }
      } else {
        identity = "ZENVORA-viewer-" + randomId();
      }
      try {
        const token = await createLiveKitToken({
          apiKey: env.LIVEKIT_API_KEY, apiSecret: env.LIVEKIT_API_SECRET,
          identity, room, canPublish
        });
        return respond({
          success: true, service: "AmatexGlobal Live", platform: "ZENVORA",
          room, identity, role: requestedRole, serverUrl: env.LIVEKIT_URL, token, expiresIn: 3600
        });
      } catch (error) {
        return respond({ success: false, error: "Unable to generate LiveKit token." }, 500);
      }
    }

    return respond({ success: false, error: "Endpoint not found." }, 404);
  }
};
