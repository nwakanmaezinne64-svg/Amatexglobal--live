const APP_ORIGIN = "https://amatexglobal--live.nwakanmaezinne64.workers.dev";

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
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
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


function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function clearOAuthCookies() {
  return [
    "zenvora_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    "zenvora_oauth_nonce=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0",
    "zenvora_oauth_intent=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
  ];
}

async function verifyGoogleIdToken(idToken, clientId, expectedNonce) {
  const parts = String(idToken || "").split(".");
  if (parts.length !== 3) throw new Error("Invalid Google identity token.");
  const header = JSON.parse(decodeBase64Url(parts[0]));
  const claims = JSON.parse(decodeBase64Url(parts[1]));
  if (header.alg !== "RS256" || !header.kid) throw new Error("Unsupported Google token signature.");
  const jwksResponse = await fetch("https://www.googleapis.com/oauth2/v3/certs");
  if (!jwksResponse.ok) throw new Error("Google signing keys are unavailable.");
  const jwks = await jwksResponse.json();
  const jwk = (jwks.keys || []).find(key => key.kid === header.kid && key.kty === "RSA");
  if (!jwk) throw new Error("Google signing key was not found.");
  const publicKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const signedContent = new TextEncoder().encode(parts[0] + "." + parts[1]);
  const signature = Uint8Array.from(atob(parts[2].replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - parts[2].length % 4) % 4)), c => c.charCodeAt(0));
  const validSignature = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, signature, signedContent);
  const now = Math.floor(Date.now() / 1000);
  const issuerOK = claims.iss === "https://accounts.google.com" || claims.iss === "accounts.google.com";
  const audienceOK = claims.aud === clientId || (Array.isArray(claims.aud) && claims.aud.includes(clientId));
  if (!validSignature || !issuerOK || !audienceOK || !claims.sub || !claims.exp || claims.exp <= now || (claims.iat && claims.iat > now + 60) || claims.nonce !== expectedNonce || claims.email_verified !== true || !claims.email) {
    throw new Error("Google identity could not be verified.");
  }
  return { subject: String(claims.sub), email: String(claims.email).trim().toLowerCase(), name: String(claims.name || "").slice(0, 80) };
}

async function createGoogleSession(request, env, identity) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS oauth_identities (provider TEXT NOT NULL, provider_user_id TEXT NOT NULL, user_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(provider, provider_user_id), FOREIGN KEY(user_id) REFERENCES users(id))").run();
  let linked = await env.DB.prepare("SELECT user_id FROM oauth_identities WHERE provider = 'google' AND provider_user_id = ? LIMIT 1").bind(identity.subject).first();
  let userId = linked?.user_id;
  if (!userId) {
    const existing = await env.DB.prepare("SELECT id FROM users WHERE email = ? LIMIT 1").bind(identity.email).first();
    if (existing) {
      userId = existing.id;
    } else {
      const base = (identity.email.split("@")[0].toLowerCase().replace(/[^a-z0-9_]/g, "").replace(/^[^a-z]+/, "").slice(0, 12) || "member");
      let username = "";
      for (let attempt = 0; attempt < 8; attempt++) {
        const suffix = crypto.randomUUID().replace(/-/g, "").slice(0, 7);
        const candidate = (base.slice(0, 16) + "_" + suffix).slice(0, 24);
        const taken = await env.DB.prepare("SELECT id FROM users WHERE username = ? COLLATE NOCASE LIMIT 1").bind(candidate).first();
        if (!taken) { username = candidate; break; }
      }
      if (!username) throw new Error("Unable to create a unique username.");
      const id = randomId();
      const salt = base64url(crypto.getRandomValues(new Uint8Array(16)));
      const placeholder = "pbkdf2$210000$" + salt + "$" + base64url(crypto.getRandomValues(new Uint8Array(32)));
      await env.DB.prepare("INSERT INTO users (id, username, email, password_hash, role, status) VALUES (?, ?, ?, ?, 'viewer', 'active')").bind(id, username, identity.email, placeholder).run();
      userId = id;
    }
    await env.DB.prepare("INSERT OR IGNORE INTO oauth_identities (provider, provider_user_id, user_id) VALUES ('google', ?, ?)").bind(identity.subject, userId).run();
  }
  const adminEmail = String(env.ADMIN_EMAIL || "").trim().toLowerCase();
  if (adminEmail && identity.email === adminEmail) {
    await env.DB.prepare("UPDATE users SET role = 'admin' WHERE id = ? AND email = ?").bind(userId, adminEmail).run();
  }
  const user = await env.DB.prepare("SELECT id, username, email, role, status FROM users WHERE id = ? LIMIT 1").bind(userId).first();
  if (!user || user.status !== "active") throw new Error("This ZENVORA account is not active.");
  const rawToken = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256(rawToken);
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP").run();
  await env.DB.prepare("INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, datetime('now', '+7 days'))").bind(randomId(), user.id, tokenHash).run();
  return { user: { id: user.id, username: user.username, email: user.email, role: user.role }, cookie: sessionCookie(rawToken, 604800) };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: corsHeaders });


    if (url.pathname === "/auth/google" && request.method === "GET") {
      if (url.origin !== APP_ORIGIN) {
        const canonicalLogin = new URL(url.pathname + url.search, APP_ORIGIN);
        return new Response(null, { status: 302, headers: { "Location": canonicalLogin.toString() } });
      }
      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) return respond({ success: false, error: "Google sign-in is not configured." }, 503);
      const requestedIntent = url.searchParams.get("intent") === "admin" ? "admin" : "viewer";
      const state = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const nonce = base64url(crypto.getRandomValues(new Uint8Array(32)));
      const redirectUri = new URL("/auth/google/callback", APP_ORIGIN).toString();
      const googleUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
      googleUrl.search = new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        redirect_uri: redirectUri,
        response_type: "code",
        scope: "openid email profile",
        state,
        nonce,
        prompt: "select_account"
      }).toString();
      const headers = new Headers({ "Location": googleUrl.toString() });
      headers.append("Set-Cookie", "zenvora_oauth_state=" + state + "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600");
      headers.append("Set-Cookie", "zenvora_oauth_nonce=" + nonce + "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600");
      headers.append("Set-Cookie", "zenvora_oauth_intent=" + requestedIntent + "; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600");
      return new Response(null, { status: 302, headers });
    }

    if (url.pathname === "/auth/google/callback" && request.method === "GET") {
      const stateCookie = getCookie(request, "zenvora_oauth_state");
      const nonceCookie = getCookie(request, "zenvora_oauth_nonce");
      const loginIntent = getCookie(request, "zenvora_oauth_intent") || "viewer";
      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      const googleError = url.searchParams.get("error");
      const clearCookies = clearOAuthCookies();
      let failureReason = "";
      if (googleError) failureReason = "provider_" + String(googleError).replace(/[^a-z_]/gi, "").slice(0, 40);
      else if (!stateCookie || !nonceCookie) failureReason = "oauth_cookie_missing";
      else if (!state || state !== stateCookie) failureReason = "oauth_state_mismatch";
      else if (!code) failureReason = "authorization_code_missing";
      if (failureReason) {
        const headers = new Headers({ "Location": "/?google_login=failed&reason=" + encodeURIComponent(failureReason) });
        for (const cookie of clearCookies) headers.append("Set-Cookie", cookie);
        return new Response(null, { status: 302, headers });
      }
      if (!env.DB || !env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
        return new Response(null, { status: 302, headers: { "Location": "/?google_login=unavailable", "Set-Cookie": clearCookies } });
      }
      try {
        const redirectUri = new URL("/auth/google/callback", APP_ORIGIN).toString();
        const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            code,
            client_id: env.GOOGLE_CLIENT_ID,
            client_secret: env.GOOGLE_CLIENT_SECRET,
            redirect_uri: redirectUri,
            grant_type: "authorization_code"
          })
        });
        const tokenData = await tokenResponse.json().catch(() => ({}));
        if (!tokenResponse.ok || !tokenData.id_token) {
          const providerCode = String(tokenData.error || "unknown").replace(/[^a-z0-9_]/gi, "").slice(0, 60);
          const providerDetail = String(tokenData.error_description || "").replace(/[\r\n]/g, " ").slice(0, 160);
          console.error("Google token endpoint rejected exchange:", providerCode, providerDetail);
          throw new Error("Google token exchange failed: " + providerCode);
        }
        const identity = await verifyGoogleIdToken(tokenData.id_token, env.GOOGLE_CLIENT_ID, nonceCookie);
        const adminEmail = String(env.ADMIN_EMAIL || "").trim().toLowerCase();
        if (loginIntent === "admin" && (!adminEmail || identity.email !== adminEmail)) {
          const headers = new Headers({ "Location": "/?google_login=failed&reason=admin_account_required" });
          for (const cookie of clearCookies) headers.append("Set-Cookie", cookie);
          return new Response(null, { status: 302, headers });
        }
        const session = await createGoogleSession(request, env, identity);
        const headers = new Headers({ "Location": "/?google_login=success" });
        headers.append("Set-Cookie", session.cookie);
        for (const cookie of clearCookies) headers.append("Set-Cookie", cookie);
        return new Response(null, { status: 302, headers });
      } catch (error) {
        console.error("ZENVORA Google OAuth callback failed:", error && error.message ? error.message : "unknown_error");
        return new Response(null, { status: 302, headers: { "Location": "/?google_login=failed&reason=token_exchange_or_validation", "Set-Cookie": clearCookies } });
      }
    }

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
      if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return respond({ success: false, error: "Enter a valid email address." }, 400);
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


    if (["/profile", "/discover", "/follow"].includes(url.pathname)) {
      try {
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS creator_profiles (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, display_name TEXT NOT NULL, category TEXT NOT NULL, bio TEXT NOT NULL DEFAULT '', is_public INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS creator_follows (follower_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, creator_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (follower_id, creator_id), CHECK (follower_id <> creator_id))").run();
      } catch (error) {
        return respond({ success: false, error: "Creator services are temporarily unavailable." }, 503);
      }
    }

    // ZENVORA creator profiles and follows (D1-backed)
    const socialPaths = ["/profile", "/discover", "/follow"];
    if (socialPaths.includes(url.pathname) && !env.DB) {
      return respond({ success: false, error: "ZENVORA database is not connected." }, 503);
    }
    if (socialPaths.includes(url.pathname)) {
      try {
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS creator_profiles (user_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, bio TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT 'General', is_public INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id))").run();
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS creator_follows (follower_id TEXT NOT NULL, creator_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(follower_id, creator_id), FOREIGN KEY(follower_id) REFERENCES users(id), FOREIGN KEY(creator_id) REFERENCES users(id))").run();
      } catch (error) {
        return respond({ success: false, error: "Creator Discovery storage is temporarily unavailable." }, 500);
      }
    }

    if (url.pathname === "/profile" && request.method === "GET") {
      let user;
      try { user = await getSession(request, env); } catch (error) {
        return respond({ success: false, error: "Unable to verify your account." }, 500);
      }
      if (!user) return respond({ success: false, error: "Please sign in to view your creator profile." }, 401);
      try {
        const profile = await env.DB.prepare("SELECT display_name, bio, category, is_public, updated_at FROM creator_profiles WHERE user_id = ?").bind(user.id).first();
        const followers = await env.DB.prepare("SELECT COUNT(*) AS total FROM creator_follows WHERE creator_id = ?").bind(user.id).first();
        const following = await env.DB.prepare("SELECT COUNT(*) AS total FROM creator_follows WHERE follower_id = ?").bind(user.id).first();
        return respond({ success: true, eligible: ["creator", "admin"].includes(user.role), profile: profile || null, stats: { followers: Number(followers?.total || 0), following: Number(following?.total || 0) } });
      } catch (error) { return respond({ success: false, error: "Unable to load your profile." }, 500); }
    }

    if (url.pathname === "/profile" && request.method === "PUT") {
      let user;
      try { user = await getSession(request, env); } catch (error) {
        return respond({ success: false, error: "Unable to verify your account." }, 500);
      }
      if (!user) return respond({ success: false, error: "Please sign in." }, 401);
      if (!["creator", "admin"].includes(user.role)) return respond({ success: false, error: "Only approved creator accounts can publish a public creator profile." }, 403);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const displayName = String(body.displayName || "").trim();
      const bio = String(body.bio || "").trim();
      const category = String(body.category || "General").trim();
      const isPublic = body.isPublic === false ? 0 : 1;
      const allowedCategories = ["General", "Art & Design", "Education", "Gaming", "Music & Talent", "Culture", "Technology", "Lifestyle"];
      if (!displayName || displayName.length > 40) return respond({ success: false, error: "Display name must be 1–40 characters." }, 400);
      if (bio.length > 240) return respond({ success: false, error: "Bio must be 240 characters or fewer." }, 400);
      if (!allowedCategories.includes(category)) return respond({ success: false, error: "Choose a listed creator category." }, 400);
      try {
        await env.DB.prepare("INSERT INTO creator_profiles (user_id, display_name, bio, category, is_public, updated_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET display_name = excluded.display_name, bio = excluded.bio, category = excluded.category, is_public = excluded.is_public, updated_at = CURRENT_TIMESTAMP").bind(user.id, displayName, bio, category, isPublic).run();
        return respond({ success: true, message: "Creator profile saved.", profile: { displayName, bio, category, isPublic: Boolean(isPublic) } });
      } catch (error) { return respond({ success: false, error: "Unable to save your profile." }, 500); }
    }

    if (url.pathname === "/discover" && request.method === "GET") {
      let viewer = null;
      try { viewer = await getSession(request, env); } catch (error) {
        return respond({ success: false, error: "Unable to verify your session." }, 500);
      }
      try {
        const rows = await env.DB.prepare("SELECT u.id, u.username, p.display_name, p.bio, p.category, p.updated_at, (SELECT COUNT(*) FROM creator_follows f WHERE f.creator_id = u.id) AS followers, CASE WHEN ? IS NOT NULL AND EXISTS (SELECT 1 FROM creator_follows mine WHERE mine.follower_id = ? AND mine.creator_id = u.id) THEN 1 ELSE 0 END AS is_following FROM creator_profiles p JOIN users u ON u.id = p.user_id WHERE p.is_public = 1 AND u.status = 'active' AND u.role IN ('creator','admin') ORDER BY followers DESC, p.updated_at DESC LIMIT 60").bind(viewer?.id || null, viewer?.id || null).all();
        return respond({ success: true, creators: (rows.results || []).map(row => ({ username: row.username, displayName: row.display_name, bio: row.bio, category: row.category, followers: Number(row.followers || 0), isFollowing: Boolean(row.is_following) })) });
      } catch (error) { return respond({ success: false, error: "Unable to load Creator Discovery." }, 500); }
    }

    if (url.pathname === "/follow" && (request.method === "POST" || request.method === "DELETE")) {
      let user;
      try { user = await getSession(request, env); } catch (error) {
        return respond({ success: false, error: "Unable to verify your account." }, 500);
      }
      if (!user) return respond({ success: false, error: "Please sign in to follow creators." }, 401);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const username = String(body.username || "").trim();
      if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) return respond({ success: false, error: "Enter a valid creator username." }, 400);
      try {
        const creator = await env.DB.prepare("SELECT u.id FROM users u JOIN creator_profiles p ON p.user_id = u.id WHERE u.username = ? COLLATE NOCASE AND u.role IN ('creator','admin') AND u.status = 'active' AND p.is_public = 1 LIMIT 1").bind(username).first();
        if (!creator) return respond({ success: false, error: "That public creator profile was not found." }, 404);
        if (creator.id === user.id) return respond({ success: false, error: "You cannot follow your own profile." }, 400);
        if (request.method === "POST") {
          await env.DB.prepare("INSERT OR IGNORE INTO creator_follows (follower_id, creator_id) VALUES (?, ?)").bind(user.id, creator.id).run();
        } else {
          await env.DB.prepare("DELETE FROM creator_follows WHERE follower_id = ? AND creator_id = ?").bind(user.id, creator.id).run();
        }
        const count = await env.DB.prepare("SELECT COUNT(*) AS total FROM creator_follows WHERE creator_id = ?").bind(creator.id).first();
        return respond({ success: true, following: request.method === "POST", followers: Number(count?.total || 0) });
      } catch (error) { return respond({ success: false, error: "Unable to update your follow right now." }, 500); }
    }

    // Unified application submissions and administrator review queue.
    if (["/applications", "/admin/approvals"].includes(url.pathname)) {
      if (!env.DB) return respond({ success: false, error: "ZENVORA database is not connected." }, 503);
      try {
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS platform_applications (id TEXT PRIMARY KEY, applicant_id TEXT NOT NULL REFERENCES users(id), category TEXT NOT NULL, details TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', admin_note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT, reviewed_by TEXT REFERENCES users(id))").run();
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_activity (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT REFERENCES users(id), event_type TEXT NOT NULL, subject_user_id TEXT REFERENCES users(id), details TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
      } catch (error) { return respond({ success: false, error: "Approval centre storage is unavailable." }, 503); }
    }
    if (url.pathname === "/applications" && request.method === "POST") {
      let user;
      try { user = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!user) return respond({ success: false, error: "Please sign in before submitting an application." }, 401);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const allowed = ["creator", "seller", "adviser", "volunteer", "hotel_owner", "business_verification", "product_listing", "withdrawal"];
      const category = String(body.category || "").trim();
      const details = String(body.details || "").trim();
      if (!allowed.includes(category)) return respond({ success: false, error: "Choose a valid application category." }, 400);
      if (!details || details.length > 3000) return respond({ success: false, error: "Application details must be between 1 and 3,000 characters." }, 400);
      try {
        const pending = await env.DB.prepare("SELECT id FROM platform_applications WHERE applicant_id = ? AND category = ? AND status = 'pending' LIMIT 1").bind(user.id, category).first();
        if (pending) return respond({ success: false, error: "You already have a pending application in this category." }, 409);
        const id = randomId();
        await env.DB.prepare("INSERT INTO platform_applications (id, applicant_id, category, details) VALUES (?, ?, ?, ?)").bind(id, user.id, category, details).run();
        return respond({ success: true, id, status: "pending", message: "Your application has been submitted for administrator review." }, 201);
      } catch (error) { return respond({ success: false, error: "Unable to submit your application." }, 500); }
    }
    if (url.pathname === "/admin/approvals" && request.method === "GET") {
      let admin;
      try { admin = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!admin) return respond({ success: false, error: "Please sign in." }, 401);
      if (admin.role !== "admin") return respond({ success: false, error: "Administrator access is required." }, 403);
      try {
        const rows = await env.DB.prepare("SELECT a.id, a.category, a.details, a.created_at, u.username, u.email FROM platform_applications a JOIN users u ON u.id = a.applicant_id WHERE a.status = 'pending' ORDER BY a.created_at ASC LIMIT 200").all();
        return respond({ success: true, applications: rows.results || [] });
      } catch (error) { return respond({ success: false, error: "Unable to load approvals." }, 500); }
    }
    if (url.pathname === "/admin/approvals" && request.method === "POST") {
      let admin;
      try { admin = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!admin) return respond({ success: false, error: "Please sign in." }, 401);
      if (admin.role !== "admin") return respond({ success: false, error: "Administrator access is required." }, 403);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const id = String(body.id || "");
      const decision = String(body.decision || "");
      const note = String(body.adminNote || "").trim().slice(0, 500);
      if (!id || !["approve", "reject", "more_info"].includes(decision)) return respond({ success: false, error: "Choose a valid application and decision." }, 400);
      try {
        const item = await env.DB.prepare("SELECT id, applicant_id, category FROM platform_applications WHERE id = ? AND status = 'pending'").bind(id).first();
        if (!item) return respond({ success: false, error: "Pending application not found." }, 404);
        const status = decision === "approve" ? "approved" : decision === "reject" ? "rejected" : "more_info";
        await env.DB.prepare("UPDATE platform_applications SET status = ?, admin_note = ?, reviewed_at = CURRENT_TIMESTAMP, reviewed_by = ? WHERE id = ? AND status = 'pending'").bind(status, note, admin.id, id).run();
        if (item.category === "creator") {
          if (decision === "approve") {
            await env.DB.prepare("UPDATE users SET role = 'creator' WHERE id = ? AND role = 'viewer' AND status = 'active'").bind(item.applicant_id).run();
          }
          await env.DB.prepare("UPDATE creator_access_requests SET status = ?, reviewed_at = CURRENT_TIMESTAMP, reviewed_by = ? WHERE user_id = ? AND status = 'pending'")
            .bind(status, admin.id, item.applicant_id).run();
        }
        await env.DB.prepare("INSERT INTO admin_activity (actor_id, event_type, subject_user_id, details) VALUES (?, ?, ?, ?)").bind(admin.id, "application_" + status, item.applicant_id, item.category + " application " + status).run();
        return respond({ success: true, status, message: "Application marked " + status + "." });
      } catch (error) { return respond({ success: false, error: "Unable to review this application." }, 500); }
    }

    // Creator access requests and administrator activity log.
    if (["/creator/request", "/admin/creator-requests", "/admin/activity"].includes(url.pathname)) {
      if (!env.DB) return respond({ success: false, error: "ZENVORA database is not connected." }, 503);
      try {
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS creator_access_requests (id TEXT PRIMARY KEY, user_id TEXT NOT NULL UNIQUE REFERENCES users(id), note TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT, reviewed_by TEXT REFERENCES users(id))").run();
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS platform_applications (id TEXT PRIMARY KEY, applicant_id TEXT NOT NULL REFERENCES users(id), category TEXT NOT NULL, details TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', admin_note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT, reviewed_by TEXT REFERENCES users(id))").run();
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS admin_activity (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT REFERENCES users(id), event_type TEXT NOT NULL, subject_user_id TEXT REFERENCES users(id), details TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
      } catch (error) {
        return respond({ success: false, error: "Creator approval storage is unavailable." }, 503);
      }
    }

    if (url.pathname === "/creator/request" && request.method === "POST") {
      let user;
      try { user = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!user) return respond({ success: false, error: "Please sign in first." }, 401);
      if (["creator", "admin"].includes(user.role)) return respond({ success: false, error: "Your account already has creator access." }, 409);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const note = String(body.note || "").trim().slice(0, 300);
      try {
        const existing = await env.DB.prepare("SELECT id, status FROM creator_access_requests WHERE user_id = ?").bind(user.id).first();
        if (existing?.status === "pending") return respond({ success: true, message: "Your creator request is already awaiting review.", status: "pending" });
        await env.DB.prepare("INSERT INTO creator_access_requests (id, user_id, note, status, created_at, reviewed_at, reviewed_by) VALUES (?, ?, ?, 'pending', CURRENT_TIMESTAMP, NULL, NULL) ON CONFLICT(user_id) DO UPDATE SET note = excluded.note, status = 'pending', created_at = CURRENT_TIMESTAMP, reviewed_at = NULL, reviewed_by = NULL").bind(randomId(), user.id, note).run();
        await env.DB.prepare("INSERT INTO platform_applications (id, applicant_id, category, details) VALUES (?, ?, 'creator', ?)").bind(randomId(), user.id, note || "Creator broadcasting access request").run();
        await env.DB.prepare("INSERT INTO admin_activity (actor_id, event_type, subject_user_id, details) VALUES (?, 'creator_request_submitted', ?, 'Creator access request submitted')").bind(user.id, user.id).run();
        return respond({ success: true, message: "Creator access request submitted for administrator review.", status: "pending" }, 201);
      } catch (error) { return respond({ success: false, error: "Unable to submit your request." }, 500); }
    }

    if (url.pathname === "/admin/creator-requests" && request.method === "GET") {
      let admin;
      try { admin = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!admin) return respond({ success: false, error: "Please sign in." }, 401);
      if (admin.role !== "admin") return respond({ success: false, error: "Administrator access is required." }, 403);
      try {
        const rows = await env.DB.prepare("SELECT r.id, r.user_id, u.username, r.note, r.status, r.created_at FROM creator_access_requests r JOIN users u ON u.id = r.user_id WHERE r.status = 'pending' ORDER BY r.created_at ASC LIMIT 100").all();
        return respond({ success: true, requests: rows.results || [] });
      } catch (error) { return respond({ success: false, error: "Unable to load creator requests." }, 500); }
    }

    if (url.pathname === "/admin/creator-requests" && request.method === "POST") {
      let admin;
      try { admin = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!admin) return respond({ success: false, error: "Please sign in." }, 401);
      if (admin.role !== "admin") return respond({ success: false, error: "Administrator access is required." }, 403);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const requestId = String(body.requestId || "");
      const decision = String(body.decision || "");
      if (!requestId || !["approve", "reject"].includes(decision)) return respond({ success: false, error: "Choose a valid request and decision." }, 400);
      try {
        const requestRow = await env.DB.prepare("SELECT id, user_id FROM creator_access_requests WHERE id = ? AND status = 'pending'").bind(requestId).first();
        if (!requestRow) return respond({ success: false, error: "That pending request was not found." }, 404);
        if (decision === "approve") {
          await env.DB.prepare("UPDATE users SET role = 'creator' WHERE id = ? AND role = 'viewer' AND status = 'active'").bind(requestRow.user_id).run();
        }
        await env.DB.prepare("UPDATE creator_access_requests SET status = ?, reviewed_at = CURRENT_TIMESTAMP, reviewed_by = ? WHERE id = ? AND status = 'pending'").bind(decision === "approve" ? "approved" : "rejected", admin.id, requestId).run();
        await env.DB.prepare("INSERT INTO admin_activity (actor_id, event_type, subject_user_id, details) VALUES (?, ?, ?, ?)").bind(admin.id, decision === "approve" ? "creator_request_approved" : "creator_request_rejected", requestRow.user_id, decision === "approve" ? "Creator access approved" : "Creator access request rejected").run();
        return respond({ success: true, message: decision === "approve" ? "Creator access approved." : "Creator request rejected." });
      } catch (error) { return respond({ success: false, error: "Unable to review this request." }, 500); }
    }

    if (url.pathname === "/admin/activity" && request.method === "GET") {
      let admin;
      try { admin = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!admin) return respond({ success: false, error: "Please sign in." }, 401);
      if (admin.role !== "admin") return respond({ success: false, error: "Administrator access is required." }, 403);
      try {
        const rows = await env.DB.prepare("SELECT a.event_type, a.details, a.created_at, actor.username AS actor, subject.username AS subject FROM admin_activity a LEFT JOIN users actor ON actor.id = a.actor_id LEFT JOIN users subject ON subject.id = a.subject_user_id ORDER BY a.created_at DESC LIMIT 50").all();
        return respond({ success: true, activity: rows.results || [] });
      } catch (error) { return respond({ success: false, error: "Unable to load platform activity." }, 500); }
    }

    if (url.pathname === "/admin/overview" && request.method === "GET") {
      let user;
      try { user = await getSession(request, env); }
      catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!user) return respond({ success: false, error: "Please sign in." }, 401);
      if (user.role !== "admin") return respond({ success: false, error: "Administrator access is required." }, 403);
      try {
        const totals = await env.DB.prepare(
          "SELECT COUNT(*) AS total, SUM(CASE WHEN role = 'creator' THEN 1 ELSE 0 END) AS creators, SUM(CASE WHEN role = 'viewer' THEN 1 ELSE 0 END) AS viewers, SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active FROM users"
        ).first();
        return respond({ success: true, stats: {
          totalAccounts: Number(totals?.total || 0),
          creators: Number(totals?.creators || 0),
          viewers: Number(totals?.viewers || 0),
          activeAccounts: Number(totals?.active || 0)
        }, platform: { liveKit: Boolean(env.LIVEKIT_URL && env.LIVEKIT_API_KEY && env.LIVEKIT_API_SECRET), gifts: "demo-only", payments: "not connected" } });
      } catch (error) {
        return respond({ success: false, error: "Unable to load administrator overview." }, 500);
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

    if (url.pathname === "/agent" && request.method === "POST") {
      if (!env.GEMINI_API_KEY) return respond({ success: false, error: "AI service is not configured yet. The administrator must add the GEMINI_API_KEY secret." }, 503);
      let user;
      try { user = await getSession(request, env); }
      catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!user) return respond({ success: false, error: "Please sign in to use the Agent Room." }, 401);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please send valid JSON." }, 400); }
      const agentPrompts = {
        guide: { name: "Community Guide", prompt: "You are the ZENVORA Community Guide. Explain how to use community features and community rules in clear, friendly language." },
        creator: { name: "Creator Coach", prompt: "You are the ZENVORA Creator Coach. Give practical, honest guidance on planning safe broadcasts, presentation, creativity and positive audience engagement. Never promise fame or income." },
        safety: { name: "Safety Helper", prompt: "You are the ZENVORA Safety Helper. Promote respectful behavior, privacy and platform safety. For urgent danger, abuse or serious concerns, encourage the user to contact a trusted adult and the platform's human moderators. Do not investigate or collect sensitive personal details." },
        learning: { name: "Learning Assistant", prompt: "You are the ZENVORA Learning Assistant. Teach digital skills and general learning step by step, using age-appropriate explanations." }
      };
      const selected = agentPrompts[String(body.agent || "guide")];
      if (!selected) return respond({ success: false, error: "Choose a valid ZENVORA assistant." }, 400);
      const messages = Array.isArray(body.messages) ? body.messages.slice(-8) : [];
      if (!messages.length || messages.length > 8) return respond({ success: false, error: "Send a message to begin." }, 400);
      const contents = [];
      for (const item of messages) {
        const role = item && item.role === "model" ? "model" : item && item.role === "user" ? "user" : "";
        const text = String(item && item.text || "").trim();
        if (!role || !text || text.length > 1200) return respond({ success: false, error: "Each message must be 1–1200 characters." }, 400);
        contents.push({ role, parts: [{ text }] });
      }
      if (contents[contents.length - 1].role !== "user") return respond({ success: false, error: "Your latest message must be from you." }, 400);
      try {
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS agent_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
        const recent = await env.DB.prepare("SELECT COUNT(*) AS total FROM agent_requests WHERE user_id = ? AND created_at >= datetime('now', '-1 minute')").bind(user.id).first();
        if (Number(recent && recent.total || 0) >= 8) return respond({ success: false, error: "You have reached the short message limit. Please wait a minute and try again." }, 429);
        await env.DB.prepare("INSERT INTO agent_requests (user_id) VALUES (?)").bind(user.id).run();
        const aiResponse = await fetch("https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent", {
          method: "POST",
          headers: { "Content-Type": "application/json", "x-goog-api-key": env.GEMINI_API_KEY },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: "You are part of ZENVORA, a youth-safe community platform. " + selected.prompt + " Be respectful, accurate, concise and age-appropriate. Do not request passwords, home addresses, phone numbers or other private information. Do not provide sexual content, self-harm descriptions, dangerous instructions, or graphic violence. If unsure, say so. Do not claim to perform actions on the user's account." }] },
            contents,
            generationConfig: { temperature: 0.6, maxOutputTokens: 500 }
          })
        });
        const aiData = await aiResponse.json();
        if (!aiResponse.ok) return respond({ success: false, error: "The AI provider is temporarily unavailable. Please try again later." }, 502);
        const reply = aiData.candidates && aiData.candidates[0] && aiData.candidates[0].content && aiData.candidates[0].content.parts
          ? aiData.candidates[0].content.parts.map(part => part.text || "").join("").trim() : "";
        if (!reply) return respond({ success: false, error: "The assistant did not return a text reply. Please try again." }, 502);
        return respond({ success: true, agentName: selected.name, reply });
      } catch (error) {
        return respond({ success: false, error: "The Agent Room is temporarily unavailable." }, 500);
      }
    }


    // ZENVORA video uploads: authenticated approved creators only; private by default.
    if (url.pathname === "/videos/upload" && request.method === "POST") {
      if (!env.DB || !env.ZEN_VIDEO_BUCKET) return respond({ success: false, error: "Video storage is not connected. Check DB and ZEN_VIDEO_BUCKET bindings." }, 503);
      let user;
      try { user = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!user || !["creator", "admin"].includes(user.role)) return respond({ success: false, error: "Sign in with an approved creator account to upload videos." }, 403);
      const contentType = String(request.headers.get("Content-Type") || "").split(";")[0].toLowerCase();
      const allowedTypes = ["video/mp4", "video/webm", "video/quicktime"];
      const length = Number(request.headers.get("Content-Length") || 0);
      const maxBytes = 100 * 1024 * 1024;
      if (!allowedTypes.includes(contentType)) return respond({ success: false, error: "Use an MP4, WebM or MOV video file." }, 415);
      if (!Number.isFinite(length) || length < 1 || length > maxBytes) return respond({ success: false, error: "Video must be smaller than 100 MB." }, 413);
      const title = String(url.searchParams.get("title") || "Untitled video").trim().slice(0, 100);
      const visibility = url.searchParams.get("visibility") === "public" ? "public" : "private";
      const id = randomId();
      const key = "uploads/" + user.id + "/" + id;
      try {
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS videos (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, title TEXT NOT NULL, object_key TEXT NOT NULL UNIQUE, content_type TEXT NOT NULL, size_bytes INTEGER NOT NULL, visibility TEXT NOT NULL DEFAULT 'private', status TEXT NOT NULL DEFAULT 'ready', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(owner_id) REFERENCES users(id))").run();
        await env.ZEN_VIDEO_BUCKET.put(key, request.body, { httpMetadata: { contentType } });
        await env.DB.prepare("INSERT INTO videos (id, owner_id, title, object_key, content_type, size_bytes, visibility) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(id, user.id, title || "Untitled video", key, contentType, length, visibility).run();
        return respond({ success: true, video: { id, title, visibility, sizeBytes: length, playbackUrl: "/videos/" + id } }, 201);
      } catch (error) {
        try { await env.ZEN_VIDEO_BUCKET.delete(key); } catch (cleanupError) {}
        console.error("ZENVORA video upload failed:", error && error.message ? error.message : "unknown_error");
        return respond({ success: false, error: "Video upload could not be completed. Please try again." }, 500);
      }
    }

    if (url.pathname === "/videos" && request.method === "GET") {
      if (!env.DB) return respond({ success: false, error: "Video database is unavailable." }, 503);
      try {
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS videos (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, title TEXT NOT NULL, object_key TEXT NOT NULL UNIQUE, content_type TEXT NOT NULL, size_bytes INTEGER NOT NULL, visibility TEXT NOT NULL DEFAULT 'private', status TEXT NOT NULL DEFAULT 'ready', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(owner_id) REFERENCES users(id))").run();
        const rows = await env.DB.prepare("SELECT v.id, v.title, v.content_type, v.size_bytes, v.visibility, v.created_at, u.username FROM videos v JOIN users u ON u.id = v.owner_id WHERE v.visibility = 'public' AND v.status = 'ready' ORDER BY v.created_at DESC LIMIT 50").all();
        return respond({ success: true, videos: (rows.results || []).map(v => ({ id: v.id, title: v.title, contentType: v.content_type, sizeBytes: v.size_bytes, createdAt: v.created_at, creator: v.username, playbackUrl: "/videos/" + v.id })) });
      } catch (error) { return respond({ success: false, error: "Unable to load public videos." }, 500); }
    }

    if (url.pathname.startsWith("/videos/") && request.method === "GET") {
      if (!env.DB || !env.ZEN_VIDEO_BUCKET) return respond({ success: false, error: "Video storage is not connected." }, 503);
      const id = url.pathname.slice("/videos/".length);
      if (!/^[0-9a-f-]{36}$/i.test(id)) return respond({ success: false, error: "Video not found." }, 404);
      try {
        const video = await env.DB.prepare("SELECT id, owner_id, object_key, content_type, visibility FROM videos WHERE id = ? AND status = 'ready' LIMIT 1").bind(id).first();
        if (!video) return respond({ success: false, error: "Video not found." }, 404);
        let viewer = null;
        try { viewer = await getSession(request, env); } catch (error) {}
        if (video.visibility !== "public" && (!viewer || (viewer.id !== video.owner_id && viewer.role !== "admin"))) {
          return respond({ success: false, error: "This video is private." }, 403);
        }
        const object = await env.ZEN_VIDEO_BUCKET.get(video.object_key);
        if (!object) return respond({ success: false, error: "Video file is unavailable." }, 404);
        const headers = new Headers({
          "Content-Type": video.content_type,
          "Content-Length": String(object.size),
          "Cache-Control": video.visibility === "public" ? "public, max-age=3600" : "private, no-store",
          "X-Content-Type-Options": "nosniff",
          "Accept-Ranges": "none"
        });
        return new Response(object.body, { status: 200, headers });
      } catch (error) { return respond({ success: false, error: "Unable to play this video." }, 500); }
    }

    // ZENVORA live guest request queue. A creator must have requested a creator token
    // recently; guests can publish only after that specific host approves their request.
    if (["/live/hosts", "/live/requests"].includes(url.pathname)) {
      if (!env.DB) return respond({ success: false, error: "ZENVORA database is not connected." }, 503);
      try {
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS live_host_sessions (user_id TEXT PRIMARY KEY REFERENCES users(id), room TEXT NOT NULL, active_until TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
        await env.DB.prepare("CREATE TABLE IF NOT EXISTS live_guest_requests (id TEXT PRIMARY KEY, room TEXT NOT NULL, host_id TEXT NOT NULL REFERENCES users(id), guest_id TEXT NOT NULL REFERENCES users(id), status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, decided_at TEXT, UNIQUE(host_id, guest_id, room, status))").run();
      } catch (error) { return respond({ success: false, error: "Live guest request storage is unavailable." }, 503); }
    }

    if (url.pathname === "/live/hosts" && request.method === "GET") {
      try {
        const rows = await env.DB.prepare("SELECT u.username, COALESCE(p.display_name, u.username) AS display_name FROM live_host_sessions h JOIN users u ON u.id = h.user_id LEFT JOIN creator_profiles p ON p.user_id = u.id WHERE h.active_until > CURRENT_TIMESTAMP AND u.status = 'active' ORDER BY h.updated_at DESC LIMIT 30").all();
        return respond({ success: true, hosts: rows.results || [] });
      } catch (error) { return respond({ success: false, error: "Unable to load live hosts." }, 500); }
    }

    if (url.pathname === "/live/requests" && request.method === "POST") {
      let guest;
      try { guest = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!guest) return respond({ success: false, error: "Sign in to request to join this live." }, 401);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const hostUsername = String(body.hostUsername || "").trim();
      if (!/^[a-zA-Z0-9_]{3,24}$/.test(hostUsername)) return respond({ success: false, error: "Choose a valid live host." }, 400);
      try {
        const host = await env.DB.prepare("SELECT h.user_id, h.room FROM live_host_sessions h JOIN users u ON u.id = h.user_id WHERE u.username = ? COLLATE NOCASE AND u.role IN ('creator','admin') AND u.status = 'active' AND h.active_until > CURRENT_TIMESTAMP LIMIT 1").bind(hostUsername).first();
        if (!host) return respond({ success: false, error: "That host is no longer live. Refresh the host list." }, 404);
        if (host.user_id === guest.id) return respond({ success: false, error: "You are already hosting this live." }, 400);
        const pending = await env.DB.prepare("SELECT id, status FROM live_guest_requests WHERE host_id = ? AND guest_id = ? AND room = ? AND status IN ('pending','accepted') ORDER BY created_at DESC LIMIT 1").bind(host.user_id, guest.id, host.room).first();
        if (pending) return respond({ success: true, requestId: pending.id, status: pending.status, message: "Your request is already recorded." });
        const id = randomId();
        await env.DB.prepare("INSERT INTO live_guest_requests (id, room, host_id, guest_id, status) VALUES (?, ?, ?, ?, 'pending')").bind(id, host.room, host.user_id, guest.id).run();
        return respond({ success: true, requestId: id, status: "pending", message: "Your request has been sent to the host." }, 201);
      } catch (error) { return respond({ success: false, error: "Unable to send your request." }, 500); }
    }

    if (url.pathname === "/live/requests" && request.method === "GET") {
      let host;
      try { host = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!host || !["creator","admin"].includes(host.role)) return respond({ success: false, error: "Host access is required." }, 403);
      try {
        await env.DB.prepare("UPDATE live_host_sessions SET active_until = datetime('now', '+2 minutes'), updated_at = CURRENT_TIMESTAMP WHERE user_id = ?").bind(host.id).run();
        const rows = await env.DB.prepare("SELECT r.id, r.status, r.created_at, u.username FROM live_guest_requests r JOIN users u ON u.id = r.guest_id WHERE r.host_id = ? AND r.status = 'pending' AND r.created_at >= datetime('now', '-5 minutes') ORDER BY r.created_at ASC LIMIT 30").bind(host.id).all();
        return respond({ success: true, requests: rows.results || [] });
      } catch (error) { return respond({ success: false, error: "Unable to load guest requests." }, 500); }
    }

    if (url.pathname === "/live/requests/status" && request.method === "GET") {
      let guest;
      try { guest = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!guest) return respond({ success: false, error: "Please sign in." }, 401);
      const id = String(url.searchParams.get("id") || "");
      try {
        const row = await env.DB.prepare("SELECT id, status FROM live_guest_requests WHERE id = ? AND guest_id = ? AND created_at >= datetime('now', '-10 minutes') LIMIT 1").bind(id, guest.id).first();
        if (!row) return respond({ success: false, error: "Guest request not found or expired." }, 404);
        return respond({ success: true, requestId: row.id, status: row.status });
      } catch (error) { return respond({ success: false, error: "Unable to check request status." }, 500); }
    }

    if (url.pathname === "/live/requests" && request.method === "PATCH") {
      let host;
      try { host = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!host || !["creator","admin"].includes(host.role)) return respond({ success: false, error: "Host access is required." }, 403);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const id = String(body.requestId || "");
      const decision = String(body.decision || "");
      if (!id || !["accept","decline"].includes(decision)) return respond({ success: false, error: "Choose accept or decline." }, 400);
      try {
        const row = await env.DB.prepare("SELECT id FROM live_guest_requests WHERE id = ? AND host_id = ? AND status = 'pending' AND created_at >= datetime('now', '-5 minutes')").bind(id, host.id).first();
        if (!row) return respond({ success: false, error: "That request is no longer pending." }, 404);
        const status = decision === "accept" ? "accepted" : "declined";
        await env.DB.prepare("UPDATE live_guest_requests SET status = ?, decided_at = CURRENT_TIMESTAMP WHERE id = ? AND host_id = ? AND status = 'pending'").bind(status, id, host.id).run();
        return respond({ success: true, status, message: decision === "accept" ? "Guest approved. They can now join the stage." : "Request declined." });
      } catch (error) { return respond({ success: false, error: "Unable to update this request." }, 500); }
    }

    if (url.pathname === "/token" && request.method === "POST") {
      if (!env.LIVEKIT_URL || !env.LIVEKIT_API_KEY || !env.LIVEKIT_API_SECRET) {
        return respond({ success: false, error: "LiveKit service is not fully configured." }, 503);
      }
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const requestedRole = ["creator","guest"].includes(body.role) ? body.role : "viewer";
      const room = String(body.room || "amatexglobal-main-live").trim();
      if (!room || room.length > 100 || !/^[a-zA-Z0-9_-]+$/.test(room)) return respond({ success: false, error: "A valid room name is required." }, 400);
      let identity;
      let canPublish = false;
      let user = null;
      try { user = await getSession(request, env); } catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (requestedRole === "creator") {
        if (!user || !["creator", "admin"].includes(user.role)) return respond({ success: false, error: "Sign in with an approved creator account to go live." }, 403);
        identity = "ZENVORA-" + user.username;
        canPublish = true;
        try {
          await env.DB.prepare("CREATE TABLE IF NOT EXISTS live_host_sessions (user_id TEXT PRIMARY KEY REFERENCES users(id), room TEXT NOT NULL, active_until TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
          await env.DB.prepare("INSERT INTO live_host_sessions (user_id, room, active_until, updated_at) VALUES (?, ?, datetime('now', '+2 minutes'), CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET room = excluded.room, active_until = excluded.active_until, updated_at = CURRENT_TIMESTAMP").bind(user.id, room).run();
        } catch (error) { return respond({ success: false, error: "Unable to register your live host session." }, 503); }
      } else if (requestedRole === "guest") {
        if (!user) return respond({ success: false, error: "Sign in before joining a live stage." }, 401);
        const requestId = String(body.requestId || "");
        try {
          const approved = await env.DB.prepare("SELECT id, room FROM live_guest_requests WHERE id = ? AND guest_id = ? AND status = 'accepted' AND created_at >= datetime('now', '-10 minutes') LIMIT 1").bind(requestId, user.id).first();
          if (!approved || approved.room !== room) return respond({ success: false, error: "The host has not approved this guest request." }, 403);
          identity = "ZENVORA-guest-" + user.username + "-" + randomId().slice(0, 8);
          canPublish = true;
        } catch (error) { return respond({ success: false, error: "Unable to verify guest approval." }, 503); }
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
