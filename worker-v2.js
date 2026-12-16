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

    if (url.pathname === "/discover" && request.method === "GET") {
      try {
        const viewer = await getSession(request, env).catch(() => null);
        const rows = await env.DB.prepare(
          "SELECT u.id, p.display_name, p.category, p.bio, (SELECT COUNT(*) FROM creator_follows f WHERE f.creator_id = u.id) AS followers, " +
          (viewer ? "EXISTS(SELECT 1 FROM creator_follows mine WHERE mine.creator_id = u.id AND mine.follower_id = ?) " : "0 ") +
          "AS is_following FROM creator_profiles p JOIN users u ON u.id = p.user_id WHERE p.is_public = 1 AND u.status = 'active' AND u.role IN ('creator','admin') ORDER BY followers DESC, p.updated_at DESC LIMIT 50"
        ).bind(...(viewer ? [viewer.id] : [])).all();
        return respond({ success: true, creators: rows.results || [] });
      } catch (error) {
        return respond({ success: false, error: "Unable to load creator profiles." }, 500);
      }
    }

    if (url.pathname === "/profile" && (request.method === "GET" || request.method === "PUT")) {
      let user;
      try { user = await getSession(request, env); }
      catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!user) return respond({ success: false, error: "Please sign in first." }, 401);
      if (!["creator", "admin"].includes(user.role)) return respond({ success: false, error: "Creator profile publishing is available to approved creator accounts." }, 403);
      try {
        if (request.method === "GET") {
          const profile = await env.DB.prepare("SELECT display_name, category, bio, is_public FROM creator_profiles WHERE user_id = ?").bind(user.id).first();
          return respond({ success: true, profile: profile || null });
        }
        let body;
        try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
        const displayName = String(body.displayName || "").trim();
        const category = String(body.category || "").trim();
        const bio = String(body.bio || "").trim();
        const isPublic = body.isPublic === false ? 0 : 1;
        const allowedCategories = ["Art & Design", "Education", "Gaming", "Music & Talent", "Culture", "Technology", "Lifestyle", "Other"];
        if (displayName.length < 2 || displayName.length > 40) return respond({ success: false, error: "Display name must be 2–40 characters." }, 400);
        if (!allowedCategories.includes(category)) return respond({ success: false, error: "Choose a listed creator category." }, 400);
        if (bio.length > 240) return respond({ success: false, error: "Bio must be 240 characters or fewer." }, 400);
        await env.DB.prepare("INSERT INTO creator_profiles (user_id, display_name, category, bio, is_public, updated_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET display_name = excluded.display_name, category = excluded.category, bio = excluded.bio, is_public = excluded.is_public, updated_at = CURRENT_TIMESTAMP")
          .bind(user.id, displayName, category, bio, isPublic).run();
        return respond({ success: true, message: "Creator profile saved.", profile: { display_name: displayName, category, bio, is_public: isPublic } });
      } catch (error) {
        return respond({ success: false, error: "Unable to save your creator profile." }, 500);
      }
    }

    if (url.pathname === "/follow" && request.method === "POST") {
      let user;
      try { user = await getSession(request, env); }
      catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!user) return respond({ success: false, error: "Please sign in to follow creators." }, 401);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const creatorId = String(body.creatorId || "");
      if (!creatorId || creatorId === user.id) return respond({ success: false, error: "Choose another creator." }, 400);
      try {
        const creator = await env.DB.prepare("SELECT u.id FROM users u JOIN creator_profiles p ON p.user_id = u.id WHERE u.id = ? AND u.status = 'active' AND u.role IN ('creator','admin') AND p.is_public = 1").bind(creatorId).first();
        if (!creator) return respond({ success: false, error: "That creator profile is not available." }, 404);
        await env.DB.prepare("INSERT OR IGNORE INTO creator_follows (follower_id, creator_id) VALUES (?, ?)").bind(user.id, creatorId).run();
        return respond({ success: true, following: true });
      } catch (error) {
        return respond({ success: false, error: "Unable to follow this creator." }, 500);
      }
    }

    if (url.pathname === "/follow" && request.method === "DELETE") {
      let user;
      try { user = await getSession(request, env); }
      catch (error) { return respond({ success: false, error: "Unable to verify your account." }, 500); }
      if (!user) return respond({ success: false, error: "Please sign in first." }, 401);
      let body;
      try { body = await request.json(); } catch { return respond({ success: false, error: "Please provide valid JSON." }, 400); }
      const creatorId = String(body.creatorId || "");
      if (!creatorId) return respond({ success: false, error: "Choose a creator." }, 400);
      try {
        await env.DB.prepare("DELETE FROM creator_follows WHERE follower_id = ? AND creator_id = ?").bind(user.id, creatorId).run();
        return respond({ success: true, following: false });
      } catch (error) {
        return respond({ success: false, error: "Unable to unfollow this creator." }, 500);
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
