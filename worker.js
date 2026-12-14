
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...headers
    }
  });
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function encodeJSON(value) {
  return base64url(
    new TextEncoder().encode(JSON.stringify(value))
  );
}

async function createLiveKitToken({
  apiKey,
  apiSecret,
  identity,
  room,
  creator
}) {
  const now = Math.floor(Date.now() / 1000);

  const header = encodeJSON({
    alg: "HS256",
    typ: "JWT"
  });

  const payload = encodeJSON({
    iss: apiKey,
    sub: identity,
    nbf: now,
    exp: now + 600,
    video: {
      room,
      roomJoin: true,
      canSubscribe: true,
      canPublish: creator,
      canPublishData: creator
    }
  });

  const unsigned = `${header}.${payload}`;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(apiSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(unsigned)
  );

  return `${unsigned}.${base64url(
    new Uint8Array(signature)
  )}`;
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin");
    const allowedOrigin = env.ALLOWED_ORIGIN || "*";

    const cors = {
      "Access-Control-Allow-Origin": allowedOrigin,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Vary": "Origin"
    };

    if (
      origin &&
      allowedOrigin !== "*" &&
      origin !== allowedOrigin
    ) {
      return json({ error: "Origin not allowed" }, 403, cors);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: cors
      });
    }

    const url = new URL(request.url);

    // Health check
    if (url.pathname === "/health" && request.method === "GET") {
      return json({
        service: "AmatexGlobal Live",
        platform: "iTUBE",
        version: "2.1",
        status: "online",
        checks: {
          urlPresent: Boolean(env.LIVEKIT_URL),
          apiKeyPresent: Boolean(env.LIVEKIT_API_KEY),
          apiSecretPresent: Boolean(env.LIVEKIT_API_SECRET)
        }
      }, 200, cors);
    }

    // LiveKit token endpoint
    if (url.pathname === "/token" && request.method === "POST") {
      if (
        !env.LIVEKIT_URL ||
        !env.LIVEKIT_API_KEY ||
        !env.LIVEKIT_API_SECRET
      ) {
        return json({
          error: "LiveKit configuration is incomplete"
        }, 503, cors);
      }

      try {
        const body = await request.json();
        const room = String(body.room || "itube-live").trim();
        const role = body.role || "viewer";

        if (!/^[a-zA-Z0-9_-]{1,64}$/.test(room)) {
          return json({ error: "Invalid room name" }, 400, cors);
        }

        if (role !== "viewer" && role !== "creator") {
          return json({ error: "Invalid participant role" }, 400, cors);
        }

        const creator = role === "creator";

        if (creator) {
          const supplied = request.headers.get("Authorization") || "";
          const expected = `Bearer ${env.CREATOR_GATE_SECRET || ""}`;

          if (
            !env.CREATOR_GATE_SECRET ||
            supplied !== expected
          ) {
            return json({
              error: "Creator authorization required"
            }, 403, cors);
          }
        }

        const suppliedIdentity = body.identity
          ? String(body.identity)
          : "";

        if (
          suppliedIdentity &&
          !/^[a-zA-Z0-9_-]{3,64}$/.test(suppliedIdentity)
        ) {
          return json({
            error: "Invalid participant identity"
          }, 400, cors);
        }

        const identity = suppliedIdentity || crypto.randomUUID();

        const token = await createLiveKitToken({
          apiKey: env.LIVEKIT_API_KEY,
          apiSecret: env.LIVEKIT_API_SECRET,
          identity,
          room,
          creator
        });

        return json({
          success: true,
          service: "AmatexGlobal Live",
          room,
          identity,
          role,
          serverUrl: env.LIVEKIT_URL,
          token,
          expiresIn: 600
        }, 200, cors);

      } catch (error) {
        return json({
          error: "Unable to create LiveKit access token"
        }, 400, cors);
      }
    }

    // Serve the website homepage and static assets
    if (
      env.ASSETS &&
      (request.method === "GET" || request.method === "HEAD")
    ) {
      const assetUrl = new URL(request.url);

      if (assetUrl.pathname === "/") {
        assetUrl.pathname = "/index.html";
      }

      return env.ASSETS.fetch(
        new Request(assetUrl.toString(), request)
      );
    }

    return json({
      service: "AmatexGlobal Live",
      platform: "iTUBE",
      status: "online",
      message: "Endpoint not found"
    }, 404, cors);
  }
};

  
  
}

