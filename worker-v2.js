const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Content-Type": "application/json"
};

function respond(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: corsHeaders
  });
}

function base64url(input) {
  const bytes = typeof input === "string"
    ? new TextEncoder().encode(input)
    : input;

  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function createToken({
  apiKey,
  apiSecret,
  identity,
  room,
  canPublish
}) {
  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "HS256",
    typ: "JWT"
  };

  const payload = {
    iss: apiKey,
    sub: identity,
    nbf: now - 5,
    iat: now,
    exp: now + 3600,
    video: {
      roomJoin: true,
      room: room,
      canPublish: canPublish,
      canSubscribe: true,
      canPublishData: canPublish
    }
  };

  const unsigned =
    base64url(JSON.stringify(header)) + "." +
    base64url(JSON.stringify(payload));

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

  return unsigned + "." + base64url(new Uint8Array(signature));
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders
      });
    }

    if (url.pathname === "/health" && request.method === "GET") {
      return respond({
        service: "AmatexGlobal Live",
        platform: "iTUBE",
        version: "2.0",
        status: "online",
        checks: {
          urlPresent: Boolean(env.LIVEKIT_URL),
          apiKeyPresent: Boolean(env.LIVEKIT_API_KEY),
          apiSecretPresent: Boolean(env.LIVEKIT_API_SECRET)
        }
      });
    }

    if (url.pathname === "/" && request.method === "GET") {
      return respond({
        service: "AmatexGlobal Live",
        platform: "iTUBE",
        version: "2.0",
        status: "online",
        message: "Welcome to the iTUBE Live service."
      });
    }

    if (url.pathname === "/token" && request.method === "POST") {
      if (
        !env.LIVEKIT_URL ||
        !env.LIVEKIT_API_KEY ||
        !env.LIVEKIT_API_SECRET
      ) {
        return respond({
          success: false,
          error: "LiveKit service is not fully configured."
        }, 503);
      }

      let body;

      try {
        body = await request.json();
      } catch {
        return respond({
          success: false,
          error: "Please provide valid JSON."
        }, 400);
      }

      const identity = String(body.identity || "").trim();
      const room = String(body.room || "itube-live").trim();
      const role = body.role === "creator" ? "creator" : "viewer";

      if (
        !identity ||
        identity.length > 80 ||
        !/^[a-zA-Z0-9_-]+$/.test(identity)
      ) {
        return respond({
          success: false,
          error: "A valid identity is required."
        }, 400);
      }

      if (
        !room ||
        room.length > 100 ||
        !/^[a-zA-Z0-9_-]+$/.test(room)
      ) {
        return respond({
          success: false,
          error: "A valid room name is required."
        }, 400);
      }

      if (role === "creator") {
        const suppliedSecret =
          request.headers.get("Authorization") || "";

        if (
          !env.CREATOR_GATE_SECRET ||
          suppliedSecret !== `Bearer ${env.CREATOR_GATE_SECRET}`
        ) {
          return respond({
            success: false,
            error: "Creator authorization required."
          }, 403);
        }
      }

      try {
        const token = await createToken({
          apiKey: env.LIVEKIT_API_KEY,
          apiSecret: env.LIVEKIT_API_SECRET,
          identity,
          room,
          canPublish: role === "creator"
        });

        return respond({
          success: true,
          service: "AmatexGlobal Live",
          platform: "iTUBE",
          room,
          identity,
          role,
          serverUrl: env.LIVEKIT_URL,
          token,
          expiresIn: 3600
        });
      } catch {
        return respond({
          success: false,
          error: "Unable to generate LiveKit token."
        }, 500);
      }
    }

    return respond({
      success: false,
      error: "Endpoint not found."
    }, 404);
  }
};
