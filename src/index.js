export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const bucket = env.MEDIA || env.BUCKET || env.R2 || null;

    const origin = request.headers.get("Origin") || url.origin;
    const corsHeaders = {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Credentials": "true",
      "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Requested-With"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const withCors = (res) => {
      const headers = new Headers(res.headers);
      for (const [k, v] of Object.entries(corsHeaders)) {
        if (!headers.has(k)) headers.set(k, v);
      }
      return new Response(res.body, {
        status: res.status,
        statusText: res.statusText,
        headers
      });
    };

    const jsonOk = (data, status = 200, extraHeaders = {}) =>
      withCors(
        new Response(JSON.stringify(data), {
          status,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            ...extraHeaders
          }
        })
      );

    const jsonErr = (message, status = 400, extra = {}) =>
      jsonOk({ ok: false, error: message, message, ...extra }, status);

    const toBase64Url = (str) => {
      const bytes = new TextEncoder().encode(str);
      let bin = "";
      for (let i = 0; i < bytes.length; i += 1) {
        bin += String.fromCharCode(bytes[i]);
      }
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    };

    const fromBase64Url = (b64url) => {
      const padded = b64url.replace(/-/g, "+").replace(/_/g, "/");
      const padLen = (4 - (padded.length % 4)) % 4;
      const bin = atob(padded + "=".repeat(padLen));
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) {
        bytes[i] = bin.charCodeAt(i);
      }
      return new TextDecoder().decode(bytes);
    };

    const getSigningKey = async () => {
      const secret = (
        env.SESSION_SECRET ||
        env.GOOGLE_CLIENT_SECRET ||
        env.GOOGLE_CLIENT_ID ||
        "nsdn-default-key"
      ).trim();
      return crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign", "verify"]
      );
    };

    const signPayload = async (payloadB64) => {
      const key = await getSigningKey();
      const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payloadB64));
      const sigBytes = new Uint8Array(sigBuf);
      let bin = "";
      for (let i = 0; i < sigBytes.length; i += 1) {
        bin += String.fromCharCode(sigBytes[i]);
      }
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    };

    const verifySignature = async (payloadB64, sigB64) => {
      if (!payloadB64 || !sigB64) return false;
      const key = await getSigningKey();
      const padded = sigB64.replace(/-/g, "+").replace(/_/g, "/");
      const padLen = (4 - (padded.length % 4)) % 4;
      const bin = atob(padded + "=".repeat(padLen));
      const sigBytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) {
        sigBytes[i] = bin.charCodeAt(i);
      }
      return crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(payloadB64));
    };

    const buildSessionCookie = async (userObj) => {
      const payloadB64 = toBase64Url(JSON.stringify(userObj));
      const sigB64 = await signPayload(payloadB64);
      const isHttps = url.protocol === "https:";
      const secureFlag = isHttps ? "; Secure" : "";
      return `nsdn_session=${payloadB64}.${sigB64}; Path=/; HttpOnly; SameSite=Lax${secureFlag}; Max-Age=604800`;
    };

    const clearSessionCookie = () => {
      const isHttps = url.protocol === "https:";
      const secureFlag = isHttps ? "; Secure" : "";
      return `nsdn_session=; Path=/; HttpOnly; SameSite=Lax${secureFlag}; Max-Age=0`;
    };

    const makeHandle = (emailOrName) => {
      const raw = String(emailOrName || "member").split("@")[0].trim().toLowerCase();
      const cleaned = raw.replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "");
      return cleaned || "member";
    };

    const getCurrentUser = async () => {
      const cookieHeader = request.headers.get("Cookie") || "";
      const match = cookieHeader.match(/(?:^|;\s*)nsdn_session=([^;]+)/);
      if (!match) return null;
      const rawCookie = match[1].trim();
      const dotIdx = rawCookie.indexOf(".");
      if (dotIdx <= 0) return null;

      const payloadB64 = rawCookie.slice(0, dotIdx);
      const sigB64 = rawCookie.slice(dotIdx + 1);
      try {
        const valid = await verifySignature(payloadB64, sigB64);
        if (!valid) return null;
        const parsed = JSON.parse(fromBase64Url(payloadB64));
        if (!parsed || (!parsed.email && !parsed.name && !parsed.id)) return null;
        if (parsed.exp && Number(parsed.exp) < Date.now()) return null;
        const email = String(parsed.email || "").trim();
        const displayName = String(parsed.name || email || parsed.id || "Thành viên").trim();
        const pic = String(parsed.picture || parsed.avatar || "").trim();
        const handle = makeHandle(email || displayName);
        return {
          ...parsed,
          id: String(parsed.id || email || "me"),
          email,
          name: displayName,
          displayName,
          display_name: displayName,
          username: handle,
          handle,
          picture: pic,
          avatar: pic,
          avatar_url: pic,
          bio: String(parsed.bio || "")
        };
      } catch {
        return null;
      }
    };

    const getUserKey = (user) =>
      String(user?.email || user?.id || user?.name || "")
        .trim()
        .toLowerCase();

    const colCache = globalThis.__nsdnColCache || (globalThis.__nsdnColCache = new Map());

    const getTableColumns = async (db, tableName) => {
      if (!db || !tableName) return new Set();
      const cacheKey = `cols:${tableName}`;
      if (colCache.has(cacheKey)) return colCache.get(cacheKey);
      try {
        const info = await db.prepare(`PRAGMA table_info(${tableName})`).all();
        const cols = new Set((info.results || []).map((c) => String(c.name)));
        if (cols.size > 0) colCache.set(cacheKey, cols);
        return cols;
      } catch {
        return new Set();
      }
    };

    const hasColumn = async (db, tableName, colName) => {
      const cols = await getTableColumns(db, tableName);
      return cols.has(colName);
    };

    const ensureColumn = async (db, tableName, colName, colDef) => {
      if (!db || !tableName || !colName) return false;
      const cols = await getTableColumns(db, tableName);
      if (cols.has(colName)) return true;
      try {
        await db.prepare(`ALTER TABLE ${tableName} ADD COLUMN ${colName} ${colDef}`).run();
        cols.add(colName);
        return true;
      } catch {
        return false;
      }
    };

    const safeAll = async (db, sql, params = []) => {
      if (!db) return [];
      try {
        const stmt = params.length ? db.prepare(sql).bind(...params) : db.prepare(sql);
        const res = await stmt.all();
        return res?.results || [];
      } catch {
        return [];
      }
    };

    const safeFirst = async (db, sql, params = []) => {
      if (!db) return null;
      try {
        const stmt = params.length ? db.prepare(sql).bind(...params) : db.prepare(sql);
        return (await stmt.first()) || null;
      } catch {
        return null;
      }
    };

    const safeRun = async (db, sql, params = []) => {
      if (!db) return false;
      try {
        const stmt = params.length ? db.prepare(sql).bind(...params) : db.prepare(sql);
        await stmt.run();
        return true;
      } catch {
        return false;
      }
    };

    const getClientIp = () =>
      request.headers.get("CF-Connecting-IP") ||
      request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() ||
      "unknown";

    const isAdminUser = (user) => {
      if (!user?.email) return false;
      const emailLower = user.email.trim().toLowerCase();
      const envAdmins = String(env.ADMIN_EMAILS || "")
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      return envAdmins.includes(emailLower);
    };

    const checkContentModeration = (text) => {
      const clean = String(text || "").trim();
      if (!clean) return { status: "approved", reason: "" };
      const lower = clean.toLowerCase();
      const badPatterns = [
        "địt mẹ",
        "đm",
        "vl",
        "cc",
        "cl",
        "óc chó",
        "ngu si",
        "nhà cái uy tín",
        "tài xỉu",
        "nổ hũ",
        "kèo bóng"
      ];
      for (const word of badPatterns) {
        if (
          lower === word ||
          new RegExp(
            `(^|\\s|[^a-zA-ZÀ-ỹ0-9])${word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}($|\\s|[^a-zA-ZÀ-ỹ0-9])`,
            "i"
          ).test(lower)
        ) {
          return { status: "flagged", reason: `Nội dung chứa từ ngữ cần kiểm duyệt (${word})` };
        }
      }
      const linkMatches = clean.match(/https?:\/\/\S+/gi) || [];
      if (linkMatches.length >= 3) {
        return { status: "flagged", reason: "Bài viết chứa quá nhiều liên kết nghi ngờ spam" };
      }
      return { status: "approved", reason: "" };
    };

    const globalCache = globalThis.__nsdnSchemaReady || (globalThis.__nsdnSchemaReady = new Set());

    const ensureSchema = async (db) => {
      if (!db || globalCache.has("v4")) return;

      const createStatements = [
        `CREATE TABLE IF NOT EXISTS posts (
          id TEXT PRIMARY KEY,
          content TEXT NOT NULL DEFAULT '',
          image_url TEXT DEFAULT '',
          author_name TEXT DEFAULT '',
          author_email TEXT DEFAULT '',
          author_picture TEXT DEFAULT '',
          created_at TEXT NOT NULL DEFAULT '',
          likes_count INTEGER NOT NULL DEFAULT 0,
          reposts_count INTEGER NOT NULL DEFAULT 0,
          comments_count INTEGER NOT NULL DEFAULT 0,
          poll_question TEXT DEFAULT '',
          poll_options_json TEXT DEFAULT '[]',
          status TEXT NOT NULL DEFAULT 'approved',
          moderation_reason TEXT DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS poll_votes (
          id TEXT PRIMARY KEY,
          post_id TEXT NOT NULL,
          user_key TEXT NOT NULL,
          option_index INTEGER NOT NULL,
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS comments (
          id TEXT PRIMARY KEY,
          post_id TEXT NOT NULL DEFAULT '',
          content TEXT NOT NULL DEFAULT '',
          author_name TEXT DEFAULT '',
          author_email TEXT DEFAULT '',
          author_picture TEXT DEFAULT '',
          created_at TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'approved'
        )`,
        `CREATE TABLE IF NOT EXISTS post_reactions (
          id TEXT PRIMARY KEY,
          post_id TEXT NOT NULL,
          user_key TEXT NOT NULL,
          reaction_type TEXT NOT NULL,
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS user_profiles (
          user_key TEXT PRIMARY KEY,
          email TEXT DEFAULT '',
          name TEXT DEFAULT '',
          bio TEXT DEFAULT '',
          picture TEXT DEFAULT '',
          blocked INTEGER NOT NULL DEFAULT 0,
          updated_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS user_follows (
          id TEXT PRIMARY KEY,
          follower_key TEXT NOT NULL,
          target_key TEXT NOT NULL,
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS media_assets (
          media_key TEXT PRIMARY KEY,
          mime_type TEXT NOT NULL DEFAULT 'image/jpeg',
          base64_data TEXT NOT NULL,
          owner_key TEXT DEFAULT '',
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS notifications (
          id TEXT PRIMARY KEY,
          recipient_key TEXT NOT NULL,
          actor_name TEXT DEFAULT '',
          actor_email TEXT DEFAULT '',
          actor_picture TEXT DEFAULT '',
          type TEXT NOT NULL DEFAULT 'info',
          message TEXT NOT NULL DEFAULT '',
          target_id TEXT DEFAULT '',
          is_read INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS direct_messages (
          id TEXT PRIMARY KEY,
          sender_key TEXT NOT NULL,
          recipient_key TEXT NOT NULL,
          sender_name TEXT DEFAULT '',
          sender_picture TEXT DEFAULT '',
          content TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS content_reports (
          id TEXT PRIMARY KEY,
          reporter_key TEXT NOT NULL,
          target_type TEXT NOT NULL DEFAULT 'post',
          target_id TEXT NOT NULL DEFAULT '',
          reason TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'open',
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS rate_limits (
          rate_key TEXT PRIMARY KEY,
          window_start INTEGER NOT NULL DEFAULT 0,
          hit_count INTEGER NOT NULL DEFAULT 0
        )`
      ];

      for (const sql of createStatements) {
        await safeRun(db, sql);
      }

      await ensureColumn(db, "posts", "image_url", "TEXT DEFAULT ''");
      await ensureColumn(db, "posts", "likes_count", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "posts", "reposts_count", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "posts", "comments_count", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "posts", "poll_question", "TEXT DEFAULT ''");
      await ensureColumn(db, "posts", "poll_options_json", "TEXT DEFAULT '[]'");
      await ensureColumn(db, "posts", "status", "TEXT NOT NULL DEFAULT 'approved'");
      await ensureColumn(db, "posts", "moderation_reason", "TEXT DEFAULT ''");

      await ensureColumn(db, "comments", "status", "TEXT NOT NULL DEFAULT 'approved'");
      await ensureColumn(db, "user_profiles", "blocked", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "user_profiles", "user_key", "TEXT DEFAULT ''");
      await ensureColumn(db, "poll_votes", "user_key", "TEXT DEFAULT ''");
      await ensureColumn(db, "post_reactions", "user_key", "TEXT DEFAULT ''");

      globalCache.add("v4");
    };

    const checkRateLimit = async (actionName, userKey, maxHits = 30) => {
      if (!env.DB) return true;
      await ensureSchema(env.DB);
      const actor = userKey || `ip:${getClientIp()}`;
      const rateKey = `${actionName}:${actor}`;
      const nowSec = Math.floor(Date.now() / 1000);
      const windowSec = 60;

      const row = await safeFirst(
        env.DB,
        `SELECT window_start, hit_count FROM rate_limits WHERE rate_key = ?1 LIMIT 1`,
        [rateKey]
      );

      if (!row || nowSec - Number(row.window_start || 0) >= windowSec) {
        await safeRun(
          env.DB,
          `INSERT INTO rate_limits (rate_key, window_start, hit_count) VALUES (?1, ?2, 1)
           ON CONFLICT(rate_key) DO UPDATE SET window_start = excluded.window_start, hit_count = 1`,
          [rateKey, nowSec]
        );
        return true;
      }

      const nextCount = Number(row.hit_count || 0) + 1;
      if (nextCount > maxHits) return false;

      await safeRun(env.DB, `UPDATE rate_limits SET hit_count = ?1 WHERE rate_key = ?2`, [
        nextCount,
        rateKey
      ]);
      return true;
    };

    const isUserBlocked = async (userKey) => {
      if (!env.DB || !userKey) return false;
      await ensureSchema(env.DB);
      if (!(await hasColumn(env.DB, "user_profiles", "blocked"))) return false;
      const conds = [];
      if (await hasColumn(env.DB, "user_profiles", "user_key")) conds.push("LOWER(user_key) = ?1");
      if (await hasColumn(env.DB, "user_profiles", "email")) conds.push("LOWER(email) = ?1");
      if (!conds.length) return false;

      const row = await safeFirst(
        env.DB,
        `SELECT blocked FROM user_profiles WHERE ${conds.join(" OR ")} LIMIT 1`,
        [userKey.toLowerCase()]
      );
      return Number(row?.blocked || 0) === 1;
    };

    const createNotification = async ({ recipientKey, actor, type, message, targetId = "" }) => {
      if (!env.DB || !recipientKey || !message) return;
      const actorKey = getUserKey(actor);
      if (actorKey && actorKey === recipientKey.toLowerCase()) return;
      await ensureSchema(env.DB);
      if (!(await hasColumn(env.DB, "notifications", "recipient_key"))) return;

      await safeRun(
        env.DB,
        `INSERT INTO notifications (id, recipient_key, actor_name, actor_email, actor_picture, type, message, target_id, is_read, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)`,
        [
          crypto.randomUUID(),
          recipientKey.toLowerCase(),
          actor?.name || actor?.email || "Thành viên",
          actor?.email || "",
          actor?.picture || "",
          type,
          message,
          targetId,
          new Date().toISOString()
        ]
      );
    };

    const canManageOwner = (currentUser, ownerEmail = "", ownerName = "") => {
      if (!currentUser) return false;
      if (isAdminUser(currentUser)) return true;
      const uEmail = String(currentUser.email || "").trim().toLowerCase();
      const oEmail = String(ownerEmail || "").trim().toLowerCase();
      if (uEmail && oEmail && uEmail === oEmail) return true;
      const uName = String(currentUser.name || "").trim().toLowerCase();
      const oName = String(ownerName || "").trim().toLowerCase();
      return Boolean(!oEmail && uName && oName && uName === oName);
    };

    if (url.pathname === "/debug-oauth") {
      return jsonOk({
        ok: true,
        hasClientId: Boolean(env.GOOGLE_CLIENT_ID),
        clientIdPreview: env.GOOGLE_CLIENT_ID
          ? `${env.GOOGLE_CLIENT_ID.slice(0, 15)}...${env.GOOGLE_CLIENT_ID.slice(-28)}`
          : null,
        hasClientSecret: Boolean(env.GOOGLE_CLIENT_SECRET),
        hasDB: Boolean(env.DB),
        hasR2Media: Boolean(bucket),
        origin: url.origin
      });
    }

    // 1. Chuyển hướng sang trang đăng nhập Google
    if (url.pathname === "/auth/google") {
      if (!env.GOOGLE_CLIENT_ID) {
        return withCors(
          new Response("Thiếu biến môi trường GOOGLE_CLIENT_ID trên Cloudflare.", {
            status: 500,
            headers: { "Content-Type": "text/plain; charset=utf-8" }
          })
        );
      }

      const redirectUri = `${url.origin}/auth/google/callback`;
      const googleAuthUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
      googleAuthUrl.searchParams.set("client_id", String(env.GOOGLE_CLIENT_ID).trim());
      googleAuthUrl.searchParams.set("redirect_uri", redirectUri);
      googleAuthUrl.searchParams.set("response_type", "code");
      googleAuthUrl.searchParams.set("scope", "openid email profile");
      googleAuthUrl.searchParams.set("prompt", "select_account");

      return withCors(Response.redirect(googleAuthUrl.toString(), 302));
    }

    // 2. Callback Google: tài khoản mới dùng Gmail làm tên và ảnh Google làm avatar
    if (url.pathname === "/auth/google/callback") {
      const code = url.searchParams.get("code");
      const error = url.searchParams.get("error");

      if (error) {
        return withCors(
          new Response(`Đăng nhập Google bị hủy hoặc lỗi: ${error}`, {
            status: 400,
            headers: { "Content-Type": "text/plain; charset=utf-8" }
          })
        );
      }

      if (!code) {
        return withCors(
          new Response("Không nhận được mã xác thực từ Google.", {
            status: 400,
            headers: { "Content-Type": "text/plain; charset=utf-8" }
          })
        );
      }

      const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          code,
          client_id: String(env.GOOGLE_CLIENT_ID || "").trim(),
          client_secret: String(env.GOOGLE_CLIENT_SECRET || "").trim(),
          redirect_uri: `${url.origin}/auth/google/callback`,
          grant_type: "authorization_code"
        })
      });

      const tokenData = await tokenRes.json();
      if (!tokenData.access_token) {
        return withCors(
          new Response(`Không đổi được token từ Google: ${JSON.stringify(tokenData)}`, {
            status: 500,
            headers: { "Content-Type": "text/plain; charset=utf-8" }
          })
        );
      }

      const userRes = await fetch("https://www.googleapis.com/oauth2/v2/userinfo", {
        headers: { Authorization: `Bearer ${tokenData.access_token}` }
      });
      const googleUser = await userRes.json();

      const email = String(googleUser.email || "").trim();
      const googlePicture = String(googleUser.picture || "").trim();
      const uKey = String(email || googleUser.id || "me").trim().toLowerCase();

      let resolvedName = email || googleUser.name || "Thành viên";
      let resolvedPicture = googlePicture;
      let resolvedBio = "";

      if (env.DB && uKey) {
        await ensureSchema(env.DB);
        const existingProfile = await safeFirst(
          env.DB,
          `SELECT name, bio, picture FROM user_profiles WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 LIMIT 1`,
          [uKey]
        );

        if (existingProfile) {
          resolvedName = String(existingProfile.name || email || "Thành viên").trim();
          resolvedPicture = String(existingProfile.picture || googlePicture || "").trim();
          resolvedBio = String(existingProfile.bio || "");
        } else if (await hasColumn(env.DB, "user_profiles", "user_key")) {
          resolvedName = email || googleUser.name || "Thành viên";
          resolvedPicture = googlePicture;
          await safeRun(
            env.DB,
            `INSERT INTO user_profiles (user_key, email, name, bio, picture, blocked, updated_at)
             VALUES (?1, ?2, ?3, '', ?4, 0, ?5)
             ON CONFLICT(user_key) DO NOTHING`,
            [uKey, email, resolvedName, resolvedPicture, new Date().toISOString()]
          );
        }
      }

      const handle = makeHandle(email || resolvedName);
      const sessionObj = {
        id: googleUser.id || email || "me",
        email,
        name: resolvedName,
        displayName: resolvedName,
        display_name: resolvedName,
        username: handle,
        handle,
        picture: resolvedPicture,
        avatar: resolvedPicture,
        avatar_url: resolvedPicture,
        bio: resolvedBio,
        exp: Date.now() + 7 * 24 * 60 * 60 * 1000
      };

      const cookieStr = await buildSessionCookie(sessionObj);

      return withCors(
        new Response(null, {
          status: 302,
          headers: {
            Location: "/",
            "Set-Cookie": cookieStr
          }
        })
      );
    }

    if (
      (url.pathname === "/auth/logout" || url.pathname === "/api/auth/logout") &&
      (request.method === "POST" || request.method === "GET")
    ) {
      return jsonOk(
        { ok: true, authenticated: false, user: null },
        200,
        { "Set-Cookie": clearSessionCookie() }
      );
    }

    // 3. Phục vụ ảnh từ R2 hoặc media_assets
    const mediaMatch = url.pathname.match(/^\/(?:api\/)?media\/([a-zA-Z0-9._-]+)$/);
    if (mediaMatch && request.method === "GET") {
      const mediaKey = mediaMatch[1];

      if (bucket) {
        const obj = await bucket.get(mediaKey);
        if (!obj) return withCors(new Response("Không tìm thấy ảnh.", { status: 404 }));
        const headers = new Headers();
        obj.writeHttpMetadata(headers);
        headers.set("Cache-Control", "public, max-age=31536000, immutable");
        return withCors(new Response(obj.body, { status: 200, headers }));
      }

      if (env.DB) {
        await ensureSchema(env.DB);
        const row = await safeFirst(
          env.DB,
          `SELECT mime_type, base64_data FROM media_assets WHERE media_key = ?1 LIMIT 1`,
          [mediaKey]
        );
        if (!row?.base64_data) {
          return withCors(new Response("Không tìm thấy ảnh.", { status: 404 }));
        }
        const binary = atob(row.base64_data);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i += 1) {
          bytes[i] = binary.charCodeAt(i);
        }
        return withCors(
          new Response(bytes, {
            status: 200,
            headers: {
              "Content-Type": row.mime_type || "image/jpeg",
              "Cache-Control": "public, max-age=86400"
            }
          })
        );
      }

      return withCors(new Response("Không tìm thấy ảnh.", { status: 404 }));
    }

    // 4. Thông tin người dùng hiện tại
    if (url.pathname === "/api/auth/me") {
      const user = await getCurrentUser();
      if (!user) return jsonOk({ authenticated: false, user: null });

      const userKey = getUserKey(user);
      const fallbackName = user.email || user.name || "Thành viên";
      const handle = makeHandle(user.email || fallbackName);
      let mergedUser = {
        ...user,
        name: fallbackName,
        displayName: fallbackName,
        display_name: fallbackName,
        username: handle,
        handle,
        bio: user.bio || "",
        picture: user.picture || "",
        avatar: user.picture || "",
        avatar_url: user.picture || "",
        isAdmin: isAdminUser(user)
      };

      if (env.DB && userKey) {
        await ensureSchema(env.DB);
        const hasBlocked = await hasColumn(env.DB, "user_profiles", "blocked");
        const conds = [];
        if (await hasColumn(env.DB, "user_profiles", "user_key")) conds.push("LOWER(user_key) = ?1");
        if (await hasColumn(env.DB, "user_profiles", "email")) conds.push("LOWER(email) = ?1");

        if (conds.length) {
          const saved = await safeFirst(
            env.DB,
            `SELECT name, bio, picture, ${hasBlocked ? "COALESCE(blocked, 0)" : "0"} AS blocked
             FROM user_profiles WHERE ${conds.join(" OR ")} LIMIT 1`,
            [userKey]
          );
          if (saved) {
            const finalName = String(saved.name || mergedUser.name || user.email || "Thành viên").trim();
            const finalPic = String(saved.picture || mergedUser.picture || "").trim();
            mergedUser = {
              ...mergedUser,
              name: finalName,
              displayName: finalName,
              display_name: finalName,
              bio: saved.bio ?? mergedUser.bio,
              picture: finalPic,
              avatar: finalPic,
              avatar_url: finalPic,
              blocked: Number(saved.blocked || 0) === 1
            };
          }
        }
      }

      return jsonOk({ authenticated: true, user: mergedUser });
    }

    // 5. Upload ảnh
    const isUploadRoute =
      url.pathname === "/api/upload" ||
      url.pathname === "/api/media" ||
      url.pathname === "/api/posts/upload";

    if (isUploadRoute && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user) return jsonErr("Bạn cần đăng nhập Google trước khi tải ảnh.", 401);
      if (await isUserBlocked(userKey)) return jsonErr("Tài khoản của bạn đang bị hạn chế thao tác.", 403);
      if (!(await checkRateLimit("upload", userKey, 30))) {
        return jsonErr("Bạn tải ảnh quá nhanh, vui lòng thử lại sau 1 phút.", 429);
      }

      try {
        const contentType = request.headers.get("Content-Type") || "";
        let bytes = null;
        let mimeType = "image/jpeg";

        if (contentType.includes("multipart/form-data")) {
          const formData = await request.formData();
          let file = null;
          for (const [, value] of formData.entries()) {
            if (value && typeof value.arrayBuffer === "function") {
              file = value;
              break;
            }
          }
          if (!file) return jsonErr("Không tìm thấy tệp ảnh tải lên.", 400);

          const maxBytes = bucket ? 8 * 1024 * 1024 : 1.5 * 1024 * 1024;
          if (file.size > maxBytes) {
            return jsonErr(
              bucket ? "Ảnh tải lên tối đa 8MB." : "Chưa gắn R2 nên ảnh tải lên tối đa 1.5MB.",
              400
            );
          }

          mimeType = file.type || "image/jpeg";
          bytes = new Uint8Array(await file.arrayBuffer());
        } else {
          const body = await request.json().catch(() => ({}));
          const rawData = String(body.image || body.url || body.dataUrl || body.base64 || "").trim();
          const match = rawData.match(/^data:([^;]+);base64,(.+)$/);
          if (match) {
            mimeType = match[1] || "image/jpeg";
            const binary = atob(match[2]);
            bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i += 1) {
              bytes[i] = binary.charCodeAt(i);
            }
          }
        }

        if (!bytes || bytes.length === 0) {
          return jsonErr("Dữ liệu ảnh trống hoặc không hợp lệ.", 400);
        }

        const ext = mimeType.includes("png")
          ? "png"
          : mimeType.includes("webp")
          ? "webp"
          : mimeType.includes("gif")
          ? "gif"
          : "jpg";
        const mediaKey = `${Date.now().toString(36)}-${crypto.randomUUID().slice(0, 8)}.${ext}`;
        const mediaUrl = `/api/media/${mediaKey}`;

        if (bucket) {
          await bucket.put(mediaKey, bytes, { httpMetadata: { contentType: mimeType } });
        } else if (env.DB) {
          await ensureSchema(env.DB);
          let binary = "";
          for (let i = 0; i < bytes.length; i += 1) {
            binary += String.fromCharCode(bytes[i]);
          }
          await safeRun(
            env.DB,
            `INSERT INTO media_assets (media_key, mime_type, base64_data, owner_key, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)`,
            [mediaKey, mimeType, btoa(binary), userKey, new Date().toISOString()]
          );
        } else {
          return jsonErr("Chưa cấu hình kho lưu trữ ảnh.", 500);
        }

        return jsonOk({
          ok: true,
          key: mediaKey,
          url: mediaUrl,
          image_url: mediaUrl,
          imageUrl: mediaUrl,
          picture: mediaUrl,
          avatar: mediaUrl,
          avatar_url: mediaUrl
        });
      } catch (err) {
        return jsonErr(`Lỗi tải ảnh: ${String(err)}`, 500);
      }
    }

    // Helper nạp bài viết an toàn
    const loadEnrichedPosts = async ({ onlyBookmarked = false, includeHidden = false } = {}) => {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);

      if (!env.DB) return [];
      await ensureSchema(env.DB);

      const postHasStatus = await hasColumn(env.DB, "posts", "status");
      const postHasModReason = await hasColumn(env.DB, "posts", "moderation_reason");
      const postHasPollQ = await hasColumn(env.DB, "posts", "poll_question");
      const postHasPollOpts = await hasColumn(env.DB, "posts", "poll_options_json");
      const postHasImg = await hasColumn(env.DB, "posts", "image_url");
      const postHasLikes = await hasColumn(env.DB, "posts", "likes_count");
      const postHasReposts = await hasColumn(env.DB, "posts", "reposts_count");
      const postHasComments = await hasColumn(env.DB, "posts", "comments_count");

      const whereClause =
        !includeHidden && postHasStatus
          ? "WHERE COALESCE(status, 'approved') != 'hidden'"
          : "";

      const selectCols = [
        "id",
        "content",
        postHasImg ? "COALESCE(image_url, '') AS image_url" : "'' AS image_url",
        "COALESCE(author_name, author_email, 'Thành viên') AS author_name",
        "COALESCE(author_email, '') AS author_email",
        "COALESCE(author_picture, '') AS author_picture",
        "COALESCE(created_at, '') AS created_at",
        postHasLikes ? "COALESCE(likes_count, 0) AS likes_count" : "0 AS likes_count",
        postHasReposts ? "COALESCE(reposts_count, 0) AS reposts_count" : "0 AS reposts_count",
        postHasComments ? "COALESCE(comments_count, 0) AS comments_count" : "0 AS comments_count",
        postHasPollQ ? "COALESCE(poll_question, '') AS poll_question" : "'' AS poll_question",
        postHasPollOpts ? "COALESCE(poll_options_json, '[]') AS poll_options_json" : "'[]' AS poll_options_json",
        postHasStatus ? "COALESCE(status, 'approved') AS status" : "'approved' AS status",
        postHasModReason ? "COALESCE(moderation_reason, '') AS moderation_reason" : "'' AS moderation_reason"
      ];

      const rawPosts = await safeAll(
        env.DB,
        `SELECT ${selectCols.join(", ")} FROM posts ${whereClause} ORDER BY rowid DESC`
      );

      const commentHasStatus = await hasColumn(env.DB, "comments", "status");
      const commentWhere = commentHasStatus ? "WHERE COALESCE(status, 'approved') != 'hidden'" : "";
      const commentCounts = await safeAll(
        env.DB,
        `SELECT post_id, COUNT(*) AS total FROM comments ${commentWhere} GROUP BY post_id`
      );
      const commentCountMap = new Map(
        commentCounts.map((r) => [String(r.post_id), Number(r.total) || 0])
      );

      const reactionHasUserKey = await hasColumn(env.DB, "post_reactions", "user_key");
      const likeCountMap = new Map();
      const repostCountMap = new Map();
      const likedSet = new Set();
      const repostedSet = new Set();
      const bookmarkedSet = new Set();

      if (reactionHasUserKey) {
        const likeCounts = await safeAll(
          env.DB,
          `SELECT post_id, COUNT(*) AS total FROM post_reactions WHERE reaction_type = 'like' GROUP BY post_id`
        );
        for (const r of likeCounts) likeCountMap.set(String(r.post_id), Number(r.total) || 0);

        const repostCounts = await safeAll(
          env.DB,
          `SELECT post_id, COUNT(*) AS total FROM post_reactions WHERE reaction_type = 'repost' GROUP BY post_id`
        );
        for (const r of repostCounts) repostCountMap.set(String(r.post_id), Number(r.total) || 0);

        if (userKey) {
          const myReactions = await safeAll(
            env.DB,
            `SELECT post_id, reaction_type FROM post_reactions WHERE LOWER(user_key) = ?1`,
            [userKey]
          );
          for (const r of myReactions) {
            const pid = String(r.post_id);
            if (r.reaction_type === "like") likedSet.add(pid);
            if (r.reaction_type === "repost") repostedSet.add(pid);
            if (r.reaction_type === "bookmark") bookmarkedSet.add(pid);
          }
        }
      }

      const pollHasUserKey = await hasColumn(env.DB, "poll_votes", "user_key");
      const pollHasUserId = await hasColumn(env.DB, "poll_votes", "user_id");
      const pollActorCol = pollHasUserKey ? "user_key" : pollHasUserId ? "user_id" : null;

      const pollCountsByPost = new Map();
      const myPollChoiceByPost = new Map();

      if (pollActorCol) {
        const allPollVotes = await safeAll(
          env.DB,
          `SELECT post_id, ${pollActorCol} AS actor_key, option_index FROM poll_votes`
        );
        for (const v of allPollVotes) {
          const pid = String(v.post_id);
          const optIdx = Number(v.option_index);
          if (!pollCountsByPost.has(pid)) pollCountsByPost.set(pid, new Map());
          const optMap = pollCountsByPost.get(pid);
          optMap.set(optIdx, (optMap.get(optIdx) || 0) + 1);

          if (userKey && String(v.actor_key || "").toLowerCase() === userKey) {
            myPollChoiceByPost.set(pid, optIdx);
          }
        }
      }

      const enriched = rawPosts.map((p) => {
        const pid = String(p.id);
        const commentsCount = commentCountMap.has(pid)
          ? commentCountMap.get(pid)
          : Number(p.comments_count) || 0;
        const likesCount = likeCountMap.has(pid)
          ? likeCountMap.get(pid)
          : Number(p.likes_count) || 0;
        const repostsCount = repostCountMap.has(pid)
          ? repostCountMap.get(pid)
          : Number(p.reposts_count) || 0;

        let rawOpts = [];
        try {
          const parsed = JSON.parse(p.poll_options_json || "[]");
          if (Array.isArray(parsed)) rawOpts = parsed;
        } catch {}

        const optVoteMap = pollCountsByPost.get(pid) || new Map();
        const myVote = myPollChoiceByPost.has(pid) ? myPollChoiceByPost.get(pid) : null;
        let totalVotes = 0;
        const pollOptions = rawOpts.map((item, idx) => {
          const text = typeof item === "string" ? item : String(item?.text || item?.label || "");
          const votes = optVoteMap.get(idx) || 0;
          totalVotes += votes;
          return { index: idx, id: idx, text, label: text, votes };
        });

        const poll =
          p.poll_question || pollOptions.length > 0
            ? {
                question: p.poll_question || "",
                options: pollOptions,
                totalVotes,
                userVote: myVote,
                selectedOption: myVote
              }
            : null;

        const liked = likedSet.has(pid);
        const reposted = repostedSet.has(pid);
        const bookmarked = bookmarkedSet.has(pid);
        const images = p.image_url ? [p.image_url] : [];
        const authorName = String(p.author_name || p.author_email || "Thành viên").trim();
        const authorPicture = String(p.author_picture || "").trim();
        const authorHandle = makeHandle(p.author_email || authorName);
        const canDelete = canManageOwner(user, p.author_email, authorName);

        return {
          ...p,
          author_name: authorName,
          authorName,
          author_handle: authorHandle,
          authorHandle,
          author_picture: authorPicture,
          authorAvatar: authorPicture,
          imageUrl: p.image_url || "",
          images,
          likes_count: likesCount,
          likesCount,
          comments_count: commentsCount,
          commentsCount,
          reposts_count: repostsCount,
          repostsCount,
          liked,
          isLiked: liked,
          reposted,
          isReposted: reposted,
          bookmarked,
          isBookmarked: bookmarked,
          canDelete,
          poll
        };
      });

      return onlyBookmarked ? enriched.filter((item) => item.bookmarked) : enriched;
    };

    // 6. Theo dõi / bỏ theo dõi
    const followMatch = url.pathname.match(/^\/api\/users\/([^/]+)\/follow$/);
    if ((followMatch || url.pathname === "/api/follow") && request.method === "POST") {
      const currentUser = await getCurrentUser();
      const followerKey = getUserKey(currentUser);
      if (!currentUser || !followerKey) return jsonErr("Bạn cần đăng nhập Google để theo dõi.", 401);
      if (await isUserBlocked(followerKey)) return jsonErr("Tài khoản của bạn đang bị hạn chế.", 403);

      const body = await request.json().catch(() => ({}));
      const targetKey = decodeURIComponent(
        String(followMatch?.[1] || body.targetId || body.targetKey || body.userId || body.email || "").trim()
      ).toLowerCase();

      if (!targetKey || targetKey === followerKey) {
        return jsonOk({ ok: true, following: false, isFollowing: false });
      }

      await ensureSchema(env.DB);
      const hasUF =
        (await hasColumn(env.DB, "user_follows", "follower_key")) &&
        (await hasColumn(env.DB, "user_follows", "target_key"));

      let following = false;
      if (hasUF) {
        const existing = await safeFirst(
          env.DB,
          `SELECT id FROM user_follows WHERE LOWER(follower_key) = ?1 AND LOWER(target_key) = ?2 LIMIT 1`,
          [followerKey, targetKey]
        );
        if (existing?.id) {
          await safeRun(env.DB, `DELETE FROM user_follows WHERE id = ?1`, [existing.id]);
        } else {
          await safeRun(
            env.DB,
            `INSERT INTO user_follows (id, follower_key, target_key, created_at) VALUES (?1, ?2, ?3, ?4)`,
            [crypto.randomUUID(), followerKey, targetKey, new Date().toISOString()]
          );
          following = true;
        }
      }

      if (following) {
        await createNotification({
          recipientKey: targetKey,
          actor: currentUser,
          type: "follow",
          message: `${currentUser.name || currentUser.email || "Một thành viên"} đã theo dõi bạn.`,
          targetId: followerKey
        });
      }

      return jsonOk({ ok: true, following, isFollowing: following });
    }

    // 7. Đọc và cập nhật trang cá nhân
    const userProfileMatch = url.pathname.match(/^\/api\/users\/([^/]+)(?:\/profile)?$/);
    const isProfileRoute =
      url.pathname === "/api/profile" ||
      url.pathname === "/api/me/profile" ||
      Boolean(userProfileMatch);

    if (isProfileRoute && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const rawParam = decodeURIComponent(userProfileMatch?.[1] || "").trim().toLowerCase();
      const queryTarget = String(
        url.searchParams.get("user") ||
          url.searchParams.get("email") ||
          url.searchParams.get("id") ||
          ""
      )
        .trim()
        .toLowerCase();

      const myKeys = new Set(
        [
          currentUser?.id,
          currentUser?.email,
          currentUser?.email?.split("@")[0],
          currentUser?.name
        ]
          .filter(Boolean)
          .map((v) => String(v).trim().toLowerCase())
      );

      const effectiveParam = rawParam || queryTarget;
      const isSelf =
        !effectiveParam ||
        effectiveParam === "me" ||
        effectiveParam === "self" ||
        myKeys.has(effectiveParam);

      const targetIdentifier = isSelf
        ? currentUser?.email || currentUser?.id || currentUser?.name || ""
        : effectiveParam;

      try {
        const allPosts = await loadEnrichedPosts({ onlyBookmarked: false, includeHidden: false });
        const matchingPosts = targetIdentifier
          ? allPosts.filter((p) => {
              const pEmail = String(p.author_email || "").toLowerCase();
              const pHandle = pEmail.split("@")[0];
              const pName = String(p.author_name || "").toLowerCase();
              const tLower = targetIdentifier.toLowerCase();
              if (isSelf && currentUser) {
                return (
                  (currentUser.email && pEmail === currentUser.email.toLowerCase()) ||
                  (!pEmail && currentUser.name && pName === currentUser.name.toLowerCase())
                );
              }
              return pEmail === tLower || pHandle === tLower || pName === tLower;
            })
          : allPosts;

        let savedProfile = null;
        if (env.DB && targetIdentifier) {
          await ensureSchema(env.DB);
          const hasUserKey = await hasColumn(env.DB, "user_profiles", "user_key");
          const hasEmail = await hasColumn(env.DB, "user_profiles", "email");
          const hasName = await hasColumn(env.DB, "user_profiles", "name");
          const conds = [];
          if (hasUserKey) conds.push("LOWER(user_key) = ?1");
          if (hasEmail) conds.push("LOWER(email) = ?1");
          if (hasName) conds.push("LOWER(name) = ?1");

          if (conds.length) {
            savedProfile = await safeFirst(
              env.DB,
              `SELECT name, bio, picture, email, ${hasUserKey ? "user_key" : "email AS user_key"}
               FROM user_profiles WHERE ${conds.join(" OR ")} LIMIT 1`,
              [targetIdentifier.toLowerCase()]
            );
          }
        }

        const samplePost = matchingPosts[0] || null;
        const resolvedEmail = String(
          savedProfile?.email ||
            (isSelf ? currentUser?.email || "" : samplePost?.author_email || "")
        ).trim();
        const resolvedName = String(
          savedProfile?.name ||
            (isSelf ? currentUser?.name || currentUser?.email : "") ||
            samplePost?.author_name ||
            resolvedEmail ||
            targetIdentifier ||
            "Thành viên"
        ).trim();
        const resolvedPicture = String(
          savedProfile?.picture ||
            (isSelf ? currentUser?.picture : "") ||
            samplePost?.author_picture ||
            ""
        ).trim();
        const handle = makeHandle(resolvedEmail || resolvedName);

        let followersCount = 0;
        let followingCount = 0;
        let isFollowing = false;
        const profileLookupKey = String(
          savedProfile?.user_key || resolvedEmail || targetIdentifier || ""
        )
          .trim()
          .toLowerCase();

        if (
          env.DB &&
          profileLookupKey &&
          (await hasColumn(env.DB, "user_follows", "follower_key")) &&
          (await hasColumn(env.DB, "user_follows", "target_key"))
        ) {
          const fRow = await safeFirst(
            env.DB,
            `SELECT COUNT(*) AS total FROM user_follows WHERE LOWER(target_key) = ?1`,
            [profileLookupKey]
          );
          const fgRow = await safeFirst(
            env.DB,
            `SELECT COUNT(*) AS total FROM user_follows WHERE LOWER(follower_key) = ?1`,
            [profileLookupKey]
          );
          followersCount = Number(fRow?.total || 0);
          followingCount = Number(fgRow?.total || 0);

          const myKey = getUserKey(currentUser);
          if (myKey) {
            const rel = await safeFirst(
              env.DB,
              `SELECT id FROM user_follows WHERE LOWER(follower_key) = ?1 AND LOWER(target_key) = ?2 LIMIT 1`,
              [myKey, profileLookupKey]
            );
            isFollowing = Boolean(rel?.id);
          }
        }

        const isOwn = Boolean(isSelf && currentUser);
        const profile = {
          id:
            resolvedEmail ||
            (isOwn ? currentUser?.id || currentUser?.email : "") ||
            targetIdentifier ||
            "member",
          name: resolvedName,
          displayName: resolvedName,
          display_name: resolvedName,
          username: handle,
          handle,
          bio: savedProfile?.bio ?? (isOwn ? currentUser?.bio || "" : ""),
          email: resolvedEmail,
          picture: resolvedPicture,
          avatar: resolvedPicture,
          avatar_url: resolvedPicture,
          isOwnProfile: isOwn,
          is_own_profile: isOwn,
          isMe: isOwn,
          canEdit: isOwn,
          isFollowing,
          followersCount,
          followingCount,
          postsCount: matchingPosts.length
        };

        return jsonOk({
          ok: true,
          profile,
          user: profile,
          isOwnProfile: isOwn,
          canEdit: isOwn,
          posts: matchingPosts
        });
      } catch (err) {
        return jsonErr(String(err), 500, { posts: [] });
      }
    }

    if (
      isProfileRoute &&
      (request.method === "PUT" || request.method === "POST" || request.method === "PATCH")
    ) {
      const currentUser = await getCurrentUser();
      const userKey = getUserKey(currentUser);
      if (!currentUser || !userKey) {
        return jsonErr("Bạn cần đăng nhập Google trước khi chỉnh sửa trang cá nhân.", 401);
      }

      let body = {};
      try {
        body = await request.json();
      } catch {
        return jsonErr("Dữ liệu gửi lên không hợp lệ.", 400);
      }

      const nextName = String(
        body.name ?? body.displayName ?? body.display_name ?? currentUser.name ?? currentUser.email ?? ""
      ).trim();
      const nextBio = String(body.bio ?? body.description ?? "").trim();
      const nextPicture = String(
        body.picture ?? body.avatar ?? body.avatar_url ?? body.image_url ?? currentUser.picture ?? ""
      ).trim();

      if (!nextName) return jsonErr("Tên hiển thị không được để trống.", 400);
      if (nextName.length > 80) return jsonErr("Tên hiển thị tối đa 80 ký tự.", 400);
      if (nextBio.length > 300) return jsonErr("Tiểu sử tối đa 300 ký tự.", 400);

      const updatedAt = new Date().toISOString();

      if (env.DB) {
        await ensureSchema(env.DB);
        await safeRun(
          env.DB,
          `INSERT INTO user_profiles (user_key, email, name, bio, picture, blocked, updated_at)
           VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)
           ON CONFLICT(user_key) DO UPDATE SET
             name = excluded.name,
             bio = excluded.bio,
             picture = CASE WHEN excluded.picture != '' THEN excluded.picture ELSE user_profiles.picture END,
             updated_at = excluded.updated_at`,
          [userKey, currentUser.email || "", nextName, nextBio, nextPicture, updatedAt]
        );

        if (currentUser.email) {
          await safeRun(
            env.DB,
            `UPDATE posts SET author_name = ?1, author_picture = CASE WHEN ?2 != '' THEN ?2 ELSE author_picture END WHERE LOWER(author_email) = ?3`,
            [nextName, nextPicture, currentUser.email.toLowerCase()]
          );
          await safeRun(
            env.DB,
            `UPDATE comments SET author_name = ?1, author_picture = CASE WHEN ?2 != '' THEN ?2 ELSE author_picture END WHERE LOWER(author_email) = ?3`,
            [nextName, nextPicture, currentUser.email.toLowerCase()]
          );
        }
      }

      const finalPic = nextPicture || currentUser.picture || "";
      const handle = makeHandle(currentUser.email || nextName);
      const updatedUser = {
        ...currentUser,
        name: nextName,
        displayName: nextName,
        display_name: nextName,
        username: handle,
        handle,
        bio: nextBio,
        picture: finalPic,
        avatar: finalPic,
        avatar_url: finalPic
      };

      const cookieStr = await buildSessionCookie(updatedUser);
      const profilePayload = { ...updatedUser, isOwnProfile: true, isMe: true, canEdit: true };

      return jsonOk(
        { ok: true, profile: profilePayload, user: profilePayload },
        200,
        { "Set-Cookie": cookieStr }
      );
    }

    // 8. Lấy danh sách bài viết / bài đã lưu
    if (
      (url.pathname === "/api/posts" ||
        url.pathname === "/api/bookmarks" ||
        url.pathname === "/api/posts/bookmarked") &&
      request.method === "GET"
    ) {
      const onlyBookmarked =
        url.pathname === "/api/bookmarks" ||
        url.pathname === "/api/posts/bookmarked" ||
        url.searchParams.get("bookmarked") === "true" ||
        url.searchParams.get("saved") === "true";

      const limitParam = Number(url.searchParams.get("limit") || 0);
      const cursorParam = Number(url.searchParams.get("cursor") || url.searchParams.get("offset") || 0);

      try {
        const all = await loadEnrichedPosts({ onlyBookmarked, includeHidden: false });
        const start = Number.isFinite(cursorParam) && cursorParam > 0 ? cursorParam : 0;
        const sliced =
          Number.isFinite(limitParam) && limitParam > 0
            ? all.slice(start, start + limitParam)
            : all.slice(start);
        const nextCursor =
          Number.isFinite(limitParam) && limitParam > 0 && start + sliced.length < all.length
            ? start + sliced.length
            : null;

        return jsonOk({
          ok: true,
          posts: sliced,
          items: sliced,
          bookmarks: sliced,
          total: all.length,
          nextCursor,
          hasMore: nextCursor !== null
        });
      } catch (err) {
        return jsonErr(String(err), 500, { posts: [], bookmarks: [] });
      }
    }

    // 9. Tạo bài viết mới
    if (url.pathname === "/api/posts" && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user) return jsonErr("Bạn cần đăng nhập Google trước khi đăng bài.", 401);
      if (await isUserBlocked(userKey)) return jsonErr("Tài khoản của bạn đang bị hạn chế đăng bài.", 403);
      if (!(await checkRateLimit("create_post", userKey, 25))) {
        return jsonErr("Bạn đăng bài quá nhanh, vui lòng thử lại sau 1 phút.", 429);
      }

      let body = {};
      try {
        body = await request.json();
      } catch {
        return jsonErr("Dữ liệu gửi lên không hợp lệ.", 400);
      }

      const content = String(body.content || body.text || body.body || "").trim();
      const rawImage =
        body.image_url ||
        body.imageUrl ||
        body.image ||
        body.picture ||
        (Array.isArray(body.images) ? body.images[0] : "") ||
        "";
      const imageUrl = String(rawImage || "").trim();

      const pollQuestion = String(
        body.poll_question || body.pollQuestion || body.poll?.question || ""
      ).trim();
      const rawPollOptions = body.poll_options || body.pollOptions || body.poll?.options || [];
      const pollOptions = Array.isArray(rawPollOptions)
        ? rawPollOptions
            .map((o) => String(typeof o === "string" ? o : o?.text || o?.label || "").trim())
            .filter(Boolean)
            .slice(0, 4)
        : [];

      if (!content && !imageUrl && !pollQuestion) {
        return jsonErr("Vui lòng nhập nội dung, chọn ảnh hoặc tạo thăm dò ý kiến trước khi đăng.", 400);
      }
      if (content.length > 3000) {
        return jsonErr("Nội dung bài viết tối đa 3000 ký tự.", 400);
      }

      const mod = checkContentModeration(`${content} ${pollQuestion}`);

      let authorName = user.name || user.email || "Thành viên";
      let authorPicture = user.picture || "";
      if (env.DB && userKey) {
        await ensureSchema(env.DB);
        const prof = await safeFirst(
          env.DB,
          `SELECT name, picture FROM user_profiles WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 LIMIT 1`,
          [userKey]
        );
        if (prof?.name) authorName = prof.name;
        if (prof?.picture) authorPicture = prof.picture;
      }

      const postId = crypto.randomUUID();
      const createdAt = new Date().toISOString();
      const authorHandle = makeHandle(user.email || authorName);

      const post = {
        id: postId,
        content,
        image_url: imageUrl,
        imageUrl,
        images: imageUrl ? [imageUrl] : [],
        author_name: authorName,
        authorName,
        author_handle: authorHandle,
        authorHandle,
        author_email: user.email || "",
        author_picture: authorPicture,
        authorAvatar: authorPicture,
        created_at: createdAt,
        likes_count: 0,
        likesCount: 0,
        comments_count: 0,
        commentsCount: 0,
        reposts_count: 0,
        repostsCount: 0,
        liked: false,
        reposted: false,
        bookmarked: false,
        canDelete: true,
        status: mod.status,
        moderation_reason: mod.reason,
        poll:
          pollQuestion || pollOptions.length >= 2
            ? {
                question: pollQuestion,
                options: pollOptions.map((text, idx) => ({ index: idx, id: idx, text, label: text, votes: 0 })),
                totalVotes: 0,
                userVote: null,
                selectedOption: null
              }
            : null
      };

      if (env.DB) {
        await ensureSchema(env.DB);
        const savedOk = await safeRun(
          env.DB,
          `INSERT INTO posts (id, content, image_url, author_name, author_email, author_picture, created_at, likes_count, reposts_count, comments_count, poll_question, poll_options_json, status, moderation_reason)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, 0, ?8, ?9, ?10, ?11)`,
          [
            post.id,
            post.content,
            post.image_url,
            post.author_name,
            post.author_email,
            post.author_picture,
            post.created_at,
            pollQuestion,
            JSON.stringify(pollOptions),
            mod.status,
            mod.reason
          ]
        );
        if (!savedOk) {
          return jsonErr("Không thể lưu bài viết vào database D1.", 500);
        }
      }

      return jsonOk({ ok: true, post, flagged: mod.status === "flagged" }, 201);
    }

    // 9b. Xóa bài viết
    const deletePostMatch = url.pathname.match(/^\/api\/posts\/([^/]+)$/);
    const isDeletePostRoute =
      (deletePostMatch && request.method === "DELETE") ||
      (url.pathname === "/api/posts/delete" && request.method === "POST");

    if (isDeletePostRoute) {
      const currentUser = await getCurrentUser();
      if (!currentUser) return jsonErr("Bạn cần đăng nhập để xóa bài viết.", 401);
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const body = request.method === "POST" ? await request.json().catch(() => ({})) : {};
      const postId = decodeURIComponent(
        String(deletePostMatch?.[1] || body.postId || body.post_id || body.id || "").trim()
      );
      if (!postId) return jsonErr("Thiếu mã bài viết cần xóa.", 400);

      await ensureSchema(env.DB);
      const postRow = await safeFirst(
        env.DB,
        `SELECT id, author_email, author_name FROM posts WHERE id = ?1 LIMIT 1`,
        [postId]
      );
      if (!postRow) return jsonErr("Không tìm thấy bài viết.", 404);
      if (!canManageOwner(currentUser, postRow.author_email, postRow.author_name)) {
        return jsonErr("Bạn chỉ có thể xóa bài viết của chính mình.", 403);
      }

      await safeRun(env.DB, `DELETE FROM comments WHERE post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM post_reactions WHERE post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM poll_votes WHERE post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM posts WHERE id = ?1`, [postId]);

      return jsonOk({ ok: true, deleted: true, postId });
    }

    // 9c. Bình chọn thăm dò ý kiến
    const pollVoteMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/poll\/vote$/);
    if ((pollVoteMatch || url.pathname === "/api/polls/vote") && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user || !userKey) return jsonErr("Bạn cần đăng nhập Google để bình chọn.", 401);
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const body = await request.json().catch(() => ({}));
      const postId = decodeURIComponent(
        String(pollVoteMatch?.[1] || body.postId || body.post_id || "").trim()
      );
      const optionIndex = Number(
        body.optionIndex ?? body.option_index ?? body.optionId ?? body.option_id ?? body.choice ?? -1
      );

      if (!postId || !Number.isInteger(optionIndex) || optionIndex < 0) {
        return jsonErr("Dữ liệu bình chọn không hợp lệ.", 400);
      }

      await ensureSchema(env.DB);
      const postRow = await safeFirst(
        env.DB,
        `SELECT poll_options_json FROM posts WHERE id = ?1 LIMIT 1`,
        [postId]
      );
      if (!postRow) return jsonErr("Không tìm thấy bài viết.", 404);

      let opts = [];
      try {
        opts = JSON.parse(postRow.poll_options_json || "[]");
      } catch {}
      if (!Array.isArray(opts) || optionIndex >= opts.length) {
        return jsonErr("Lựa chọn bình chọn không tồn tại.", 400);
      }

      const hasUserKey = await hasColumn(env.DB, "poll_votes", "user_key");
      const actorCol = hasUserKey ? "user_key" : "user_id";

      const existing = await safeFirst(
        env.DB,
        `SELECT id, option_index FROM poll_votes WHERE post_id = ?1 AND LOWER(${actorCol}) = ?2 LIMIT 1`,
        [postId, userKey]
      );

      if (existing?.id) {
        if (Number(existing.option_index) === optionIndex) {
          await safeRun(env.DB, `DELETE FROM poll_votes WHERE id = ?1`, [existing.id]);
        } else {
          await safeRun(env.DB, `UPDATE poll_votes SET option_index = ?1 WHERE id = ?2`, [
            optionIndex,
            existing.id
          ]);
        }
      } else {
        await safeRun(
          env.DB,
          `INSERT INTO poll_votes (id, post_id, ${actorCol}, option_index, created_at) VALUES (?1, ?2, ?3, ?4, ?5)`,
          [crypto.randomUUID(), postId, userKey, optionIndex, new Date().toISOString()]
        );
      }

      const allPosts = await loadEnrichedPosts({ onlyBookmarked: false, includeHidden: true });
      const updatedPost = allPosts.find((p) => String(p.id) === postId) || null;
      return jsonOk({ ok: true, poll: updatedPost?.poll || null, post: updatedPost });
    }

    // 10. Tương tác Like / Repost / Bookmark
    const reactionMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/(like|repost|bookmark)$/);
    const isGenericReaction = url.pathname === "/api/reactions" || url.pathname === "/api/posts/react";

    if ((reactionMatch || isGenericReaction) && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user || !userKey) return jsonErr("Bạn cần đăng nhập Google để thực hiện tương tác.", 401);
      if (await isUserBlocked(userKey)) return jsonErr("Tài khoản của bạn đang bị hạn chế tương tác.", 403);
      if (!(await checkRateLimit("react", userKey, 80))) {
        return jsonErr("Bạn thao tác quá nhanh, vui lòng chậm lại một chút.", 429);
      }

      const body = await request.json().catch(() => ({}));
      const postId = decodeURIComponent(
        String(reactionMatch?.[1] || body.postId || body.post_id || url.searchParams.get("postId") || "").trim()
      );
      const rawType = String(
        reactionMatch?.[2] || body.type || body.action || url.searchParams.get("type") || ""
      )
        .trim()
        .toLowerCase();

      const reactionType =
        rawType === "like" || rawType === "heart"
          ? "like"
          : rawType === "repost" || rawType === "share"
          ? "repost"
          : rawType === "bookmark" || rawType === "save"
          ? "bookmark"
          : "";

      if (!postId || !reactionType) return jsonErr("Thiếu postId hoặc loại tương tác hợp lệ.", 400);
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      await ensureSchema(env.DB);
      if (!(await hasColumn(env.DB, "post_reactions", "user_key"))) {
        return jsonErr("Bảng post_reactions chưa có cột user_key.", 500);
      }

      const existing = await safeFirst(
        env.DB,
        `SELECT id FROM post_reactions WHERE post_id = ?1 AND LOWER(user_key) = ?2 AND reaction_type = ?3 LIMIT 1`,
        [postId, userKey, reactionType]
      );

      let active = false;
      if (existing?.id) {
        await safeRun(env.DB, `DELETE FROM post_reactions WHERE id = ?1`, [existing.id]);
      } else {
        await safeRun(
          env.DB,
          `INSERT INTO post_reactions (id, post_id, user_key, reaction_type, created_at) VALUES (?1, ?2, ?3, ?4, ?5)`,
          [crypto.randomUUID(), postId, userKey, reactionType, new Date().toISOString()]
        );
        active = true;
      }

      const countRow = await safeFirst(
        env.DB,
        `SELECT COUNT(*) AS total FROM post_reactions WHERE post_id = ?1 AND reaction_type = ?2`,
        [postId, reactionType]
      );
      const count = Number(countRow?.total || 0);

      if (reactionType === "like" && (await hasColumn(env.DB, "posts", "likes_count"))) {
        await safeRun(env.DB, `UPDATE posts SET likes_count = ?1 WHERE id = ?2`, [count, postId]);
      } else if (reactionType === "repost" && (await hasColumn(env.DB, "posts", "reposts_count"))) {
        await safeRun(env.DB, `UPDATE posts SET reposts_count = ?1 WHERE id = ?2`, [count, postId]);
      }

      if (active && (reactionType === "like" || reactionType === "repost")) {
        const postOwner = await safeFirst(
          env.DB,
          `SELECT author_email FROM posts WHERE id = ?1 LIMIT 1`,
          [postId]
        );
        if (postOwner?.author_email) {
          await createNotification({
            recipientKey: postOwner.author_email,
            actor: user,
            type: reactionType,
            message:
              reactionType === "like"
                ? `${user.name || user.email || "Thành viên"} đã thả tim bài viết của bạn.`
                : `${user.name || user.email || "Thành viên"} đã đăng lại bài viết của bạn.`,
            targetId: postId
          });
        }
      }

      return jsonOk({
        ok: true,
        postId,
        type: reactionType,
        active,
        bookmarked: reactionType === "bookmark" ? active : undefined,
        count,
        likes_count: reactionType === "like" ? count : undefined,
        reposts_count: reactionType === "repost" ? count : undefined
      });
    }

    // 11. Lấy, đăng và xóa bình luận
    const postCommentsMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/comments$/);
    const deleteCommentMatch = url.pathname.match(/^\/api\/comments\/([^/]+)$/);
    const isDeleteCommentRoute =
      (deleteCommentMatch && request.method === "DELETE") ||
      (url.pathname === "/api/comments/delete" && request.method === "POST");

    if (isDeleteCommentRoute) {
      const currentUser = await getCurrentUser();
      if (!currentUser) return jsonErr("Bạn cần đăng nhập để xóa bình luận.", 401);
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const body = request.method === "POST" ? await request.json().catch(() => ({})) : {};
      const commentId = decodeURIComponent(
        String(deleteCommentMatch?.[1] || body.commentId || body.comment_id || body.id || "").trim()
      );
      if (!commentId) return jsonErr("Thiếu mã bình luận cần xóa.", 400);

      await ensureSchema(env.DB);
      const commentRow = await safeFirst(
        env.DB,
        `SELECT id, post_id, author_email, author_name FROM comments WHERE id = ?1 LIMIT 1`,
        [commentId]
      );
      if (!commentRow) return jsonErr("Không tìm thấy bình luận.", 404);
      if (!canManageOwner(currentUser, commentRow.author_email, commentRow.author_name)) {
        return jsonErr("Bạn chỉ có thể xóa bình luận của chính mình.", 403);
      }

      await safeRun(env.DB, `DELETE FROM comments WHERE id = ?1`, [commentId]);

      const postId = String(commentRow.post_id || "");
      let commentsCount = 0;
      if (postId) {
        const commentHasStatus = await hasColumn(env.DB, "comments", "status");
        const statusCond = commentHasStatus ? "AND COALESCE(status, 'approved') != 'hidden'" : "";
        const countRow = await safeFirst(
          env.DB,
          `SELECT COUNT(*) AS total FROM comments WHERE post_id = ?1 ${statusCond}`,
          [postId]
        );
        commentsCount = Number(countRow?.total || 0);
        if (await hasColumn(env.DB, "posts", "comments_count")) {
          await safeRun(env.DB, `UPDATE posts SET comments_count = ?1 WHERE id = ?2`, [
            commentsCount,
            postId
          ]);
        }
      }

      return jsonOk({ ok: true, deleted: true, commentId, postId, commentsCount, comments_count: commentsCount });
    }

    const isCommentsRoute = Boolean(postCommentsMatch) || url.pathname === "/api/comments";

    if (isCommentsRoute && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const postId = String(
        (postCommentsMatch ? decodeURIComponent(postCommentsMatch[1]) : "") ||
          url.searchParams.get("postId") ||
          url.searchParams.get("post_id") ||
          ""
      ).trim();

      if (!env.DB) return jsonOk({ comments: [] });

      await ensureSchema(env.DB);
      const commentHasStatus = await hasColumn(env.DB, "comments", "status");
      const statusCond = commentHasStatus ? "COALESCE(status, 'approved') != 'hidden'" : "1=1";

      const results = postId
        ? await safeAll(
            env.DB,
            `SELECT id, post_id, content,
                    COALESCE(author_name, author_email, 'Thành viên') AS author_name,
                    COALESCE(author_email, '') AS author_email,
                    COALESCE(author_picture, '') AS author_picture,
                    COALESCE(created_at, '') AS created_at
             FROM comments WHERE post_id = ?1 AND ${statusCond} ORDER BY rowid ASC`,
            [postId]
          )
        : await safeAll(
            env.DB,
            `SELECT id, post_id, content,
                    COALESCE(author_name, author_email, 'Thành viên') AS author_name,
                    COALESCE(author_email, '') AS author_email,
                    COALESCE(author_picture, '') AS author_picture,
                    COALESCE(created_at, '') AS created_at
             FROM comments WHERE ${statusCond} ORDER BY rowid ASC`
          );

      const formatted = results.map((c) => {
        const name = String(c.author_name || c.author_email || "Thành viên").trim();
        return {
          ...c,
          author_name: name,
          authorName: name,
          author_handle: makeHandle(c.author_email || name),
          authorAvatar: String(c.author_picture || "").trim(),
          canDelete: canManageOwner(currentUser, c.author_email, name)
        };
      });

      return jsonOk({ ok: true, comments: formatted });
    }

    if (isCommentsRoute && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user) return jsonErr("Bạn cần đăng nhập Google trước khi bình luận.", 401);
      if (await isUserBlocked(userKey)) return jsonErr("Tài khoản của bạn đang bị hạn chế bình luận.", 403);
      if (!(await checkRateLimit("comment", userKey, 40))) {
        return jsonErr("Bạn bình luận quá nhanh, vui lòng thử lại sau 1 phút.", 429);
      }

      const body = await request.json().catch(() => ({}));
      const postId = String(
        (postCommentsMatch ? decodeURIComponent(postCommentsMatch[1]) : "") ||
          body.postId ||
          body.post_id ||
          ""
      ).trim();
      const content = String(body.content || body.text || body.comment || "").trim();

      if (!postId) return jsonErr("Thiếu mã bài viết cần bình luận.", 400);
      if (!content) return jsonErr("Nội dung bình luận không được để trống.", 400);
      if (content.length > 1000) return jsonErr("Bình luận tối đa 1000 ký tự.", 400);

      const mod = checkContentModeration(content);
      const commentStatus = mod.status === "flagged" ? "hidden" : "approved";

      let authorName = user.name || user.email || "Thành viên";
      let authorPicture = user.picture || "";
      if (env.DB && userKey) {
        await ensureSchema(env.DB);
        const prof = await safeFirst(
          env.DB,
          `SELECT name, picture FROM user_profiles WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 LIMIT 1`,
          [userKey]
        );
        if (prof?.name) authorName = prof.name;
        if (prof?.picture) authorPicture = prof.picture;
      }

      const comment = {
        id: crypto.randomUUID(),
        post_id: postId,
        content,
        author_name: authorName,
        authorName,
        author_handle: makeHandle(user.email || authorName),
        author_email: user.email || "",
        author_picture: authorPicture,
        authorAvatar: authorPicture,
        canDelete: true,
        created_at: new Date().toISOString()
      };

      let commentsCount = 0;

      if (env.DB) {
        await ensureSchema(env.DB);
        const hasStatus = await hasColumn(env.DB, "comments", "status");
        if (hasStatus) {
          await safeRun(
            env.DB,
            `INSERT INTO comments (id, post_id, content, author_name, author_email, author_picture, created_at, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
            [
              comment.id,
              comment.post_id,
              comment.content,
              comment.author_name,
              comment.author_email,
              comment.author_picture,
              comment.created_at,
              commentStatus
            ]
          );
        } else {
          await safeRun(
            env.DB,
            `INSERT INTO comments (id, post_id, content, author_name, author_email, author_picture, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
            [
              comment.id,
              comment.post_id,
              comment.content,
              comment.author_name,
              comment.author_email,
              comment.author_picture,
              comment.created_at
            ]
          );
        }

        const statusCond = hasStatus ? "AND COALESCE(status, 'approved') != 'hidden'" : "";
        const countRow = await safeFirst(
          env.DB,
          `SELECT COUNT(*) AS total FROM comments WHERE post_id = ?1 ${statusCond}`,
          [postId]
        );
        commentsCount = Number(countRow?.total || 0);

        if (await hasColumn(env.DB, "posts", "comments_count")) {
          await safeRun(env.DB, `UPDATE posts SET comments_count = ?1 WHERE id = ?2`, [
            commentsCount,
            postId
          ]);
        }

        if (commentStatus === "approved") {
          const postOwner = await safeFirst(
            env.DB,
            `SELECT author_email FROM posts WHERE id = ?1 LIMIT 1`,
            [postId]
          );
          if (postOwner?.author_email) {
            await createNotification({
              recipientKey: postOwner.author_email,
              actor: user,
              type: "comment",
              message: `${authorName} đã bình luận: "${content.slice(0, 60)}"`,
              targetId: postId
            });
          }
        }
      }

      return jsonOk(
        {
          ok: commentStatus === "approved",
          hiddenByModeration: commentStatus === "hidden",
          comment,
          commentsCount,
          comments_count: commentsCount
        },
        201
      );
    }

    // 12. Hashtag xu hướng & Tìm kiếm
    if (url.pathname === "/api/hashtags/trending" && request.method === "GET") {
      if (!env.DB) return jsonOk({ hashtags: [] });
      await ensureSchema(env.DB);
      const postHasStatus = await hasColumn(env.DB, "posts", "status");
      const whereClause = postHasStatus ? "WHERE COALESCE(status, 'approved') != 'hidden'" : "";
      const results = await safeAll(
        env.DB,
        `SELECT content FROM posts ${whereClause} ORDER BY rowid DESC LIMIT 500`
      );

      const tagCounts = new Map();
      for (const row of results) {
        const matches = String(row.content || "").match(/#[a-zA-ZÀ-ỹ0-9_]+/g) || [];
        for (const rawTag of matches) {
          const tag = rawTag.toLowerCase();
          tagCounts.set(tag, (tagCounts.get(tag) || 0) + 1);
        }
      }

      const hashtags = Array.from(tagCounts.entries())
        .map(([tag, count]) => ({ tag, name: tag.slice(1), count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 10);

      return jsonOk({ ok: true, hashtags });
    }

    if (url.pathname === "/api/search" && request.method === "GET") {
      const q = String(url.searchParams.get("q") || "").trim().toLowerCase();
      if (!q) return jsonOk({ ok: true, posts: [], users: [] });

      const allPosts = await loadEnrichedPosts({ onlyBookmarked: false, includeHidden: false });
      const matchedPosts = allPosts.filter(
        (p) =>
          String(p.content || "").toLowerCase().includes(q) ||
          String(p.author_name || "").toLowerCase().includes(q)
      );

      return jsonOk({ ok: true, posts: matchedPosts.slice(0, 30) });
    }

    // 13. Danh sách thành viên cộng đồng & gợi ý
    if (
      (url.pathname === "/api/users/suggestions" || url.pathname === "/api/users") &&
      request.method === "GET"
    ) {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!env.DB) return jsonOk({ users: [] });

      await ensureSchema(env.DB);
      const profHasBlocked = await hasColumn(env.DB, "user_profiles", "blocked");
      const profWhere = profHasBlocked ? "WHERE COALESCE(blocked, 0) = 0" : "";
      const postHasStatus = await hasColumn(env.DB, "posts", "status");
      const postWhere = postHasStatus ? "WHERE COALESCE(status, 'approved') != 'hidden'" : "";

      const [profiles, postAuthors, followingRows] = await Promise.all([
        safeAll(
          env.DB,
          `SELECT COALESCE(user_key, email, name) AS user_key,
                  COALESCE(email, '') AS email,
                  COALESCE(name, email, 'Thành viên') AS name,
                  COALESCE(bio, '') AS bio,
                  COALESCE(picture, '') AS picture
           FROM user_profiles ${profWhere} ORDER BY rowid DESC LIMIT 50`
        ),
        safeAll(
          env.DB,
          `SELECT COALESCE(author_email, '') AS author_email,
                  COALESCE(author_name, author_email, 'Thành viên') AS author_name,
                  COALESCE(author_picture, '') AS author_picture,
                  COUNT(*) AS posts_count
           FROM posts ${postWhere} GROUP BY author_email, author_name, author_picture LIMIT 50`
        ),
        myKey && (await hasColumn(env.DB, "user_follows", "follower_key"))
          ? safeAll(
              env.DB,
              `SELECT LOWER(target_key) AS t FROM user_follows WHERE LOWER(follower_key) = ?1`,
              [myKey]
            )
          : Promise.resolve([])
      ]);

      const followingSet = new Set(followingRows.map((r) => String(r.t || "")));
      const userMap = new Map();

      for (const a of postAuthors) {
        const key = String(a.author_email || a.author_name || "").trim().toLowerCase();
        if (!key) continue;
        const displayName = String(a.author_name || a.author_email || "Thành viên").trim();
        const handle = makeHandle(a.author_email || displayName);
        userMap.set(key, {
          id: a.author_email || key,
          email: a.author_email || "",
          name: displayName,
          displayName,
          username: handle,
          handle,
          bio: "",
          picture: a.author_picture || "",
          avatar: a.author_picture || "",
          avatar_url: a.author_picture || "",
          postsCount: Number(a.posts_count || 0),
          isFollowing: followingSet.has(key)
        });
      }

      for (const p of profiles) {
        const key = String(p.email || p.user_key || p.name || "").trim().toLowerCase();
        if (!key) continue;
        const prev = userMap.get(key) || { postsCount: 0 };
        const displayName = String(p.name || p.email || prev.name || "Thành viên").trim();
        const pic = String(p.picture || prev.picture || "").trim();
        const handle = makeHandle(p.email || displayName);
        userMap.set(key, {
          id: p.email || p.user_key || key,
          email: p.email || prev.email || "",
          name: displayName,
          displayName,
          username: handle,
          handle,
          bio: p.bio || "",
          picture: pic,
          avatar: pic,
          avatar_url: pic,
          postsCount: prev.postsCount,
          isFollowing: followingSet.has(key)
        });
      }

      const users = Array.from(userMap.values()).filter((u) => {
        const uKey = String(u.email || u.id || "").toLowerCase();
        return !myKey || uKey !== myKey;
      });

      return jsonOk({ ok: true, users: users.slice(0, 20) });
    }

    // 14. Thông báo
    if (url.pathname === "/api/notifications" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!myKey || !env.DB) return jsonOk({ notifications: [], unreadCount: 0 });

      await ensureSchema(env.DB);
      if (!(await hasColumn(env.DB, "notifications", "recipient_key"))) {
        return jsonOk({ ok: true, notifications: [], unreadCount: 0 });
      }

      const notifications = await safeAll(
        env.DB,
        `SELECT id,
                COALESCE(actor_name, actor_email, 'Thành viên') AS actor_name,
                COALESCE(actor_email, '') AS actor_email,
                COALESCE(actor_picture, '') AS actor_picture,
                COALESCE(type, 'info') AS type,
                COALESCE(message, '') AS message,
                COALESCE(target_id, '') AS target_id,
                COALESCE(is_read, 0) AS is_read,
                COALESCE(created_at, '') AS created_at
         FROM notifications WHERE LOWER(recipient_key) = ?1 ORDER BY rowid DESC LIMIT 50`,
        [myKey]
      );

      const unreadCount = notifications.filter((n) => Number(n.is_read || 0) === 0).length;
      return jsonOk({ ok: true, notifications, unreadCount });
    }

    if (
      (url.pathname === "/api/notifications/read" || url.pathname === "/api/notifications/mark-read") &&
      request.method === "POST"
    ) {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!myKey || !env.DB) return jsonOk({ ok: true });

      await ensureSchema(env.DB);
      if (await hasColumn(env.DB, "notifications", "recipient_key")) {
        await safeRun(env.DB, `UPDATE notifications SET is_read = 1 WHERE LOWER(recipient_key) = ?1`, [
          myKey
        ]);
      }
      return jsonOk({ ok: true, unreadCount: 0 });
    }

    // 15. Tin nhắn trực tiếp
    if (
      (url.pathname === "/api/conversations" || url.pathname === "/api/messages") &&
      request.method === "GET"
    ) {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!myKey || !env.DB) return jsonOk({ conversations: [], messages: [] });

      await ensureSchema(env.DB);
      if (
        !(await hasColumn(env.DB, "direct_messages", "sender_key")) ||
        !(await hasColumn(env.DB, "direct_messages", "recipient_key"))
      ) {
        return jsonOk({ ok: true, conversations: [], messages: [] });
      }

      const peerKey = String(
        url.searchParams.get("with") ||
          url.searchParams.get("peer") ||
          url.searchParams.get("user") ||
          ""
      )
        .trim()
        .toLowerCase();

      if (peerKey) {
        const msgs = await safeAll(
          env.DB,
          `SELECT id, sender_key, recipient_key,
                  COALESCE(sender_name, sender_key, 'Thành viên') AS sender_name,
                  COALESCE(sender_picture, '') AS sender_picture,
                  COALESCE(content, '') AS content,
                  COALESCE(created_at, '') AS created_at
           FROM direct_messages
           WHERE (LOWER(sender_key) = ?1 AND LOWER(recipient_key) = ?2)
              OR (LOWER(sender_key) = ?2 AND LOWER(recipient_key) = ?1)
           ORDER BY rowid ASC LIMIT 100`,
          [myKey, peerKey]
        );
        return jsonOk({ ok: true, messages: msgs });
      }

      const rows = await safeAll(
        env.DB,
        `SELECT sender_key, recipient_key,
                COALESCE(sender_name, sender_key, 'Thành viên') AS sender_name,
                COALESCE(sender_picture, '') AS sender_picture,
                COALESCE(content, '') AS content,
                COALESCE(created_at, '') AS created_at
         FROM direct_messages
         WHERE LOWER(sender_key) = ?1 OR LOWER(recipient_key) = ?1
         ORDER BY rowid DESC LIMIT 200`,
        [myKey]
      );

      const convMap = new Map();
      for (const r of rows) {
        const sKey = String(r.sender_key || "").toLowerCase();
        const rKey = String(r.recipient_key || "").toLowerCase();
        const otherKey = sKey === myKey ? rKey : sKey;
        if (!otherKey || convMap.has(otherKey)) continue;
        convMap.set(otherKey, {
          peerKey: otherKey,
          name: sKey !== myKey ? r.sender_name || otherKey : otherKey,
          picture: sKey !== myKey ? r.sender_picture || "" : "",
          lastMessage: r.content || "",
          updatedAt: r.created_at || ""
        });
      }

      return jsonOk({ ok: true, conversations: Array.from(convMap.values()) });
    }

    if (url.pathname === "/api/messages" && request.method === "POST") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!currentUser || !myKey) return jsonErr("Bạn cần đăng nhập Google để nhắn tin.", 401);
      if (await isUserBlocked(myKey)) return jsonErr("Tài khoản của bạn đang bị hạn chế nhắn tin.", 403);
      if (!(await checkRateLimit("message", myKey, 50))) {
        return jsonErr("Bạn gửi tin nhắn quá nhanh, vui lòng thử lại sau 1 phút.", 429);
      }

      const body = await request.json().catch(() => ({}));
      const recipientKey = String(body.recipient || body.to || body.peer || body.userId || "")
        .trim()
        .toLowerCase();
      const content = String(body.content || body.text || body.message || "").trim();

      if (!recipientKey) return jsonErr("Thiếu người nhận tin nhắn.", 400);
      if (!content) return jsonErr("Nội dung tin nhắn không được để trống.", 400);
      if (content.length > 2000) return jsonErr("Tin nhắn tối đa 2000 ký tự.", 400);

      await ensureSchema(env.DB);
      const msg = {
        id: crypto.randomUUID(),
        sender_key: myKey,
        recipient_key: recipientKey,
        sender_name: currentUser.name || currentUser.email || "Thành viên",
        sender_picture: currentUser.picture || "",
        content,
        created_at: new Date().toISOString()
      };

      await safeRun(
        env.DB,
        `INSERT INTO direct_messages (id, sender_key, recipient_key, sender_name, sender_picture, content, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
        [
          msg.id,
          msg.sender_key,
          msg.recipient_key,
          msg.sender_name,
          msg.sender_picture,
          msg.content,
          msg.created_at
        ]
      );

      await createNotification({
        recipientKey,
        actor: currentUser,
        type: "message",
        message: `${msg.sender_name} đã gửi tin nhắn cho bạn.`,
        targetId: myKey
      });

      return jsonOk({ ok: true, message: msg }, 201);
    }

    // 16. Báo cáo & Quản trị an toàn
    if (url.pathname === "/api/reports" && request.method === "POST") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!currentUser || !myKey) return jsonErr("Bạn cần đăng nhập Google để báo cáo.", 401);

      const body = await request.json().catch(() => ({}));
      const targetType = String(body.targetType || body.target_type || "post").trim();
      const targetId = String(body.targetId || body.target_id || body.postId || "").trim();
      const reason = String(body.reason || "Nội dung không phù hợp cộng đồng").trim();

      if (!targetId) return jsonErr("Thiếu mục cần báo cáo.", 400);
      await ensureSchema(env.DB);
      await safeRun(
        env.DB,
        `INSERT INTO content_reports (id, reporter_key, target_type, target_id, reason, status, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'open', ?6)`,
        [crypto.randomUUID(), myKey, targetType, targetId, reason, new Date().toISOString()]
      );

      return jsonOk({ ok: true, message: "Đã gửi báo cáo tới khu vực quản trị." }, 201);
    }

    if (url.pathname === "/api/admin/overview" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      if (!currentUser) return jsonErr("Bạn cần đăng nhập.", 401);
      if (!env.DB) return jsonOk({ ok: true, flaggedPosts: [], reports: [], users: [] });

      await ensureSchema(env.DB);
      const postHasStatus = await hasColumn(env.DB, "posts", "status");
      const postHasModReason = await hasColumn(env.DB, "posts", "moderation_reason");
      const profHasBlocked = await hasColumn(env.DB, "user_profiles", "blocked");

      const [flagged, reports, users] = await Promise.all([
        postHasStatus
          ? safeAll(
              env.DB,
              `SELECT id, content,
                      COALESCE(author_name, author_email, 'Thành viên') AS author_name,
                      COALESCE(author_email, '') AS author_email,
                      status,
                      ${postHasModReason ? "COALESCE(moderation_reason, '')" : "''"} AS moderation_reason,
                      COALESCE(created_at, '') AS created_at
               FROM posts WHERE status = 'flagged' OR status = 'hidden' ORDER BY rowid DESC LIMIT 50`
            )
          : Promise.resolve([]),
        safeAll(
          env.DB,
          `SELECT id, reporter_key, target_type, target_id, reason, status, created_at
           FROM content_reports WHERE status = 'open' ORDER BY rowid DESC LIMIT 50`
        ),
        safeAll(
          env.DB,
          `SELECT COALESCE(user_key, email, name) AS user_key,
                  COALESCE(email, '') AS email,
                  COALESCE(name, email, 'Thành viên') AS name,
                  ${profHasBlocked ? "COALESCE(blocked, 0)" : "0"} AS blocked
           FROM user_profiles ORDER BY rowid DESC LIMIT 50`
        )
      ]);

      return jsonOk({
        ok: true,
        isAdmin: isAdminUser(currentUser),
        flaggedPosts: flagged,
        reports,
        users
      });
    }

    if (url.pathname === "/api/admin/moderate" && request.method === "POST") {
      const currentUser = await getCurrentUser();
      if (!currentUser) return jsonErr("Bạn cần đăng nhập.", 401);
      if (!isAdminUser(currentUser)) {
        return jsonErr("Tài khoản này chưa được cấp quyền quản trị viên.", 403);
      }

      const body = await request.json().catch(() => ({}));
      const postId = String(body.postId || body.post_id || "").trim();
      const action = String(body.action || "").trim().toLowerCase();

      if (!postId || !["approve", "hide", "delete"].includes(action)) {
        return jsonErr("Tham số kiểm duyệt không hợp lệ.", 400);
      }

      await ensureSchema(env.DB);
      if (action === "delete") {
        await safeRun(env.DB, `DELETE FROM comments WHERE post_id = ?1`, [postId]);
        await safeRun(env.DB, `DELETE FROM post_reactions WHERE post_id = ?1`, [postId]);
        await safeRun(env.DB, `DELETE FROM poll_votes WHERE post_id = ?1`, [postId]);
        await safeRun(env.DB, `DELETE FROM posts WHERE id = ?1`, [postId]);
      } else if (await hasColumn(env.DB, "posts", "status")) {
        const nextStatus = action === "approve" ? "approved" : "hidden";
        await safeRun(env.DB, `UPDATE posts SET status = ?1 WHERE id = ?2`, [nextStatus, postId]);
      }

      await safeRun(env.DB, `UPDATE content_reports SET status = 'resolved' WHERE target_id = ?1`, [
        postId
      ]);

      return jsonOk({ ok: true, postId, action });
    }

    if (url.pathname === "/api/admin/block" && request.method === "POST") {
      const currentUser = await getCurrentUser();
      if (!currentUser) return jsonErr("Bạn cần đăng nhập.", 401);
      if (!isAdminUser(currentUser)) {
        return jsonErr("Tài khoản này chưa được cấp quyền quản trị viên.", 403);
      }

      const body = await request.json().catch(() => ({}));
      const targetKey = String(body.userKey || body.user_key || body.email || "")
        .trim()
        .toLowerCase();
      const blocked = body.blocked === false || Number(body.blocked) === 0 ? 0 : 1;

      if (!targetKey) return jsonErr("Thiếu tài khoản mục tiêu.", 400);
      await ensureSchema(env.DB);
      if (await hasColumn(env.DB, "user_profiles", "blocked")) {
        await safeRun(
          env.DB,
          `UPDATE user_profiles SET blocked = ?1 WHERE LOWER(user_key) = ?2 OR LOWER(email) = ?2`,
          [blocked, targetKey]
        );
      }

      return jsonOk({ ok: true, userKey: targetKey, blocked: blocked === 1 });
    }

    if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
      const assetRes = await env.ASSETS.fetch(request);
      return withCors(assetRes);
    }

    return jsonErr("Không tìm thấy đường dẫn.", 404);
  }
};
