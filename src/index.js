export default {
  async scheduled(event, env, ctx) {
    if (!env.DB || typeof ctx?.waitUntil !== "function") return;
    ctx.waitUntil(
      (async () => {
        try {
          const rows = await env.DB.prepare(
            `SELECT id, content, image_url, images_json FROM posts ORDER BY rowid DESC LIMIT 200`
          ).all();
          const bucket = env.MEDIA || env.BUCKET || env.R2 || null;

          for (const p of rows?.results || []) {
            const text = String(p.content || "");
            const badWord =
              /\b(dm|dmm|dcm|đm|đmm|đcm|vcl|vl|vkl|cl|cc|đéo|đĩ|điếm|lồn|cặc|buồi|chó đẻ|súc vật|óc chó|ngu si|khốn nạn)\b/i.test(
                text
              ) || /(địt|dit|đụ|du\s*má|vãi\s*(l|c|đ)|con\s*đĩ|thằng\s*khốn)/i.test(text);

            let imgs = [];
            try {
              const parsed = JSON.parse(p.images_json || "[]");
              if (Array.isArray(parsed)) imgs = parsed;
            } catch {}
            if (p.image_url && !imgs.includes(p.image_url)) imgs.unshift(p.image_url);

            const badImg = imgs.some((u) =>
              /(nsfw|18\+|xxx|porn|nude|naked|sex|erotic|hentai|khiêu dâm|khỏa thân)/i.test(String(u || ""))
            );

            if (badImg || badWord) {
              for (const rawUrl of imgs) {
                const key = String(rawUrl || "").split("/").pop()?.split("?")[0] || "";
                if (!key) continue;
                if (bucket && typeof bucket.delete === "function") {
                  try { await bucket.delete(key); } catch {}
                }
                await env.DB.prepare(`DELETE FROM media_assets WHERE media_key = ?1`).bind(key).run();
              }
              await env.DB.prepare(`DELETE FROM comments WHERE post_id = ?1`).bind(p.id).run();
              await env.DB.prepare(`DELETE FROM post_reactions WHERE post_id = ?1`).bind(p.id).run();
              await env.DB.prepare(`DELETE FROM poll_votes WHERE post_id = ?1`).bind(p.id).run();
              await env.DB.prepare(`DELETE FROM reports WHERE target_post_id = ?1`).bind(p.id).run();
              await env.DB.prepare(`DELETE FROM posts WHERE id = ?1`).bind(p.id).run();
            }
          }
        } catch {}
      })()
    );
  },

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

    const appendCookiesHeader = (cookies) => {
      const h = new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store"
      });
      for (const c of cookies) h.append("Set-Cookie", c);
      return h;
    };

    // ==================== 1. CRYPTO & SESSION COOKIES ====================
    const toBase64Url = (str) => {
      const bytes = new TextEncoder().encode(str);
      let bin = "";
      for (let i = 0; i < bytes.length; i += 0x8000) {
        bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      }
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    };

    const fromBase64Url = (b64url) => {
      const padded = b64url.replace(/-/g, "+").replace(/_/g, "/");
      const padLen = (4 - (padded.length % 4)) % 4;
      const bin = atob(padded + "=".repeat(padLen));
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder().decode(bytes);
    };

    const bytesToBase64 = (bytes) => {
      let bin = "";
      for (let i = 0; i < bytes.length; i += 0x8000) {
        bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      }
      return btoa(bin);
    };

    const getSigningKey = async () => {
      const secret = (
        env.SESSION_SECRET ||
        env.GOOGLE_CLIENT_SECRET ||
        env.GOOGLE_CLIENT_ID ||
        "nsdn-clean-key"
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
      return bytesToBase64(new Uint8Array(sigBuf)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    };

    const verifySignature = async (payloadB64, sigB64) => {
      if (!payloadB64 || !sigB64) return false;
      const key = await getSigningKey();
      const padded = sigB64.replace(/-/g, "+").replace(/_/g, "/");
      const padLen = (4 - (padded.length % 4)) % 4;
      const bin = atob(padded + "=".repeat(padLen));
      const sigBytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) sigBytes[i] = bin.charCodeAt(i);
      return crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(payloadB64));
    };

    const signCookieValue = async (obj) => {
      const payloadB64 = toBase64Url(JSON.stringify(obj));
      const sigB64 = await signPayload(payloadB64);
      return `${payloadB64}.${sigB64}`;
    };

    const readSignedCookie = async (cookieName) => {
      const cookieHeader = request.headers.get("Cookie") || "";
      const escaped = cookieName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${escaped}=([^;]+)`));
      if (!match) return null;
      const rawCookie = match[1].trim();
      const dotIdx = rawCookie.indexOf(".");
      if (dotIdx <= 0) return null;

      const payloadB64 = rawCookie.slice(0, dotIdx);
      const sigB64 = rawCookie.slice(dotIdx + 1);
      try {
        if (!(await verifySignature(payloadB64, sigB64))) return null;
        const parsed = JSON.parse(fromBase64Url(payloadB64));
        if (!parsed || (parsed.exp && Number(parsed.exp) < Date.now())) return null;
        return parsed;
      } catch {
        return null;
      }
    };

    const buildCookieHeader = (name, val, maxAgeSec) => {
      const secureFlag = url.protocol === "https:" ? "; Secure" : "";
      return `${name}=${val}; Path=/; HttpOnly; SameSite=Lax${secureFlag}; Max-Age=${maxAgeSec}`;
    };

    const buildSessionCookie = async (userObj) =>
      buildCookieHeader("nsdn_session", await signCookieValue(userObj), 604800);

    const buildOnboardingCookie = async (gpObj) =>
      buildCookieHeader("nsdn_onboarding", await signCookieValue(gpObj), 1800);

    const clearSessionCookie = () => buildCookieHeader("nsdn_session", "", 0);
    const clearOnboardingCookie = () => buildCookieHeader("nsdn_onboarding", "", 0);

    const makeHandle = (emailOrName) => {
      const raw = String(emailOrName || "thanh_vien").split("@")[0].trim().toLowerCase();
      const cleaned = raw.replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "");
      return (cleaned || "thanh_vien").slice(0, 24);
    };

    const makeStableUserId = async (rawKey) => {
      const clean = String(rawKey || "").trim().toLowerCase();
      if (!clean) return "u_member";
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(clean));
      const arr = Array.from(new Uint8Array(buf)).slice(0, 8);
      return "u_" + arr.map((b) => b.toString(16).padStart(2, "0")).join("");
    };

    // CHỈ 2 QTV CỐ ĐỊNH NÀY MỚI ĐƯỢC TẠO/XÓA MÃ GIỚI THIỆU
    const STRICT_ADMIN_EMAILS = [
      "hoangthuyet0919818788@gmail.com",
      "legiabaoxinchao2012@gmail.com"
    ];

    const getAllAdminEmails = () => {
      const envAdmins = String(env.ADMIN_EMAILS || "")
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      return Array.from(new Set([...STRICT_ADMIN_EMAILS, ...envAdmins]));
    };

    const isAdminEmail = (email) => {
      if (!email) return false;
      return getAllAdminEmails().includes(String(email).trim().toLowerCase());
    };

    const isStrictReferralCreator = (user) => {
      if (!user) return false;
      const email = String(user.email || user.userKey || "").trim().toLowerCase();
      return STRICT_ADMIN_EMAILS.includes(email);
    };

    const formatAccountTierLabel = (tier) => {
      if (tier === "premium") return "TÀI KHOẢN CAO CẤP";
      if (tier === "normal") return "TÀI KHOẢN THƯỜNG";
      return "";
    };

    const getUserKey = (user) =>
      String(user?.userKey || user?.email || user?.id || "")
        .trim()
        .toLowerCase();

    // ==================== 2. D1 SAFE HELPERS & SCHEMA ====================
    const colCache = globalThis.__nsdnColCacheV9 || (globalThis.__nsdnColCacheV9 = new Map());
    const globalCache = globalThis.__nsdnSchemaReadyV9 || (globalThis.__nsdnSchemaReadyV9 = new Set());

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

    const runWithError = async (db, sql, params = []) => {
      if (!db) return { ok: false, error: "Chưa kết nối D1." };
      try {
        const stmt = params.length ? db.prepare(sql).bind(...params) : db.prepare(sql);
        await stmt.run();
        return { ok: true };
      } catch (err) {
        return { ok: false, error: String(err?.message || err) };
      }
    };

    const ensureSchema = async (db) => {
      if (!db || globalCache.has("v9")) return;

      const createStatements = [
        `CREATE TABLE IF NOT EXISTS user_profiles (
          user_key TEXT PRIMARY KEY,
          id TEXT NOT NULL DEFAULT '',
          email TEXT NOT NULL DEFAULT '',
          username TEXT NOT NULL DEFAULT '',
          name TEXT NOT NULL DEFAULT '',
          bio TEXT NOT NULL DEFAULT '',
          picture TEXT NOT NULL DEFAULT '',
          cover TEXT NOT NULL DEFAULT 'from-brand-500 to-sunset-500',
          badge TEXT NOT NULL DEFAULT 'Thành viên',
          role TEXT NOT NULL DEFAULT 'member',
          pinned_post_id TEXT NOT NULL DEFAULT '',
          referral_code TEXT NOT NULL DEFAULT '',
          referrer_name TEXT NOT NULL DEFAULT '',
          account_tier TEXT NOT NULL DEFAULT '',
          privilege_text TEXT NOT NULL DEFAULT '',
          onboarding_completed INTEGER NOT NULL DEFAULT 0,
          spam_strikes INTEGER NOT NULL DEFAULT 0,
          spam_penalty_minutes INTEGER NOT NULL DEFAULT 0,
          suspended_until TEXT NOT NULL DEFAULT '',
          permanently_banned INTEGER NOT NULL DEFAULT 0,
          ban_reason TEXT NOT NULL DEFAULT '',
          last_seen_at INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL DEFAULT '',
          updated_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS referral_codes (
          code TEXT PRIMARY KEY,
          referrer_name TEXT NOT NULL DEFAULT '',
          privilege_text TEXT NOT NULL DEFAULT '',
          account_tier TEXT NOT NULL DEFAULT 'normal',
          created_by TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL DEFAULT '',
          created_ts INTEGER NOT NULL DEFAULT 0
        )`,
        `CREATE TABLE IF NOT EXISTS posts (
          id TEXT PRIMARY KEY,
          content TEXT NOT NULL DEFAULT '',
          image_url TEXT NOT NULL DEFAULT '',
          images_json TEXT NOT NULL DEFAULT '[]',
          author_id TEXT NOT NULL DEFAULT '',
          author_key TEXT NOT NULL DEFAULT '',
          author_name TEXT NOT NULL DEFAULT '',
          author_email TEXT NOT NULL DEFAULT '',
          author_picture TEXT NOT NULL DEFAULT '',
          visibility TEXT NOT NULL DEFAULT 'public',
          created_at TEXT NOT NULL DEFAULT '',
          created_ts INTEGER NOT NULL DEFAULT 0,
          likes_count INTEGER NOT NULL DEFAULT 0,
          reposts_count INTEGER NOT NULL DEFAULT 0,
          comments_count INTEGER NOT NULL DEFAULT 0,
          poll_question TEXT NOT NULL DEFAULT '',
          poll_options_json TEXT NOT NULL DEFAULT '[]',
          pinned_comment_id TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'approved'
        )`,
        `CREATE TABLE IF NOT EXISTS poll_votes (
          id TEXT PRIMARY KEY,
          post_id TEXT NOT NULL,
          user_key TEXT NOT NULL,
          user_id TEXT NOT NULL DEFAULT '',
          option_index INTEGER NOT NULL DEFAULT 0,
          option_id TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS comments (
          id TEXT PRIMARY KEY,
          post_id TEXT NOT NULL DEFAULT '',
          parent_id TEXT NOT NULL DEFAULT '',
          content TEXT NOT NULL DEFAULT '',
          author_id TEXT NOT NULL DEFAULT '',
          author_key TEXT NOT NULL DEFAULT '',
          author_name TEXT NOT NULL DEFAULT '',
          author_email TEXT NOT NULL DEFAULT '',
          author_picture TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL DEFAULT '',
          created_ts INTEGER NOT NULL DEFAULT 0
        )`,
        `CREATE TABLE IF NOT EXISTS post_reactions (
          id TEXT PRIMARY KEY,
          post_id TEXT NOT NULL,
          user_key TEXT NOT NULL,
          user_id TEXT NOT NULL DEFAULT '',
          reaction_type TEXT NOT NULL,
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS user_follows (
          id TEXT PRIMARY KEY,
          follower_key TEXT NOT NULL,
          target_key TEXT NOT NULL,
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS user_blocks (
          id TEXT PRIMARY KEY,
          blocker_key TEXT NOT NULL,
          blocked_key TEXT NOT NULL,
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS media_assets (
          media_key TEXT PRIMARY KEY,
          mime_type TEXT NOT NULL DEFAULT 'image/jpeg',
          base64_data TEXT NOT NULL,
          owner_key TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS notifications (
          id TEXT PRIMARY KEY,
          recipient_key TEXT NOT NULL,
          actor_key TEXT NOT NULL DEFAULT '',
          actor_id TEXT NOT NULL DEFAULT '',
          actor_name TEXT NOT NULL DEFAULT '',
          actor_email TEXT NOT NULL DEFAULT '',
          actor_picture TEXT NOT NULL DEFAULT '',
          type TEXT NOT NULL DEFAULT 'info',
          message TEXT NOT NULL DEFAULT '',
          target_id TEXT NOT NULL DEFAULT '',
          is_read INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL DEFAULT '',
          created_ts INTEGER NOT NULL DEFAULT 0
        )`,
        `CREATE TABLE IF NOT EXISTS conversations (
          id TEXT PRIMARY KEY,
          user1_key TEXT NOT NULL,
          user2_key TEXT NOT NULL,
          typing_user_key TEXT NOT NULL DEFAULT '',
          typing_until INTEGER NOT NULL DEFAULT 0,
          updated_at INTEGER NOT NULL DEFAULT 0
        )`,
        `CREATE TABLE IF NOT EXISTS direct_messages (
          id TEXT PRIMARY KEY,
          conversation_id TEXT NOT NULL DEFAULT '',
          sender_key TEXT NOT NULL,
          recipient_key TEXT NOT NULL,
          sender_name TEXT NOT NULL DEFAULT '',
          sender_picture TEXT NOT NULL DEFAULT '',
          content TEXT NOT NULL DEFAULT '',
          image_url TEXT NOT NULL DEFAULT '',
          is_seen INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL DEFAULT '',
          created_ts INTEGER NOT NULL DEFAULT 0
        )`,
        `CREATE TABLE IF NOT EXISTS reports (
          id TEXT PRIMARY KEY,
          reporter_key TEXT NOT NULL DEFAULT '',
          reporter_username TEXT NOT NULL DEFAULT '',
          target_post_id TEXT NOT NULL DEFAULT '',
          reason TEXT NOT NULL DEFAULT '',
          note TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'pending',
          created_at TEXT NOT NULL DEFAULT '',
          created_ts INTEGER NOT NULL DEFAULT 0
        )`
      ];

      for (const sql of createStatements) await safeRun(db, sql);

      await ensureColumn(db, "user_profiles", "id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "user_profiles", "username", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "user_profiles", "cover", "TEXT NOT NULL DEFAULT 'from-brand-500 to-sunset-500'");
      await ensureColumn(db, "user_profiles", "badge", "TEXT NOT NULL DEFAULT 'Thành viên'");
      await ensureColumn(db, "user_profiles", "role", "TEXT NOT NULL DEFAULT 'member'");
      await ensureColumn(db, "user_profiles", "pinned_post_id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "user_profiles", "referral_code", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "user_profiles", "referrer_name", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "user_profiles", "account_tier", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "user_profiles", "privilege_text", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "user_profiles", "onboarding_completed", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "user_profiles", "spam_strikes", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "user_profiles", "spam_penalty_minutes", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "user_profiles", "suspended_until", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "user_profiles", "permanently_banned", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "user_profiles", "ban_reason", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "user_profiles", "last_seen_at", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "user_profiles", "created_at", "TEXT NOT NULL DEFAULT ''");

      await ensureColumn(db, "posts", "images_json", "TEXT NOT NULL DEFAULT '[]'");
      await ensureColumn(db, "posts", "author_id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "posts", "author_key", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "posts", "visibility", "TEXT NOT NULL DEFAULT 'public'");
      await ensureColumn(db, "posts", "created_ts", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "posts", "pinned_comment_id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "posts", "status", "TEXT NOT NULL DEFAULT 'approved'");
      await ensureColumn(db, "posts", "poll_question", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "posts", "poll_options_json", "TEXT NOT NULL DEFAULT '[]'");

      await ensureColumn(db, "poll_votes", "user_id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "poll_votes", "option_id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "post_reactions", "user_id", "TEXT NOT NULL DEFAULT ''");

      await ensureColumn(db, "comments", "parent_id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "comments", "author_id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "comments", "author_key", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "comments", "created_ts", "INTEGER NOT NULL DEFAULT 0");

      await ensureColumn(db, "notifications", "actor_key", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "notifications", "actor_id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "notifications", "created_ts", "INTEGER NOT NULL DEFAULT 0");

      await ensureColumn(db, "conversations", "user1_key", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "conversations", "user2_key", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "conversations", "typing_user_key", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "conversations", "typing_until", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "conversations", "updated_at", "INTEGER NOT NULL DEFAULT 0");

      await ensureColumn(db, "direct_messages", "conversation_id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "direct_messages", "image_url", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "direct_messages", "is_seen", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "direct_messages", "created_ts", "INTEGER NOT NULL DEFAULT 0");

      await ensureColumn(db, "reports", "reporter_key", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "reports", "reporter_username", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "reports", "target_post_id", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "reports", "reason", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "reports", "note", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "reports", "status", "TEXT NOT NULL DEFAULT 'pending'");
      await ensureColumn(db, "reports", "created_at", "TEXT NOT NULL DEFAULT ''");
      await ensureColumn(db, "reports", "created_ts", "INTEGER NOT NULL DEFAULT 0");

      globalCache.add("v9");
    };

    // ==================== 3. USER & PROFILE HYDRATION ====================
    const formatPublicAuthor = (row, fallback = {}) => {
      const email = String(row?.email || fallback.email || "").trim();
      const userKey = String(row?.user_key || email || fallback.userKey || "").trim().toLowerCase();
      const username = String(row?.username || makeHandle(email || row?.name || fallback.name)).trim();
      const displayName = String(row?.name || fallback.name || email || username || "Thành viên").trim();
      const avatar = String(row?.picture || fallback.picture || "").trim();
      const isAdm = isAdminEmail(email || userKey) || row?.role === "admin";
      const tier = String(row?.account_tier || "").trim();
      return {
        id: String(row?.id || fallback.id || username || "member"),
        userKey,
        email,
        username,
        handle: username,
        displayName,
        name: displayName,
        avatar,
        picture: avatar,
        badge: isAdm ? "Quản trị viên" : String(row?.badge || "Thành viên"),
        role: isAdm ? "admin" : String(row?.role || "member"),
        bio: String(row?.bio || ""),
        cover: String(row?.cover || "from-brand-500 to-sunset-500"),
        pinnedPostId: String(row?.pinned_post_id || "") || null,
        referralCode: String(row?.referral_code || "").trim(),
        referrerName: String(row?.referrer_name || "").trim(),
        accountTier: tier,
        accountTierLabel: formatAccountTierLabel(tier),
        privilegeText: String(row?.privilege_text || "").trim(),
        canManageReferrals: STRICT_ADMIN_EMAILS.includes((email || userKey).toLowerCase())
      };
    };

    const loadAllProfiles = async (db) => {
      const byKey = new Map();
      const byId = new Map();
      const byUsername = new Map();
      if (!db) return { byKey, byId, byUsername, list: [] };
      await ensureSchema(db);

      const rows = await safeAll(db, `SELECT * FROM user_profiles`);
      for (const r of rows) {
        const uk = String(r.user_key || r.email || "").trim().toLowerCase();
        if (uk) byKey.set(uk, r);
        if (r.email) byKey.set(String(r.email).trim().toLowerCase(), r);
        if (r.id) byId.set(String(r.id).trim().toLowerCase(), r);
        if (r.username) byUsername.set(String(r.username).trim().toLowerCase(), r);
      }
      return { byKey, byId, byUsername, list: rows };
    };

    const resolveProfileByAny = async (db, identifier) => {
      const clean = decodeURIComponent(String(identifier || "")).trim().replace(/^@+/, "").toLowerCase();
      if (!db || !clean) return null;
      await ensureSchema(db);
      return await safeFirst(
        db,
        `SELECT * FROM user_profiles
         WHERE LOWER(username) = ?1 OR LOWER(id) = ?1 OR LOWER(user_key) = ?1 OR LOWER(email) = ?1
         LIMIT 1`,
        [clean]
      );
    };

    const getCurrentUser = async () => {
      const parsed = await readSignedCookie("nsdn_session");
      if (!parsed || (!parsed.email && !parsed.userKey && !parsed.id)) return null;

      const email = String(parsed.email || "").trim();
      const userKey = String(parsed.userKey || email || parsed.id || "").trim().toLowerCase();

      if (env.DB && userKey) {
        await ensureSchema(env.DB);
        const row = await safeFirst(
          env.DB,
          `SELECT * FROM user_profiles WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 LIMIT 1`,
          [userKey]
        );
        if (row) {
          if (Number(row.permanently_banned || 0) === 1) return null;
          if (!row.id) {
            const stableId = await makeStableUserId(userKey);
            await safeRun(env.DB, `UPDATE user_profiles SET id = ?1 WHERE LOWER(user_key) = ?2`, [stableId, userKey]);
            row.id = stableId;
          }
          if (!row.username) {
            const handle = makeHandle(email || row.name);
            await safeRun(env.DB, `UPDATE user_profiles SET username = ?1 WHERE LOWER(user_key) = ?2`, [handle, userKey]);
            row.username = handle;
          }
          const hydrated = formatPublicAuthor(row);
          return { ...hydrated, isAdmin: hydrated.role === "admin" };
        }
      }

      const username = String(parsed.username || makeHandle(email || parsed.name)).trim();
      const displayName = String(parsed.displayName || parsed.name || email || "Thành viên").trim();
      const avatar = String(parsed.avatar || parsed.picture || "").trim();
      const isAdm = isAdminEmail(email || userKey);

      return {
        id: String(parsed.id || (await makeStableUserId(userKey))),
        userKey,
        email,
        username,
        handle: username,
        displayName,
        name: displayName,
        avatar,
        picture: avatar,
        badge: isAdm ? "Quản trị viên" : "Thành viên",
        role: isAdm ? "admin" : "member",
        bio: String(parsed.bio || ""),
        cover: "from-brand-500 to-sunset-500",
        pinnedPostId: null,
        referralCode: String(parsed.referralCode || ""),
        referrerName: String(parsed.referrerName || ""),
        accountTier: String(parsed.accountTier || ""),
        accountTierLabel: formatAccountTierLabel(parsed.accountTier || ""),
        privilegeText: String(parsed.privilegeText || ""),
        canManageReferrals: STRICT_ADMIN_EMAILS.includes((email || userKey).toLowerCase()),
        isAdmin: isAdm
      };
    };

    const touchPresence = async (user) => {
      if (!env.DB || !user?.userKey) return;
      await safeRun(env.DB, `UPDATE user_profiles SET last_seen_at = ?1 WHERE LOWER(user_key) = ?2`, [
        Date.now(),
        user.userKey
      ]);
    };

    // ==================== 4. MODERATION & ACCOUNT LOCK ====================
    const toTs = (isoOrMs) => {
      if (typeof isoOrMs === "number" && Number.isFinite(isoOrMs) && isoOrMs > 0) return isoOrMs;
      const ms = Date.parse(String(isoOrMs || ""));
      return Number.isFinite(ms) && ms > 0 ? ms : Date.now();
    };

    const addMinutesIso = (d, m) => new Date(d.getTime() + m * 60000).toISOString();
    const addDaysIso = (d, days) => new Date(d.getTime() + days * 86400000).toISOString();
    const addMonthsIso = (d, months) => {
      const copy = new Date(d.getTime());
      copy.setMonth(copy.getMonth() + months);
      return copy.toISOString();
    };

    const normalizeText = (str = "") =>
      String(str || "").trim().toLowerCase().replace(/\s+/g, " ");

    const checkAccountLock = async (db, user) => {
      const uKey = getUserKey(user);
      if (!db || !uKey) return { locked: false };
      await ensureSchema(db);

      const row = await safeFirst(
        db,
        `SELECT COALESCE(permanently_banned, 0) AS permanently_banned,
                COALESCE(suspended_until, '') AS suspended_until,
                COALESCE(ban_reason, '') AS ban_reason
         FROM user_profiles WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 LIMIT 1`,
        [uKey]
      );
      if (!row) return { locked: false };

      if (Number(row.permanently_banned || 0) === 1) {
        return {
          locked: true,
          permanentBan: true,
          message: row.ban_reason || "Tài khoản đã bị khóa vĩnh viễn do vi phạm tiêu chuẩn cộng đồng."
        };
      }

      if (row.suspended_until) {
        const untilMs = Date.parse(row.suspended_until);
        if (Number.isFinite(untilMs) && untilMs > Date.now()) {
          const remainMin = Math.max(1, Math.ceil((untilMs - Date.now()) / 60000));
          return {
            locked: true,
            permanentBan: false,
            until: row.suspended_until,
            message:
              row.ban_reason ||
              `Tài khoản đang bị tạm khóa thao tác (còn khoảng ${remainMin} phút, đến ${new Date(
                untilMs
              ).toLocaleString("vi-VN")}).`
          };
        }
      }
      return { locked: false };
    };

    const applyPunishment = async (db, user, violationType, customReason = "") => {
      const uKey = getUserKey(user);
      if (!db || !uKey) return { punished: false };
      await ensureSchema(db);

      const current = await safeFirst(
        db,
        `SELECT * FROM user_profiles WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 LIMIT 1`,
        [uKey]
      );
      const now = new Date();
      const ts = now.toISOString();

      if (violationType === "spam") {
        const nextStrikes = Number(current?.spam_strikes || 0) + 1;
        const stepMinutes = Math.round(5 * Math.pow(3, nextStrikes - 1));
        const totalMinutes = Number(current?.spam_penalty_minutes || 0) + stepMinutes;

        if (totalMinutes > 180 || stepMinutes > 180) {
          const msg =
            customReason ||
            `Tài khoản bị khóa vĩnh viễn do spam vượt quá 180 phút (tổng mức vi phạm: ${totalMinutes} phút).`;
          await safeRun(
            db,
            `UPDATE user_profiles
             SET spam_strikes = ?1, spam_penalty_minutes = ?2, permanently_banned = 1, ban_reason = ?3, updated_at = ?4
             WHERE LOWER(user_key) = ?5`,
            [nextStrikes, totalMinutes, msg, ts, uKey]
          );
          return { punished: true, permanentBan: true, message: msg };
        }

        const untilIso = addMinutesIso(now, stepMinutes);
        const msg =
          customReason ||
          `Phát hiện spam: tạm khóa thao tác ${stepMinutes} phút (tích lũy ${totalMinutes}/180 phút).`;
        await safeRun(
          db,
          `UPDATE user_profiles
           SET spam_strikes = ?1, spam_penalty_minutes = ?2, suspended_until = ?3, ban_reason = ?4, updated_at = ?5
           WHERE LOWER(user_key) = ?6`,
          [nextStrikes, totalMinutes, untilIso, msg, ts, uKey]
        );
        return { punished: true, permanentBan: false, until: untilIso, message: msg };
      }

      if (violationType === "profanity") {
        const untilIso = addDaysIso(now, 1);
        const msg =
          customReason ||
          "Nội dung chứa từ ngữ thô tục đã bị chặn/xóa ngay lập tức. Tài khoản bị khóa 1 ngày.";
        await safeRun(
          db,
          `UPDATE user_profiles SET suspended_until = ?1, ban_reason = ?2, updated_at = ?3 WHERE LOWER(user_key) = ?4`,
          [untilIso, msg, ts, uKey]
        );
        return { punished: true, until: untilIso, message: msg };
      }

      if (violationType === "nsfw_media") {
        const untilIso = addMonthsIso(now, 5);
        const msg =
          customReason ||
          "Ảnh/video 18+ đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 5 tháng.";
        await safeRun(
          db,
          `UPDATE user_profiles SET suspended_until = ?1, ban_reason = ?2, updated_at = ?3 WHERE LOWER(user_key) = ?4`,
          [untilIso, msg, ts, uKey]
        );
        return { punished: true, until: untilIso, message: msg };
      }

      return { punished: false };
    };

    const runAiModel = async (modelName, payload) => {
      if (env.AI && typeof env.AI.run === "function") {
        return await env.AI.run(modelName, payload);
      }
      const token = String(env.CF_AI_TOKEN || env.CLOUDFLARE_API_TOKEN || "").trim();
      const accountId = String(env.CF_ACCOUNT_ID || env.CLOUDFLARE_ACCOUNT_ID || "").trim();
      if (!token || !accountId) return null;

      const res = await fetch(
        `https://api.cloudflare.com/client/v4/accounts/${accountId}/ai/run/${modelName}`,
        {
          method: "POST",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        }
      );
      if (!res.ok) return null;
      const json = await res.json();
      return json?.result ?? json;
    };

    const parseJsonLoose = (raw) => {
      if (!raw) return null;
      if (typeof raw === "object") return raw;
      const str = String(raw).trim();
      try {
        return JSON.parse(str);
      } catch {
        const match = str.match(/\{[\s\S]*\}/);
        if (!match) return null;
        try { return JSON.parse(match[0]); } catch { return null; }
      }
    };

    const inspectTextViolation = async (db, user, text, channel = "post") => {
      const clean = String(text || "").trim();
      if (!clean) return { verdict: "clean" };

      const profanityRxList = [
        /\b(dm|dmm|dcm|đm|đmm|đcm|vcl|vl|vkl|cl|cc|đéo|đĩ|điếm|lồn|cặc|buồi|chó đẻ|súc vật|óc chó|ngu si|khốn nạn)\b/i,
        /(địt|dit|đụ|du\s*má|vãi\s*(l|c|đ)|con\s*đĩ|thằng\s*khốn)/i
      ];
      for (const rx of profanityRxList) {
        if (rx.test(clean)) return { verdict: "profanity" };
      }

      const uKey = getUserKey(user);
      if (db && uKey) {
        const norm = normalizeText(clean);
        let recentRows = [];
        if (channel === "post") {
          recentRows = await safeAll(
            db,
            `SELECT content, created_at FROM posts WHERE LOWER(author_key) = ?1 OR LOWER(author_email) = ?1 ORDER BY rowid DESC LIMIT 6`,
            [uKey]
          );
        } else if (channel === "comment") {
          recentRows = await safeAll(
            db,
            `SELECT content, created_at FROM comments WHERE LOWER(author_key) = ?1 OR LOWER(author_email) = ?1 ORDER BY rowid DESC LIMIT 6`,
            [uKey]
          );
        } else if (channel === "direct_message") {
          recentRows = await safeAll(
            db,
            `SELECT content, created_at FROM direct_messages WHERE LOWER(sender_key) = ?1 ORDER BY rowid DESC LIMIT 6`,
            [uKey]
          );
        }

        const nowMs = Date.now();
        let rapidCount = 0;
        let repeatCount = 0;
        for (const r of recentRows) {
          const tMs = Date.parse(r.created_at || "");
          if (Number.isFinite(tMs)) {
            const diffSec = (nowMs - tMs) / 1000;
            if (diffSec <= 25) rapidCount += 1;
            if (diffSec <= 240 && norm && normalizeText(r.content || "") === norm) repeatCount += 1;
          }
        }
        if (rapidCount >= 4 || repeatCount >= 2) return { verdict: "spam" };
      }

      try {
        const aiRes = await runAiModel("@cf/meta/llama-3.1-8b-instruct", {
          messages: [
            {
              role: "system",
              content:
                'Bạn là AI kiểm duyệt nội dung mạng xã hội tiếng Việt. Chỉ trả về JSON: {"verdict":"clean|profanity|spam"}. "profanity" nếu chửi bậy, tục tĩu, lăng mạ; "spam" nếu spam lặp lại/quảng cáo rác; còn lại "clean".'
            },
            { role: "user", content: clean.slice(0, 1200) }
          ],
          max_tokens: 60
        });
        const parsed = parseJsonLoose(aiRes?.response ?? aiRes);
        if (parsed && ["clean", "profanity", "spam"].includes(parsed.verdict)) {
          return { verdict: parsed.verdict };
        }
      } catch {}

      return { verdict: "clean" };
    };

    const inspectMedia18Plus = async ({ mediaUrl = "", mimeType = "", bytes = null }) => {
      const hint = `${mediaUrl} ${mimeType}`.toLowerCase();
      const nsfwWords = ["nsfw", "18+", "xxx", "porn", "nude", "naked", "sex", "erotic", "hentai", "khiêu dâm", "khỏa thân"];
      if (nsfwWords.some((k) => hint.includes(k))) return { is18Plus: true };

      if (bytes && bytes.byteLength > 0 && bytes.byteLength <= 4 * 1024 * 1024) {
        try {
          const aiRes = await runAiModel("@cf/microsoft/resnet-50", { image: Array.from(bytes) });
          const labels = Array.isArray(aiRes) ? aiRes : aiRes?.labels || [];
          for (const item of labels) {
            const lbl = String(item?.label || "").toLowerCase();
            if (Number(item?.score || 0) >= 0.7 && nsfwWords.some((k) => lbl.includes(k))) {
              return { is18Plus: true };
            }
          }
        } catch {}
      }
      return { is18Plus: false };
    };

    const deleteMediaEverywhere = async (mediaUrlOrKey) => {
      const raw = String(mediaUrlOrKey || "").trim();
      if (!raw) return;
      const key = raw.split("/").pop()?.split("?")[0] || "";
      if (!key) return;
      if (bucket && typeof bucket.delete === "function") {
        try { await bucket.delete(key); } catch {}
      }
      if (env.DB) {
        await safeRun(env.DB, `DELETE FROM media_assets WHERE media_key = ?1`, [key]);
      }
    };

    const createNotification = async ({ recipientKey, actor, type, text, targetId = "" }) => {
      if (!env.DB || !recipientKey || !text) return;
      const targetLower = String(recipientKey).trim().toLowerCase();
      const actorKey = getUserKey(actor);
      if (!targetLower || (actorKey && actorKey === targetLower)) return;

      await ensureSchema(env.DB);
      const nowMs = Date.now();
      await safeRun(
        env.DB,
        `INSERT INTO notifications (id, recipient_key, actor_key, actor_id, actor_name, actor_email, actor_picture, type, message, target_id, is_read, created_at, created_ts)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?12)`,
        [
          crypto.randomUUID(),
          targetLower,
          actorKey,
          actor?.id || "",
          actor?.displayName || actor?.name || "Thành viên",
          actor?.email || "",
          actor?.avatar || actor?.picture || "",
          type,
          text,
          targetId,
          new Date(nowMs).toISOString(),
          nowMs
        ]
      );
    };

    const getFollowAndBlockSets = async (db, myKey) => {
      const followingKeys = new Set();
      const blockedKeys = new Set();
      const blockedByKeys = new Set();
      if (!db || !myKey) return { followingKeys, blockedKeys, blockedByKeys };

      const fRows = await safeAll(
        db,
        `SELECT LOWER(target_key) AS tk FROM user_follows WHERE LOWER(follower_key) = ?1`,
        [myKey]
      );
      for (const r of fRows) if (r.tk) followingKeys.add(r.tk);

      const bRows = await safeAll(
        db,
        `SELECT LOWER(blocker_key) AS br, LOWER(blocked_key) AS bd FROM user_blocks WHERE LOWER(blocker_key) = ?1 OR LOWER(blocked_key) = ?1`,
        [myKey]
      );
      for (const r of bRows) {
        if (r.br === myKey && r.bd) blockedKeys.add(r.bd);
        if (r.bd === myKey && r.br) blockedByKeys.add(r.br);
      }
      return { followingKeys, blockedKeys, blockedByKeys };
    };

    // ==================== 5. POSTS HYDRATION ====================
    const loadEnrichedPosts = async (currentUser, opts = {}) => {
      if (!env.DB) return [];
      await ensureSchema(env.DB);

      const myKey = getUserKey(currentUser);
      const profiles = await loadAllProfiles(env.DB);
      const { followingKeys, blockedKeys, blockedByKeys } = await getFollowAndBlockSets(env.DB, myKey);

      const rawPosts = await safeAll(
        env.DB,
        `SELECT * FROM posts WHERE COALESCE(status, 'approved') != 'hidden' ORDER BY rowid DESC LIMIT 300`
      );

      const commentCounts = await safeAll(env.DB, `SELECT post_id, COUNT(*) AS total FROM comments GROUP BY post_id`);
      const commentCountMap = new Map(commentCounts.map((r) => [String(r.post_id), Number(r.total) || 0]));

      const likeRows = await safeAll(env.DB, `SELECT post_id, user_key, user_id FROM post_reactions WHERE reaction_type = 'like'`);
      const likeCountMap = new Map();
      const myLikedSet = new Set();
      const likedPostIdsByTarget = new Set();

      for (const r of likeRows) {
        const pid = String(r.post_id);
        likeCountMap.set(pid, (likeCountMap.get(pid) || 0) + 1);
        const rKey = String(r.user_key || "").toLowerCase();
        if (myKey && rKey === myKey) myLikedSet.add(pid);
        if (opts.likedByUserKey && rKey === opts.likedByUserKey) likedPostIdsByTarget.add(pid);
      }

      const repostRows = await safeAll(env.DB, `SELECT post_id, user_key FROM post_reactions WHERE reaction_type = 'repost'`);
      const repostCountMap = new Map();
      const myRepostSet = new Set();
      for (const r of repostRows) {
        const pid = String(r.post_id);
        repostCountMap.set(pid, (repostCountMap.get(pid) || 0) + 1);
        if (myKey && String(r.user_key || "").toLowerCase() === myKey) myRepostSet.add(pid);
      }

      const myBookmarkSet = new Set();
      if (myKey) {
        const bRows = await safeAll(
          env.DB,
          `SELECT post_id FROM post_reactions WHERE reaction_type = 'bookmark' AND LOWER(user_key) = ?1`,
          [myKey]
        );
        for (const r of bRows) myBookmarkSet.add(String(r.post_id));
      }

      const allPollVotes = await safeAll(env.DB, `SELECT post_id, user_key, user_id, option_index, option_id FROM poll_votes`);
      const pollVotesByPost = new Map();
      for (const v of allPollVotes) {
        const pid = String(v.post_id);
        const prof = profiles.byKey.get(String(v.user_key || "").toLowerCase());
        const voterId = String(v.user_id || prof?.id || v.user_key || "");
        if (!pollVotesByPost.has(pid)) pollVotesByPost.set(pid, []);
        pollVotesByPost.get(pid).push({
          optionIndex: Number(v.option_index),
          optionId: String(v.option_id || ""),
          voterId
        });
      }

      const enriched = [];
      for (const p of rawPosts) {
        const pid = String(p.id);
        const aKey = String(p.author_key || p.author_email || "").trim().toLowerCase();
        const prof =
          profiles.byKey.get(aKey) ||
          profiles.byId.get(String(p.author_id || "").toLowerCase()) ||
          null;

        if (prof && Number(prof.permanently_banned || 0) === 1) continue;
        if (aKey && (blockedKeys.has(aKey) || blockedByKeys.has(aKey))) continue;

        const visibility = String(p.visibility || "public");
        if (visibility === "followers" && aKey !== myKey && !followingKeys.has(aKey)) continue;

        const author = formatPublicAuthor(prof, {
          id: p.author_id || aKey,
          userKey: aKey,
          email: p.author_email,
          name: p.author_name,
          picture: p.author_picture
        });

        let images = [];
        try {
          const parsed = JSON.parse(p.images_json || "[]");
          if (Array.isArray(parsed)) images = parsed.filter(Boolean);
        } catch {}
        if (images.length === 0 && p.image_url) images = [p.image_url];

        let rawOpts = [];
        try {
          const parsed = JSON.parse(p.poll_options_json || "[]");
          if (Array.isArray(parsed)) rawOpts = parsed;
        } catch {}

        let poll = null;
        if (p.poll_question || rawOpts.length > 0) {
          const votesForPost = pollVotesByPost.get(pid) || [];
          const options = rawOpts.map((item, idx) => {
            const optId = typeof item === "object" && item?.id ? String(item.id) : `opt_${idx}`;
            const optText = typeof item === "string" ? item : String(item?.text || item?.label || "");
            const voterIds = votesForPost
              .filter((v) => (v.optionId ? v.optionId === optId : v.optionIndex === idx))
              .map((v) => v.voterId);
            return { id: optId, text: optText, votes: voterIds };
          });
          poll = { question: String(p.poll_question || "Thăm dò ý kiến"), options };
        }

        const postObj = {
          id: pid,
          authorId: author.id,
          authorKey: author.userKey,
          author,
          content: String(p.content || ""),
          images,
          poll,
          visibility,
          createdAt: toTs(Number(p.created_ts) || p.created_at),
          likesCount: likeCountMap.get(pid) ?? (Number(p.likes_count) || 0),
          commentCount: commentCountMap.get(pid) ?? (Number(p.comments_count) || 0),
          repostsCount: repostCountMap.get(pid) ?? (Number(p.reposts_count) || 0),
          isLiked: myLikedSet.has(pid),
          isReposted: myRepostSet.has(pid),
          isBookmarked: myBookmarkSet.has(pid),
          pinnedCommentId: String(p.pinned_comment_id || "") || null
        };

        if (opts.mode === "following" && !followingKeys.has(author.userKey)) continue;
        if (opts.onlySaved && !postObj.isBookmarked) continue;
        if (opts.authorKey && author.userKey !== opts.authorKey) continue;
        if (opts.likedByUserKey && !likedPostIdsByTarget.has(pid)) continue;

        if (opts.tag) {
          const tLower = String(opts.tag).trim().toLowerCase();
          const normalizedTag = tLower.startsWith("#") ? tLower : `#${tLower}`;
          if (!postObj.content.toLowerCase().includes(normalizedTag)) continue;
        }

        if (opts.q) {
          const qLower = String(opts.q).trim().toLowerCase();
          const hit =
            postObj.content.toLowerCase().includes(qLower) ||
            author.displayName.toLowerCase().includes(qLower) ||
            author.username.toLowerCase().includes(qLower);
          if (!hit) continue;
        }

        enriched.push(postObj);
      }

      return enriched;
    };

    const requireAuthAndUnlocked = async () => {
      const user = await getCurrentUser();
      if (!user) return { errorRes: jsonErr("Bạn cần đăng nhập Google để thực hiện thao tác này.", 401) };
      const lock = await checkAccountLock(env.DB, user);
      if (lock.locked) return { errorRes: jsonErr(lock.message, 403, { lock }) };
      return { user };
    };

    // ==================== 6. AUTHENTICATION, REFERRAL LOOKUP & ONBOARDING ====================
    if (url.pathname === "/auth/google" && request.method === "GET") {
      if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
        return withCors(Response.redirect(`${url.origin}/?auth_error=missing_config`, 302));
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

    if (url.pathname === "/auth/google/callback" && request.method === "GET") {
      const error = url.searchParams.get("error");
      if (error) {
        return withCors(Response.redirect(`${url.origin}/?auth_error=cancelled`, 302));
      }
      const code = url.searchParams.get("code");
      if (!code || !env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
        return withCors(Response.redirect(`${url.origin}/?auth_error=oauth_failed`, 302));
      }

      try {
        const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            code,
            client_id: String(env.GOOGLE_CLIENT_ID).trim(),
            client_secret: String(env.GOOGLE_CLIENT_SECRET).trim(),
            redirect_uri: `${url.origin}/auth/google/callback`,
            grant_type: "authorization_code"
          })
        });
        const tokenData = await tokenRes.json();
        if (!tokenData.access_token) {
          return withCors(Response.redirect(`${url.origin}/?auth_error=oauth_failed`, 302));
        }

        const userRes = await fetch("https://www.googleapis.com/oauth2/v2/userinfo", {
          headers: { Authorization: `Bearer ${tokenData.access_token}` }
        });
        const googleUser = await userRes.json();
        const email = String(googleUser.email || "").trim().toLowerCase();
        if (!email) {
          return withCors(Response.redirect(`${url.origin}/?auth_error=oauth_failed`, 302));
        }

        const googlePicture = String(googleUser.picture || "").trim();
        const googleName = String(googleUser.name || email.split("@")[0] || "Thành viên").trim();
        const userKey = email;

        if (env.DB) {
          await ensureSchema(env.DB);
          const existing = await safeFirst(
            env.DB,
            `SELECT * FROM user_profiles WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 LIMIT 1`,
            [userKey]
          );

          if (existing && Number(existing.permanently_banned || 0) === 1) {
            return withCors(Response.redirect(`${url.origin}/?auth_error=banned`, 302));
          }

          if (existing && Number(existing.onboarding_completed || 0) === 1 && existing.username) {
            const hydrated = formatPublicAuthor(existing);
            const sessionCookie = await buildSessionCookie({
              ...hydrated,
              exp: Date.now() + 7 * 86400000
            });
            const h = new Headers({ Location: `${url.origin}/#/feed` });
            h.append("Set-Cookie", sessionCookie);
            h.append("Set-Cookie", clearOnboardingCookie());
            return withCors(new Response(null, { status: 302, headers: h }));
          }
        }

        const onboardingCookie = await buildOnboardingCookie({
          id: String(googleUser.id || (await makeStableUserId(userKey))),
          email,
          name: googleName,
          picture: googlePicture,
          exp: Date.now() + 30 * 60 * 1000
        });
        const h = new Headers({ Location: `${url.origin}/` });
        h.append("Set-Cookie", onboardingCookie);
        h.append("Set-Cookie", clearSessionCookie());
        return withCors(new Response(null, { status: 302, headers: h }));
      } catch {
        return withCors(Response.redirect(`${url.origin}/?auth_error=oauth_failed`, 302));
      }
    }

    if (
      (url.pathname === "/auth/logout" || url.pathname === "/api/auth/logout") &&
      (request.method === "POST" || request.method === "GET")
    ) {
      return withCors(
        new Response(JSON.stringify({ ok: true, authenticated: false, loggedOut: true, user: null }), {
          status: 200,
          headers: appendCookiesHeader([clearSessionCookie(), clearOnboardingCookie()])
        })
      );
    }

    if (url.pathname === "/api/auth/me" && request.method === "GET") {
      const user = await getCurrentUser();
      if (user) {
        await touchPresence(user);
        const lock = await checkAccountLock(env.DB, user);
        return jsonOk({ authenticated: true, user, lock });
      }

      const pendingOnboarding = await readSignedCookie("nsdn_onboarding");
      if (pendingOnboarding?.email) {
        return jsonOk({
          authenticated: false,
          onboardingRequired: true,
          googleProfile: {
            email: pendingOnboarding.email,
            name: pendingOnboarding.name || "",
            picture: pendingOnboarding.picture || ""
          }
        });
      }

      return jsonOk({ authenticated: false, user: null });
    }

    // Lookup referral code during registration
    if (url.pathname === "/api/referrals/lookup" && request.method === "GET") {
      const code = String(url.searchParams.get("code") || "").trim().toUpperCase();
      if (!code) return jsonOk({ ok: true, found: false });
      if (!env.DB) return jsonOk({ ok: true, found: false });

      await ensureSchema(env.DB);
      const row = await safeFirst(
        env.DB,
        `SELECT * FROM referral_codes WHERE UPPER(code) = ?1 LIMIT 1`,
        [code]
      );
      if (!row) {
        return jsonOk({ ok: true, found: false, message: "Mã giới thiệu không tồn tại hoặc đã bị xóa." });
      }
      return jsonOk({
        ok: true,
        found: true,
        referral: {
          code: row.code,
          referrerName: row.referrer_name,
          privilegeText: row.privilege_text,
          accountTier: row.account_tier,
          accountTierLabel: formatAccountTierLabel(row.account_tier)
        }
      });
    }

    if (url.pathname === "/api/users/check-username" && request.method === "GET") {
      const raw = String(url.searchParams.get("u") || "").trim().toLowerCase();
      if (!/^[a-z0-9_]{3,24}$/.test(raw)) {
        return jsonOk({
          ok: true,
          valid: false,
          available: false,
          message: "Username phải dài 3–24 ký tự, chỉ gồm chữ thường (a-z), số (0-9) và dấu gạch dưới (_)."
        });
      }

      const reserved = new Set(["me", "admin", "root", "system", "support", "help", "api", "auth"]);
      if (reserved.has(raw)) {
        return jsonOk({ ok: true, valid: false, available: false, message: "Username này thuộc hệ thống, vui lòng chọn tên khác." });
      }

      if (env.DB) {
        await ensureSchema(env.DB);
        const taken = await safeFirst(
          env.DB,
          `SELECT user_key FROM user_profiles WHERE LOWER(username) = ?1 LIMIT 1`,
          [raw]
        );
        if (taken) {
          return jsonOk({ ok: true, valid: true, available: false, message: `@${raw} đã có người sử dụng.` });
        }
      }

      return jsonOk({ ok: true, valid: true, available: true, message: `@${raw} khả dụng!` });
    }

    if (url.pathname === "/api/auth/onboarding" && request.method === "POST") {
      const pending = await readSignedCookie("nsdn_onboarding");
      if (!pending?.email) {
        return jsonErr("Phiên xác thực Google đã hết hạn. Vui lòng đăng nhập lại.", 401);
      }

      const body = await request.json().catch(() => ({}));
      const displayName = String(body.displayName || "").trim();
      const username = String(body.username || "").trim().toLowerCase();
      const avatar = String(body.avatar || pending.picture || "").trim();
      const referralCodeInput = String(body.referralCode || "").trim().toUpperCase();

      if (displayName.length < 2 || displayName.length > 40) {
        return jsonErr("Tên hiển thị phải từ 2 đến 40 ký tự.", 400);
      }
      if (!/^[a-z0-9_]{3,24}$/.test(username)) {
        return jsonErr("Username không hợp lệ (3–24 ký tự a-z, 0-9, _).", 400);
      }

      const textCheck = await inspectTextViolation(env.DB, null, `${displayName} ${username}`, "post");
      if (textCheck.verdict === "profanity") {
        return jsonErr("Tên hiển thị hoặc username chứa từ ngữ không phù hợp.", 400);
      }

      if (avatar) {
        const nsfw = await inspectMedia18Plus({ mediaUrl: avatar });
        if (nsfw.is18Plus) return jsonErr("Ảnh đại diện không hợp lệ.", 400);
      }

      const userKey = String(pending.email).trim().toLowerCase();
      const stableId = await makeStableUserId(userKey);
      const isAdm = isAdminEmail(userKey);
      const role = isAdm ? "admin" : "member";
      const badge = isAdm ? "Quản trị viên" : "Thành viên";
      const nowIso = new Date().toISOString();

      let refCode = "";
      let refName = "";
      let refTier = "";
      let refPrivilege = "";

      if (env.DB) {
        await ensureSchema(env.DB);
        const dup = await safeFirst(
          env.DB,
          `SELECT user_key FROM user_profiles WHERE LOWER(username) = ?1 AND LOWER(user_key) != ?2 LIMIT 1`,
          [username, userKey]
        );
        if (dup) return jsonErr(`Username @${username} đã có người sử dụng.`, 409);

        if (referralCodeInput) {
          const refRow = await safeFirst(
            env.DB,
            `SELECT * FROM referral_codes WHERE UPPER(code) = ?1 LIMIT 1`,
            [referralCodeInput]
          );
          if (!refRow) {
            return jsonErr("Mã giới thiệu không hợp lệ hoặc đã bị xóa. Vui lòng kiểm tra lại hoặc xóa trống.", 400);
          }
          refCode = String(refRow.code || "");
          refName = String(refRow.referrer_name || "");
          refTier = String(refRow.account_tier || "normal");
          refPrivilege = String(refRow.privilege_text || "");
        }

        const writeRes = await runWithError(
          env.DB,
          `INSERT INTO user_profiles (
             user_key, id, email, username, name, bio, picture, cover, badge, role,
             referral_code, referrer_name, account_tier, privilege_text,
             onboarding_completed, last_seen_at, created_at, updated_at
           )
           VALUES (?1, ?2, ?3, ?4, ?5, '', ?6, 'from-brand-500 to-sunset-500', ?7, ?8, ?9, ?10, ?11, ?12, 1, ?13, ?14, ?14)
           ON CONFLICT(user_key) DO UPDATE SET
             id = excluded.id,
             username = excluded.username,
             name = excluded.name,
             picture = CASE WHEN excluded.picture != '' THEN excluded.picture ELSE user_profiles.picture END,
             role = excluded.role,
             badge = excluded.badge,
             referral_code = excluded.referral_code,
             referrer_name = excluded.referrer_name,
             account_tier = excluded.account_tier,
             privilege_text = excluded.privilege_text,
             onboarding_completed = 1,
             last_seen_at = excluded.last_seen_at,
             updated_at = excluded.updated_at`,
          [
            userKey,
            stableId,
            userKey,
            username,
            displayName,
            avatar,
            badge,
            role,
            refCode,
            refName,
            refTier,
            refPrivilege,
            Date.now(),
            nowIso
          ]
        );
        if (!writeRes.ok) return jsonErr(`Không thể lưu hồ sơ: ${writeRes.error}`, 500);
      }

      const userObj = {
        id: stableId,
        userKey,
        email: userKey,
        username,
        handle: username,
        displayName,
        name: displayName,
        avatar,
        picture: avatar,
        badge,
        role,
        bio: "",
        cover: "from-brand-500 to-sunset-500",
        pinnedPostId: null,
        referralCode: refCode,
        referrerName: refName,
        accountTier: refTier,
        accountTierLabel: formatAccountTierLabel(refTier),
        privilegeText: refPrivilege,
        canManageReferrals: STRICT_ADMIN_EMAILS.includes(userKey),
        isAdmin: isAdm
      };

      const sessionCookie = await buildSessionCookie({ ...userObj, exp: Date.now() + 7 * 86400000 });
      return withCors(
        new Response(JSON.stringify({ ok: true, user: userObj }), {
          status: 200,
          headers: appendCookiesHeader([sessionCookie, clearOnboardingCookie()])
        })
      );
    }

    // ==================== 7. MEDIA UPLOAD & SERVING ====================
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
        if (!row?.base64_data) return withCors(new Response("Không tìm thấy ảnh.", { status: 404 }));
        const bin = atob(row.base64_data);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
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

    if (
      (url.pathname === "/api/upload" || url.pathname === "/api/media") &&
      request.method === "POST"
    ) {
      let user = await getCurrentUser();
      let actorKey = getUserKey(user);
      if (!user) {
        const pending = await readSignedCookie("nsdn_onboarding");
        if (!pending?.email) return jsonErr("Bạn cần đăng nhập Google trước khi tải ảnh.", 401);
        actorKey = String(pending.email).trim().toLowerCase();
      } else {
        const lock = await checkAccountLock(env.DB, user);
        if (lock.locked) return jsonErr(lock.message, 403, { lock });
      }

      try {
        const contentType = request.headers.get("Content-Type") || "";
        const items = [];

        if (contentType.includes("multipart/form-data")) {
          const formData = await request.formData();
          for (const [, value] of formData.entries()) {
            if (value && typeof value.arrayBuffer === "function") {
              const maxBytes = bucket ? 8 * 1024 * 1024 : 1.5 * 1024 * 1024;
              if (value.size > maxBytes) {
                return jsonErr(
                  bucket ? "Mỗi ảnh tải lên tối đa 8MB." : "Chưa gắn R2 nên mỗi ảnh tải lên tối đa 1.5MB.",
                  400
                );
              }
              items.push({
                mimeType: value.type || "image/jpeg",
                bytes: new Uint8Array(await value.arrayBuffer())
              });
            }
          }
        } else {
          const body = await request.json().catch(() => ({}));
          const rawData = String(body.image || body.url || body.dataUrl || body.base64 || "").trim();
          const match = rawData.match(/^data:([^;]+);base64,(.+)$/);
          if (match) {
            const bin = atob(match[2]);
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
            items.push({ mimeType: match[1] || "image/jpeg", bytes });
          }
        }

        if (items.length === 0) return jsonErr("Không tìm thấy tệp ảnh tải lên.", 400);

        const uploadedUrls = [];
        for (const item of items.slice(0, 4)) {
          if (!item.bytes || item.bytes.length === 0) continue;
          const nsfw = await inspectMedia18Plus({ mimeType: item.mimeType, bytes: item.bytes });
          if (nsfw.is18Plus) {
            if (user) {
              const punished = await applyPunishment(
                env.DB,
                user,
                "nsfw_media",
                "Ảnh/video 18+ đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 5 tháng."
              );
              return jsonErr(punished.message, 403, { punishment: punished });
            }
            return jsonErr("Ảnh tải lên vi phạm quy định nội dung 18+.", 403);
          }

          const ext = item.mimeType.includes("png")
            ? "png"
            : item.mimeType.includes("webp")
            ? "webp"
            : item.mimeType.includes("gif")
            ? "gif"
            : "jpg";
          const mediaKey = `${Date.now().toString(36)}-${crypto.randomUUID().slice(0, 8)}.${ext}`;
          const mediaUrl = `/api/media/${mediaKey}`;

          if (bucket) {
            await bucket.put(mediaKey, item.bytes, { httpMetadata: { contentType: item.mimeType } });
          } else if (env.DB) {
            await ensureSchema(env.DB);
            await safeRun(
              env.DB,
              `INSERT INTO media_assets (media_key, mime_type, base64_data, owner_key, created_at)
               VALUES (?1, ?2, ?3, ?4, ?5)`,
              [mediaKey, item.mimeType, bytesToBase64(item.bytes), actorKey, new Date().toISOString()]
            );
          } else {
            return jsonErr("Chưa cấu hình kho lưu trữ ảnh.", 500);
          }

          uploadedUrls.push(mediaUrl);
        }

        return jsonOk({
          ok: true,
          urls: uploadedUrls,
          url: uploadedUrls[0] || ""
        });
      } catch (err) {
        return jsonErr(`Lỗi tải ảnh: ${String(err)}`, 500);
      }
    }

    // ==================== 8. POSTS CRUD, INTERACTIONS, POLLS & COMMENTS ====================
    if (url.pathname === "/api/posts" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const mode = url.searchParams.get("mode") || "for_you";
      const tag = url.searchParams.get("tag") || "";
      const q = url.searchParams.get("q") || "";
      const onlySaved =
        url.searchParams.get("saved") === "1" ||
        url.searchParams.get("saved") === "true" ||
        url.searchParams.get("bookmarked") === "true";

      try {
        const posts = await loadEnrichedPosts(currentUser, { mode, tag, q, onlySaved });
        return jsonOk({ ok: true, posts });
      } catch (err) {
        return jsonErr(String(err), 500, { posts: [] });
      }
    }

    if (url.pathname === "/api/posts" && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const body = await request.json().catch(() => ({}));
      const content = String(body.content || body.text || "").trim();
      const visibility = body.visibility === "followers" ? "followers" : "public";
      const rawImages = Array.isArray(body.images)
        ? body.images
        : body.image_url || body.imageUrl
        ? [body.image_url || body.imageUrl]
        : [];
      const images = rawImages.map((u) => String(u || "").trim()).filter(Boolean).slice(0, 4);

      const rawPoll = body.poll && typeof body.poll === "object" ? body.poll : null;
      const pollQuestion = String(rawPoll?.question || body.poll_question || "").trim();
      const rawPollOpts = Array.isArray(rawPoll?.options)
        ? rawPoll.options
        : Array.isArray(body.poll_options)
        ? body.poll_options
        : [];
      const pollOptions = rawPollOpts
        .map((o, idx) => ({
          id: typeof o === "object" && o?.id ? String(o.id) : `opt_${Date.now()}_${idx}`,
          text: String(typeof o === "string" ? o : o?.text || o?.label || "").trim()
        }))
        .filter((o) => o.text)
        .slice(0, 4);

      if (!content && images.length === 0 && pollOptions.length < 2) {
        return jsonErr("Vui lòng nhập nội dung, chọn ảnh hoặc tạo thăm dò ý kiến.", 400);
      }
      if (content.length > 3000) return jsonErr("Nội dung bài viết tối đa 3000 ký tự.", 400);

      for (const img of images) {
        const mediaCheck = await inspectMedia18Plus({ mediaUrl: img });
        if (mediaCheck.is18Plus) {
          for (const u of images) await deleteMediaEverywhere(u);
          const punished = await applyPunishment(
            env.DB,
            user,
            "nsfw_media",
            "Ảnh/video 18+ trong bài viết đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 5 tháng."
          );
          return jsonErr(punished.message, 403, { punishment: punished });
        }
      }

      const textCheck = await inspectTextViolation(
        env.DB,
        user,
        [content, pollQuestion, ...pollOptions.map((o) => o.text)].filter(Boolean).join(" | "),
        "post"
      );
      if (textCheck.verdict === "profanity") {
        for (const u of images) await deleteMediaEverywhere(u);
        const punished = await applyPunishment(
          env.DB,
          user,
          "profanity",
          "Bài viết chứa từ ngữ thô tục đã bị chặn ngay lập tức. Tài khoản bị khóa mọi thao tác trong 1 ngày."
        );
        return jsonErr(punished.message, 403, { punishment: punished });
      }
      if (textCheck.verdict === "spam") {
        const punished = await applyPunishment(env.DB, user, "spam");
        return jsonErr(punished.message, 429, { punishment: punished });
      }

      await ensureSchema(env.DB);
      const postId = crypto.randomUUID();
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();

      const insertRes = await runWithError(
        env.DB,
        `INSERT INTO posts (
           id, content, image_url, images_json, author_id, author_key, author_name, author_email, author_picture,
           visibility, created_at, created_ts, likes_count, reposts_count, comments_count,
           poll_question, poll_options_json, pinned_comment_id, status
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, 0, 0, ?13, ?14, '', 'approved')`,
        [
          postId,
          content,
          images[0] || "",
          JSON.stringify(images),
          user.id,
          user.userKey,
          user.displayName,
          user.email,
          user.avatar,
          visibility,
          nowIso,
          nowMs,
          pollQuestion,
          JSON.stringify(pollOptions)
        ]
      );
      if (!insertRes.ok) return jsonErr(`Không thể lưu bài viết: ${insertRes.error}`, 500);

      const mentions = Array.from(new Set(content.match(/@([a-zA-Z0-9_]+)/g) || []));
      for (const m of mentions) {
        const uname = m.slice(1).toLowerCase();
        const targetProf = await resolveProfileByAny(env.DB, uname);
        if (targetProf?.user_key) {
          await createNotification({
            recipientKey: targetProf.user_key,
            actor: user,
            type: "mention",
            text: "đã nhắc đến bạn trong một bài viết",
            targetId: postId
          });
        }
      }

      const posts = await loadEnrichedPosts(user, {});
      const created = posts.find((p) => p.id === postId) || null;
      return jsonOk({ ok: true, post: created }, 201);
    }

    const singlePostMatch = url.pathname.match(/^\/api\/posts\/([^/]+)$/);
    if (singlePostMatch && request.method === "PUT") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const postId = decodeURIComponent(singlePostMatch[1]);
      await ensureSchema(env.DB);
      const row = await safeFirst(env.DB, `SELECT * FROM posts WHERE id = ?1 LIMIT 1`, [postId]);
      if (!row) return jsonErr("Không tìm thấy bài viết.", 404);

      const isOwner =
        (row.author_key && row.author_key.toLowerCase() === user.userKey) ||
        (row.author_email && row.author_email.toLowerCase() === user.userKey) ||
        row.author_id === user.id;
      if (!isOwner && user.role !== "admin") {
        return jsonErr("Bạn chỉ có thể chỉnh sửa bài viết của chính mình.", 403);
      }

      const body = await request.json().catch(() => ({}));
      const content = String(body.content ?? row.content ?? "").trim();
      const visibility = body.visibility === "followers" ? "followers" : "public";
      const images = Array.isArray(body.images)
        ? body.images.map((u) => String(u || "").trim()).filter(Boolean).slice(0, 4)
        : [];

      if (!content && images.length === 0) return jsonErr("Nội dung bài viết không được để trống.", 400);

      for (const img of images) {
        const mediaCheck = await inspectMedia18Plus({ mediaUrl: img });
        if (mediaCheck.is18Plus) {
          const punished = await applyPunishment(env.DB, user, "nsfw_media");
          return jsonErr(punished.message, 403, { punishment: punished });
        }
      }

      const textCheck = await inspectTextViolation(env.DB, user, content, "post");
      if (textCheck.verdict === "profanity") {
        const punished = await applyPunishment(env.DB, user, "profanity");
        return jsonErr(punished.message, 403, { punishment: punished });
      }

      await safeRun(
        env.DB,
        `UPDATE posts SET content = ?1, image_url = ?2, images_json = ?3, visibility = ?4 WHERE id = ?5`,
        [content, images[0] || "", JSON.stringify(images), visibility, postId]
      );

      const posts = await loadEnrichedPosts(user, {});
      return jsonOk({ ok: true, post: posts.find((p) => p.id === postId) || null });
    }

    if (singlePostMatch && request.method === "DELETE") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const postId = decodeURIComponent(singlePostMatch[1]);
      await ensureSchema(env.DB);
      const row = await safeFirst(env.DB, `SELECT * FROM posts WHERE id = ?1 LIMIT 1`, [postId]);
      if (!row) return jsonErr("Không tìm thấy bài viết.", 404);

      const isOwner =
        (row.author_key && row.author_key.toLowerCase() === user.userKey) ||
        (row.author_email && row.author_email.toLowerCase() === user.userKey) ||
        row.author_id === user.id;
      if (!isOwner && user.role !== "admin") {
        return jsonErr("Bạn chỉ có thể xóa bài viết của chính mình.", 403);
      }

      let imgs = [];
      try {
        const parsed = JSON.parse(row.images_json || "[]");
        if (Array.isArray(parsed)) imgs = parsed;
      } catch {}
      if (row.image_url && !imgs.includes(row.image_url)) imgs.push(row.image_url);
      for (const img of imgs) await deleteMediaEverywhere(img);

      await safeRun(env.DB, `UPDATE user_profiles SET pinned_post_id = '' WHERE pinned_post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM comments WHERE post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM post_reactions WHERE post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM poll_votes WHERE post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM reports WHERE target_post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM posts WHERE id = ?1`, [postId]);

      return jsonOk({ ok: true, deleted: true, postId });
    }

    const reactionMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/(like|repost|bookmark|save)$/);
    if (reactionMatch && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const postId = decodeURIComponent(reactionMatch[1]);
      const rawType = reactionMatch[2].toLowerCase();
      const reactionType = rawType === "save" ? "bookmark" : rawType;

      await ensureSchema(env.DB);
      const postRow = await safeFirst(
        env.DB,
        `SELECT id, author_key, author_email FROM posts WHERE id = ?1 LIMIT 1`,
        [postId]
      );
      if (!postRow) return jsonErr("Không tìm thấy bài viết.", 404);

      const existing = await safeFirst(
        env.DB,
        `SELECT id FROM post_reactions WHERE post_id = ?1 AND LOWER(user_key) = ?2 AND reaction_type = ?3 LIMIT 1`,
        [postId, user.userKey, reactionType]
      );

      let active = false;
      if (existing?.id) {
        await safeRun(env.DB, `DELETE FROM post_reactions WHERE id = ?1`, [existing.id]);
      } else {
        await safeRun(
          env.DB,
          `INSERT INTO post_reactions (id, post_id, user_key, user_id, reaction_type, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
          [crypto.randomUUID(), postId, user.userKey, user.id, reactionType, new Date().toISOString()]
        );
        active = true;
      }

      const countRow = await safeFirst(
        env.DB,
        `SELECT COUNT(*) AS total FROM post_reactions WHERE post_id = ?1 AND reaction_type = ?2`,
        [postId, reactionType]
      );
      const count = Number(countRow?.total || 0);

      if (reactionType === "like") {
        await safeRun(env.DB, `UPDATE posts SET likes_count = ?1 WHERE id = ?2`, [count, postId]);
      } else if (reactionType === "repost") {
        await safeRun(env.DB, `UPDATE posts SET reposts_count = ?1 WHERE id = ?2`, [count, postId]);
      }

      const ownerKey = String(postRow.author_key || postRow.author_email || "").toLowerCase();
      if (active && ownerKey && (reactionType === "like" || reactionType === "repost")) {
        await createNotification({
          recipientKey: ownerKey,
          actor: user,
          type: reactionType,
          text: reactionType === "like" ? "đã thích bài viết của bạn" : "đã chia sẻ lại bài viết của bạn",
          targetId: postId
        });
      }

      return jsonOk({
        ok: true,
        postId,
        type: reactionType,
        active,
        liked: reactionType === "like" ? active : undefined,
        reposted: reactionType === "repost" ? active : undefined,
        bookmarked: reactionType === "bookmark" ? active : undefined,
        count
      });
    }

    const pollVoteMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/(?:poll\/)?vote$/);
    if (pollVoteMatch && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const postId = decodeURIComponent(pollVoteMatch[1]);
      const body = await request.json().catch(() => ({}));
      const rawOptionId = String(body.optionId ?? body.option_id ?? "").trim();

      await ensureSchema(env.DB);
      const postRow = await safeFirst(env.DB, `SELECT poll_options_json FROM posts WHERE id = ?1 LIMIT 1`, [postId]);
      if (!postRow) return jsonErr("Không tìm thấy bài viết.", 404);

      let opts = [];
      try { opts = JSON.parse(postRow.poll_options_json || "[]"); } catch {}
      if (!Array.isArray(opts) || opts.length === 0) return jsonErr("Bài viết không có thăm dò ý kiến.", 400);

      let matchedIndex = -1;
      let matchedId = "";
      if (rawOptionId) {
        matchedIndex = opts.findIndex((o, idx) => {
          const oid = typeof o === "object" && o?.id ? String(o.id) : `opt_${idx}`;
          return oid === rawOptionId;
        });
        if (matchedIndex >= 0) matchedId = rawOptionId;
      }
      if (matchedIndex < 0) {
        const idxNum = Number(body.optionIndex ?? body.option_index ?? body.index ?? -1);
        if (Number.isInteger(idxNum) && idxNum >= 0 && idxNum < opts.length) {
          matchedIndex = idxNum;
          const o = opts[idxNum];
          matchedId = typeof o === "object" && o?.id ? String(o.id) : `opt_${idxNum}`;
        }
      }
      if (matchedIndex < 0) return jsonErr("Lựa chọn bình chọn không hợp lệ.", 400);

      const existing = await safeFirst(
        env.DB,
        `SELECT id, option_index, option_id FROM poll_votes WHERE post_id = ?1 AND LOWER(user_key) = ?2 LIMIT 1`,
        [postId, user.userKey]
      );

      if (existing?.id) {
        const sameChoice = existing.option_id
          ? existing.option_id === matchedId
          : Number(existing.option_index) === matchedIndex;
        if (sameChoice) {
          await safeRun(env.DB, `DELETE FROM poll_votes WHERE id = ?1`, [existing.id]);
        } else {
          await safeRun(
            env.DB,
            `UPDATE poll_votes SET option_index = ?1, option_id = ?2 WHERE id = ?3`,
            [matchedIndex, matchedId, existing.id]
          );
        }
      } else {
        await safeRun(
          env.DB,
          `INSERT INTO poll_votes (id, post_id, user_key, user_id, option_index, option_id, created_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
          [crypto.randomUUID(), postId, user.userKey, user.id, matchedIndex, matchedId, new Date().toISOString()]
        );
      }

      const posts = await loadEnrichedPosts(user, {});
      const updated = posts.find((p) => p.id === postId) || null;
      return jsonOk({ ok: true, poll: updated?.poll || null, post: updated });
    }

    const pinPostMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/pin$/);
    if (pinPostMatch && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const postId = decodeURIComponent(pinPostMatch[1]);
      await ensureSchema(env.DB);
      const postRow = await safeFirst(
        env.DB,
        `SELECT id, author_key, author_email, author_id FROM posts WHERE id = ?1 LIMIT 1`,
        [postId]
      );
      if (!postRow) return jsonErr("Không tìm thấy bài viết.", 404);
      const isOwner =
        (postRow.author_key && postRow.author_key.toLowerCase() === user.userKey) ||
        postRow.author_id === user.id;
      if (!isOwner) return jsonErr("Bạn chỉ có thể ghim bài viết của chính mình.", 403);

      const prof = await safeFirst(
        env.DB,
        `SELECT pinned_post_id FROM user_profiles WHERE LOWER(user_key) = ?1 LIMIT 1`,
        [user.userKey]
      );
      const nextPinned = prof?.pinned_post_id === postId ? "" : postId;
      await safeRun(env.DB, `UPDATE user_profiles SET pinned_post_id = ?1 WHERE LOWER(user_key) = ?2`, [
        nextPinned,
        user.userKey
      ]);

      return jsonOk({ ok: true, pinnedPostId: nextPinned || null });
    }

    const postCommentsMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/comments$/);
    if (postCommentsMatch && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const postId = decodeURIComponent(postCommentsMatch[1]);
      if (!env.DB) return jsonOk({ ok: true, comments: [], post: null });
      await ensureSchema(env.DB);

      const profiles = await loadAllProfiles(env.DB);
      const posts = await loadEnrichedPosts(currentUser, {});
      const post = posts.find((p) => p.id === postId) || null;

      const rows = await safeAll(
        env.DB,
        `SELECT * FROM comments WHERE post_id = ?1 ORDER BY rowid ASC`,
        [postId]
      );

      const comments = rows.map((c) => {
        const cKey = String(c.author_key || c.author_email || "").trim().toLowerCase();
        const prof = profiles.byKey.get(cKey) || profiles.byId.get(String(c.author_id || "").toLowerCase());
        const author = formatPublicAuthor(prof, {
          id: c.author_id || cKey,
          userKey: cKey,
          email: c.author_email,
          name: c.author_name,
          picture: c.author_picture
        });
        return {
          id: c.id,
          postId: c.post_id,
          parentId: String(c.parent_id || "") || null,
          content: String(c.content || ""),
          authorId: author.id,
          author,
          createdAt: toTs(Number(c.created_ts) || c.created_at)
        };
      });

      return jsonOk({ ok: true, comments, post });
    }

    if (postCommentsMatch && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const postId = decodeURIComponent(postCommentsMatch[1]);
      const body = await request.json().catch(() => ({}));
      const content = String(body.content || body.text || "").trim();
      const parentId = String(body.parentId || body.parent_id || "").trim();

      if (!content) return jsonErr("Nội dung bình luận không được để trống.", 400);
      if (content.length > 1500) return jsonErr("Bình luận tối đa 1500 ký tự.", 400);

      const textCheck = await inspectTextViolation(env.DB, user, content, "comment");
      if (textCheck.verdict === "profanity") {
        const punished = await applyPunishment(
          env.DB,
          user,
          "profanity",
          "Bình luận thô tục đã bị chặn ngay lập tức. Tài khoản bị khóa mọi thao tác trong 1 ngày."
        );
        return jsonErr(punished.message, 403, { punishment: punished });
      }
      if (textCheck.verdict === "spam") {
        const punished = await applyPunishment(env.DB, user, "spam");
        return jsonErr(punished.message, 429, { punishment: punished });
      }

      await ensureSchema(env.DB);
      const postRow = await safeFirst(
        env.DB,
        `SELECT id, author_key, author_email FROM posts WHERE id = ?1 LIMIT 1`,
        [postId]
      );
      if (!postRow) return jsonErr("Không tìm thấy bài viết.", 404);

      const commentId = crypto.randomUUID();
      const nowMs = Date.now();
      const nowIso = new Date(nowMs).toISOString();

      await safeRun(
        env.DB,
        `INSERT INTO comments (id, post_id, parent_id, content, author_id, author_key, author_name, author_email, author_picture, created_at, created_ts)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`,
        [
          commentId,
          postId,
          parentId,
          content,
          user.id,
          user.userKey,
          user.displayName,
          user.email,
          user.avatar,
          nowIso,
          nowMs
        ]
      );

      const countRow = await safeFirst(env.DB, `SELECT COUNT(*) AS total FROM comments WHERE post_id = ?1`, [postId]);
      const commentCount = Number(countRow?.total || 0);
      await safeRun(env.DB, `UPDATE posts SET comments_count = ?1 WHERE id = ?2`, [commentCount, postId]);

      const postOwnerKey = String(postRow.author_key || postRow.author_email || "").toLowerCase();
      if (postOwnerKey) {
        await createNotification({
          recipientKey: postOwnerKey,
          actor: user,
          type: "comment",
          text: `đã bình luận: "${content.slice(0, 50)}"`,
          targetId: postId
        });
      }

      if (parentId) {
        const parentRow = await safeFirst(
          env.DB,
          `SELECT author_key, author_email FROM comments WHERE id = ?1 LIMIT 1`,
          [parentId]
        );
        const parentOwnerKey = String(parentRow?.author_key || parentRow?.author_email || "").toLowerCase();
        if (parentOwnerKey && parentOwnerKey !== postOwnerKey) {
          await createNotification({
            recipientKey: parentOwnerKey,
            actor: user,
            type: "comment",
            text: `đã trả lời bình luận của bạn: "${content.slice(0, 50)}"`,
            targetId: postId
          });
        }
      }

      return jsonOk(
        {
          ok: true,
          comment: {
            id: commentId,
            postId,
            parentId: parentId || null,
            content,
            authorId: user.id,
            author: user,
            createdAt: nowMs
          },
          commentCount
        },
        201
      );
    }

    const pinCommentMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/pin-comment$/);
    if (pinCommentMatch && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const postId = decodeURIComponent(pinCommentMatch[1]);
      const body = await request.json().catch(() => ({}));
      const commentId = String(body.commentId || "").trim();

      await ensureSchema(env.DB);
      const postRow = await safeFirst(
        env.DB,
        `SELECT id, author_key, author_id, pinned_comment_id FROM posts WHERE id = ?1 LIMIT 1`,
        [postId]
      );
      if (!postRow) return jsonErr("Không tìm thấy bài viết.", 404);
      const isOwner =
        (postRow.author_key && postRow.author_key.toLowerCase() === user.userKey) ||
        postRow.author_id === user.id;
      if (!isOwner) return jsonErr("Chỉ tác giả bài viết mới có thể ghim bình luận.", 403);

      const nextPinned = postRow.pinned_comment_id === commentId ? "" : commentId;
      await safeRun(env.DB, `UPDATE posts SET pinned_comment_id = ?1 WHERE id = ?2`, [nextPinned, postId]);
      return jsonOk({ ok: true, pinnedCommentId: nextPinned || null });
    }

    const deleteCommentMatch = url.pathname.match(/^\/api\/comments\/([^/]+)$/);
    if (deleteCommentMatch && request.method === "DELETE") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const commentId = decodeURIComponent(deleteCommentMatch[1]);
      await ensureSchema(env.DB);
      const row = await safeFirst(env.DB, `SELECT * FROM comments WHERE id = ?1 LIMIT 1`, [commentId]);
      if (!row) return jsonErr("Không tìm thấy bình luận.", 404);

      const postRow = await safeFirst(
        env.DB,
        `SELECT author_key, author_email, author_id, pinned_comment_id FROM posts WHERE id = ?1 LIMIT 1`,
        [row.post_id]
      );

      const isCommentOwner =
        (row.author_key && row.author_key.toLowerCase() === user.userKey) ||
        (row.author_email && row.author_email.toLowerCase() === user.userKey) ||
        row.author_id === user.id;
      const isPostOwner =
        postRow &&
        ((postRow.author_key && postRow.author_key.toLowerCase() === user.userKey) ||
          (postRow.author_email && postRow.author_email.toLowerCase() === user.userKey) ||
          postRow.author_id === user.id);

      if (!isCommentOwner && !isPostOwner && user.role !== "admin") {
        return jsonErr("Bạn không có quyền thu hồi bình luận này.", 403);
      }

      await safeRun(env.DB, `DELETE FROM comments WHERE id = ?1 OR parent_id = ?1`, [commentId]);
      if (postRow?.pinned_comment_id === commentId) {
        await safeRun(env.DB, `UPDATE posts SET pinned_comment_id = '' WHERE id = ?1`, [row.post_id]);
      }

      const countRow = await safeFirst(env.DB, `SELECT COUNT(*) AS total FROM comments WHERE post_id = ?1`, [
        row.post_id
      ]);
      const commentCount = Number(countRow?.total || 0);
      await safeRun(env.DB, `UPDATE posts SET comments_count = ?1 WHERE id = ?2`, [commentCount, row.post_id]);
      return jsonOk({ ok: true, deleted: true, commentCount });
    }

    // ==================== 9. HASHTAGS, SEARCH & USERS ====================
    if (url.pathname === "/api/hashtags/trending" && request.method === "GET") {
      if (!env.DB) return jsonOk({ ok: true, hashtags: [] });
      await ensureSchema(env.DB);
      const rows = await safeAll(
        env.DB,
        `SELECT content FROM posts WHERE COALESCE(status, 'approved') != 'hidden' ORDER BY rowid DESC LIMIT 400`
      );
      const tagMap = new Map();
      for (const r of rows) {
        const matches = String(r.content || "").match(/#[a-zA-Z0-9_À-ỹ]+/g) || [];
        for (const raw of matches) {
          const lower = raw.toLowerCase();
          const entry = tagMap.get(lower) || { tag: raw, count: 0 };
          entry.count += 1;
          tagMap.set(lower, entry);
        }
      }
      const hashtags = Array.from(tagMap.values()).sort((a, b) => b.count - a.count).slice(0, 10);
      return jsonOk({ ok: true, hashtags });
    }

    if (url.pathname === "/api/search" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      const rawQ = String(url.searchParams.get("q") || "").trim();
      const q = rawQ.replace(/^@+/, "").toLowerCase();

      const profiles = await loadAllProfiles(env.DB);
      const { followingKeys, blockedKeys, blockedByKeys } = await getFollowAndBlockSets(env.DB, myKey);

      const matchedUsers = profiles.list
        .filter((p) => {
          if (Number(p.permanently_banned || 0) === 1) return false;
          if (!p.username) return false;
          const pKey = String(p.user_key || "").toLowerCase();
          if (blockedKeys.has(pKey) || blockedByKeys.has(pKey)) return false;
          if (!q) return true;
          return (
            String(p.name || "").toLowerCase().includes(q) ||
            String(p.username || "").toLowerCase().includes(q)
          );
        })
        .slice(0, 20)
        .map((p) => {
          const u = formatPublicAuthor(p);
          return { ...u, isFollowing: followingKeys.has(u.userKey) };
        });

      const postRows = await safeAll(
        env.DB,
        `SELECT content FROM posts WHERE COALESCE(status, 'approved') != 'hidden' ORDER BY rowid DESC LIMIT 300`
      );
      const tagMap = new Map();
      for (const r of postRows) {
        const matches = String(r.content || "").match(/#[a-zA-Z0-9_À-ỹ]+/g) || [];
        for (const raw of matches) {
          const lower = raw.toLowerCase();
          if (!q || lower.includes(q)) {
            const entry = tagMap.get(lower) || { tag: raw, count: 0 };
            entry.count += 1;
            tagMap.set(lower, entry);
          }
        }
      }
      const hashtags = Array.from(tagMap.values()).sort((a, b) => b.count - a.count).slice(0, 6);

      return jsonOk({ ok: true, users: matchedUsers, hashtags });
    }

    if (url.pathname === "/api/users/suggestions" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      const profiles = await loadAllProfiles(env.DB);
      const { followingKeys, blockedKeys, blockedByKeys } = await getFollowAndBlockSets(env.DB, myKey);

      const users = profiles.list
        .filter((p) => {
          const pKey = String(p.user_key || "").toLowerCase();
          if (!pKey || pKey === myKey) return false;
          if (!p.username || Number(p.permanently_banned || 0) === 1) return false;
          if (blockedKeys.has(pKey) || blockedByKeys.has(pKey)) return false;
          return true;
        })
        .slice(0, 20)
        .map((p) => {
          const u = formatPublicAuthor(p);
          return { ...u, isFollowing: followingKeys.has(u.userKey) };
        });

      return jsonOk({ ok: true, users });
    }

    if (url.pathname === "/api/users/me/blocked" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      if (!currentUser) return jsonErr("Bạn cần đăng nhập.", 401);
      if (!env.DB) return jsonOk({ ok: true, users: [] });

      await ensureSchema(env.DB);
      const profiles = await loadAllProfiles(env.DB);
      const rows = await safeAll(
        env.DB,
        `SELECT LOWER(blocked_key) AS bd FROM user_blocks WHERE LOWER(blocker_key) = ?1`,
        [currentUser.userKey]
      );
      const users = rows
        .map((r) => profiles.byKey.get(r.bd))
        .filter(Boolean)
        .map((p) => formatPublicAuthor(p));

      return jsonOk({ ok: true, users });
    }

    if (url.pathname === "/api/users/me/profile" && request.method === "PUT") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const body = await request.json().catch(() => ({}));
      const displayName = String(body.displayName ?? body.name ?? user.displayName).trim();
      const bio = String(body.bio ?? user.bio ?? "").trim();
      const avatar = String(body.avatar ?? body.picture ?? user.avatar ?? "").trim();

      if (displayName.length < 2 || displayName.length > 40) {
        return jsonErr("Tên hiển thị phải từ 2 đến 40 ký tự.", 400);
      }
      if (bio.length > 160) return jsonErr("Tiểu sử tối đa 160 ký tự.", 400);

      if (avatar && avatar !== user.avatar) {
        const nsfw = await inspectMedia18Plus({ mediaUrl: avatar });
        if (nsfw.is18Plus) {
          const punished = await applyPunishment(env.DB, user, "nsfw_media");
          return jsonErr(punished.message, 403, { punishment: punished });
        }
      }

      const textCheck = await inspectTextViolation(env.DB, user, `${displayName} ${bio}`, "post");
      if (textCheck.verdict === "profanity") {
        const punished = await applyPunishment(env.DB, user, "profanity");
        return jsonErr(punished.message, 403, { punishment: punished });
      }

      await ensureSchema(env.DB);
      await safeRun(
        env.DB,
        `UPDATE user_profiles
         SET name = ?1, bio = ?2, picture = CASE WHEN ?3 != '' THEN ?3 ELSE picture END, updated_at = ?4
         WHERE LOWER(user_key) = ?5`,
        [displayName, bio, avatar, new Date().toISOString(), user.userKey]
      );

      // Sync across all existing posts, comments, notifications, direct messages
      await safeRun(
        env.DB,
        `UPDATE posts SET author_name = ?1, author_picture = CASE WHEN ?2 != '' THEN ?2 ELSE author_picture END WHERE LOWER(author_key) = ?3 OR LOWER(author_email) = ?3`,
        [displayName, avatar, user.userKey]
      );
      await safeRun(
        env.DB,
        `UPDATE comments SET author_name = ?1, author_picture = CASE WHEN ?2 != '' THEN ?2 ELSE author_picture END WHERE LOWER(author_key) = ?3 OR LOWER(author_email) = ?3`,
        [displayName, avatar, user.userKey]
      );
      await safeRun(
        env.DB,
        `UPDATE notifications SET actor_name = ?1, actor_picture = CASE WHEN ?2 != '' THEN ?2 ELSE actor_picture END WHERE LOWER(actor_key) = ?3 OR LOWER(actor_email) = ?3`,
        [displayName, avatar, user.userKey]
      );
      await safeRun(
        env.DB,
        `UPDATE direct_messages SET sender_name = ?1, sender_picture = CASE WHEN ?2 != '' THEN ?2 ELSE sender_picture END WHERE LOWER(sender_key) = ?3`,
        [displayName, avatar, user.userKey]
      );

      const updatedUser = {
        ...user,
        displayName,
        name: displayName,
        bio,
        avatar: avatar || user.avatar,
        picture: avatar || user.avatar
      };
      const cookieStr = await buildSessionCookie({ ...updatedUser, exp: Date.now() + 7 * 86400000 });
      return jsonOk({ ok: true, user: updatedUser }, 200, { "Set-Cookie": cookieStr });
    }

    const followMatch = url.pathname.match(/^\/api\/users\/([^/]+)\/follow$/);
    if (followMatch && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const targetProf = await resolveProfileByAny(env.DB, followMatch[1]);
      if (!targetProf) return jsonErr("Không tìm thấy người dùng.", 404);
      const targetKey = String(targetProf.user_key).toLowerCase();
      if (targetKey === user.userKey) return jsonOk({ ok: true, following: false });

      const existing = await safeFirst(
        env.DB,
        `SELECT id FROM user_follows WHERE LOWER(follower_key) = ?1 AND LOWER(target_key) = ?2 LIMIT 1`,
        [user.userKey, targetKey]
      );

      let following = false;
      if (existing?.id) {
        await safeRun(env.DB, `DELETE FROM user_follows WHERE id = ?1`, [existing.id]);
      } else {
        await safeRun(
          env.DB,
          `INSERT INTO user_follows (id, follower_key, target_key, created_at) VALUES (?1, ?2, ?3, ?4)`,
          [crypto.randomUUID(), user.userKey, targetKey, new Date().toISOString()]
        );
        following = true;
        await createNotification({
          recipientKey: targetKey,
          actor: user,
          type: "follow",
          text: "đã bắt đầu theo dõi bạn",
          targetId: ""
        });
      }

      return jsonOk({ ok: true, following });
    }

    const blockMatch = url.pathname.match(/^\/api\/users\/([^/]+)\/block$/);
    if (blockMatch && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const targetProf = await resolveProfileByAny(env.DB, blockMatch[1]);
      if (!targetProf) return jsonErr("Không tìm thấy người dùng.", 404);
      const targetKey = String(targetProf.user_key).toLowerCase();
      if (targetKey === user.userKey) return jsonErr("Không thể tự chặn chính mình.", 400);

      const existing = await safeFirst(
        env.DB,
        `SELECT id FROM user_blocks WHERE LOWER(blocker_key) = ?1 AND LOWER(blocked_key) = ?2 LIMIT 1`,
        [user.userKey, targetKey]
      );

      let blocked = false;
      if (existing?.id) {
        await safeRun(env.DB, `DELETE FROM user_blocks WHERE id = ?1`, [existing.id]);
      } else {
        await safeRun(
          env.DB,
          `INSERT INTO user_blocks (id, blocker_key, blocked_key, created_at) VALUES (?1, ?2, ?3, ?4)`,
          [crypto.randomUUID(), user.userKey, targetKey, new Date().toISOString()]
        );
        await safeRun(
          env.DB,
          `DELETE FROM user_follows WHERE (LOWER(follower_key) = ?1 AND LOWER(target_key) = ?2) OR (LOWER(follower_key) = ?2 AND LOWER(target_key) = ?1)`,
          [user.userKey, targetKey]
        );
        blocked = true;
      }

      return jsonOk({ ok: true, blocked });
    }

    const userProfileMatch = url.pathname.match(/^\/api\/users\/([^/]+)$/);
    if (userProfileMatch && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const prof = await resolveProfileByAny(env.DB, userProfileMatch[1]);
      if (!prof || Number(prof.permanently_banned || 0) === 1) {
        return jsonErr("Không tìm thấy thành viên này.", 404);
      }

      const targetKey = String(prof.user_key).toLowerCase();
      const { followingKeys, blockedKeys } = await getFollowAndBlockSets(env.DB, myKey);

      const fRow = await safeFirst(
        env.DB,
        `SELECT COUNT(*) AS total FROM user_follows WHERE LOWER(target_key) = ?1`,
        [targetKey]
      );
      const fgRow = await safeFirst(
        env.DB,
        `SELECT COUNT(*) AS total FROM user_follows WHERE LOWER(follower_key) = ?1`,
        [targetKey]
      );

      const isBlocked = blockedKeys.has(targetKey);
      const userObj = {
        ...formatPublicAuthor(prof),
        isFollowing: followingKeys.has(targetKey),
        isBlocked,
        followersCount: Number(fRow?.total || 0),
        followingCount: Number(fgRow?.total || 0)
      };

      const posts = isBlocked ? [] : await loadEnrichedPosts(currentUser, { authorKey: targetKey });
      const likedPosts = isBlocked ? [] : await loadEnrichedPosts(currentUser, { likedByUserKey: targetKey });

      return jsonOk({ ok: true, user: userObj, posts, likedPosts });
    }

    // ==================== 10. NOTIFICATIONS ====================
    if (url.pathname === "/api/notifications" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      if (!currentUser || !env.DB) return jsonOk({ ok: true, notifications: [], unreadCount: 0 });

      await ensureSchema(env.DB);
      const profiles = await loadAllProfiles(env.DB);
      const rows = await safeAll(
        env.DB,
        `SELECT * FROM notifications WHERE LOWER(recipient_key) = ?1 ORDER BY rowid DESC LIMIT 60`,
        [currentUser.userKey]
      );

      const groupedMap = new Map();
      let unreadCount = 0;

      for (const n of rows) {
        const isRead = Number(n.is_read || 0) === 1;
        if (!isRead) unreadCount += 1;

        const actorKey = String(n.actor_key || n.actor_email || "").toLowerCase();
        const prof = profiles.byKey.get(actorKey) || profiles.byId.get(String(n.actor_id || "").toLowerCase());
        const actor = formatPublicAuthor(prof, {
          id: n.actor_id || actorKey,
          userKey: actorKey,
          email: n.actor_email,
          name: n.actor_name,
          picture: n.actor_picture
        });

        const groupKey = `${n.type}:${n.target_id || ""}:${isRead ? "1" : "0"}`;
        if (["like", "repost", "follow"].includes(n.type) && groupedMap.has(groupKey)) {
          const g = groupedMap.get(groupKey);
          if (!g.actors.some((a) => a.id === actor.id)) g.actors.push(actor);
          g.notificationIds.push(n.id);
        } else {
          groupedMap.set(groupKey, {
            id: n.id,
            notificationIds: [n.id],
            type: n.type,
            actors: [actor],
            text: String(n.message || ""),
            postId: n.type === "follow" ? null : String(n.target_id || "") || null,
            isRead,
            createdAt: toTs(Number(n.created_ts) || n.created_at)
          });
        }
      }

      return jsonOk({
        ok: true,
        notifications: Array.from(groupedMap.values()),
        unreadCount
      });
    }

    const notifReadMatch = url.pathname.match(/^\/api\/notifications\/([^/]+)\/read$/);
    if (notifReadMatch && request.method === "POST") {
      const currentUser = await getCurrentUser();
      if (!currentUser || !env.DB) return jsonOk({ ok: true });

      const body = await request.json().catch(() => ({}));
      const ids = Array.isArray(body.ids) && body.ids.length
        ? body.ids.map(String)
        : [decodeURIComponent(notifReadMatch[1])];

      await ensureSchema(env.DB);
      for (const nid of ids) {
        await safeRun(
          env.DB,
          `UPDATE notifications SET is_read = 1 WHERE id = ?1 AND LOWER(recipient_key) = ?2`,
          [nid, currentUser.userKey]
        );
      }
      return jsonOk({ ok: true });
    }

    if (
      (url.pathname === "/api/notifications/read-all" || url.pathname === "/api/notifications/read") &&
      request.method === "POST"
    ) {
      const currentUser = await getCurrentUser();
      if (!currentUser || !env.DB) return jsonOk({ ok: true, unreadCount: 0 });
      await ensureSchema(env.DB);
      await safeRun(env.DB, `UPDATE notifications SET is_read = 1 WHERE LOWER(recipient_key) = ?1`, [
        currentUser.userKey
      ]);
      return jsonOk({ ok: true, unreadCount: 0 });
    }

    // ==================== 11. CONVERSATIONS & REALTIME SHIM ====================
    const buildConversationsList = async (currentUser) => {
      if (!currentUser || !env.DB) return [];
      await ensureSchema(env.DB);
      const profiles = await loadAllProfiles(env.DB);
      const { blockedKeys, blockedByKeys } = await getFollowAndBlockSets(env.DB, currentUser.userKey);

      const convRows = await safeAll(
        env.DB,
        `SELECT * FROM conversations WHERE LOWER(user1_key) = ?1 OR LOWER(user2_key) = ?1 ORDER BY updated_at DESC`,
        [currentUser.userKey]
      );

      const msgRows = await safeAll(
        env.DB,
        `SELECT * FROM direct_messages WHERE LOWER(sender_key) = ?1 OR LOWER(recipient_key) = ?1 ORDER BY rowid ASC`,
        [currentUser.userKey]
      );

      const msgsByConv = new Map();
      for (const m of msgRows) {
        const cid = String(m.conversation_id || "");
        if (!cid) continue;
        if (!msgsByConv.has(cid)) msgsByConv.set(cid, []);
        const senderProf = profiles.byKey.get(String(m.sender_key || "").toLowerCase());
        msgsByConv.get(cid).push({
          id: m.id,
          conversationId: cid,
          senderId: senderProf?.id || m.sender_key,
          text: String(m.content || ""),
          image: String(m.image_url || "") || null,
          seen: Number(m.is_seen || 0) === 1,
          createdAt: toTs(Number(m.created_ts) || m.created_at)
        });
      }

      const result = [];
      for (const c of convRows) {
        const u1 = String(c.user1_key || "").toLowerCase();
        const u2 = String(c.user2_key || "").toLowerCase();
        const partnerKey = u1 === currentUser.userKey ? u2 : u1;
        if (!partnerKey || blockedKeys.has(partnerKey) || blockedByKeys.has(partnerKey)) continue;

        const partnerProf = profiles.byKey.get(partnerKey);
        if (!partnerProf || Number(partnerProf.permanently_banned || 0) === 1) continue;
        const partner = formatPublicAuthor(partnerProf);
        const messages = msgsByConv.get(c.id) || [];
        const lastMessage = messages.length ? messages[messages.length - 1] : null;
        const unreadCount = messages.filter((m) => m.senderId !== currentUser.id && !m.seen).length;
        result.push({
          id: c.id,
          partner,
          messages,
          lastMessage,
          unreadCount
        });
      }
      return result;
    };

    if (url.pathname === "/api/conversations" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      if (!currentUser) return jsonErr("Bạn cần đăng nhập.", 401);
      const conversations = await buildConversationsList(currentUser);
      return jsonOk({ ok: true, conversations });
    }

    if (url.pathname === "/api/conversations/start" && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const body = await request.json().catch(() => ({}));
      const partnerProf = await resolveProfileByAny(env.DB, body.partnerId || body.userId || body.username);
      if (!partnerProf) return jsonErr("Không tìm thấy người dùng để nhắn tin.", 404);
      const partnerKey = String(partnerProf.user_key).toLowerCase();
      if (partnerKey === user.userKey) return jsonErr("Không thể tự nhắn tin với chính mình.", 400);

      const { blockedKeys, blockedByKeys } = await getFollowAndBlockSets(env.DB, user.userKey);
      if (blockedKeys.has(partnerKey) || blockedByKeys.has(partnerKey)) {
        return jsonErr("Không thể nhắn tin do một trong hai người đã chặn tài khoản.", 403);
      }

      await ensureSchema(env.DB);
      const pair = [user.userKey, partnerKey].sort();
      const existing = await safeFirst(
        env.DB,
        `SELECT id FROM conversations WHERE LOWER(user1_key) = ?1 AND LOWER(user2_key) = ?2 LIMIT 1`,
        [pair[0], pair[1]]
      );

      if (existing?.id) {
        return jsonOk({ ok: true, conversationId: existing.id });
      }

      const convId = `conv_${crypto.randomUUID().slice(0, 12)}`;
      const insRes = await runWithError(
        env.DB,
        `INSERT INTO conversations (id, user1_key, user2_key, updated_at) VALUES (?1, ?2, ?3, ?4)`,
        [convId, pair[0], pair[1], Date.now()]
      );
      if (!insRes.ok) return jsonErr(`Không thể tạo cuộc trò chuyện: ${insRes.error}`, 500);

      return jsonOk({ ok: true, conversationId: convId });
    }

    const convSeenMatch = url.pathname.match(/^\/api\/conversations\/([^/]+)\/seen$/);
    if (convSeenMatch && request.method === "POST") {
      const currentUser = await getCurrentUser();
      if (!currentUser || !env.DB) return jsonOk({ ok: true });
      const convId = decodeURIComponent(convSeenMatch[1]);
      await ensureSchema(env.DB);
      await safeRun(
        env.DB,
        `UPDATE direct_messages SET is_seen = 1 WHERE conversation_id = ?1 AND LOWER(recipient_key) = ?2 AND is_seen = 0`,
        [convId, currentUser.userKey]
      );
      return jsonOk({ ok: true });
    }

    const convTypingMatch = url.pathname.match(/^\/api\/conversations\/([^/]+)\/typing$/);
    if (convTypingMatch && request.method === "POST") {
      const currentUser = await getCurrentUser();
      if (!currentUser || !env.DB) return jsonOk({ ok: true });
      const convId = decodeURIComponent(convTypingMatch[1]);
      const body = await request.json().catch(() => ({}));
      const isTyping = Boolean(body.isTyping);
      await ensureSchema(env.DB);
      await safeRun(
        env.DB,
        `UPDATE conversations SET typing_user_key = ?1, typing_until = ?2 WHERE id = ?3`,
        [isTyping ? currentUser.userKey : "", isTyping ? Date.now() + 3500 : 0, convId]
      );
      return jsonOk({ ok: true });
    }

    const convMsgMatch = url.pathname.match(/^\/api\/conversations\/([^/]+)\/messages$/);
    if (convMsgMatch && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const convId = decodeURIComponent(convMsgMatch[1]);
      await ensureSchema(env.DB);
      const conv = await safeFirst(env.DB, `SELECT * FROM conversations WHERE id = ?1 LIMIT 1`, [convId]);
      if (!conv) return jsonErr("Không tìm thấy cuộc trò chuyện.", 404);

      const u1 = String(conv.user1_key || "").toLowerCase();
      const u2 = String(conv.user2_key || "").toLowerCase();
      if (u1 !== user.userKey && u2 !== user.userKey) {
        return jsonErr("Bạn không thuộc cuộc trò chuyện này.", 403);
      }

      const recipientKey = u1 === user.userKey ? u2 : u1;
      const body = await request.json().catch(() => ({}));
      const text = String(body.text || body.content || "").trim();
      const image = String(body.image || "").trim();
      if (!text && !image) return jsonErr("Tin nhắn trống.", 400);

      if (image) {
        const nsfw = await inspectMedia18Plus({ mediaUrl: image });
        if (nsfw.is18Plus) {
          await deleteMediaEverywhere(image);
          const punished = await applyPunishment(env.DB, user, "nsfw_media");
          return jsonErr(punished.message, 403, { punishment: punished });
        }
      }

      if (text) {
        const check = await inspectTextViolation(env.DB, user, text, "direct_message");
        if (check.verdict === "profanity") {
          const punished = await applyPunishment(
            env.DB,
            user,
            "profanity",
            "Tin nhắn thô tục đã bị chặn ngay lập tức. Tài khoản bị khóa mọi thao tác trong 1 ngày."
          );
          return jsonErr(punished.message, 403, { punishment: punished });
        }
        if (check.verdict === "spam") {
          const punished = await applyPunishment(env.DB, user, "spam");
          return jsonErr(punished.message, 429, { punishment: punished });
        }
      }

      const msgId = crypto.randomUUID();
      const nowMs = Date.now();
      const insMsg = await runWithError(
        env.DB,
        `INSERT INTO direct_messages (id, conversation_id, sender_key, recipient_key, sender_name, sender_picture, content, image_url, is_seen, created_at, created_ts)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10)`,
        [msgId, convId, user.userKey, recipientKey, user.displayName, user.avatar, text, image, new Date(nowMs).toISOString(), nowMs]
      );
      if (!insMsg.ok) return jsonErr(`Không thể gửi tin nhắn: ${insMsg.error}`, 500);

      await safeRun(env.DB, `UPDATE conversations SET updated_at = ?1, typing_until = 0 WHERE id = ?2`, [nowMs, convId]);

      return jsonOk(
        {
          ok: true,
          message: {
            id: msgId,
            conversationId: convId,
            senderId: user.id,
            text,
            image: image || null,
            seen: false,
            createdAt: nowMs
          }
        },
        201
      );
    }

    if (url.pathname === "/api/presence" && request.method === "POST") {
      const currentUser = await getCurrentUser();
      if (currentUser) await touchPresence(currentUser);
      return jsonOk({ ok: true });
    }

    if (url.pathname === "/api/realtime/poll" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      if (!currentUser || !env.DB) return jsonOk({ ok: true, onlineIds: [], messages: [], unreadNotifs: 0 });

      await ensureSchema(env.DB);
      await touchPresence(currentUser);

      const cutoff = Date.now() - 45000;
      const onlineRows = await safeAll(
        env.DB,
        `SELECT id FROM user_profiles WHERE last_seen_at >= ?1 AND id != ''`,
        [cutoff]
      );
      const onlineIds = onlineRows.map((r) => r.id);

      const notifRow = await safeFirst(
        env.DB,
        `SELECT COUNT(*) AS total FROM notifications WHERE LOWER(recipient_key) = ?1 AND is_read = 0`,
        [currentUser.userKey]
      );

      let pendingReports = null;
      if (currentUser.role === "admin") {
        const repRow = await safeFirst(
          env.DB,
          `SELECT COUNT(*) AS total FROM reports WHERE COALESCE(status, 'pending') = 'pending'`
        );
        pendingReports = Number(repRow?.total || 0);
      }

      const since = Number(url.searchParams.get("since") || 0);
      const convId = String(url.searchParams.get("convId") || "").trim();

      const newMsgsRaw = await safeAll(
        env.DB,
        `SELECT * FROM direct_messages WHERE (LOWER(sender_key) = ?1 OR LOWER(recipient_key) = ?1) AND created_ts > ?2 ORDER BY rowid ASC LIMIT 40`,
        [currentUser.userKey, since]
      );

      const profiles = await loadAllProfiles(env.DB);
      const newMessages = newMsgsRaw.map((m) => {
        const senderProf = profiles.byKey.get(String(m.sender_key || "").toLowerCase());
        return {
          id: m.id,
          conversationId: m.conversation_id,
          senderId: senderProf?.id || m.sender_key,
          text: String(m.content || ""),
          image: String(m.image_url || "") || null,
          seen: Number(m.is_seen || 0) === 1,
          createdAt: toTs(Number(m.created_ts) || m.created_at)
        };
      });

      let partnerTyping = false;
      let seenInActiveConv = false;
      if (convId) {
        const conv = await safeFirst(env.DB, `SELECT * FROM conversations WHERE id = ?1 LIMIT 1`, [convId]);
        if (conv && conv.typing_user_key && conv.typing_user_key !== currentUser.userKey && Number(conv.typing_until) > Date.now()) {
          partnerTyping = true;
        }
        const unseenMine = await safeFirst(
          env.DB,
          `SELECT COUNT(*) AS total FROM direct_messages WHERE conversation_id = ?1 AND LOWER(sender_key) = ?2 AND is_seen = 0`,
          [convId, currentUser.userKey]
        );
        seenInActiveConv = Number(unseenMine?.total || 0) === 0;
      }

      return jsonOk({
        ok: true,
        onlineIds,
        unreadNotifs: Number(notifRow?.total || 0),
        pendingReports,
        newMessages,
        partnerTyping,
        seenInActiveConv,
        now: Date.now()
      });
    }

    if (url.pathname === "/api/realtime-client.js" && request.method === "GET") {
      const js = `
(function () {
  window.addEventListener("unhandledrejection", function (ev) {
    var msg = ev && ev.reason && ev.reason.message;
    if (msg && msg !== "Unauthorized" && typeof window.showToast === "function") {
      window.showToast(msg, "error");
    }
  });

  window.io = function () {
    var handlers = {};
    var seenMsgIds = new Set();
    var lastPollTs = Date.now() - 2000;
    var lastUnreadNotifs = -1;
    var lastPendingReports = -1;
    var lastTypingState = false;
    var closed = false;

    function fire(ev, data) {
      var list = handlers[ev] || [];
      for (var i = 0; i < list.length; i++) {
        try { list[i](data); } catch (e) {}
      }
    }

    async function poll() {
      if (closed || document.visibilityState === "hidden") return;
      try {
        var convId = (typeof activeConversationId !== "undefined" && activeConversationId) ? activeConversationId : "";
        var res = await fetch("/api/realtime/poll?since=" + encodeURIComponent(lastPollTs) + "&convId=" + encodeURIComponent(convId), {
          credentials: "same-origin"
        });
        if (!res.ok) return;
        var data = await res.json();
        if (Array.isArray(data.onlineIds)) fire("presence:list", data.onlineIds);

        if (typeof data.unreadNotifs === "number") {
          if (lastUnreadNotifs !== -1 && data.unreadNotifs > lastUnreadNotifs) {
            fire("notification:new", {});
          }
          lastUnreadNotifs = data.unreadNotifs;
        }

        if (typeof data.pendingReports === "number") {
          var badge = document.getElementById("nav-admin-badge");
          if (badge) badge.textContent = data.pendingReports;
          if (lastPendingReports !== -1 && data.pendingReports > lastPendingReports && typeof window.showToast === "function") {
            window.showToast("Có báo cáo vi phạm mới cần duyệt!", "warning");
          }
          lastPendingReports = data.pendingReports;
        }

        if (Array.isArray(data.newMessages)) {
          for (var i = 0; i < data.newMessages.length; i++) {
            var m = data.newMessages[i];
            if (m && m.id && !seenMsgIds.has(m.id)) {
              seenMsgIds.add(m.id);
              fire("chat:new", m);
            }
            if (m && m.createdAt && m.createdAt > lastPollTs) lastPollTs = m.createdAt;
          }
        }

        if (convId) {
          if (Boolean(data.partnerTyping) !== lastTypingState) {
            lastTypingState = Boolean(data.partnerTyping);
            fire("chat:typing", { conversationId: convId, isTyping: lastTypingState });
          }
          if (data.seenInActiveConv) {
            fire("chat:seen", { conversationId: convId });
          }
        }
      } catch (e) {}
    }

    var timer = setInterval(poll, 2500);
    setTimeout(poll, 250);

    return {
      on: function (ev, fn) {
        if (!handlers[ev]) handlers[ev] = [];
        handlers[ev].push(fn);
      },
      emit: function (ev, payload) {
        if (closed || !payload) return;
        if (ev === "chat:typing" && payload.conversationId) {
          fetch("/api/conversations/" + encodeURIComponent(payload.conversationId) + "/typing", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ isTyping: Boolean(payload.isTyping) })
          }).catch(function () {});
        }
      },
      disconnect: function () {
        closed = true;
        clearInterval(timer);
      }
    };
  };
})();
      `.trim();

      return withCors(
        new Response(js, {
          status: 200,
          headers: {
            "Content-Type": "application/javascript; charset=utf-8",
            "Cache-Control": "no-store"
          }
        })
      );
    }

    // ==================== 12. ADMIN REFERRAL CODES (CHỈ 2 QTV) ====================
    if (url.pathname === "/api/admin/referrals" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      if (!isStrictReferralCreator(currentUser)) {
        return jsonErr("Chỉ 2 Quản trị viên được phép quản lý mã giới thiệu.", 403);
      }
      if (!env.DB) return jsonOk({ ok: true, referrals: [] });

      await ensureSchema(env.DB);
      const rows = await safeAll(env.DB, `SELECT * FROM referral_codes ORDER BY rowid DESC`);
      const usedCounts = await safeAll(
        env.DB,
        `SELECT UPPER(referral_code) AS rc, COUNT(*) AS total FROM user_profiles WHERE referral_code != '' GROUP BY UPPER(referral_code)`
      );
      const usedMap = new Map(usedCounts.map((r) => [String(r.rc || ""), Number(r.total || 0)]));

      const referrals = rows.map((r) => ({
        code: r.code,
        referrerName: r.referrer_name,
        privilegeText: r.privilege_text,
        accountTier: r.account_tier,
        accountTierLabel: formatAccountTierLabel(r.account_tier),
        createdBy: r.created_by,
        usedCount: usedMap.get(String(r.code || "").toUpperCase()) || 0,
        createdAt: toTs(Number(r.created_ts) || r.created_at)
      }));

      return jsonOk({ ok: true, referrals });
    }

    if (url.pathname === "/api/admin/referrals" && request.method === "POST") {
      const currentUser = await getCurrentUser();
      if (!isStrictReferralCreator(currentUser)) {
        return jsonErr("Chỉ 2 Quản trị viên được phép tạo mã giới thiệu.", 403);
      }
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const body = await request.json().catch(() => ({}));
      const code = String(body.code || "").trim().toUpperCase();
      const referrerName = String(body.referrerName || "").trim();
      const privilegeText = String(body.privilegeText || "").trim();
      const accountTier = body.accountTier === "premium" ? "premium" : "normal";

      if (!/^[A-Z0-9_-]{3,24}$/.test(code)) {
        return jsonErr("Mã giới thiệu phải dài 3–24 ký tự (chữ A-Z, số 0-9, gạch dưới _ hoặc gạch ngang -).", 400);
      }
      if (!referrerName) return jsonErr("Vui lòng nhập tên người giới thiệu.", 400);

      await ensureSchema(env.DB);
      const exists = await safeFirst(env.DB, `SELECT code FROM referral_codes WHERE UPPER(code) = ?1 LIMIT 1`, [code]);
      if (exists) return jsonErr(`Mã giới thiệu ${code} đã tồn tại.`, 409);

      const nowMs = Date.now();
      const ins = await runWithError(
        env.DB,
        `INSERT INTO referral_codes (code, referrer_name, privilege_text, account_tier, created_by, created_at, created_ts)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
        [code, referrerName, privilegeText, accountTier, currentUser.email, new Date(nowMs).toISOString(), nowMs]
      );
      if (!ins.ok) return jsonErr(`Lỗi tạo mã: ${ins.error}`, 500);

      return jsonOk(
        {
          ok: true,
          referral: {
            code,
            referrerName,
            privilegeText,
            accountTier,
            accountTierLabel: formatAccountTierLabel(accountTier),
            createdBy: currentUser.email,
            usedCount: 0,
            createdAt: nowMs
          }
        },
        201
      );
    }

    const delRefMatch = url.pathname.match(/^\/api\/admin\/referrals\/([^/]+)$/);
    if (delRefMatch && request.method === "DELETE") {
      const currentUser = await getCurrentUser();
      if (!isStrictReferralCreator(currentUser)) {
        return jsonErr("Chỉ 2 Quản trị viên được phép xóa mã giới thiệu.", 403);
      }
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const code = decodeURIComponent(delRefMatch[1]).trim().toUpperCase();
      await ensureSchema(env.DB);
      await safeRun(env.DB, `DELETE FROM referral_codes WHERE UPPER(code) = ?1`, [code]);
      return jsonOk({ ok: true, deleted: true, code });
    }

    // ==================== 13. REPORTS & ADMIN ====================
    if (url.pathname === "/api/reports" && request.method === "POST") {
      const { user, errorRes } = await requireAuthAndUnlocked();
      if (errorRes) return errorRes;
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const body = await request.json().catch(() => ({}));
      const targetPostId = String(body.targetPostId || body.postId || "").trim();
      const reason = String(body.reason || "").trim();
      const note = String(body.note || "").trim();
      if (!targetPostId || !reason) return jsonErr("Thiếu thông tin báo cáo.", 400);

      await ensureSchema(env.DB);
      const reportId = crypto.randomUUID();
      const nowMs = Date.now();
      const insertRes = await runWithError(
        env.DB,
        `INSERT INTO reports (id, reporter_key, reporter_username, target_post_id, reason, note, status, created_at, created_ts)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8)`,
        [reportId, user.userKey, user.username, targetPostId, reason, note, new Date(nowMs).toISOString(), nowMs]
      );
      if (!insertRes.ok) {
        return jsonErr(`Không thể lưu báo cáo vào database: ${insertRes.error}`, 500);
      }

      const adminTargets = new Set(getAllAdminEmails());
      const adminRows = await safeAll(env.DB, `SELECT user_key FROM user_profiles WHERE role = 'admin'`);
      for (const a of adminRows) if (a.user_key) adminTargets.add(String(a.user_key).toLowerCase());
      for (const adminKey of adminTargets) {
        await createNotification({
          recipientKey: adminKey,
          actor: user,
          type: "mention",
          text: `đã gửi báo cáo vi phạm (${reason})`,
          targetId: targetPostId
        });
      }

      return jsonOk({ ok: true, id: reportId }, 201);
    }

    if (url.pathname === "/api/admin/reports" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      if (!currentUser || currentUser.role !== "admin") {
        return jsonErr("Chỉ Quản trị viên mới có quyền truy cập.", 403);
      }
      if (!env.DB) return jsonOk({ ok: true, reports: [], stats: { pendingCount: 0, hiddenPostsCount: 0, bannedUsersCount: 0 } });

      await ensureSchema(env.DB);
      const profiles = await loadAllProfiles(env.DB);
      const rows = await safeAll(env.DB, `SELECT * FROM reports ORDER BY rowid DESC LIMIT 100`);

      const reports = [];
      for (const r of rows) {
        const postRow = await safeFirst(env.DB, `SELECT * FROM posts WHERE id = ?1 LIMIT 1`, [r.target_post_id]);
        let postAuthor = null;
        if (postRow) {
          const aKey = String(postRow.author_key || postRow.author_email || "").trim().toLowerCase();
          const aId = String(postRow.author_id || "").trim().toLowerCase();
          const prof = profiles.byKey.get(aKey) || profiles.byId.get(aId) || null;
          postAuthor = formatPublicAuthor(prof, {
            id: postRow.author_id || aKey,
            userKey: aKey,
            email: postRow.author_email,
            name: postRow.author_name,
            picture: postRow.author_picture
          });
        }

        reports.push({
          id: r.id,
          reason: r.reason,
          note: r.note,
          status: r.status || "pending",
          reporterUsername: r.reporter_username || r.reporter_key || "user",
          createdAt: toTs(Number(r.created_ts) || r.created_at),
          post: postRow
            ? { id: postRow.id, content: postRow.content, isHidden: postRow.status === "hidden" }
            : null,
          postAuthor
        });
      }

      const pendingCount = reports.filter((r) => r.status === "pending").length;
      const hiddenRow = await safeFirst(env.DB, `SELECT COUNT(*) AS total FROM posts WHERE status = 'hidden'`);
      const bannedRow = await safeFirst(env.DB, `SELECT COUNT(*) AS total FROM user_profiles WHERE permanently_banned = 1`);

      return jsonOk({
        ok: true,
        reports,
        stats: {
          pendingCount,
          hiddenPostsCount: Number(hiddenRow?.total || 0),
          bannedUsersCount: Number(bannedRow?.total || 0)
        }
      });
    }

    const adminActionMatch = url.pathname.match(/^\/api\/admin\/reports\/([^/]+)\/action$/);
    if (adminActionMatch && request.method === "POST") {
      const currentUser = await getCurrentUser();
      if (!currentUser || currentUser.role !== "admin") {
        return jsonErr("Chỉ Quản trị viên mới có quyền thực hiện.", 403);
      }
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const reportId = decodeURIComponent(adminActionMatch[1]);
      const body = await request.json().catch(() => ({}));
      const action = String(body.action || "").trim();

      await ensureSchema(env.DB);
      const report = await safeFirst(env.DB, `SELECT * FROM reports WHERE id = ?1 LIMIT 1`, [reportId]);
      if (!report) return jsonErr("Không tìm thấy báo cáo.", 404);

      if (action === "hide_post" && report.target_post_id) {
        await safeRun(env.DB, `UPDATE posts SET status = 'hidden' WHERE id = ?1`, [report.target_post_id]);
      } else if (action === "ban_user" && report.target_post_id) {
        const postRow = await safeFirst(
          env.DB,
          `SELECT author_key, author_email, author_id, author_name FROM posts WHERE id = ?1 LIMIT 1`,
          [report.target_post_id]
        );
        if (!postRow) return jsonErr("Không tìm thấy bài viết để xác định tài khoản.", 404);

        const targetProf =
          (await resolveProfileByAny(env.DB, postRow.author_key)) ||
          (await resolveProfileByAny(env.DB, postRow.author_email)) ||
          (await resolveProfileByAny(env.DB, postRow.author_id));

        const targetKey = String(
          targetProf?.user_key || postRow.author_key || postRow.author_email || postRow.author_id || ""
        )
          .trim()
          .toLowerCase();

        if (!targetKey) return jsonErr("Không xác định được tài khoản tác giả.", 400);
        if (isAdminEmail(targetKey) || (targetProf?.email && isAdminEmail(targetProf.email))) {
          return jsonErr("Không thể khóa tài khoản Quản trị viên.", 403);
        }

        const banReason = "Tài khoản đã bị Quản trị viên khóa do vi phạm tiêu chuẩn cộng đồng.";
        if (targetProf) {
          await safeRun(
            env.DB,
            `UPDATE user_profiles SET permanently_banned = 1, ban_reason = ?1, updated_at = ?2
             WHERE LOWER(user_key) = ?3 OR LOWER(email) = ?3 OR LOWER(id) = ?4`,
            [banReason, new Date().toISOString(), targetKey, String(postRow.author_id || "").toLowerCase()]
          );
        } else {
          await safeRun(
            env.DB,
            `INSERT INTO user_profiles (user_key, id, email, username, name, permanently_banned, ban_reason, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)
             ON CONFLICT(user_key) DO UPDATE SET permanently_banned = 1, ban_reason = excluded.ban_reason`,
            [
              targetKey,
              String(postRow.author_id || (await makeStableUserId(targetKey))),
              String(postRow.author_email || targetKey),
              makeHandle(postRow.author_email || postRow.author_name || targetKey),
              String(postRow.author_name || "Thành viên"),
              banReason,
              new Date().toISOString()
            ]
          );
        }

        await safeRun(
          env.DB,
          `UPDATE posts SET status = 'hidden'
           WHERE LOWER(author_key) = ?1 OR LOWER(author_email) = ?1 OR author_id = ?2`,
          [targetKey, String(postRow.author_id || targetProf?.id || "")]
        );
      }

      await safeRun(env.DB, `UPDATE reports SET status = 'resolved' WHERE id = ?1`, [reportId]);
      return jsonOk({ ok: true });
    }

    // ==================== 14. STATIC ASSETS + REALTIME INJECTION ====================
    if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
      const assetRes = await env.ASSETS.fetch(request);
      const cType = assetRes.headers.get("content-type") || "";
      if (assetRes.status === 200 && cType.includes("text/html") && typeof HTMLRewriter !== "undefined") {
        const rewritten = new HTMLRewriter()
          .on("head", {
            element(el) {
              el.append('<script src="/api/realtime-client.js"></script>', { html: true });
            }
          })
          .transform(assetRes);
        return withCors(rewritten);
      }
      return withCors(assetRes);
    }

    return jsonErr("Không tìm thấy đường dẫn.", 404);
  }
};
```

---

### 2. Cập nhật file `index.html`
*(Bấm nút **Copy** và thay toàn bộ file `index.html` trong thư mục static assets của bạn, đảm bảo dòng 1 bắt đầu đúng bằng `<!DOCTYPE html>`)*

```html
<!DOCTYPE html>
<html lang="vi" class="scroll-smooth">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Nhịp sống Đồng Nai — Mạng xã hội kết nối người trẻ Đồng Nai</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@500;600;700;800&family=Plus+Jakarta+Sans:ital,wght@0,400;0,500;0,600;0,700;0,800;1,400&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">

    <script>
        tailwind.config = {
            theme: {
                extend: {
                    fontFamily: {
                        sans: ['Plus Jakarta Sans', 'sans-serif'],
                        display: ['Outfit', 'Plus Jakarta Sans', 'sans-serif'],
                    },
                    colors: {
                        brand: {
                            50: '#ECFDF5',
                            100: '#D1FAE5',
                            500: '#10B981',
                            600: '#059669',
                            700: '#047857',
                            900: '#064E3B',
                        },
                        sunset: {
                            400: '#FB923C',
                            500: '#F97316',
                            600: '#EA580C',
                        }
                    },
                    animation: {
                        'float': 'float 6s ease-in-out infinite',
                        'pop': 'pop 0.32s cubic-bezier(0.175, 0.885, 0.32, 1.275)',
                    },
                    keyframes: {
                        float: {
                            '0%, 100%': { transform: 'translateY(0px)' },
                            '50%': { transform: 'translateY(-10px)' },
                        },
                        pop: {
                            '0%': { transform: 'scale(0.85)' },
                            '50%': { transform: 'scale(1.18)' },
                            '100%': { transform: 'scale(1)' },
                        }
                    }
                }
            }
        }
    </script>
    <style>
        body {
            background-color: #F4F7F6;
            color: #0F172A;
        }
        .auth-mesh-bg {
            background-color: #061D18;
            background-image:
                radial-gradient(at 15% 18%, rgba(16, 185, 129, 0.34) 0px, transparent 50%),
                radial-gradient(at 86% 18%, rgba(249, 115, 22, 0.25) 0px, transparent 48%),
                radial-gradient(at 78% 85%, rgba(14, 165, 233, 0.22) 0px, transparent 50%),
                radial-gradient(at 12% 85%, rgba(5, 150, 105, 0.28) 0px, transparent 50%);
        }
        .glass-card {
            background: rgba(255, 255, 255, 0.94);
            backdrop-filter: blur(18px);
        }
        ::-webkit-scrollbar { width: 6px; height: 6px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: #CBD5E1; border-radius: 9999px; }
        ::-webkit-scrollbar-thumb:hover { background: #10B981; }
        .typing-dot { animation: typingBounce 1.4s infinite ease-in-out both; }
        .typing-dot:nth-child(1) { animation-delay: -0.32s; }
        .typing-dot:nth-child(2) { animation-delay: -0.16s; }
        @keyframes typingBounce {
            0%, 80%, 100% { transform: scale(0.4); opacity: 0.4; }
            40% { transform: scale(1); opacity: 1; }
        }
    </style>
</head>
<body class="font-sans antialiased selection:bg-brand-500 selection:text-white">

    <!-- ==================== TOAST THÔNG BÁO ==================== -->
    <div id="toast-container" class="fixed top-5 right-5 z-[100] flex flex-col gap-2.5 max-w-sm w-full pointer-events-none px-4 sm:px-0"></div>

    <!-- ==================== MÀN HÌNH CHỜ KẾT NỐI MÁY CHỦ ==================== -->
    <div id="boot-loader" class="min-h-screen auth-mesh-bg text-white flex flex-col items-center justify-center gap-3 p-4 text-center">
        <div class="w-12 h-12 rounded-2xl bg-white/10 border border-white/15 flex items-center justify-center">
            <i class="fa-solid fa-circle-notch fa-spin text-2xl text-emerald-400"></i>
        </div>
        <p class="text-sm text-slate-200 font-medium">Đang kiểm tra phiên đăng nhập với máy chủ...</p>
    </div>

    <!-- ====================================================================================
         GIAI ĐOẠN 1: CỔNG ĐĂNG NHẬP BẮT BUỘC
         ==================================================================================== -->
    <div id="auth-gate-screen" class="hidden min-h-screen auth-mesh-bg text-white flex items-center justify-center p-4 sm:p-6 lg:p-10 relative overflow-hidden">
        <div class="absolute -top-24 -left-24 w-96 h-96 bg-brand-500/20 rounded-full blur-3xl pointer-events-none"></div>
        <div class="absolute -bottom-24 -right-24 w-96 h-96 bg-sunset-500/20 rounded-full blur-3xl pointer-events-none"></div>

        <div class="relative z-10 max-w-5xl w-full grid grid-cols-1 lg:grid-cols-12 gap-8 lg:gap-12 items-center">
            <div class="lg:col-span-7 space-y-6 text-center lg:text-left">
                <div class="inline-flex items-center gap-3 px-4 py-2 rounded-2xl bg-white/10 border border-white/15 backdrop-blur-md">
                    <div class="w-10 h-10 rounded-xl bg-gradient-to-br from-brand-500 via-emerald-400 to-sunset-500 flex items-center justify-center shadow-lg">
                        <i class="fa-solid fa-wave-square text-white text-lg"></i>
                    </div>
                    <div class="text-left">
                        <span class="font-display font-extrabold text-lg tracking-tight text-white block leading-none">Nhịp sống Đồng Nai</span>
                        <span class="text-[11px] text-emerald-300 font-semibold tracking-wider uppercase">Cộng đồng số thế hệ mới</span>
                    </div>
                </div>

                <h1 class="font-display text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight leading-[1.12]">
                    Bắt trọn từng <span class="text-transparent bg-clip-text bg-gradient-to-r from-emerald-300 via-teal-200 to-amber-300">nhịp đập</span><br>
                    vùng đất Đồng Nai.
                </h1>

                <p class="text-slate-300 text-base sm:text-lg max-w-xl mx-auto lg:mx-0 leading-relaxed">
                    Mạng xã hội dành riêng cho cộng đồng trẻ tại Biên Hòa, Long Khánh và 11 huyện thị Đồng Nai — nơi chia sẻ khoảnh khắc, review ẩm thực, góc chill và kết nối bạn bè thật.
                </p>

                <div class="grid grid-cols-1 sm:grid-cols-3 gap-3.5 pt-2 text-left">
                    <div class="p-4 rounded-2xl bg-white/[0.07] border border-white/10 backdrop-blur-sm">
                        <div class="w-9 h-9 rounded-xl bg-brand-500/20 text-emerald-300 flex items-center justify-center mb-2.5">
                            <i class="fa-solid fa-bolt"></i>
                        </div>
                        <h3 class="font-bold text-sm text-white mb-1">Khoảnh khắc mỗi ngày</h3>
                        <p class="text-xs text-slate-300 leading-relaxed">Đăng ảnh, tạo bình chọn và chia sẻ địa điểm thú vị quanh bạn.</p>
                    </div>
                    <div class="p-4 rounded-2xl bg-white/[0.07] border border-white/10 backdrop-blur-sm">
                        <div class="w-9 h-9 rounded-xl bg-sunset-500/20 text-amber-300 flex items-center justify-center mb-2.5">
                            <i class="fa-solid fa-comments"></i>
                        </div>
                        <h3 class="font-bold text-sm text-white mb-1">Nhắn tin Realtime</h3>
                        <p class="text-xs text-slate-300 leading-relaxed">Trò chuyện 1-1 tức thì, hiển thị đang hoạt động &amp; đã xem.</p>
                    </div>
                    <div class="p-4 rounded-2xl bg-white/[0.07] border border-white/10 backdrop-blur-sm">
                        <div class="w-9 h-9 rounded-xl bg-sky-500/20 text-sky-300 flex items-center justify-center mb-2.5">
                            <i class="fa-solid fa-shield-heart"></i>
                        </div>
                        <h3 class="font-bold text-sm text-white mb-1">100% Thành viên thật</h3>
                        <p class="text-xs text-slate-300 leading-relaxed">Không tài khoản ảo, xác thực qua Google &amp; bảo vệ riêng tư.</p>
                    </div>
                </div>
            </div>

            <div class="lg:col-span-5">
                <div class="glass-card text-slate-900 rounded-[2rem] p-7 sm:p-9 shadow-2xl border border-white/40 relative">
                    <div class="w-14 h-14 rounded-2xl bg-gradient-to-br from-brand-500 to-teal-600 text-white flex items-center justify-center text-2xl shadow-lg shadow-brand-500/30 mb-6 animate-float">
                        <i class="fa-solid fa-compass"></i>
                    </div>

                    <h2 class="font-display text-2xl sm:text-3xl font-extrabold text-slate-900 mb-2">
                        Tham gia cộng đồng
                    </h2>
                    <p class="text-sm text-slate-600 leading-relaxed mb-7">
                        Đăng nhập bằng tài khoản Google thật của bạn để bước vào không gian <strong>Nhịp sống Đồng Nai</strong>.
                    </p>

                    <button id="google-login-btn" onclick="startRealGoogleAuth()" class="w-full py-4 px-5 rounded-2xl bg-white hover:bg-slate-50 active:scale-[0.99] text-slate-800 font-bold text-base border-2 border-slate-200 hover:border-brand-500 shadow-lg hover:shadow-xl transition-all flex items-center justify-center gap-3">
                        <svg id="google-icon-svg" class="w-5 h-5 shrink-0" viewBox="0 0 24 24">
                            <path fill="#EA4335" d="M12 5c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 1.09 14.97 0 12 0 7.31 0 3.25 2.69 1.25 6.6l3.66 2.84C5.77 6.86 8.63 5 12 5z"/>
                            <path fill="#4285F4" d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47c-.29 1.48-1.14 2.73-2.4 3.58l3.7 2.87c2.16-1.99 3.72-4.92 3.72-8.69z"/>
                            <path fill="#FBBC05" d="M4.91 14.56C4.68 13.88 4.55 13.15 4.55 12.4s.13-1.48.36-2.16L1.25 7.4C.45 8.99 0 10.75 0 12.4s.45 3.41 1.25 5l3.66-2.84z"/>
                            <path fill="#34A853" d="M12 24c3.24 0 5.95-1.08 7.93-2.91l-3.7-2.87c-1.08.72-2.45 1.16-4.23 1.16-3.37 0-6.23-1.86-7.09-4.44L1.25 17.78C3.25 21.69 7.31 24 12 24z"/>
                        </svg>
                        <i id="google-spinner" class="fa-solid fa-circle-notch fa-spin text-brand-600 hidden"></i>
                        <span id="google-btn-text">Tiếp tục với Google</span>
                    </button>

                    <div id="auth-error-banner" class="hidden mt-4 p-3.5 rounded-2xl bg-rose-50 border border-rose-200 text-xs text-rose-700 font-semibold leading-relaxed"></div>

                    <div class="mt-6 pt-5 border-t border-slate-200/80 text-center">
                        <p class="text-xs text-slate-500 leading-relaxed">
                            Bằng việc tiếp tục, bạn đồng ý với
                            <button onclick="openLegalModal('terms')" class="text-brand-600 font-semibold hover:underline">Điều khoản sử dụng</button>
                            &amp;
                            <button onclick="openLegalModal('privacy')" class="text-brand-600 font-semibold hover:underline">Chính sách bảo mật</button>.
                        </p>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- ====================================================================================
         GIAI ĐOẠN 2: THIẾT LẬP HỒ SƠ LẦN ĐẦU (BAO GỒM MÃ GIỚI THIỆU TÙY CHỌN)
         ==================================================================================== -->
    <div id="onboarding-modal" class="fixed inset-0 z-50 hidden items-center justify-center p-4 bg-slate-950/85 backdrop-blur-md overflow-y-auto">
        <div class="bg-white rounded-[2rem] max-w-lg w-full p-6 sm:p-8 shadow-2xl border border-slate-200 animate-pop my-auto">
            <div class="text-center mb-5">
                <span class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-brand-50 text-brand-700 text-xs font-bold mb-2">
                    <i class="fa-solid fa-wand-magic-sparkles"></i> Thiết lập hồ sơ lần đầu
                </span>
                <h2 class="font-display text-2xl font-extrabold text-slate-900">Chào mừng bạn đến Đồng Nai!</h2>
                <p id="ob-email-note" class="text-xs sm:text-sm text-slate-500 mt-1"></p>
            </div>

            <form onsubmit="submitOnboarding(event)" class="space-y-4">
                <div class="p-4 rounded-2xl bg-slate-50 border border-slate-200/80">
                    <div class="flex items-center justify-between mb-3">
                        <span class="text-xs font-bold uppercase tracking-wider text-brand-700">Bước 1 • Ảnh đại diện</span>
                        <label class="text-xs font-semibold text-brand-600 hover:underline cursor-pointer">
                            <i class="fa-solid fa-upload mr-1"></i>Đổi ảnh khác
                            <input type="file" accept="image/*" class="hidden" onchange="handleOnboardingAvatarUpload(event)">
                        </label>
                    </div>
                    <div class="flex items-center gap-4">
                        <img id="ob-avatar-preview" src="" alt="Avatar" class="w-16 h-16 rounded-2xl object-cover border-2 border-brand-500 shadow bg-white shrink-0">
                        <p class="text-xs text-slate-500 leading-relaxed">
                            Mặc định lấy từ tài khoản Google của bạn. Bạn có thể giữ nguyên hoặc tải ảnh cá nhân khác lên máy chủ.
                        </p>
                    </div>
                </div>

                <div>
                    <label class="block text-xs font-bold uppercase tracking-wider text-brand-700 mb-1.5">
                        Bước 2 • Tên hiển thị
                    </label>
                    <input id="ob-display-name" type="text" required minlength="2" maxlength="40"
                           placeholder="Nhập tên của bạn..."
                           class="w-full px-4 py-3 rounded-2xl bg-slate-50 border border-slate-200 focus:bg-white focus:border-brand-500 focus:ring-4 focus:ring-brand-500/15 outline-none text-sm font-semibold transition-all">
                </div>

                <div>
                    <label class="block text-xs font-bold uppercase tracking-wider text-brand-700 mb-1.5">
                        Bước 3 • Chọn @username duy nhất
                    </label>
                    <div class="relative">
                        <span class="absolute left-4 top-1/2 -translate-y-1/2 text-slate-400 font-bold">@</span>
                        <input id="ob-username" type="text" required minlength="3" maxlength="24"
                               oninput="checkUsernameRealtime(this.value)"
                               placeholder="ten_cua_ban"
                               class="w-full pl-9 pr-10 py-3 rounded-2xl bg-slate-50 border border-slate-200 focus:bg-white focus:border-brand-500 focus:ring-4 focus:ring-brand-500/15 outline-none text-sm font-mono font-semibold transition-all">
                        <span id="ob-username-icon" class="absolute right-3.5 top-1/2 -translate-y-1/2 text-sm"></span>
                    </div>
                    <p id="ob-username-msg" class="text-xs mt-1.5 font-medium text-slate-500">
                        3–24 ký tự, chỉ dùng chữ thường (a-z), số (0-9) và dấu gạch dưới (_).
                    </p>
                </div>

                <!-- Bước 4: Mã giới thiệu (Không bắt buộc) -->
                <div>
                    <label class="block text-xs font-bold uppercase tracking-wider text-brand-700 mb-1.5">
                        Bước 4 • Mã giới thiệu <span class="text-slate-400 font-normal lowercase">(không bắt buộc)</span>
                    </label>
                    <div class="relative">
                        <i class="fa-solid fa-ticket absolute left-4 top-1/2 -translate-y-1/2 text-slate-400 text-sm"></i>
                        <input id="ob-referral-code" type="text" maxlength="24"
                               oninput="checkReferralRealtime(this.value)"
                               placeholder="Nhập mã giới thiệu nếu có (bỏ trống nếu không)..."
                               class="w-full pl-10 pr-10 py-3 rounded-2xl bg-slate-50 border border-slate-200 focus:bg-white focus:border-brand-500 focus:ring-4 focus:ring-brand-500/15 outline-none text-sm font-mono font-bold uppercase transition-all">
                        <span id="ob-referral-icon" class="absolute right-3.5 top-1/2 -translate-y-1/2 text-sm"></span>
                    </div>
                    <div id="ob-referral-preview" class="hidden mt-2"></div>
                </div>

                <div class="flex items-center gap-2.5 pt-1">
                    <button type="button" onclick="logout()" class="px-4 py-3.5 rounded-2xl bg-slate-100 hover:bg-slate-200 text-slate-600 font-bold text-sm transition-all">
                        Hủy
                    </button>
                    <button id="ob-submit-btn" type="submit" class="flex-1 py-3.5 px-6 rounded-2xl bg-gradient-to-r from-brand-600 to-teal-600 hover:brightness-110 text-white font-bold text-sm sm:text-base shadow-lg shadow-brand-600/25 transition-all flex items-center justify-center gap-2">
                        <span>Hoàn tất &amp; Vào trang chủ</span>
                        <i class="fa-solid fa-arrow-right"></i>
                    </button>
                </div>
            </form>
        </div>
    </div>

    <!-- ====================================================================================
         GIAI ĐOẠN 3 & 4: KHÔNG GIAN CHÍNH BÊN TRONG
         ==================================================================================== -->
    <div id="app-shell" class="hidden min-h-screen flex flex-col">
        <header class="lg:hidden sticky top-0 z-30 bg-white/90 backdrop-blur-md border-b border-slate-200/80 px-4 h-14 flex items-center justify-between">
            <button onclick="navigateTo('/feed')" class="flex items-center gap-2.5">
                <div class="w-8 h-8 rounded-xl bg-gradient-to-br from-brand-500 to-sunset-500 flex items-center justify-center text-white text-sm shadow">
                    <i class="fa-solid fa-wave-square"></i>
                </div>
                <span class="font-display font-extrabold text-base text-slate-900">Nhịp sống Đồng Nai</span>
            </button>
            <div class="flex items-center gap-2">
                <button id="mobile-admin-btn" onclick="navigateTo('/admin')" title="Quản trị & An toàn" class="hidden w-9 h-9 rounded-xl bg-indigo-50 text-indigo-600 flex items-center justify-center">
                    <i class="fa-solid fa-shield-halved text-sm"></i>
                </button>
                <button onclick="navigateTo('/saved')" title="Đã lưu" class="w-9 h-9 rounded-xl bg-slate-100 text-slate-600 flex items-center justify-center">
                    <i class="fa-solid fa-bookmark text-sm"></i>
                </button>
                <button onclick="openComposeModal()" class="px-3 py-1.5 rounded-xl bg-brand-600 text-white text-xs font-bold shadow">
                    + Đăng bài
                </button>
                <button onclick="logout()" title="Đăng xuất" class="w-9 h-9 rounded-xl bg-rose-50 text-rose-600 hover:bg-rose-100 flex items-center justify-center">
                    <i class="fa-solid fa-right-from-bracket text-sm"></i>
                </button>
            </div>
        </header>

        <div class="max-w-7xl w-full mx-auto flex-1 grid grid-cols-1 lg:grid-cols-12 gap-0 lg:gap-6 px-0 sm:px-4 lg:px-6">
            <aside class="hidden lg:flex lg:col-span-3 flex-col justify-between sticky top-0 h-screen overflow-y-auto py-5 pr-2">
                <div class="space-y-5">
                    <button onclick="navigateTo('/feed')" class="flex items-center gap-3 px-3 text-left group">
                        <div class="w-11 h-11 rounded-2xl bg-gradient-to-br from-brand-500 via-emerald-500 to-sunset-500 flex items-center justify-center text-white text-xl shadow-lg shadow-brand-500/25 group-hover:scale-105 transition-transform">
                            <i class="fa-solid fa-wave-square"></i>
                        </div>
                        <div>
                            <span class="font-display font-extrabold text-lg text-slate-900 block leading-tight">Nhịp sống</span>
                            <span class="text-xs font-bold text-brand-600 tracking-wide uppercase">Đồng Nai</span>
                        </div>
                    </button>

                    <nav class="space-y-1">
                        <button data-route="/feed" onclick="navigateTo('/feed')" class="nav-item w-full flex items-center justify-between px-4 py-3 rounded-2xl font-semibold text-sm transition-all">
                            <span class="flex items-center gap-3.5"><i class="fa-solid fa-house text-lg w-5 text-center"></i><span>Trang chủ</span></span>
                        </button>
                        <button data-route="/explore" onclick="navigateTo('/explore')" class="nav-item w-full flex items-center justify-between px-4 py-3 rounded-2xl font-semibold text-sm transition-all">
                            <span class="flex items-center gap-3.5"><i class="fa-solid fa-compass text-lg w-5 text-center"></i><span>Khám phá</span></span>
                        </button>
                        <button data-route="/notifications" onclick="navigateTo('/notifications')" class="nav-item w-full flex items-center justify-between px-4 py-3 rounded-2xl font-semibold text-sm transition-all">
                            <span class="flex items-center gap-3.5"><i class="fa-solid fa-bell text-lg w-5 text-center"></i><span>Thông báo</span></span>
                            <span id="nav-notif-badge" class="hidden px-2 py-0.5 rounded-full bg-sunset-500 text-white text-[11px] font-bold">0</span>
                        </button>
                        <button data-route="/messages" onclick="navigateTo('/messages')" class="nav-item w-full flex items-center justify-between px-4 py-3 rounded-2xl font-semibold text-sm transition-all">
                            <span class="flex items-center gap-3.5"><i class="fa-solid fa-paper-plane text-lg w-5 text-center"></i><span>Tin nhắn</span></span>
                            <span id="nav-msg-badge" class="hidden px-2 py-0.5 rounded-full bg-brand-600 text-white text-[11px] font-bold">0</span>
                        </button>
                        <button data-route="/saved" onclick="navigateTo('/saved')" class="nav-item w-full flex items-center justify-between px-4 py-3 rounded-2xl font-semibold text-sm transition-all">
                            <span class="flex items-center gap-3.5"><i class="fa-solid fa-bookmark text-lg w-5 text-center"></i><span>Đã lưu</span></span>
                        </button>
                        <button data-route="/profile" onclick="navigateToMyProfile()" class="nav-item w-full flex items-center justify-between px-4 py-3 rounded-2xl font-semibold text-sm transition-all">
                            <span class="flex items-center gap-3.5"><i class="fa-solid fa-user text-lg w-5 text-center"></i><span>Trang cá nhân</span></span>
                        </button>
                        <button id="nav-admin-btn" data-route="/admin" onclick="navigateTo('/admin')" class="hidden nav-item w-full flex items-center justify-between px-4 py-3 rounded-2xl font-semibold text-sm transition-all">
                            <span class="flex items-center gap-3.5"><i class="fa-solid fa-shield-halved text-lg w-5 text-center text-indigo-600"></i><span>Quản trị &amp; An toàn</span></span>
                            <span id="nav-admin-badge" class="px-2 py-0.5 rounded-full bg-rose-500 text-white text-[11px] font-bold">0</span>
                        </button>
                    </nav>

                    <button onclick="openComposeModal()" class="w-full py-3.5 px-5 rounded-2xl bg-gradient-to-r from-brand-600 via-emerald-600 to-teal-600 hover:brightness-110 active:scale-[0.98] text-white font-bold text-sm shadow-lg shadow-brand-600/25 transition-all flex items-center justify-center gap-2">
                        <i class="fa-solid fa-plus"></i>
                        <span>Đăng bài mới</span>
                    </button>
                </div>

                <div class="pt-4 mt-4 border-t border-slate-200/80 shrink-0 space-y-2">
                    <div class="p-3 rounded-2xl bg-white border border-slate-200/80 shadow-sm flex items-center justify-between gap-2">
                        <button onclick="navigateToMyProfile()" class="flex items-center gap-2.5 min-w-0 text-left">
                            <img id="sidebar-user-avatar" src="" alt="Avatar" class="w-10 h-10 rounded-full object-cover border border-slate-200 shrink-0">
                            <div class="min-w-0">
                                <div id="sidebar-user-name" class="font-bold text-sm text-slate-900 truncate"></div>
                                <div id="sidebar-user-handle" class="text-xs text-slate-500 truncate"></div>
                            </div>
                        </button>
                        <button onclick="logout()" title="Đăng xuất" class="px-2.5 py-2 rounded-xl bg-rose-50 hover:bg-rose-100 text-rose-600 text-xs font-bold flex items-center gap-1.5 shrink-0 transition-colors">
                            <i class="fa-solid fa-right-from-bracket"></i>
                            <span>Đăng xuất</span>
                        </button>
                    </div>
                </div>
            </aside>

            <main class="lg:col-span-6 py-4 lg:py-5 pb-24 lg:pb-10 min-w-0 px-2 sm:px-0">
                <div id="view-feed" class="space-y-4"></div>
                <div id="view-explore" class="hidden space-y-4"></div>
                <div id="view-notifications" class="hidden space-y-4"></div>
                <div id="view-messages" class="hidden"></div>
                <div id="view-saved" class="hidden space-y-4"></div>
                <div id="view-profile" class="hidden space-y-4"></div>
                <div id="view-admin" class="hidden space-y-4"></div>
            </main>

            <aside class="hidden lg:block lg:col-span-3 sticky top-0 h-screen overflow-y-auto py-5 pl-2 space-y-5">
                <div class="relative">
                    <div class="relative">
                        <i class="fa-solid fa-magnifying-glass absolute left-4 top-1/2 -translate-y-1/2 text-slate-400 text-sm"></i>
                        <input id="right-quick-search" type="text" oninput="handleQuickSearch(this.value)" onfocus="handleQuickSearch(this.value)"
                               placeholder="Tìm thành viên, #hashtag..."
                               class="w-full pl-10 pr-4 py-3 rounded-2xl bg-white border border-slate-200/90 focus:border-brand-500 focus:ring-4 focus:ring-brand-500/10 outline-none text-sm transition-all shadow-sm">
                    </div>
                    <div id="quick-search-dropdown" class="hidden absolute left-0 right-0 mt-2 bg-white rounded-2xl border border-slate-200 shadow-xl p-2 z-30 max-h-80 overflow-y-auto"></div>
                </div>

                <div class="bg-white rounded-3xl border border-slate-200/80 p-5 shadow-sm">
                    <div class="flex items-center justify-between mb-3.5">
                        <h3 class="font-display font-bold text-base text-slate-900 flex items-center gap-2">
                            <i class="fa-solid fa-fire text-sunset-500"></i>
                            <span>Chủ đề đang nổi</span>
                        </h3>
                        <button onclick="navigateTo('/explore')" class="text-xs font-semibold text-brand-600 hover:underline">Khám phá</button>
                    </div>
                    <div id="trending-hashtags-list" class="space-y-2"></div>
                </div>

                <div class="bg-white rounded-3xl border border-slate-200/80 p-5 shadow-sm">
                    <h3 class="font-display font-bold text-base text-slate-900 mb-3.5 flex items-center gap-2">
                        <i class="fa-solid fa-user-plus text-brand-600"></i>
                        <span>Thành viên cộng đồng</span>
                    </h3>
                    <div id="suggested-users-list" class="space-y-3.5"></div>
                </div>

                <div class="px-2 text-xs text-slate-400 space-y-2">
                    <button onclick="openBlockedUsersModal()" class="hover:text-slate-600 font-medium underline">Quản lý tài khoản đã chặn</button>
                    <p>&copy; 2026 Nhịp sống Đồng Nai</p>
                </div>
            </aside>
        </div>

        <nav class="lg:hidden fixed bottom-0 left-0 right-0 z-30 bg-white/95 backdrop-blur-md border-t border-slate-200 px-2 py-1.5 flex items-center justify-around">
            <button data-mroute="/feed" onclick="navigateTo('/feed')" class="m-nav-item flex flex-col items-center p-2 text-brand-600">
                <i class="fa-solid fa-house text-lg"></i><span class="text-[10px] font-semibold mt-0.5">Trang chủ</span>
            </button>
            <button data-mroute="/explore" onclick="navigateTo('/explore')" class="m-nav-item flex flex-col items-center p-2 text-slate-500">
                <i class="fa-solid fa-compass text-lg"></i><span class="text-[10px] font-semibold mt-0.5">Khám phá</span>
            </button>
            <button data-mroute="/notifications" onclick="navigateTo('/notifications')" class="m-nav-item relative flex flex-col items-center p-2 text-slate-500">
                <i class="fa-solid fa-bell text-lg"></i>
                <span id="mobile-notif-dot" class="hidden absolute top-1.5 right-2.5 w-2 h-2 rounded-full bg-sunset-500"></span>
                <span class="text-[10px] font-semibold mt-0.5">Thông báo</span>
            </button>
            <button data-mroute="/messages" onclick="navigateTo('/messages')" class="m-nav-item relative flex flex-col items-center p-2 text-slate-500">
                <i class="fa-solid fa-paper-plane text-lg"></i>
                <span id="mobile-msg-dot" class="hidden absolute top-1.5 right-2 w-2 h-2 rounded-full bg-brand-600"></span>
                <span class="text-[10px] font-semibold mt-0.5">Tin nhắn</span>
            </button>
            <button data-mroute="/profile" onclick="navigateToMyProfile()" class="m-nav-item flex flex-col items-center p-2 text-slate-500">
                <i class="fa-solid fa-user text-lg"></i><span class="text-[10px] font-semibold mt-0.5">Cá nhân</span>
            </button>
        </nav>
    </div>

    <!-- ==================== MODALS ==================== -->
    <div id="compose-modal" class="fixed inset-0 z-50 hidden items-center justify-center p-4 bg-slate-950/60 backdrop-blur-sm">
        <div class="bg-white rounded-3xl max-w-xl w-full p-5 sm:p-6 shadow-2xl border border-slate-200 max-h-[90vh] overflow-y-auto">
            <div class="flex items-center justify-between pb-3 mb-4 border-b border-slate-100">
                <h3 id="compose-modal-title" class="font-display font-bold text-lg text-slate-900">Tạo bài viết mới</h3>
                <button onclick="closeComposeModal()" class="w-8 h-8 rounded-full bg-slate-100 hover:bg-slate-200 flex items-center justify-center text-slate-600"><i class="fa-solid fa-xmark"></i></button>
            </div>
            <div id="compose-modal-body"></div>
        </div>
    </div>

    <div id="comments-modal" class="fixed inset-0 z-50 hidden items-center justify-center p-4 bg-slate-950/60 backdrop-blur-sm">
        <div class="bg-white rounded-3xl max-w-2xl w-full shadow-2xl border border-slate-200 max-h-[90vh] flex flex-col overflow-hidden">
            <div class="px-5 py-4 border-b border-slate-100 flex items-center justify-between shrink-0">
                <h3 class="font-display font-bold text-lg text-slate-900">Bình luận &amp; Thảo luận</h3>
                <button onclick="closeCommentsModal()" class="w-8 h-8 rounded-full bg-slate-100 hover:bg-slate-200 flex items-center justify-center text-slate-600"><i class="fa-solid fa-xmark"></i></button>
            </div>
            <div id="comments-modal-content" class="flex-1 overflow-y-auto p-5 space-y-5"></div>
            <div id="comments-modal-footer" class="p-4 border-t border-slate-100 bg-slate-50 shrink-0"></div>
        </div>
    </div>

    <div id="edit-profile-modal" class="fixed inset-0 z-50 hidden items-center justify-center p-4 bg-slate-950/60 backdrop-blur-sm">
        <div class="bg-white rounded-3xl max-w-md w-full p-6 shadow-2xl border border-slate-200">
            <div class="flex items-center justify-between pb-3 mb-4 border-b border-slate-100">
                <h3 class="font-display font-bold text-lg text-slate-900">Chỉnh sửa trang cá nhân</h3>
                <button onclick="closeEditProfileModal()" class="w-8 h-8 rounded-full bg-slate-100 flex items-center justify-center text-slate-500"><i class="fa-solid fa-xmark"></i></button>
            </div>
            <form onsubmit="saveProfileChanges(event)" class="space-y-4">
                <div>
                    <label class="block text-xs font-bold text-slate-600 mb-1">Tên hiển thị</label>
                    <input id="ep-name" type="text" required minlength="2" maxlength="40" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 focus:border-brand-500 outline-none text-sm font-semibold">
                </div>
                <div>
                    <label class="block text-xs font-bold text-slate-600 mb-1">Tiểu sử (Bio)</label>
                    <textarea id="ep-bio" rows="3" maxlength="160" class="w-full px-3.5 py-2.5 rounded-xl border border-slate-200 focus:border-brand-500 outline-none text-sm"></textarea>
                </div>
                <div>
                    <label class="block text-xs font-bold text-slate-600 mb-1">Đổi ảnh đại diện mới</label>
                    <input id="ep-avatar-file" type="file" accept="image/*" class="text-xs text-slate-500">
                </div>
                <button type="submit" class="w-full py-3 rounded-2xl bg-brand-600 hover:bg-brand-700 text-white font-bold text-sm shadow">Lưu thay đổi</button>
            </form>
        </div>
    </div>

    <div id="report-modal" class="fixed inset-0 z-50 hidden items-center justify-center p-4 bg-slate-950/60 backdrop-blur-sm">
        <div class="bg-white rounded-3xl max-w-md w-full p-6 shadow-2xl border border-slate-200">
            <div class="flex items-center justify-between pb-3 mb-4 border-b border-slate-100">
                <h3 class="font-display font-bold text-lg text-rose-600"><i class="fa-solid fa-flag mr-2"></i>Báo cáo vi phạm</h3>
                <button onclick="closeReportModal()" class="w-8 h-8 rounded-full bg-slate-100 flex items-center justify-center text-slate-500"><i class="fa-solid fa-xmark"></i></button>
            </div>
            <form onsubmit="submitReport(event)" class="space-y-3">
                <div class="space-y-2 text-sm">
                    <label class="flex items-center gap-2.5 p-2.5 rounded-xl border border-slate-200 cursor-pointer"><input type="radio" name="report_reason" value="Spam / Quảng cáo rác" checked class="accent-rose-600"><span>Spam / Quảng cáo rác</span></label>
                    <label class="flex items-center gap-2.5 p-2.5 rounded-xl border border-slate-200 cursor-pointer"><input type="radio" name="report_reason" value="Ngôn từ thù ghét / Xúc phạm" class="accent-rose-600"><span>Ngôn từ thù ghét / Xúc phạm</span></label>
                    <label class="flex items-center gap-2.5 p-2.5 rounded-xl border border-slate-200 cursor-pointer"><input type="radio" name="report_reason" value="Thông tin sai sự thật" class="accent-rose-600"><span>Thông tin sai sự thật</span></label>
                    <label class="flex items-center gap-2.5 p-2.5 rounded-xl border border-slate-200 cursor-pointer"><input type="radio" name="report_reason" value="Quấy rối thành viên" class="accent-rose-600"><span>Quấy rối thành viên</span></label>
                </div>
                <textarea id="report-note" rows="2" placeholder="Ghi chú thêm (không bắt buộc)..." class="w-full px-3.5 py-2 rounded-xl border border-slate-200 text-sm outline-none focus:border-rose-500"></textarea>
                <button type="submit" class="w-full py-3 rounded-2xl bg-rose-600 hover:bg-rose-700 text-white font-bold text-sm">Gửi báo cáo cho Admin</button>
            </form>
        </div>
    </div>

    <div id="blocked-modal" class="fixed inset-0 z-50 hidden items-center justify-center p-4 bg-slate-950/60 backdrop-blur-sm">
        <div class="bg-white rounded-3xl max-w-md w-full p-6 shadow-2xl border border-slate-200">
            <div class="flex items-center justify-between pb-3 mb-4 border-b border-slate-100">
                <h3 class="font-display font-bold text-lg text-slate-900">Tài khoản đã chặn</h3>
                <button onclick="closeBlockedModal()" class="w-8 h-8 rounded-full bg-slate-100 flex items-center justify-center text-slate-500"><i class="fa-solid fa-xmark"></i></button>
            </div>
            <div id="blocked-users-list" class="space-y-2.5 max-h-72 overflow-y-auto"></div>
        </div>
    </div>

    <div id="legal-modal" class="fixed inset-0 z-50 hidden items-center justify-center p-4 bg-slate-950/70 backdrop-blur-sm">
        <div class="bg-white rounded-3xl max-w-lg w-full p-6 shadow-2xl border border-slate-200">
            <div class="flex items-center justify-between pb-3 mb-4 border-b border-slate-100">
                <h3 id="legal-modal-title" class="font-display font-bold text-lg text-slate-900">Điều khoản</h3>
                <button onclick="closeLegalModal()" class="w-8 h-8 rounded-full bg-slate-100 flex items-center justify-center text-slate-500"><i class="fa-solid fa-xmark"></i></button>
            </div>
            <div id="legal-modal-body" class="text-sm text-slate-600 space-y-3 max-h-80 overflow-y-auto leading-relaxed"></div>
        </div>
    </div>

    <div id="lightbox-modal" onclick="closeLightbox()" class="fixed inset-0 z-[80] hidden items-center justify-center p-4 bg-black/90 backdrop-blur-sm cursor-zoom-out">
        <img id="lightbox-img" src="" alt="Preview" class="max-w-full max-h-[90vh] rounded-2xl shadow-2xl object-contain">
    </div>

    <script>
        const DEFAULT_AVATAR = 'data:image/svg+xml;utf8,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="80" height="80" viewBox="0 0 80 80"><rect width="80" height="80" rx="40" fill="#e2e8f0"/><circle cx="40" cy="31" r="14" fill="#64748b"/><path d="M16 68c4-13 15-20 24-20s20 7 24 20" fill="#64748b"/></svg>');

        let currentUser = null;
        let socket = null;
        let onlineUserIds = new Set();
        let currentRoute = '/feed';
        let feedTab = 'for_you';
        let exploreFilterTag = '';
        let exploreQuery = '';
        let notifTab = 'all';
        let notificationsCache = [];
        let activeConversationId = null;
        let conversationsCache = [];
        let activeProfileUsername = null;
        let profileSubTab = 'posts';
        let activeCommentsPostId = null;
        let replyToCommentId = null;
        let reportingPostId = null;
        let typingTimeout = null;

        let composerImages = [];
        let composerShowPoll = false;
        let composerPollOptions = ['', ''];
        let postCache = {};

        function safeAuthor(a) {
            const src = (a && typeof a === 'object') ? a : {};
            const username = String(src.username || 'thanh_vien').replace(/[^a-zA-Z0-9_]/g, '') || 'thanh_vien';
            const displayName = String(src.displayName || src.name || username);
            const avatar = src.avatar || DEFAULT_AVATAR;
            const badge = src.badge || 'Thành viên';
            return { ...src, id: src.id || '', username, displayName, avatar, badge };
        }

        async function apiFetch(url, options = {}) {
            const opts = {
                credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
                ...options
            };
            if (opts.body instanceof FormData) delete opts.headers['Content-Type'];

            const res = await fetch(url, opts);
            if (res.status === 401 && url !== '/api/auth/me') {
                currentUser = null;
                enforceAuthGate('Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại bằng Google.');
                throw new Error('Unauthorized');
            }
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.error || 'Có lỗi kết nối máy chủ');
            return data;
        }

        async function uploadFilesToServer(fileList) {
            const fd = new FormData();
            Array.from(fileList).forEach(f => fd.append('images', f));
            const res = await apiFetch('/api/upload', { method: 'POST', body: fd });
            return res.urls || [];
        }

        async function bootstrapApp() {
            if (window.location.protocol === 'file:') {
                document.getElementById('boot-loader').classList.add('hidden');
                enforceAuthGate();
                const banner = document.getElementById('auth-error-banner');
                banner.innerHTML = 'Bạn đang mở trực tiếp file HTML (<code>file://</code>). Hãy chạy qua máy chủ để đăng nhập Google thật.';
                banner.classList.remove('hidden');
                return;
            }

            const params = new URLSearchParams(window.location.search);
            const authErr = params.get('auth_error');
            if (authErr) {
                window.history.replaceState({}, '', window.location.pathname + window.location.hash);
            }

            try {
                const res = await fetch('/api/auth/me', { credentials: 'same-origin' });
                const data = await res.json().catch(() => ({}));
                document.getElementById('boot-loader').classList.add('hidden');

                if (res.ok && data.authenticated) {
                    currentUser = data.user;
                    enterAppShell();
                    return;
                }

                if (data.onboardingRequired && data.googleProfile) {
                    enforceAuthGate();
                    openOnboardingModal(data.googleProfile);
                    return;
                }

                const hash = window.location.hash.replace('#', '');
                if (hash && hash !== '/' && hash !== '') {
                    history.replaceState(null, '', '#/');
                    enforceAuthGate('Truy cập bị chặn: Vui lòng đăng nhập bằng Google trước.');
                } else {
                    enforceAuthGate();
                }

                if (authErr) showAuthError(authErr);
            } catch {
                document.getElementById('boot-loader').classList.add('hidden');
                enforceAuthGate('Không thể kết nối tới máy chủ. Vui lòng kiểm tra lại server.');
            }
        }

        function showAuthError(code) {
            const banner = document.getElementById('auth-error-banner');
            const map = {
                missing_config: 'Máy chủ chưa điền GOOGLE_CLIENT_ID và GOOGLE_CLIENT_SECRET.',
                banned: 'Tài khoản này đã bị khóa do vi phạm tiêu chuẩn cộng đồng.',
                cancelled: 'Bạn đã hủy quá trình đăng nhập Google.',
                oauth_failed: 'Xác thực Google thất bại. Vui lòng kiểm tra lại cấu hình Callback URL.'
            };
            banner.textContent = map[code] || 'Đăng nhập không thành công.';
            banner.classList.remove('hidden');
        }

        function enforceAuthGate(noticeMsg = '') {
            if (socket && typeof socket.disconnect === 'function') {
                try { socket.disconnect(); } catch {}
                socket = null;
            }
            document.getElementById('app-shell').classList.add('hidden');
            document.getElementById('auth-gate-screen').classList.remove('hidden');
            if (noticeMsg) showToast(noticeMsg, 'warning');
        }

        function startRealGoogleAuth() {
            const btn = document.getElementById('google-login-btn');
            btn.disabled = true;
            document.getElementById('google-icon-svg').classList.add('hidden');
            document.getElementById('google-spinner').classList.remove('hidden');
            document.getElementById('google-btn-text').textContent = 'Đang kết nối...';
            window.location.href = '/auth/google';
        }

        let onboardingAvatarUrl = '';
        let usernameTimer = null;
        let referralTimer = null;

        function openOnboardingModal(gp) {
            onboardingAvatarUrl = gp.picture || DEFAULT_AVATAR;
            document.getElementById('ob-avatar-preview').src = onboardingAvatarUrl;
            document.getElementById('ob-email-note').textContent = `Tài khoản Google: ${gp.email || ''}`;
            document.getElementById('ob-display-name').value = gp.name || '';
            const suggested = (gp.email || 'user').split('@')[0].toLowerCase().replace(/[^a-z0-9_]/g, '_').slice(0, 20);
            document.getElementById('ob-username').value = suggested;
            document.getElementById('ob-referral-code').value = '';
            document.getElementById('ob-referral-icon').innerHTML = '';
            document.getElementById('ob-referral-preview').classList.add('hidden');
            document.getElementById('ob-referral-preview').innerHTML = '';
            checkUsernameRealtime(suggested);

            const modal = document.getElementById('onboarding-modal');
            modal.classList.remove('hidden');
            modal.classList.add('flex');
        }

        async function handleOnboardingAvatarUpload(event) {
            if (!event.target.files.length) return;
            try {
                const urls = await uploadFilesToServer(event.target.files);
                if (urls[0]) {
                    onboardingAvatarUrl = urls[0];
                    document.getElementById('ob-avatar-preview').src = urls[0];
                    showToast('Đã tải ảnh đại diện lên!', 'success');
                }
            } catch (e) { showToast(e.message, 'error'); }
        }

        function checkUsernameRealtime(val) {
            const iconEl = document.getElementById('ob-username-icon');
            const msgEl = document.getElementById('ob-username-msg');
            iconEl.innerHTML = '<i class="fa-solid fa-spinner fa-spin text-slate-400"></i>';
            clearTimeout(usernameTimer);
            usernameTimer = setTimeout(async () => {
                try {
                    const res = await apiFetch('/api/users/check-username?u=' + encodeURIComponent(val));
                    if (res.valid && res.available) {
                        iconEl.innerHTML = '<i class="fa-solid fa-circle-check text-brand-600"></i>';
                        msgEl.className = 'text-xs mt-1.5 font-semibold text-brand-600';
                    } else {
                        iconEl.innerHTML = '<i class="fa-solid fa-circle-xmark text-rose-500"></i>';
                        msgEl.className = 'text-xs mt-1.5 font-semibold text-rose-500';
                    }
                    msgEl.textContent = res.message;
                } catch {}
            }, 220);
        }

        function checkReferralRealtime(val) {
            const iconEl = document.getElementById('ob-referral-icon');
            const prevEl = document.getElementById('ob-referral-preview');
            const code = String(val || '').trim().toUpperCase();
            clearTimeout(referralTimer);

            if (!code) {
                iconEl.innerHTML = '';
                prevEl.classList.add('hidden');
                prevEl.innerHTML = '';
                return;
            }

            iconEl.innerHTML = '<i class="fa-solid fa-spinner fa-spin text-slate-400"></i>';
            referralTimer = setTimeout(async () => {
                try {
                    const res = await fetch('/api/referrals/lookup?code=' + encodeURIComponent(code), { credentials: 'same-origin' });
                    const data = await res.json();
                    if (data.found && data.referral) {
                        const ref = data.referral;
                        const isPremium = ref.accountTier === 'premium';
                        iconEl.innerHTML = '<i class="fa-solid fa-circle-check text-brand-600"></i>';
                        prevEl.className = `mt-2 p-3.5 rounded-2xl border text-xs space-y-1 ${isPremium ? 'bg-amber-50 border-amber-300 text-amber-900' : 'bg-brand-50 border-brand-200 text-brand-900'}`;
                        prevEl.innerHTML = `
                            <div class="flex items-center justify-between gap-2">
                                <span class="font-bold"><i class="fa-solid fa-user-check mr-1.5"></i>Người giới thiệu: ${escapeHtml(ref.referrerName)}</span>
                                <span class="px-2 py-0.5 rounded-full text-[10px] font-extrabold ${isPremium ? 'bg-amber-400/30 text-amber-900' : 'bg-brand-600 text-white'}">${escapeHtml(ref.accountTierLabel)}</span>
                            </div>
                            ${ref.privilegeText ? `<p class="opacity-90 leading-relaxed"><strong>Đặc quyền:</strong> ${escapeHtml(ref.privilegeText)}</p>` : ''}
                        `;
                        prevEl.classList.remove('hidden');
                    } else {
                        iconEl.innerHTML = '<i class="fa-solid fa-circle-xmark text-rose-500"></i>';
                        prevEl.className = 'mt-2 p-3 rounded-2xl bg-rose-50 border border-rose-200 text-xs font-semibold text-rose-600';
                        prevEl.textContent = data.message || 'Mã giới thiệu không tồn tại hoặc đã bị xóa.';
                        prevEl.classList.remove('hidden');
                    }
                } catch {}
            }, 220);
        }

        async function submitOnboarding(e) {
            e.preventDefault();
            try {
                const displayName = document.getElementById('ob-display-name').value.trim();
                const username = document.getElementById('ob-username').value.trim().toLowerCase();
                const referralCode = document.getElementById('ob-referral-code').value.trim().toUpperCase();
                const res = await apiFetch('/api/auth/onboarding', {
                    method: 'POST',
                    body: JSON.stringify({ displayName, username, avatar: onboardingAvatarUrl, referralCode })
                });
                currentUser = res.user;
                document.getElementById('onboarding-modal').classList.add('hidden');
                document.getElementById('onboarding-modal').classList.remove('flex');
                showToast('Thiết lập hồ sơ thành công! Chào mừng đến với Nhịp sống Đồng Nai.', 'success');
                enterAppShell();
            } catch (err) {
                showToast(err.message, 'error');
            }
        }

        async function logout() {
            await fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
            currentUser = null;
            document.getElementById('onboarding-modal').classList.add('hidden');
            document.getElementById('onboarding-modal').classList.remove('flex');
            history.replaceState(null, '', '#/');
            enforceAuthGate('Đã đăng xuất an toàn.');
        }

        function enterAppShell() {
            document.getElementById('auth-gate-screen').classList.add('hidden');
            document.getElementById('app-shell').classList.remove('hidden');

            document.getElementById('sidebar-user-avatar').src = currentUser.avatar || DEFAULT_AVATAR;
            document.getElementById('sidebar-user-name').textContent = currentUser.displayName || currentUser.username;
            document.getElementById('sidebar-user-handle').textContent = '@' + currentUser.username;
            const isAdmin = currentUser.role === 'admin';
            document.getElementById('nav-admin-btn').classList.toggle('hidden', !isAdmin);
            document.getElementById('mobile-admin-btn')?.classList.toggle('hidden', !isAdmin);

            connectRealtimeSocket();
            refreshBadges();
            renderRightSidebar();

            const hashRoute = window.location.hash.replace('#', '');
            navigateTo(hashRoute && hashRoute.startsWith('/') ? hashRoute : '/feed', false);
        }

        function connectRealtimeSocket() {
            if (typeof window.io !== 'function') return;
            if (socket && typeof socket.disconnect === 'function') socket.disconnect();
            socket = window.io({ withCredentials: true });

            socket.on('presence:list', (ids) => {
                onlineUserIds = new Set(Array.isArray(ids) ? ids : []);
                if (currentRoute === '/messages') renderMessagesView();
            });

            socket.on('notification:new', () => {
                refreshBadges();
                if (currentRoute === '/notifications') renderNotificationsView();
            });

            socket.on('chat:new', (msg) => {
                if (!msg) return;
                const conv = conversationsCache.find(c => c.id === msg.conversationId);
                if (conv) {
                    if (!conv.messages.some(m => m.id === msg.id)) {
                        conv.messages.push(msg);
                    }
                    conv.lastMessage = msg;
                    if (msg.senderId !== currentUser.id && currentRoute === '/messages' && activeConversationId === msg.conversationId) {
                        apiFetch(`/api/conversations/${conv.id}/seen`, { method: 'POST' }).catch(() => {});
                    }
                    if (currentRoute === '/messages') renderMessagesView();
                } else if (currentRoute === '/messages') {
                    renderMessagesView();
                }
                refreshBadges();
            });

            socket.on('chat:typing', ({ conversationId, isTyping }) => {
                if (currentRoute === '/messages' && activeConversationId === conversationId) {
                    const el = document.getElementById('chat-typing-indicator');
                    if (el) {
                        el.classList.toggle('hidden', !isTyping);
                        el.classList.toggle('flex', isTyping);
                        const box = document.getElementById('chat-messages-scroll');
                        if (box) box.scrollTop = box.scrollHeight;
                    }
                }
            });

            socket.on('chat:seen', ({ conversationId }) => {
                const conv = conversationsCache.find(c => c.id === conversationId);
                if (conv) {
                    conv.messages.forEach(m => { if (m.senderId === currentUser.id) m.seen = true; });
                    if (currentRoute === '/messages' && activeConversationId === conversationId) renderMessagesView();
                }
            });
        }

        window.addEventListener('hashchange', () => {
            const hash = window.location.hash.replace('#', '');
            if (!currentUser) {
                if (hash && hash !== '/' && hash !== '') {
                    history.replaceState(null, '', '#/');
                    enforceAuthGate('Truy cập bị chặn: Vui lòng đăng nhập trước.');
                }
                return;
            }
            if (hash && hash.startsWith('/')) navigateTo(hash, false);
        });

        function navigateTo(route, updateHash = true) {
            if (!currentUser) {
                history.replaceState(null, '', '#/');
                enforceAuthGate('Vui lòng đăng nhập để tiếp tục.');
                return;
            }
            if (route === '/admin' && currentUser.role !== 'admin') {
                showToast('Chỉ Quản trị viên mới được truy cập trang này.', 'error');
                route = '/feed';
            }

            currentRoute = route;
            if (updateHash) window.location.hash = '#' + route;

            ['feed', 'explore', 'notifications', 'messages', 'saved', 'profile', 'admin'].forEach(v => {
                document.getElementById('view-' + v).classList.add('hidden');
            });

            document.querySelectorAll('.nav-item').forEach(btn => {
                const r = btn.dataset.route;
                const active = r === route || (r === '/profile' && route.startsWith('/u/'));
                btn.className = active
                    ? 'nav-item w-full flex items-center justify-between px-4 py-3 rounded-2xl font-bold text-sm transition-all bg-brand-50 text-brand-700 border border-brand-500/20 shadow-sm'
                    : 'nav-item w-full flex items-center justify-between px-4 py-3 rounded-2xl font-semibold text-sm text-slate-600 hover:bg-white hover:text-slate-900 transition-all';
            });

            document.querySelectorAll('.m-nav-item').forEach(btn => {
                const mr = btn.dataset.mroute;
                const active = mr === route || (mr === '/profile' && route.startsWith('/u/'));
                btn.classList.toggle('text-brand-600', active);
                btn.classList.toggle('text-slate-500', !active);
            });

            if (route === '/feed') { document.getElementById('view-feed').classList.remove('hidden'); renderFeedView(); }
            else if (route === '/explore') { document.getElementById('view-explore').classList.remove('hidden'); renderExploreView(); }
            else if (route === '/notifications') { document.getElementById('view-notifications').classList.remove('hidden'); renderNotificationsView(); }
            else if (route === '/messages') { document.getElementById('view-messages').classList.remove('hidden'); renderMessagesView(); }
            else if (route === '/saved') { document.getElementById('view-saved').classList.remove('hidden'); renderSavedView(); }
            else if (route.startsWith('/u/')) {
                activeProfileUsername = route.replace('/u/', '').trim();
                document.getElementById('view-profile').classList.remove('hidden');
                renderProfileView(activeProfileUsername);
            } else if (route === '/admin') { document.getElementById('view-admin').classList.remove('hidden'); renderAdminView(); }
            else { navigateTo('/feed'); return; }

            window.scrollTo({ top: 0, behavior: 'smooth' });
        }

        function navigateToMyProfile() {
            if (currentUser) navigateTo('/u/' + currentUser.username);
        }

        // Thẻ thông tin giới thiệu & đặc quyền (CHỈ HIỆN KHI NGƯỜI DÙNG CÓ NHẬP MÃ GIỚI THIỆU)
        function buildReferralBannerHTML(userObj) {
            if (!userObj || (!userObj.referralCode && !userObj.accountTier)) return '';
            const isPremium = userObj.accountTier === 'premium';
            const tierLabel = userObj.accountTierLabel || (isPremium ? 'TÀI KHOẢN CAO CẤP' : 'TÀI KHOẢN THƯỜNG');
            return `
                <div class="rounded-3xl border p-4 sm:p-5 shadow-sm ${isPremium ? 'bg-gradient-to-r from-amber-50 via-orange-50 to-yellow-50 border-amber-300' : 'bg-gradient-to-r from-brand-50 to-emerald-50 border-brand-200'}">
                    <div class="flex flex-wrap items-center justify-between gap-2 mb-2">
                        <span class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-extrabold ${isPremium ? 'bg-amber-500 text-white' : 'bg-brand-600 text-white'}">
                            <i class="fa-solid ${isPremium ? 'fa-crown' : 'fa-id-badge'}"></i>
                            <span>${escapeHtml(tierLabel)}</span>
                        </span>
                        ${userObj.referralCode ? `<span class="text-xs font-mono font-bold ${isPremium ? 'text-amber-800' : 'text-brand-800'}">Mã: ${escapeHtml(userObj.referralCode)}</span>` : ''}
                    </div>
                    <div class="text-xs sm:text-sm space-y-1 ${isPremium ? 'text-amber-950' : 'text-slate-800'}">
                        ${userObj.referrerName ? `<p><strong>Người giới thiệu:</strong> ${escapeHtml(userObj.referrerName)}</p>` : ''}
                        ${userObj.privilegeText ? `<p><strong>Đặc quyền:</strong> ${escapeHtml(userObj.privilegeText)}</p>` : ''}
                    </div>
                </div>
            `;
        }

        async function renderFeedView() {
            const container = document.getElementById('view-feed');
            const referralBannerHtml = buildReferralBannerHTML(currentUser);
            container.innerHTML = `
                ${referralBannerHtml}
                <div class="bg-white/90 backdrop-blur-md sticky top-14 lg:top-3 z-20 rounded-2xl border border-slate-200/80 p-1.5 shadow-sm grid grid-cols-2 gap-1">
                    <button onclick="feedTab='for_you'; renderFeedView()" class="py-2.5 rounded-xl text-sm font-bold transition-all ${feedTab === 'for_you' ? 'bg-slate-900 text-white shadow' : 'text-slate-600 hover:bg-slate-100'}">
                        <i class="fa-solid fa-sparkles mr-1.5 ${feedTab === 'for_you' ? 'text-amber-300' : ''}"></i>Dành cho bạn
                    </button>
                    <button onclick="feedTab='following'; renderFeedView()" class="py-2.5 rounded-xl text-sm font-bold transition-all ${feedTab === 'following' ? 'bg-slate-900 text-white shadow' : 'text-slate-600 hover:bg-slate-100'}">
                        <i class="fa-solid fa-user-group mr-1.5"></i>Đang theo dõi
                    </button>
                </div>
                <div id="inline-composer-box" class="bg-white rounded-3xl border border-slate-200/80 p-4 sm:p-5 shadow-sm">
                    ${buildComposerHTML('inline')}
                </div>
                <div id="feed-posts-list" class="space-y-4">
                    <div class="p-8 text-center text-slate-400 text-sm"><i class="fa-solid fa-spinner fa-spin mr-2"></i>Đang tải bảng tin...</div>
                </div>
            `;

            try {
                const data = await apiFetch('/api/posts?mode=' + feedTab);
                const listEl = document.getElementById('feed-posts-list');
                if (!listEl) return;
                const posts = Array.isArray(data.posts) ? data.posts.filter(Boolean) : [];
                posts.forEach(p => { if (p && p.id) postCache[p.id] = p; });

                if (posts.length > 0) {
                    listEl.innerHTML = posts.map(p => buildPostCardHTML(p)).join('');
                } else {
                    listEl.innerHTML = feedTab === 'for_you'
                        ? `<div class="bg-white rounded-3xl border border-slate-200/80 p-8 sm:p-10 text-center space-y-4 shadow-sm">
                               <div class="w-16 h-16 rounded-2xl bg-gradient-to-br from-brand-50 to-emerald-100 text-brand-600 flex items-center justify-center mx-auto text-2xl">
                                   <i class="fa-solid fa-feather-pointed"></i>
                               </div>
                               <div>
                                   <h3 class="font-display font-bold text-lg text-slate-900">Mạng xã hội mới hoàn toàn!</h3>
                                   <p class="text-sm text-slate-500 mt-1 max-w-md mx-auto">Chưa có bài viết nào trên bảng tin. Hãy trở thành người đầu tiên chia sẻ nhịp sống Đồng Nai hôm nay nhé!</p>
                               </div>
                               <div class="flex flex-wrap justify-center gap-2 pt-1">
                                   <button onclick="quickFillComposer('Chào mọi người! Mình vừa gia nhập Nhịp sống Đồng Nai 👋 #NhipSongDongNai')" class="px-3.5 py-2 rounded-xl bg-brand-50 hover:bg-brand-100 text-brand-700 text-xs font-bold transition-colors">👋 Chào sân cộng đồng</button>
                                   <button onclick="quickFillComposer('Hôm nay thời tiết ở Đồng Nai thật đẹp! #DongNaiChill')" class="px-3.5 py-2 rounded-xl bg-amber-50 hover:bg-amber-100 text-amber-700 text-xs font-bold transition-colors">☀️ Chia sẻ khoảnh khắc</button>
                               </div>
                           </div>`
                        : `<div class="bg-white rounded-3xl border border-slate-200/80 p-8 text-center space-y-2 shadow-sm">
                               <p class="font-bold text-slate-800">Chưa có bài viết từ người bạn theo dõi</p>
                               <p class="text-xs text-slate-500">Khi bạn theo dõi thêm thành viên mới, bài viết của họ sẽ xuất hiện tại đây.</p>
                           </div>`;
                }
            } catch (err) {
                showToast(err.message, 'error');
            }
        }

        function quickFillComposer(sampleText) {
            const box = document.getElementById('inline-composer-text');
            if (box) {
                box.value = sampleText;
                box.focus();
            }
        }

        function buildComposerHTML(prefix = 'inline', editPost = null) {
            const textVal = editPost ? editPost.content : '';
            const visVal = editPost ? editPost.visibility : 'public';

            return `
                <div class="flex gap-3">
                    <img src="${currentUser.avatar || DEFAULT_AVATAR}" class="w-10 h-10 rounded-full object-cover border border-slate-200 shrink-0">
                    <div class="flex-1 min-w-0 relative">
                        <textarea id="${prefix}-composer-text" rows="3"
                                  oninput="handleComposerMentionInput('${prefix}', this)"
                                  placeholder="Hôm nay ở Đồng Nai có gì vui, ${escapeHtml(currentUser.displayName)}? Dùng @ để gắn thẻ và #hashtag..."
                                  class="w-full resize-none border-0 focus:ring-0 outline-none text-sm sm:text-[15px] text-slate-800 placeholder:text-slate-400 bg-transparent">${escapeHtml(textVal)}</textarea>

                        <div id="${prefix}-mention-popup" class="hidden absolute left-0 right-0 z-30 bg-white border border-slate-200 rounded-2xl shadow-xl p-1.5 max-h-48 overflow-y-auto"></div>

                        <div id="${prefix}-image-previews" class="${composerImages.length ? 'grid grid-cols-2 sm:grid-cols-3 gap-2 my-2' : 'hidden'}">
                            ${composerImages.map((img, i) => `
                                <div class="relative rounded-2xl overflow-hidden h-28 border border-slate-200">
                                    <img src="${img}" class="w-full h-full object-cover">
                                    <button type="button" onclick="removeComposerImage('${prefix}', ${i})" class="absolute top-1.5 right-1.5 w-6 h-6 rounded-full bg-black/70 text-white text-xs flex items-center justify-center hover:bg-rose-600"><i class="fa-solid fa-xmark"></i></button>
                                </div>
                            `).join('')}
                        </div>

                        ${!editPost ? `
                            <div id="${prefix}-poll-builder" class="${composerShowPoll ? 'block' : 'hidden'} my-3 p-3.5 rounded-2xl bg-slate-50 border border-slate-200 space-y-2">
                                <div class="flex items-center justify-between">
                                    <span class="text-xs font-bold text-brand-700"><i class="fa-solid fa-square-poll-vertical mr-1.5"></i>Thăm dò ý kiến (2–4 lựa chọn)</span>
                                    <button type="button" onclick="toggleComposerPoll('${prefix}', false)" class="text-xs text-rose-500 font-semibold hover:underline">Gỡ Poll</button>
                                </div>
                                <input id="${prefix}-poll-question" type="text" placeholder="Câu hỏi thăm dò..." class="w-full px-3 py-2 rounded-xl bg-white border border-slate-200 text-xs font-semibold outline-none focus:border-brand-500">
                                <div class="space-y-1.5">
                                    ${composerPollOptions.map((opt, idx) => `
                                        <div class="flex items-center gap-1.5">
                                            <input type="text" value="${escapeHtml(opt)}" oninput="composerPollOptions[${idx}] = this.value" placeholder="Lựa chọn ${idx + 1}" class="flex-1 px-3 py-2 rounded-xl bg-white border border-slate-200 text-xs outline-none focus:border-brand-500">
                                            ${composerPollOptions.length > 2 ? `<button type="button" onclick="removePollOption('${prefix}', ${idx})" class="w-7 h-7 rounded-lg text-slate-400 hover:text-rose-500"><i class="fa-solid fa-trash-can text-xs"></i></button>` : ''}
                                        </div>
                                    `).join('')}
                                </div>
                                ${composerPollOptions.length < 4 ? `<button type="button" onclick="addPollOption('${prefix}')" class="text-xs font-bold text-brand-600 hover:underline">+ Thêm lựa chọn (tối đa 4)</button>` : ''}
                            </div>
                        ` : ''}

                        <div class="pt-3 mt-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2">
                            <div class="flex items-center gap-1">
                                <label class="px-2.5 py-1.5 rounded-xl hover:bg-brand-50 text-brand-600 cursor-pointer text-xs font-semibold flex items-center gap-1.5 transition-colors">
                                    <i class="fa-regular fa-image text-base"></i><span class="hidden sm:inline">Ảnh</span>
                                    <input type="file" accept="image/*" multiple class="hidden" onchange="handleComposerImages('${prefix}', event)">
                                </label>
                                ${!editPost ? `
                                    <button type="button" onclick="toggleComposerPoll('${prefix}')" class="px-2.5 py-1.5 rounded-xl hover:bg-sunset-500/10 text-sunset-600 text-xs font-semibold flex items-center gap-1.5 transition-colors">
                                        <i class="fa-solid fa-square-poll-vertical text-base"></i><span class="hidden sm:inline">Poll</span>
                                    </button>
                                ` : ''}
                                <select id="${prefix}-visibility" class="px-2.5 py-1.5 rounded-xl bg-slate-100 text-slate-700 text-xs font-semibold outline-none cursor-pointer">
                                    <option value="public" ${visVal === 'public' ? 'selected' : ''}>🌐 Công khai thành viên</option>
                                    <option value="followers" ${visVal === 'followers' ? 'selected' : ''}>👥 Chỉ người theo dõi</option>
                                </select>
                            </div>
                            <button type="button" onclick="submitPost('${prefix}', ${editPost ? `'${editPost.id}'` : 'null'})" class="px-5 py-2 rounded-xl bg-brand-600 hover:bg-brand-700 text-white text-xs sm:text-sm font-bold shadow-md shadow-brand-600/20 transition-all">
                                ${editPost ? 'Lưu bài viết' : 'Đăng bài'}
                            </button>
                        </div>
                    </div>
                </div>
            `;
        }

        let mentionTimer = null;
        function handleComposerMentionInput(prefix, textarea) {
            const before = textarea.value.slice(0, textarea.selectionStart);
            const match = before.match(/@([a-zA-Z0-9_]*)$/);
            const popup = document.getElementById(`${prefix}-mention-popup`);
            if (!match) { popup.classList.add('hidden'); return; }

            clearTimeout(mentionTimer);
            mentionTimer = setTimeout(async () => {
                try {
                    const res = await apiFetch('/api/search?q=' + encodeURIComponent(match[1] || ''));
                    if (!res.users || res.users.length === 0) { popup.classList.add('hidden'); return; }
                    popup.classList.remove('hidden');
                    popup.innerHTML = res.users.map(u => `
                        <button type="button" onclick="insertMention('${prefix}', '${escapeHtml(u.username)}')" class="w-full p-2 rounded-xl hover:bg-brand-50 flex items-center gap-2.5 text-left">
                            <img src="${u.avatar || DEFAULT_AVATAR}" class="w-7 h-7 rounded-full object-cover">
                            <div>
                                <div class="text-xs font-bold text-slate-800">${escapeHtml(u.displayName)}</div>
                                <div class="text-[11px] text-slate-500">@${escapeHtml(u.username)}</div>
                            </div>
                        </button>
                    `).join('');
                } catch {}
            }, 180);
        }

        function insertMention(prefix, username) {
            const textarea = document.getElementById(`${prefix}-composer-text`);
            const cursor = textarea.selectionStart;
            const val = textarea.value;
            textarea.value = val.slice(0, cursor).replace(/@([a-zA-Z0-9_]*)$/, '@' + username + ' ') + val.slice(cursor);
            document.getElementById(`${prefix}-mention-popup`).classList.add('hidden');
            textarea.focus();
        }

        async function handleComposerImages(prefix, event) {
            if (!event.target.files.length) return;
            try {
                const urls = await uploadFilesToServer(event.target.files);
                composerImages = [...composerImages, ...urls].slice(0, 4);
                refreshComposerUI(prefix);
            } catch (e) { showToast(e.message, 'error'); }
        }

        function removeComposerImage(prefix, idx) { composerImages.splice(idx, 1); refreshComposerUI(prefix); }
        function toggleComposerPoll(prefix, force) { composerShowPoll = typeof force === 'boolean' ? force : !composerShowPoll; refreshComposerUI(prefix); }
        function addPollOption(prefix) { if (composerPollOptions.length < 4) { composerPollOptions.push(''); refreshComposerUI(prefix); } }
        function removePollOption(prefix, idx) { if (composerPollOptions.length > 2) { composerPollOptions.splice(idx, 1); refreshComposerUI(prefix); } }

        function refreshComposerUI(prefix) {
            const currentText = document.getElementById(`${prefix}-composer-text`)?.value || '';
            const currentVis = document.getElementById(`${prefix}-visibility`)?.value || 'public';
            const pollQ = document.getElementById(`${prefix}-poll-question`)?.value || '';
            if (prefix === 'inline') document.getElementById('inline-composer-box').innerHTML = buildComposerHTML('inline');
            else document.getElementById('compose-modal-body').innerHTML = buildComposerHTML('modal');
            document.getElementById(`${prefix}-composer-text`).value = currentText;
            document.getElementById(`${prefix}-visibility`).value = currentVis;
            const qInput = document.getElementById(`${prefix}-poll-question`);
            if (qInput) qInput.value = pollQ;
        }

        async function submitPost(prefix, editPostId = null) {
            const content = document.getElementById(`${prefix}-composer-text`).value.trim();
            const visibility = document.getElementById(`${prefix}-visibility`).value;

            try {
                if (editPostId) {
                    await apiFetch('/api/posts/' + editPostId, {
                        method: 'PUT',
                        body: JSON.stringify({ content, images: composerImages, visibility })
                    });
                    closeComposeModal();
                    showToast('Đã cập nhật bài viết!', 'success');
                } else {
                    let poll = null;
                    if (composerShowPoll) {
                        const validOpts = composerPollOptions.map(o => o.trim()).filter(Boolean);
                        if (validOpts.length < 2) { showToast('Thăm dò ý kiến cần ít nhất 2 lựa chọn.', 'warning'); return; }
                        const question = document.getElementById(`${prefix}-poll-question`)?.value.trim() || 'Thăm dò ý kiến cộng đồng';
                        poll = {
                            question,
                            options: validOpts.map((t, i) => ({ id: 'opt_' + Date.now() + '_' + i, text: t, votes: [] }))
                        };
                    }
                    await apiFetch('/api/posts', {
                        method: 'POST',
                        body: JSON.stringify({ content, images: composerImages, poll, visibility })
                    });
                    composerImages = [];
                    composerShowPoll = false;
                    composerPollOptions = ['', ''];
                    if (prefix === 'modal') closeComposeModal();
                    showToast('Đã đăng bài viết mới!', 'success');
                }
                renderRightSidebar();
                renderCurrentRoute();
            } catch (err) {
                showToast(err.message, 'error');
            }
        }

        function openComposeModal(editId = null) {
            if (editId && postCache[editId]) {
                const post = postCache[editId];
                composerImages = [...(post.images || [])];
                composerShowPoll = false;
                document.getElementById('compose-modal-title').textContent = 'Chỉnh sửa bài viết';
                document.getElementById('compose-modal-body').innerHTML = buildComposerHTML('modal', post);
            } else {
                composerImages = [];
                composerShowPoll = false;
                composerPollOptions = ['', ''];
                document.getElementById('compose-modal-title').textContent = 'Tạo bài viết mới';
                document.getElementById('compose-modal-body').innerHTML = buildComposerHTML('modal');
            }
            const modal = document.getElementById('compose-modal');
            modal.classList.remove('hidden');
            modal.classList.add('flex');
        }

        function closeComposeModal() {
            composerImages = []; composerShowPoll = false; composerPollOptions = ['', ''];
            const modal = document.getElementById('compose-modal');
            modal.classList.add('hidden');
            modal.classList.remove('flex');
        }

        function buildPostCardHTML(post, isPinnedOnProfile = false) {
            if (!post || !post.id) return '';
            postCache[post.id] = post;
            const author = safeAuthor(post.author);
            const isOwn = post.authorId === currentUser.id;
            const images = Array.isArray(post.images) ? post.images : [];

            let imagesHtml = '';
            if (images.length > 0) {
                const cols = images.length === 1 ? 'grid-cols-1' : 'grid-cols-2';
                imagesHtml = `
                    <div class="grid ${cols} gap-2 mt-3">
                        ${images.map(img => `
                            <div onclick="openLightbox('${img}')" class="rounded-2xl overflow-hidden border border-slate-200/80 bg-slate-100 cursor-zoom-in ${images.length === 1 ? 'max-h-96' : 'h-52'}">
                                <img src="${img}" class="w-full h-full object-cover hover:scale-[1.02] transition-transform duration-300">
                            </div>
                        `).join('')}
                    </div>
                `;
            }

            let pollHtml = '';
            if (post.poll && Array.isArray(post.poll.options)) {
                const totalVotes = post.poll.options.reduce((sum, o) => sum + ((o && o.votes) ? o.votes.length : 0), 0);
                const myVotedOpt = post.poll.options.find(o => o && (o.votes || []).includes(currentUser.id));
                pollHtml = `
                    <div class="mt-3 p-4 rounded-2xl bg-slate-50 border border-slate-200/90 space-y-2.5">
                        <div class="text-xs font-bold text-slate-800 flex items-center justify-between">
                            <span><i class="fa-solid fa-square-poll-vertical text-sunset-500 mr-1.5"></i>${escapeHtml(post.poll.question || 'Thăm dò ý kiến')}</span>
                            <span class="text-slate-400 font-medium">${totalVotes} lượt bình chọn</span>
                        </div>
                        <div class="space-y-2">
                            ${post.poll.options.map(opt => {
                                const vCount = (opt.votes || []).length;
                                const pct = totalVotes > 0 ? Math.round((vCount / totalVotes) * 100) : 0;
                                const votedThis = myVotedOpt && myVotedOpt.id === opt.id;
                                return `
                                    <button onclick="votePoll('${post.id}', '${opt.id}')" class="w-full relative overflow-hidden text-left p-2.5 rounded-xl border transition-all ${votedThis ? 'border-brand-500 bg-white font-bold' : 'border-slate-200 bg-white hover:border-brand-400'}">
                                        ${myVotedOpt ? `<div class="absolute inset-y-0 left-0 ${votedThis ? 'bg-brand-500/15' : 'bg-slate-200/60'} transition-all duration-500" style="width:${pct}%"></div>` : ''}
                                        <div class="relative z-10 flex items-center justify-between text-xs sm:text-sm">
                                            <span class="flex items-center gap-2 text-slate-800">${votedThis ? '<i class="fa-solid fa-circle-check text-brand-600"></i>' : ''}<span>${escapeHtml(opt.text)}</span></span>
                                            ${myVotedOpt ? `<span class="font-bold text-slate-700">${pct}%</span>` : ''}
                                        </div>
                                    </button>
                                `;
                            }).join('')}
                        </div>
                    </div>
                `;
            }

            return `
                <article class="bg-white rounded-3xl border border-slate-200/80 p-4 sm:p-5 shadow-sm hover:shadow-md transition-shadow">
                    ${isPinnedOnProfile ? `<div class="text-[11px] font-bold text-brand-600 mb-2.5 flex items-center gap-1.5"><i class="fa-solid fa-thumbtack"></i><span>Bài viết đã ghim trên trang cá nhân</span></div>` : ''}
                    <div class="flex items-start justify-between gap-3">
                        <div class="flex items-center gap-3 min-w-0">
                            <button onclick="navigateTo('/u/${author.username}')" class="shrink-0">
                                <img src="${author.avatar}" class="w-11 h-11 rounded-full object-cover border border-slate-200 hover:ring-2 hover:ring-brand-500 transition-all">
                            </button>
                            <div class="min-w-0">
                                <div class="flex items-center gap-1.5 flex-wrap">
                                    <button onclick="navigateTo('/u/${author.username}')" class="font-bold text-sm sm:text-[15px] text-slate-900 hover:text-brand-600 truncate">${escapeHtml(author.displayName)}</button>
                                    <span class="px-2 py-0.5 rounded-full bg-brand-50 text-brand-700 text-[10px] font-bold hidden sm:inline">${escapeHtml(author.badge)}</span>
                                </div>
                                <div class="flex items-center gap-1.5 text-xs text-slate-500">
                                    <button onclick="navigateTo('/u/${author.username}')" class="hover:underline">@${author.username}</button>
                                    <span>•</span><span>${timeAgo(post.createdAt)}</span><span>•</span>
                                    <span title="${post.visibility === 'public' ? 'Công khai thành viên' : 'Chỉ người theo dõi'}">${post.visibility === 'public' ? '<i class="fa-solid fa-earth-asia"></i>' : '<i class="fa-solid fa-user-group"></i>'}</span>
                                </div>
                            </div>
                        </div>

                        <div class="relative shrink-0">
                            <button onclick="togglePostMenu('${post.id}')" class="w-8 h-8 rounded-full hover:bg-slate-100 text-slate-400 hover:text-slate-700 flex items-center justify-center"><i class="fa-solid fa-ellipsis"></i></button>
                            <div id="post-menu-${post.id}" class="post-dropdown hidden absolute right-0 mt-1 w-52 bg-white rounded-2xl border border-slate-200 shadow-xl p-1.5 z-20 text-xs font-semibold">
                                <button onclick="toggleBookmark('${post.id}')" class="w-full px-3 py-2.5 rounded-xl hover:bg-slate-50 flex items-center gap-2.5 text-slate-700 text-left">
                                    <i class="fa-${post.isBookmarked ? 'solid' : 'regular'} fa-bookmark text-brand-600 w-4"></i><span>${post.isBookmarked ? 'Bỏ lưu bài viết' : 'Lưu bài viết'}</span>
                                </button>
                                <button onclick="copyPostLink('${post.id}')" class="w-full px-3 py-2.5 rounded-xl hover:bg-slate-50 flex items-center gap-2.5 text-slate-700 text-left">
                                    <i class="fa-solid fa-link text-slate-500 w-4"></i><span>Sao chép liên kết</span>
                                </button>
                                ${isOwn ? `
                                    <button onclick="togglePinPostOnProfile('${post.id}')" class="w-full px-3 py-2.5 rounded-xl hover:bg-slate-50 flex items-center gap-2.5 text-slate-700 text-left">
                                        <i class="fa-solid fa-thumbtack text-amber-500 w-4"></i><span>${currentUser.pinnedPostId === post.id ? 'Bỏ ghim đầu trang' : 'Ghim lên trang cá nhân'}</span>
                                    </button>
                                    <button onclick="openComposeModal('${post.id}')" class="w-full px-3 py-2.5 rounded-xl hover:bg-slate-50 flex items-center gap-2.5 text-slate-700 text-left">
                                        <i class="fa-solid fa-pen-to-square text-sky-600 w-4"></i><span>Chỉnh sửa bài viết</span>
                                    </button>
                                    <button onclick="deleteOwnPost('${post.id}')" class="w-full px-3 py-2.5 rounded-xl hover:bg-rose-50 flex items-center gap-2.5 text-rose-600 text-left">
                                        <i class="fa-solid fa-trash-can w-4"></i><span>Xóa bài viết</span>
                                    </button>
                                ` : `
                                    <button onclick="openReportModal('${post.id}')" class="w-full px-3 py-2.5 rounded-xl hover:bg-rose-50 flex items-center gap-2.5 text-rose-600 text-left">
                                        <i class="fa-solid fa-flag w-4"></i><span>Báo cáo vi phạm</span>
                                    </button>
                                    <button onclick="blockUser('${author.id}')" class="w-full px-3 py-2.5 rounded-xl hover:bg-rose-50 flex items-center gap-2.5 text-rose-600 text-left">
                                        <i class="fa-solid fa-ban w-4"></i><span>Chặn @${author.username}</span>
                                    </button>
                                `}
                            </div>
                        </div>
                    </div>

                    ${post.content ? `<div class="mt-3 text-sm sm:text-[15px] text-slate-800 leading-relaxed whitespace-pre-line break-words">${formatPostContent(post.content)}</div>` : ''}
                    ${imagesHtml}
                    ${pollHtml}

                    <div class="mt-4 pt-3 border-t border-slate-100 flex items-center justify-between text-xs sm:text-sm text-slate-500">
                        <div class="flex items-center gap-1 sm:gap-3">
                            <button onclick="toggleLikePost('${post.id}')" class="px-3 py-1.5 rounded-xl hover:bg-rose-50 flex items-center gap-1.5 ${post.isLiked ? 'text-rose-500 font-bold' : 'hover:text-rose-500'}">
                                <i class="fa-${post.isLiked ? 'solid' : 'regular'} fa-heart ${post.isLiked ? 'animate-pop' : ''}"></i><span>${post.likesCount || 0}</span>
                            </button>
                            <button onclick="openCommentsModal('${post.id}')" class="px-3 py-1.5 rounded-xl hover:bg-brand-50 hover:text-brand-600 flex items-center gap-1.5">
                                <i class="fa-regular fa-comment-dots"></i><span>${post.commentCount || 0}</span>
                            </button>
                            <button onclick="toggleRepost('${post.id}')" class="px-3 py-1.5 rounded-xl hover:bg-emerald-50 flex items-center gap-1.5 ${post.isReposted ? 'text-brand-600 font-bold' : 'hover:text-brand-600'}">
                                <i class="fa-solid fa-retweet"></i><span>${post.repostsCount || 0}</span>
                            </button>
                        </div>
                        <button onclick="toggleBookmark('${post.id}')" class="px-2.5 py-1.5 rounded-xl hover:bg-slate-100 ${post.isBookmarked ? 'text-brand-600' : ''}">
                            <i class="fa-${post.isBookmarked ? 'solid' : 'regular'} fa-bookmark"></i>
                        </button>
                    </div>
                </article>
            `;
        }

        function togglePostMenu(postId) {
            document.querySelectorAll('.post-dropdown').forEach(el => { if (el.id !== 'post-menu-' + postId) el.classList.add('hidden'); });
            document.getElementById('post-menu-' + postId)?.classList.toggle('hidden');
        }
        document.addEventListener('click', (e) => {
            if (!e.target.closest('.relative')) {
                document.querySelectorAll('.post-dropdown').forEach(el => el.classList.add('hidden'));
                document.getElementById('quick-search-dropdown')?.classList.add('hidden');
            }
        });

        async function toggleLikePost(postId) { await apiFetch(`/api/posts/${postId}/like`, { method: 'POST' }); renderCurrentRoute(); }
        async function toggleRepost(postId) {
            const res = await apiFetch(`/api/posts/${postId}/repost`, { method: 'POST' });
            showToast(res.reposted ? 'Đã chia sẻ lại bài viết!' : 'Đã hủy chia sẻ lại.');
            renderCurrentRoute();
        }
        async function votePoll(postId, optionId) {
            await apiFetch(`/api/posts/${postId}/vote`, { method: 'POST', body: JSON.stringify({ optionId }) });
            renderCurrentRoute();
        }
        async function toggleBookmark(postId) {
            const res = await apiFetch(`/api/posts/${postId}/bookmark`, { method: 'POST' });
            showToast(res.bookmarked ? 'Đã lưu bài viết!' : 'Đã bỏ lưu bài viết.');
            renderCurrentRoute();
        }
        function copyPostLink(postId) {
            navigator.clipboard?.writeText(window.location.origin + '/#/post/' + postId).catch(() => {});
            showToast('Đã sao chép liên kết bài viết!', 'success');
        }
        async function togglePinPostOnProfile(postId) {
            const res = await apiFetch(`/api/posts/${postId}/pin`, { method: 'POST' });
            currentUser.pinnedPostId = res.pinnedPostId;
            showToast(res.pinnedPostId ? 'Đã ghim bài viết lên đầu trang cá nhân!' : 'Đã bỏ ghim.');
            renderCurrentRoute();
        }
        async function deleteOwnPost(postId) {
            await apiFetch(`/api/posts/${postId}`, { method: 'DELETE' });
            showToast('Đã xóa bài viết.', 'success');
            renderRightSidebar();
            renderCurrentRoute();
        }

        async function openCommentsModal(postId) {
            activeCommentsPostId = postId;
            replyToCommentId = null;
            const modal = document.getElementById('comments-modal');
            modal.classList.remove('hidden');
            modal.classList.add('flex');
            await renderCommentsModal();
        }
        function closeCommentsModal() {
            activeCommentsPostId = null;
            replyToCommentId = null;
            const modal = document.getElementById('comments-modal');
            modal.classList.add('hidden');
            modal.classList.remove('flex');
        }

        async function renderCommentsModal() {
            const contentEl = document.getElementById('comments-modal-content');
            contentEl.innerHTML = `<div class="p-6 text-center text-slate-400 text-sm"><i class="fa-solid fa-spinner fa-spin mr-2"></i>Đang tải bình luận...</div>`;
            try {
                const res = await apiFetch(`/api/posts/${activeCommentsPostId}/comments`);
                const comments = Array.isArray(res.comments) ? res.comments.filter(Boolean) : [];
                const rawPost = res.post || postCache[activeCommentsPostId] || { id: activeCommentsPostId, authorId: '', content: '', pinnedCommentId: null, author: {} };
                const post = { ...rawPost, author: safeAuthor(rawPost.author) };

                const rootComments = comments.filter(c => !c.parentId).sort((a, b) => {
                    if (post.pinnedCommentId === a.id) return -1;
                    if (post.pinnedCommentId === b.id) return 1;
                    return (a.createdAt || 0) - (b.createdAt || 0);
                });

                contentEl.innerHTML = `
                    <div class="p-4 rounded-2xl bg-slate-50 border border-slate-200/80">
                        <div class="flex items-center gap-2.5 mb-2">
                            <img src="${post.author.avatar}" class="w-8 h-8 rounded-full object-cover bg-slate-200">
                            <div>
                                <span class="font-bold text-sm text-slate-900">${escapeHtml(post.author.displayName)}</span>
                                <span class="text-xs text-slate-500 ml-1">@${post.author.username}</span>
                            </div>
                        </div>
                        <p class="text-sm text-slate-700 leading-relaxed">${formatPostContent(post.content || '')}</p>
                    </div>
                    <div class="space-y-4">
                        ${rootComments.length === 0 ? `<p class="text-center text-sm text-slate-400 py-6">Chưa có bình luận nào. Hãy mở lời đầu tiên!</p>` : ''}
                        ${rootComments.map(c => buildCommentThreadHTML(c, comments, post)).join('')}
                    </div>
                `;

                const rawReplyTarget = replyToCommentId ? comments.find(c => c.id === replyToCommentId) : null;
                const replyTarget = rawReplyTarget ? { ...rawReplyTarget, author: safeAuthor(rawReplyTarget.author) } : null;

                document.getElementById('comments-modal-footer').innerHTML = `
                    ${replyTarget ? `
                        <div class="flex items-center justify-between text-xs text-brand-700 bg-brand-50 px-3 py-1.5 rounded-xl mb-2">
                            <span>Đang trả lời <strong>@${replyTarget.author.username}</strong></span>
                            <button onclick="replyToCommentId=null; renderCommentsModal()" class="text-slate-500 hover:text-rose-500 font-bold">Hủy</button>
                        </div>
                    ` : ''}
                    <form onsubmit="submitComment(event)" class="flex items-center gap-2.5">
                        <img src="${currentUser.avatar || DEFAULT_AVATAR}" class="w-9 h-9 rounded-full shrink-0 border border-slate-200 object-cover">
                        <input id="comment-input" type="text" required placeholder="${replyTarget ? 'Trả lời @' + replyTarget.author.username + '...' : 'Viết bình luận của bạn...'}"
                               class="flex-1 px-4 py-2.5 rounded-2xl bg-white border border-slate-200 focus:border-brand-500 outline-none text-sm">
                        <button type="submit" class="px-4 py-2.5 rounded-2xl bg-brand-600 hover:bg-brand-700 text-white font-bold text-sm shrink-0">Gửi</button>
                    </form>
                `;
                if (replyToCommentId) document.getElementById('comment-input')?.focus();
            } catch (e) { showToast(e.message, 'error'); }
        }

        function buildCommentThreadHTML(c, allComments, post) {
            const cAuthor = safeAuthor(c.author);
            const isPinned = post.pinnedCommentId === c.id;
            const isPostOwner = post.authorId && post.authorId === currentUser.id;
            const canRecallRoot = (cAuthor.id === currentUser.id) || isPostOwner || (currentUser.role === 'admin');
            const replies = allComments.filter(r => r.parentId === c.id);

            return `
                <div class="space-y-2.5">
                    <div class="flex items-start gap-2.5 ${isPinned ? 'p-3 rounded-2xl bg-amber-50/70 border border-amber-200' : ''}">
                        <button onclick="closeCommentsModal(); navigateTo('/u/${cAuthor.username}')" class="shrink-0">
                            <img src="${cAuthor.avatar}" class="w-8 h-8 rounded-full border border-slate-200 object-cover">
                        </button>
                        <div class="flex-1 min-w-0">
                            ${isPinned ? `<div class="text-[10px] font-bold text-amber-700 mb-1"><i class="fa-solid fa-thumbtack mr-1"></i>Bình luận được tác giả ghim</div>` : ''}
                            <div class="bg-slate-100 rounded-2xl px-3.5 py-2.5 inline-block max-w-full">
                                <span class="font-bold text-xs text-slate-900">${escapeHtml(cAuthor.displayName)}</span>
                                <span class="text-[11px] text-slate-500 ml-1">@${cAuthor.username}</span>
                                <p class="text-xs sm:text-sm text-slate-800 mt-0.5 break-words">${formatPostContent(c.content || '')}</p>
                            </div>
                            <div class="flex items-center gap-3 mt-1 px-1 text-[11px] text-slate-500 font-semibold">
                                <span>${timeAgo(c.createdAt)}</span>
                                <button onclick="replyToCommentId='${c.id}'; renderCommentsModal()" class="hover:text-brand-600">Trả lời</button>
                                ${isPostOwner ? `<button onclick="togglePinComment('${post.id}', '${c.id}')" class="hover:text-amber-600">${isPinned ? 'Bỏ ghim' : 'Ghim bình luận'}</button>` : ''}
                                ${canRecallRoot ? `<button onclick="deleteComment('${c.id}')" class="text-rose-500 hover:underline">Thu hồi</button>` : ''}
                            </div>
                        </div>
                    </div>
                    ${replies.length > 0 ? `
                        <div class="pl-8 sm:pl-10 space-y-2 border-l-2 border-slate-100 ml-4">
                            ${replies.map(r => {
                                const rAuthor = safeAuthor(r.author);
                                const canRecallReply = (rAuthor.id === currentUser.id) || isPostOwner || (currentUser.role === 'admin');
                                return `
                                    <div class="flex items-start gap-2">
                                        <img src="${rAuthor.avatar}" class="w-7 h-7 rounded-full border border-slate-200 shrink-0 object-cover">
                                        <div class="flex-1 min-w-0">
                                            <div class="bg-slate-100/80 rounded-2xl px-3 py-2 inline-block max-w-full">
                                                <span class="font-bold text-xs text-slate-900">${escapeHtml(rAuthor.displayName)}</span>
                                                <span class="text-[11px] text-slate-500 ml-1">@${rAuthor.username}</span>
                                                <p class="text-xs sm:text-sm text-slate-800 mt-0.5 break-words">${formatPostContent(r.content || '')}</p>
                                            </div>
                                            <div class="flex items-center gap-3 mt-0.5 px-1 text-[11px] text-slate-400 font-semibold">
                                                <span>${timeAgo(r.createdAt)}</span>
                                                <button onclick="replyToCommentId='${c.id}'; renderCommentsModal()" class="hover:text-brand-600">Trả lời</button>
                                                ${canRecallReply ? `<button onclick="deleteComment('${r.id}')" class="text-rose-500 hover:underline">Thu hồi</button>` : ''}
                                            </div>
                                        </div>
                                    </div>
                                `;
                            }).join('')}
                        </div>
                    ` : ''}
                </div>
            `;
        }

        async function deleteComment(commentId) {
            try {
                await apiFetch(`/api/comments/${commentId}`, { method: 'DELETE' });
                showToast('Đã thu hồi bình luận!', 'success');
                await renderCommentsModal();
                renderCurrentRoute();
            } catch (err) {
                showToast(err.message, 'error');
            }
        }

        async function togglePinComment(postId, commentId) {
            await apiFetch(`/api/posts/${postId}/pin-comment`, { method: 'POST', body: JSON.stringify({ commentId }) });
            await renderCommentsModal();
        }

        async function submitComment(e) {
            e.preventDefault();
            const text = document.getElementById('comment-input').value.trim();
            if (!text) return;
            await apiFetch(`/api/posts/${activeCommentsPostId}/comments`, {
                method: 'POST',
                body: JSON.stringify({ content: text, parentId: replyToCommentId })
            });
            replyToCommentId = null;
            await renderCommentsModal();
            renderCurrentRoute();
        }

        let exploreSearchTimer = null;
        async function renderExploreView() {
            const container = document.getElementById('view-explore');
            container.innerHTML = `
                <div class="bg-white rounded-3xl border border-slate-200/80 p-5 shadow-sm space-y-4">
                    <h2 class="font-display font-bold text-xl text-slate-900">Khám phá Nhịp sống Đồng Nai</h2>
                    <div class="relative">
                        <i class="fa-solid fa-magnifying-glass absolute left-4 top-1/2 -translate-y-1/2 text-slate-400"></i>
                        <input id="explore-search-input" type="text" value="${escapeHtml(exploreQuery)}" oninput="onExploreSearchInput(this.value)"
                               placeholder="Tìm kiếm bài viết, thành viên hoặc #hashtag..."
                               class="w-full pl-11 pr-4 py-3 rounded-2xl bg-slate-50 border border-slate-200 focus:bg-white focus:border-brand-500 outline-none text-sm">
                    </div>
                    <div id="explore-tags-bar" class="flex flex-wrap gap-2"></div>
                </div>
                <div id="explore-results-area" class="space-y-4">
                    <div class="p-8 text-center text-slate-400 text-sm"><i class="fa-solid fa-spinner fa-spin mr-2"></i>Đang tải dữ liệu...</div>
                </div>
            `;
            await updateExploreResults();
        }

        function onExploreSearchInput(val) {
            exploreQuery = val;
            clearTimeout(exploreSearchTimer);
            exploreSearchTimer = setTimeout(updateExploreResults, 220);
        }

        async function updateExploreResults() {
            try {
                const [tagsRes, postsRes, searchRes] = await Promise.all([
                    apiFetch('/api/hashtags/trending'),
                    apiFetch(`/api/posts?tag=${encodeURIComponent(exploreFilterTag)}&q=${encodeURIComponent(exploreQuery)}`),
                    exploreQuery ? apiFetch(`/api/search?q=${encodeURIComponent(exploreQuery)}`) : Promise.resolve({ users: [] })
                ]);

                const tagsBar = document.getElementById('explore-tags-bar');
                if (tagsBar) {
                    const tags = Array.isArray(tagsRes.hashtags) ? tagsRes.hashtags : [];
                    tagsBar.innerHTML = `
                        <button onclick="exploreFilterTag=''; updateExploreResults()" class="px-3.5 py-1.5 rounded-full text-xs font-bold ${exploreFilterTag === '' ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'}">Tất cả</button>
                        ${tags.map(h => `
                            <button onclick="exploreFilterTag='${escapeHtml(h.tag)}'; updateExploreResults()" class="px-3.5 py-1.5 rounded-full text-xs font-bold ${exploreFilterTag.toLowerCase() === String(h.tag).toLowerCase() ? 'bg-brand-600 text-white' : 'bg-brand-50 text-brand-700 hover:bg-brand-100'}">
                                ${escapeHtml(h.tag)} (${h.count})
                            </button>
                        `).join('')}
                    `;
                }

                const area = document.getElementById('explore-results-area');
                if (!area) return;
                const users = Array.isArray(searchRes.users) ? searchRes.users : [];
                const posts = Array.isArray(postsRes.posts) ? postsRes.posts : [];

                area.innerHTML = `
                    ${users.length > 0 ? `
                        <div class="bg-white rounded-3xl border border-slate-200/80 p-5 shadow-sm space-y-3">
                            <h3 class="font-bold text-sm text-slate-700">Thành viên khớp tìm kiếm</h3>
                            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
                                ${users.map(u => {
                                    const su = safeAuthor(u);
                                    return `
                                    <div class="p-3 rounded-2xl border border-slate-200 flex items-center justify-between gap-2">
                                        <button onclick="navigateTo('/u/${su.username}')" class="flex items-center gap-2.5 min-w-0 text-left">
                                            <img src="${su.avatar}" class="w-10 h-10 rounded-full shrink-0 object-cover">
                                            <div class="min-w-0">
                                                <div class="font-bold text-sm text-slate-900 truncate">${escapeHtml(su.displayName)}</div>
                                                <div class="text-xs text-slate-500 truncate">@${su.username}</div>
                                            </div>
                                        </button>
                                        ${u.id !== currentUser.id ? `
                                            <button onclick="toggleFollow('${u.id}')" class="px-3 py-1.5 rounded-xl text-xs font-bold shrink-0 ${u.isFollowing ? 'bg-slate-100 text-slate-700' : 'bg-brand-600 text-white'}">
                                                ${u.isFollowing ? 'Đang theo dõi' : 'Theo dõi'}
                                            </button>
                                        ` : ''}
                                    </div>
                                `; }).join('')}
                            </div>
                        </div>
                    ` : ''}
                    <div class="space-y-4">
                        ${posts.length > 0 ? posts.map(p => buildPostCardHTML(p)).join('') : `<div class="bg-white rounded-3xl border border-slate-200 p-10 text-center text-sm text-slate-500">Chưa có bài viết nào phù hợp.</div>`}
                    </div>
                `;
            } catch {}
        }

        async function renderSavedView() {
            const container = document.getElementById('view-saved');
            const { posts } = await apiFetch('/api/posts?saved=1');
            const list = Array.isArray(posts) ? posts : [];
            container.innerHTML = `
                <div class="bg-white rounded-3xl border border-slate-200/80 p-5 shadow-sm flex items-center justify-between">
                    <div>
                        <h2 class="font-display font-bold text-xl text-slate-900">Bài viết đã lưu</h2>
                        <p class="text-xs text-slate-500 mt-0.5">Danh sách riêng tư (${list.length} bài)</p>
                    </div>
                    <i class="fa-solid fa-bookmark text-2xl text-brand-600"></i>
                </div>
                <div class="space-y-4">
                    ${list.length > 0 ? list.map(p => buildPostCardHTML(p)).join('') : `<div class="bg-white rounded-3xl border border-slate-200 p-10 text-center text-sm text-slate-500">Bạn chưa lưu bài viết nào.</div>`}
                </div>
            `;
        }

        async function renderProfileView(username) {
            const container = document.getElementById('view-profile');
            try {
                const { user: rawUser, posts: rawPosts, likedPosts: rawLiked } = await apiFetch('/api/users/' + encodeURIComponent(username));
                const user = { ...rawUser, ...safeAuthor(rawUser) };
                const posts = Array.isArray(rawPosts) ? rawPosts : [];
                const likedPosts = Array.isArray(rawLiked) ? rawLiked : [];
                const isOwn = user.id === currentUser.id;
                const pinnedPost = user.pinnedPostId ? posts.find(p => p.id === user.pinnedPostId) : null;
                const regularPosts = posts.filter(p => !pinnedPost || p.id !== pinnedPost.id);
                const mediaPosts = posts.filter(p => Array.isArray(p.images) && p.images.length > 0);

                let tabHtml = '';
                if (user.isBlocked) {
                    tabHtml = `<div class="bg-white rounded-3xl p-8 text-center text-sm text-slate-500">Bạn đang chặn người dùng này.</div>`;
                } else if (profileSubTab === 'posts') {
                    tabHtml = `${pinnedPost ? buildPostCardHTML(pinnedPost, true) : ''}${regularPosts.map(p => buildPostCardHTML(p)).join('')}${posts.length === 0 ? '<div class="bg-white rounded-3xl p-8 text-center text-sm text-slate-500">Chưa có bài viết nào.</div>' : ''}`;
                } else if (profileSubTab === 'media') {
                    tabHtml = mediaPosts.length > 0 ? mediaPosts.map(p => buildPostCardHTML(p)).join('') : `<div class="bg-white rounded-3xl p-8 text-center text-sm text-slate-500">Chưa có hình ảnh nào.</div>`;
                } else {
                    tabHtml = likedPosts.length > 0 ? likedPosts.map(p => buildPostCardHTML(p)).join('') : `<div class="bg-white rounded-3xl p-8 text-center text-sm text-slate-500">Chưa thích bài viết nào.</div>`;
                }

                container.innerHTML = `
                    <div class="bg-white rounded-3xl border border-slate-200/80 overflow-hidden shadow-sm">
                        <div class="h-36 sm:h-44 bg-gradient-to-r ${user.cover || 'from-brand-500 to-sunset-500'} relative">
                            <button onclick="navigateTo('/feed')" class="absolute top-3 left-3 w-9 h-9 rounded-full bg-black/40 text-white flex items-center justify-center hover:bg-black/60"><i class="fa-solid fa-arrow-left text-sm"></i></button>
                        </div>
                        <div class="px-5 sm:px-7 pb-6">
                            <div class="flex flex-wrap items-end justify-between gap-3 -mt-12 mb-4 relative z-10">
                                <img src="${user.avatar}" class="w-24 h-24 rounded-3xl object-cover border-4 border-white shadow-lg bg-white">
                                <div class="flex flex-wrap items-center gap-2">
                                    ${isOwn ? `
                                        <button onclick="openEditProfileModal()" class="px-4 py-2 rounded-2xl border border-slate-200 bg-white hover:bg-slate-50 text-slate-800 text-xs sm:text-sm font-bold shadow-sm"><i class="fa-solid fa-pen mr-1.5"></i>Chỉnh sửa hồ sơ</button>
                                        <button onclick="logout()" class="px-4 py-2 rounded-2xl bg-rose-50 hover:bg-rose-100 text-rose-600 text-xs sm:text-sm font-bold shadow-sm"><i class="fa-solid fa-right-from-bracket mr-1.5"></i>Đăng xuất</button>
                                    ` : `
                                        <button onclick="toggleFollow('${user.id}')" class="px-5 py-2 rounded-2xl text-xs sm:text-sm font-bold shadow-sm ${user.isFollowing ? 'bg-slate-100 text-slate-800 hover:bg-rose-50 hover:text-rose-600' : 'bg-brand-600 hover:bg-brand-700 text-white'}">${user.isFollowing ? 'Đang theo dõi' : '+ Theo dõi'}</button>
                                        <button onclick="startChatWith('${user.id}')" class="px-4 py-2 rounded-2xl bg-slate-900 hover:bg-slate-800 text-white text-xs sm:text-sm font-bold shadow-sm"><i class="fa-regular fa-paper-plane mr-1.5"></i>Nhắn tin</button>
                                        <button onclick="blockUser('${user.id}')" title="${user.isBlocked ? 'Bỏ chặn' : 'Chặn'}" class="w-9 h-9 rounded-2xl border border-slate-200 hover:bg-rose-50 text-slate-500 hover:text-rose-600 flex items-center justify-center"><i class="fa-solid fa-ban text-sm"></i></button>
                                    `}
                                </div>
                            </div>
                            <div class="flex flex-wrap items-center gap-2">
                                <h2 class="font-display text-2xl font-extrabold text-slate-900">${escapeHtml(user.displayName)}</h2>
                                <span class="px-2.5 py-0.5 rounded-full bg-brand-50 border border-brand-200 text-brand-700 text-xs font-bold"><i class="fa-solid fa-award mr-1 text-sunset-500"></i>${escapeHtml(user.badge)}</span>
                            </div>
                            <p class="text-sm text-slate-500 font-medium">@${user.username}</p>
                            <p class="mt-3 text-sm text-slate-700 leading-relaxed">${escapeHtml(user.bio || '')}</p>
                            <div class="mt-4 flex items-center gap-6 text-sm">
                                <div><strong class="text-slate-900">${user.followingCount || 0}</strong> <span class="text-slate-500">Đang theo dõi</span></div>
                                <div><strong class="text-slate-900">${user.followersCount || 0}</strong> <span class="text-slate-500">Người theo dõi</span></div>
                                <div><strong class="text-slate-900">${posts.length}</strong> <span class="text-slate-500">Bài viết</span></div>
                            </div>
                        </div>
                        <div class="grid grid-cols-3 border-t border-slate-100 text-xs sm:text-sm font-bold">
                            <button onclick="profileSubTab='posts'; renderProfileView('${user.username}')" class="py-3.5 ${profileSubTab === 'posts' ? 'text-brand-600 border-b-2 border-brand-600 bg-brand-50/40' : 'text-slate-500 hover:bg-slate-50'}">Bài viết</button>
                            <button onclick="profileSubTab='media'; renderProfileView('${user.username}')" class="py-3.5 ${profileSubTab === 'media' ? 'text-brand-600 border-b-2 border-brand-600 bg-brand-50/40' : 'text-slate-500 hover:bg-slate-50'}">Hình ảnh</button>
                            <button onclick="profileSubTab='likes'; renderProfileView('${user.username}')" class="py-3.5 ${profileSubTab === 'likes' ? 'text-brand-600 border-b-2 border-brand-600 bg-brand-50/40' : 'text-slate-500 hover:bg-slate-50'}">Đã thích</button>
                        </div>
                    </div>
                    ${buildReferralBannerHTML(user)}
                    <div class="space-y-4">${tabHtml}</div>
                `;
            } catch (err) {
                container.innerHTML = `<div class="bg-white rounded-3xl p-10 text-center text-slate-500">${escapeHtml(err.message)}</div>`;
            }
        }

        function openEditProfileModal() {
            document.getElementById('ep-name').value = currentUser.displayName || '';
            document.getElementById('ep-bio').value = currentUser.bio || '';
            document.getElementById('ep-avatar-file').value = '';
            const modal = document.getElementById('edit-profile-modal');
            modal.classList.remove('hidden');
            modal.classList.add('flex');
        }
        function closeEditProfileModal() {
            const modal = document.getElementById('edit-profile-modal');
            modal.classList.add('hidden');
            modal.classList.remove('flex');
        }
        async function saveProfileChanges(e) {
            e.preventDefault();
            try {
                let avatar = currentUser.avatar;
                const fileInput = document.getElementById('ep-avatar-file');
                if (fileInput.files.length > 0) {
                    const urls = await uploadFilesToServer(fileInput.files);
                    if (urls[0]) avatar = urls[0];
                }
                const res = await apiFetch('/api/users/me/profile', {
                    method: 'PUT',
                    body: JSON.stringify({
                        displayName: document.getElementById('ep-name').value.trim(),
                        bio: document.getElementById('ep-bio').value.trim(),
                        avatar
                    })
                });
                currentUser = res.user;
                document.getElementById('sidebar-user-avatar').src = currentUser.avatar || DEFAULT_AVATAR;
                document.getElementById('sidebar-user-name').textContent = currentUser.displayName;
                document.getElementById('sidebar-user-handle').textContent = '@' + currentUser.username;
                closeEditProfileModal();
                renderRightSidebar();
                renderProfileView(currentUser.username);
                showToast('Đã đồng bộ cập nhật hồ sơ!', 'success');
            } catch (err) { showToast(err.message, 'error'); }
        }

        function formatGroupedActors(actors) {
            const list = Array.isArray(actors) ? actors.map(safeAuthor) : [];
            if (list.length === 0) return 'Ai đó';
            if (list.length === 1) return `<strong>${escapeHtml(list[0].displayName)}</strong>`;
            if (list.length === 2) return `<strong>${escapeHtml(list[0].displayName)}</strong> và <strong>${escapeHtml(list[1].displayName)}</strong>`;
            return `<strong>${escapeHtml(list[0].displayName)}</strong>, <strong>${escapeHtml(list[1].displayName)}</strong> và <strong>${list.length - 2} người khác</strong>`;
        }

        async function renderNotificationsView() {
            const container = document.getElementById('view-notifications');
            const { notifications } = await apiFetch('/api/notifications');
            notificationsCache = Array.isArray(notifications) ? notifications : [];

            let list = notificationsCache;
            if (notifTab === 'interaction') list = list.filter(n => ['like', 'comment', 'repost', 'mention'].includes(n.type));
            if (notifTab === 'connection') list = list.filter(n => n.type === 'follow');

            const iconMap = {
                like: '<i class="fa-solid fa-heart text-rose-500"></i>',
                comment: '<i class="fa-solid fa-comment-dots text-brand-600"></i>',
                repost: '<i class="fa-solid fa-retweet text-emerald-600"></i>',
                mention: '<i class="fa-solid fa-at text-sunset-500"></i>',
                follow: '<i class="fa-solid fa-user-plus text-sky-600"></i>'
            };

            container.innerHTML = `
                <div class="bg-white rounded-3xl border border-slate-200/80 p-5 shadow-sm space-y-4">
                    <div class="flex items-center justify-between">
                        <h2 class="font-display font-bold text-xl text-slate-900">Trung tâm Thông báo</h2>
                        <button onclick="markAllNotificationsRead()" class="text-xs font-bold text-brand-600 hover:underline"><i class="fa-solid fa-check-double mr-1"></i>Đọc hết</button>
                    </div>
                    <div class="flex gap-2">
                        <button onclick="notifTab='all'; renderNotificationsView()" class="px-4 py-2 rounded-xl text-xs font-bold ${notifTab === 'all' ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600'}">Tất cả</button>
                        <button onclick="notifTab='interaction'; renderNotificationsView()" class="px-4 py-2 rounded-xl text-xs font-bold ${notifTab === 'interaction' ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600'}">Tương tác</button>
                        <button onclick="notifTab='connection'; renderNotificationsView()" class="px-4 py-2 rounded-xl text-xs font-bold ${notifTab === 'connection' ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600'}">Kết nối</button>
                    </div>
                </div>
                <div class="bg-white rounded-3xl border border-slate-200/80 divide-y divide-slate-100 overflow-hidden shadow-sm">
                    ${list.length === 0 ? `<div class="p-10 text-center text-sm text-slate-400">Chưa có thông báo nào.</div>` : ''}
                    ${list.map(n => {
                        const firstActor = safeAuthor((n.actors && n.actors[0]) || {});
                        return `
                        <button onclick="handleNotificationClick('${n.id}')" class="w-full p-4 hover:bg-slate-50 flex items-start gap-3.5 text-left transition-colors ${n.isRead ? '' : 'bg-brand-50/40'}">
                            <div class="relative shrink-0">
                                <img src="${firstActor.avatar}" class="w-11 h-11 rounded-full border border-slate-200 object-cover">
                                <span class="absolute -bottom-1 -right-1 w-6 h-6 rounded-full bg-white shadow flex items-center justify-center text-xs">${iconMap[n.type] || ''}</span>
                            </div>
                            <div class="flex-1 min-w-0">
                                <p class="text-sm text-slate-800">${formatGroupedActors(n.actors)} ${escapeHtml(n.text || '')}</p>
                                <span class="text-xs text-slate-400 mt-1 block">${timeAgo(n.createdAt)}</span>
                            </div>
                            ${!n.isRead ? `<span class="w-2.5 h-2.5 rounded-full bg-brand-600 shrink-0 mt-2"></span>` : ''}
                        </button>
                    `; }).join('')}
                </div>
            `;
        }

        async function handleNotificationClick(notifId) {
            const n = notificationsCache.find(x => x.id === notifId);
            if (!n) return;
            await apiFetch(`/api/notifications/${n.id}/read`, { method: 'POST', body: JSON.stringify({ ids: n.notificationIds }) });
            refreshBadges();
            const firstActor = safeAuthor((n.actors && n.actors[0]) || {});
            if (n.postId) openCommentsModal(n.postId);
            else if (firstActor.username) navigateTo('/u/' + firstActor.username);
            renderNotificationsView();
        }

        async function markAllNotificationsRead() {
            await apiFetch('/api/notifications/read-all', { method: 'POST' });
            refreshBadges();
            renderNotificationsView();
            showToast('Đã đánh dấu đọc tất cả thông báo.');
        }

        async function renderMessagesView() {
            const container = document.getElementById('view-messages');
            const [convRes, usersRes] = await Promise.all([
                apiFetch('/api/conversations'),
                apiFetch('/api/users/suggestions').catch(() => ({ users: [] }))
            ]);
            conversationsCache = Array.isArray(convRes.conversations) ? convRes.conversations : [];
            const allUsers = Array.isArray(usersRes.users) ? usersRes.users : [];
            if (!activeConversationId && conversationsCache.length > 0) activeConversationId = conversationsCache[0].id;
            const activeConv = conversationsCache.find(c => c.id === activeConversationId);

            if (activeConv && activeConv.unreadCount > 0) {
                apiFetch(`/api/conversations/${activeConv.id}/seen`, { method: 'POST' }).catch(() => {});
                activeConv.unreadCount = 0;
                refreshBadges();
            }

            const partner = activeConv ? safeAuthor(activeConv.partner) : null;
            const isPartnerOnline = partner && partner.id ? onlineUserIds.has(partner.id) : false;

            container.innerHTML = `
                <div class="bg-white rounded-3xl border border-slate-200/80 shadow-sm overflow-hidden grid grid-cols-1 md:grid-cols-12 h-[calc(100vh-8.5rem)] lg:h-[calc(100vh-3rem)]">
                    <div class="md:col-span-5 border-r border-slate-100 flex flex-col overflow-hidden ${activeConv ? 'hidden md:flex' : 'flex'}">
                        <div class="p-4 border-b border-slate-100 space-y-2.5">
                            <div class="flex items-center justify-between">
                                <h2 class="font-display font-bold text-lg text-slate-900">Tin nhắn riêng</h2>
                                <span class="px-2.5 py-0.5 rounded-full bg-emerald-50 text-brand-700 text-[11px] font-bold">1-1</span>
                            </div>
                            ${allUsers.length > 0 ? `
                                <select onchange="if(this.value){ startChatWith(this.value); this.value=''; }" class="w-full px-3 py-2 rounded-xl bg-slate-50 border border-slate-200 text-xs font-semibold text-slate-700 outline-none focus:border-brand-500">
                                    <option value="">+ Nhắn tin với thành viên...</option>
                                    ${allUsers.map(u => `<option value="${escapeHtml(u.id)}">${escapeHtml(u.displayName)} (@${escapeHtml(u.username)})</option>`).join('')}
                                </select>
                            ` : ''}
                        </div>
                        <div class="flex-1 overflow-y-auto divide-y divide-slate-50">
                            ${conversationsCache.length === 0 ? `
                                <div class="p-6 text-center text-xs text-slate-400 space-y-2">
                                    <p>Chưa có cuộc trò chuyện nào.</p>
                                    <p>Chọn thành viên ở ô phía trên hoặc vào trang cá nhân của họ và bấm <strong>Nhắn tin</strong>.</p>
                                </div>` : ''}
                            ${conversationsCache.map(c => {
                                const cp = safeAuthor(c.partner);
                                const online = cp.id ? onlineUserIds.has(cp.id) : false;
                                return `
                                    <button onclick="activeConversationId='${c.id}'; renderMessagesView()" class="w-full p-3.5 flex items-center gap-3 text-left ${c.id === activeConversationId ? 'bg-brand-50/70' : 'hover:bg-slate-50'}">
                                        <div class="relative shrink-0">
                                            <img src="${cp.avatar}" class="w-11 h-11 rounded-full border border-slate-200 object-cover">
                                            ${online ? `<span class="absolute bottom-0 right-0 w-3 h-3 rounded-full bg-emerald-500 border-2 border-white"></span>` : ''}
                                        </div>
                                        <div class="flex-1 min-w-0">
                                            <div class="flex items-center justify-between">
                                                <span class="font-bold text-sm text-slate-900 truncate">${escapeHtml(cp.displayName)}</span>
                                                <span class="text-[10px] text-slate-400">${c.lastMessage ? timeAgo(c.lastMessage.createdAt) : ''}</span>
                                            </div>
                                            <p class="text-xs truncate ${c.unreadCount > 0 ? 'font-bold text-slate-900' : 'text-slate-500'}">
                                                ${c.lastMessage ? (c.lastMessage.image ? '📷 Đã gửi ảnh' : escapeHtml(c.lastMessage.text || '')) : 'Bắt đầu trò chuyện'}
                                            </p>
                                        </div>
                                        ${c.unreadCount > 0 ? `<span class="w-2.5 h-2.5 rounded-full bg-brand-600 shrink-0"></span>` : ''}
                                    </button>
                                `;
                            }).join('')}
                        </div>
                    </div>

                    <div class="md:col-span-7 flex flex-col overflow-hidden bg-slate-50/50 ${activeConv ? 'flex' : 'hidden md:flex'}">
                        ${activeConv && partner ? `
                            <div class="px-4 py-3 bg-white border-b border-slate-100 flex items-center justify-between shrink-0">
                                <div class="flex items-center gap-3">
                                    <button onclick="activeConversationId=null; renderMessagesView()" class="md:hidden w-8 h-8 rounded-full bg-slate-100 flex items-center justify-center"><i class="fa-solid fa-arrow-left text-xs"></i></button>
                                    <button onclick="navigateTo('/u/${partner.username}')" class="flex items-center gap-2.5 text-left">
                                        <div class="relative">
                                            <img src="${partner.avatar}" class="w-9 h-9 rounded-full border border-slate-200 object-cover">
                                            ${isPartnerOnline ? `<span class="absolute bottom-0 right-0 w-2.5 h-2.5 rounded-full bg-emerald-500 border-2 border-white"></span>` : ''}
                                        </div>
                                        <div>
                                            <div class="font-bold text-sm text-slate-900 leading-tight">${escapeHtml(partner.displayName)}</div>
                                            <div class="text-[11px] ${isPartnerOnline ? 'text-emerald-600 font-semibold' : 'text-slate-400'}">${isPartnerOnline ? 'Đang hoạt động' : 'Ngoại tuyến'}</div>
                                        </div>
                                    </button>
                                </div>
                                <button onclick="navigateTo('/u/${partner.username}')" class="text-xs font-bold text-slate-500 hover:text-brand-600">Hồ sơ</button>
                            </div>
                            <div id="chat-messages-scroll" class="flex-1 overflow-y-auto p-4 space-y-3">
                                ${(activeConv.messages || []).map((m, idx) => {
                                    const isMine = m.senderId === currentUser.id;
                                    const isLastMine = isMine && idx === activeConv.messages.length - 1;
                                    return `
                                        <div class="flex flex-col ${isMine ? 'items-end' : 'items-start'}">
                                            <div class="max-w-[78%] rounded-2xl px-4 py-2.5 text-sm shadow-sm ${isMine ? 'bg-brand-600 text-white rounded-br-sm' : 'bg-white text-slate-800 border border-slate-200/80 rounded-bl-sm'}">
                                                ${m.image ? `<img src="${m.image}" onclick="openLightbox('${m.image}')" class="rounded-xl max-h-52 mb-1.5 cursor-zoom-in">` : ''}
                                                ${m.text ? `<p class="break-words">${escapeHtml(m.text)}</p>` : ''}
                                            </div>
                                            ${isLastMine ? `<span class="text-[10px] text-slate-400 mt-1">${m.seen ? 'Đã xem ✓✓' : 'Đã gửi'}</span>` : ''}
                                        </div>
                                    `;
                                }).join('')}
                                <div id="chat-typing-indicator" class="hidden items-center gap-2 text-xs text-slate-500">
                                    <div class="bg-white border border-slate-200 rounded-2xl px-3.5 py-2 flex items-center gap-1">
                                        <span class="w-1.5 h-1.5 rounded-full bg-slate-400 typing-dot"></span>
                                        <span class="w-1.5 h-1.5 rounded-full bg-slate-400 typing-dot"></span>
                                        <span class="w-1.5 h-1.5 rounded-full bg-slate-400 typing-dot"></span>
                                    </div>
                                    <span>${escapeHtml(partner.displayName)} đang nhập...</span>
                                </div>
                            </div>
                            <div class="p-3 bg-white border-t border-slate-100 shrink-0 relative">
                                <div id="chat-emoji-picker" class="hidden absolute bottom-16 left-3 bg-white border border-slate-200 rounded-2xl shadow-xl p-2 flex gap-1.5 z-20">
                                    ${['😄', '❤️', '🔥', '👍', '🎉', '🌿', '☕', '🥰'].map(em => `<button type="button" onclick="appendChatEmoji('${em}')" class="w-8 h-8 rounded-lg hover:bg-slate-100 text-lg">${em}</button>`).join('')}
                                </div>
                                <form onsubmit="sendChatMessage(event)" class="flex items-center gap-2">
                                    <label class="w-9 h-9 rounded-xl hover:bg-slate-100 text-brand-600 flex items-center justify-center cursor-pointer shrink-0">
                                        <i class="fa-regular fa-image"></i>
                                        <input type="file" accept="image/*" class="hidden" onchange="sendChatImage(event)">
                                    </label>
                                    <button type="button" onclick="document.getElementById('chat-emoji-picker').classList.toggle('hidden')" class="w-9 h-9 rounded-xl hover:bg-slate-100 text-sunset-500 flex items-center justify-center shrink-0">
                                        <i class="fa-regular fa-face-smile"></i>
                                    </button>
                                    <input id="chat-text-input" type="text" oninput="emitTypingEvent('${activeConv.id}')" placeholder="Nhắn tin..." class="flex-1 px-4 py-2.5 rounded-2xl bg-slate-100 focus:bg-white border border-transparent focus:border-brand-500 outline-none text-sm">
                                    <button type="submit" class="w-10 h-10 rounded-2xl bg-brand-600 hover:bg-brand-700 text-white flex items-center justify-center shrink-0 shadow"><i class="fa-solid fa-paper-plane text-sm"></i></button>
                                </form>
                            </div>
                        ` : `
                            <div class="flex-1 flex flex-col items-center justify-center p-8 text-center text-slate-400">
                                <i class="fa-regular fa-paper-plane text-4xl mb-3"></i>
                                <p class="text-sm font-semibold">Chọn một thành viên để bắt đầu nhắn tin riêng</p>
                            </div>
                        `}
                    </div>
                </div>
            `;
            const scrollBox = document.getElementById('chat-messages-scroll');
            if (scrollBox) scrollBox.scrollTop = scrollBox.scrollHeight;
        }

        async function startChatWith(partnerId) {
            const res = await apiFetch('/api/conversations/start', { method: 'POST', body: JSON.stringify({ partnerId }) });
            activeConversationId = res.conversationId;
            navigateTo('/messages');
        }
        function emitTypingEvent(convId) {
            if (!socket) return;
            socket.emit('chat:typing', { conversationId: convId, isTyping: true });
            clearTimeout(typingTimeout);
            typingTimeout = setTimeout(() => socket.emit('chat:typing', { conversationId: convId, isTyping: false }), 1200);
        }
        function appendChatEmoji(em) {
            const inp = document.getElementById('chat-text-input');
            inp.value += em;
            document.getElementById('chat-emoji-picker').classList.add('hidden');
            inp.focus();
        }
        async function sendChatMessage(e) {
            e.preventDefault();
            const inp = document.getElementById('chat-text-input');
            const text = inp.value.trim();
            if (!text || !activeConversationId) return;
            inp.value = '';
            try {
                const res = await apiFetch(`/api/conversations/${encodeURIComponent(activeConversationId)}/messages`, {
                    method: 'POST',
                    body: JSON.stringify({ text })
                });
                if (socket) socket.emit('chat:typing', { conversationId: activeConversationId, isTyping: false });
                if (res.message) {
                    const conv = conversationsCache.find(c => c.id === activeConversationId);
                    if (conv) {
                        if (!conv.messages.some(m => m.id === res.message.id)) conv.messages.push(res.message);
                        conv.lastMessage = res.message;
                    }
                    renderMessagesView();
                }
            } catch (err) {
                showToast(err.message, 'error');
            }
        }
        async function sendChatImage(event) {
            if (!event.target.files.length || !activeConversationId) return;
            try {
                const urls = await uploadFilesToServer(event.target.files);
                if (urls[0]) {
                    const res = await apiFetch(`/api/conversations/${encodeURIComponent(activeConversationId)}/messages`, {
                        method: 'POST',
                        body: JSON.stringify({ text: '', image: urls[0] })
                    });
                    if (res.message) {
                        const conv = conversationsCache.find(c => c.id === activeConversationId);
                        if (conv) {
                            if (!conv.messages.some(m => m.id === res.message.id)) conv.messages.push(res.message);
                            conv.lastMessage = res.message;
                        }
                        renderMessagesView();
                    }
                }
            } catch (err) {
                showToast(err.message, 'error');
            }
        }

        function openReportModal(postId) {
            reportingPostId = postId;
            document.getElementById('report-note').value = '';
            const modal = document.getElementById('report-modal');
            modal.classList.remove('hidden');
            modal.classList.add('flex');
        }
        function closeReportModal() {
            reportingPostId = null;
            const modal = document.getElementById('report-modal');
            modal.classList.add('hidden');
            modal.classList.remove('flex');
        }
        async function submitReport(e) {
            e.preventDefault();
            await apiFetch('/api/reports', {
                method: 'POST',
                body: JSON.stringify({
                    targetPostId: reportingPostId,
                    reason: document.querySelector('input[name="report_reason"]:checked').value,
                    note: document.getElementById('report-note').value.trim()
                })
            });
            closeReportModal();
            showToast('Đã gửi báo cáo tới Ban Quản Trị!', 'success');
        }

        async function blockUser(targetId) {
            const res = await apiFetch(`/api/users/${targetId}/block`, { method: 'POST' });
            showToast(res.blocked ? 'Đã chặn tài khoản này.' : 'Đã bỏ chặn tài khoản.');
            renderRightSidebar();
            renderCurrentRoute();
        }

        async function openBlockedUsersModal() {
            const { users } = await apiFetch('/api/users/me/blocked');
            const list = Array.isArray(users) ? users : [];
            const listEl = document.getElementById('blocked-users-list');
            listEl.innerHTML = list.length === 0
                ? `<p class="text-sm text-slate-400 text-center py-6">Bạn chưa chặn tài khoản nào.</p>`
                : list.map(u => {
                    const bu = safeAuthor(u);
                    return `
                    <div class="p-3 rounded-2xl border border-slate-200 flex items-center justify-between">
                        <div class="flex items-center gap-2.5"><img src="${bu.avatar}" class="w-9 h-9 rounded-full object-cover"><div><div class="font-bold text-sm">${escapeHtml(bu.displayName)}</div><div class="text-xs text-slate-500">@${bu.username}</div></div></div>
                        <button onclick="blockUser('${u.id}').then(openBlockedUsersModal)" class="px-3 py-1.5 rounded-xl bg-slate-100 text-xs font-bold">Bỏ chặn</button>
                    </div>
                `; }).join('');
            const modal = document.getElementById('blocked-modal');
            modal.classList.remove('hidden');
            modal.classList.add('flex');
        }
        function closeBlockedModal() {
            const modal = document.getElementById('blocked-modal');
            modal.classList.add('hidden');
            modal.classList.remove('flex');
        }

        async function renderAdminView() {
            const container = document.getElementById('view-admin');
            const [repRes, refRes] = await Promise.all([
                apiFetch('/api/admin/reports'),
                currentUser.canManageReferrals ? apiFetch('/api/admin/referrals').catch(() => ({ referrals: [] })) : Promise.resolve({ referrals: [] })
            ]);
            const list = Array.isArray(repRes.reports) ? repRes.reports : [];
            const stats = repRes.stats || {};
            const referrals = Array.isArray(refRes.referrals) ? refRes.referrals : [];
            document.getElementById('nav-admin-badge').textContent = stats.pendingCount || 0;

            container.innerHTML = `
                <div class="bg-gradient-to-r from-indigo-600 to-brand-600 text-white rounded-3xl p-6 shadow-md">
                    <span class="px-2.5 py-1 rounded-full bg-white/20 text-[11px] font-bold uppercase tracking-wider">Admin Dashboard</span>
                    <h2 class="font-display font-extrabold text-2xl mt-2">Quản trị &amp; Kiểm duyệt An toàn</h2>
                    <div class="grid grid-cols-3 gap-3 mt-4 text-center">
                        <div class="bg-white/15 rounded-2xl p-3"><div class="text-xl font-extrabold">${stats.pendingCount || 0}</div><div class="text-[11px]">Báo cáo chờ duyệt</div></div>
                        <div class="bg-white/15 rounded-2xl p-3"><div class="text-xl font-extrabold">${stats.hiddenPostsCount || 0}</div><div class="text-[11px]">Bài đã ẩn</div></div>
                        <div class="bg-white/15 rounded-2xl p-3"><div class="text-xl font-extrabold">${stats.bannedUsersCount || 0}</div><div class="text-[11px]">Tài khoản đã khóa</div></div>
                    </div>
                </div>

                ${currentUser.canManageReferrals ? `
                    <div class="bg-white rounded-3xl border border-slate-200 p-5 sm:p-6 shadow-sm space-y-5">
                        <div class="flex items-center justify-between">
                            <div>
                                <h3 class="font-display font-bold text-lg text-slate-900 flex items-center gap-2">
                                    <i class="fa-solid fa-ticket text-brand-600"></i>
                                    <span>Quản lý Mã giới thiệu (Chỉ 2 QTV)</span>
                                </h3>
                                <p class="text-xs text-slate-500 mt-0.5">Người dùng nhập mã khi đăng ký sẽ hiện Tên người giới thiệu, Loại tài khoản &amp; Đặc quyền.</p>
                            </div>
                        </div>

                        <form onsubmit="createReferralCode(event)" class="grid grid-cols-1 sm:grid-cols-2 gap-3 p-4 rounded-2xl bg-slate-50 border border-slate-200">
                            <div>
                                <label class="block text-xs font-bold text-slate-700 mb-1">Mã giới thiệu *</label>
                                <input id="ref-code-input" type="text" required minlength="3" maxlength="24" placeholder="VD: VIP2026" class="w-full px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 text-sm font-mono font-bold uppercase outline-none focus:border-brand-500">
                            </div>
                            <div>
                                <label class="block text-xs font-bold text-slate-700 mb-1">Tên người giới thiệu *</label>
                                <input id="ref-name-input" type="text" required maxlength="60" placeholder="VD: Nguyễn Văn A" class="w-full px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 text-sm font-semibold outline-none focus:border-brand-500">
                            </div>
                            <div class="sm:col-span-2">
                                <label class="block text-xs font-bold text-slate-700 mb-1">Loại tài khoản *</label>
                                <select id="ref-tier-select" class="w-full px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 text-sm font-bold outline-none focus:border-brand-500">
                                    <option value="normal">TÀI KHOẢN THƯỜNG</option>
                                    <option value="premium">TÀI KHOẢN CAO CẤP</option>
                                </select>
                            </div>
                            <div class="sm:col-span-2">
                                <label class="block text-xs font-bold text-slate-700 mb-1">Nội dung đặc quyền</label>
                                <textarea id="ref-privilege-input" rows="2" maxlength="300" placeholder="Nhập quyền lợi đặc biệt của mã này..." class="w-full px-3.5 py-2.5 rounded-xl bg-white border border-slate-200 text-sm outline-none focus:border-brand-500"></textarea>
                            </div>
                            <div class="sm:col-span-2">
                                <button type="submit" class="w-full py-2.5 px-4 rounded-xl bg-brand-600 hover:bg-brand-700 text-white text-sm font-bold shadow">
                                    <i class="fa-solid fa-plus mr-1.5"></i>Tạo mã giới thiệu
                                </button>
                            </div>
                        </form>

                        <div class="space-y-2.5">
                            ${referrals.length === 0 ? `<p class="text-xs text-slate-400 text-center py-3">Chưa tạo mã giới thiệu nào.</p>` : ''}
                            ${referrals.map(r => {
                                const isPremium = r.accountTier === 'premium';
                                return `
                                    <div class="p-3.5 rounded-2xl border border-slate-200 flex flex-wrap items-center justify-between gap-3">
                                        <div class="space-y-1 min-w-0 flex-1">
                                            <div class="flex flex-wrap items-center gap-2">
                                                <span class="px-2.5 py-0.5 rounded-lg bg-slate-900 text-white font-mono text-xs font-bold">${escapeHtml(r.code)}</span>
                                                <span class="px-2.5 py-0.5 rounded-full text-[11px] font-extrabold ${isPremium ? 'bg-amber-100 text-amber-900' : 'bg-brand-50 text-brand-700'}">${escapeHtml(r.accountTierLabel)}</span>
                                                <span class="text-[11px] text-slate-400">${r.usedCount || 0} lượt dùng</span>
                                            </div>
                                            <div class="text-xs text-slate-800"><strong>Người giới thiệu:</strong> ${escapeHtml(r.referrerName)}</div>
                                            ${r.privilegeText ? `<div class="text-xs text-slate-600"><strong>Đặc quyền:</strong> ${escapeHtml(r.privilegeText)}</div>` : ''}
                                        </div>
                                        <button onclick="deleteReferralCode('${escapeHtml(r.code)}')" class="px-3 py-2 rounded-xl bg-rose-50 hover:bg-rose-100 text-rose-600 text-xs font-bold shrink-0">
                                            <i class="fa-solid fa-trash-can mr-1"></i>Xóa mã
                                        </button>
                                    </div>
                                `;
                            }).join('')}
                        </div>
                    </div>
                ` : ''}

                <div class="space-y-3">
                    <h3 class="font-display font-bold text-lg text-slate-900 px-1">Danh sách Báo cáo vi phạm</h3>
                    ${list.length === 0 ? `<div class="bg-white rounded-3xl p-8 text-center text-sm text-slate-400">Chưa có báo cáo vi phạm nào.</div>` : ''}
                    ${list.map(r => `
                        <div class="bg-white rounded-3xl border border-slate-200 p-5 shadow-sm space-y-3">
                            <div class="flex items-center justify-between">
                                <span class="px-3 py-1 rounded-full text-xs font-bold ${r.status === 'pending' ? 'bg-amber-100 text-amber-800' : 'bg-emerald-100 text-emerald-700'}">${r.status === 'pending' ? 'Chờ xử lý' : 'Đã xử lý'}</span>
                                <span class="text-xs text-slate-400">${timeAgo(r.createdAt)}</span>
                            </div>
                            <div class="text-sm"><strong class="text-rose-600">Lý do: ${escapeHtml(r.reason)}</strong><p class="text-xs text-slate-500">Người báo cáo: @${escapeHtml(r.reporterUsername || 'user')} ${r.note ? '• ' + escapeHtml(r.note) : ''}</p></div>
                            ${r.post ? `<div class="p-3.5 rounded-2xl bg-slate-50 border border-slate-200 text-xs"><div class="font-bold">@${escapeHtml(r.postAuthor?.username || '')} ${r.post.isHidden ? '(ĐÃ ẨN)' : ''}</div><p class="text-slate-600 mt-1">${escapeHtml(r.post.content || '')}</p></div>` : ''}
                            ${r.status === 'pending' ? `
                                <div class="flex flex-wrap gap-2 pt-2">
                                    ${r.post ? `<button onclick="adminAction('${r.id}', 'hide_post')" class="px-3.5 py-2 rounded-xl bg-amber-500 text-white text-xs font-bold">Ẩn bài vi phạm</button>` : ''}
                                    ${r.postAuthor && r.postAuthor.role !== 'admin' ? `<button onclick="adminAction('${r.id}', 'ban_user')" class="px-3.5 py-2 rounded-xl bg-rose-600 text-white text-xs font-bold">Khóa tài khoản</button>` : ''}
                                    <button onclick="adminAction('${r.id}', 'dismiss')" class="px-3.5 py-2 rounded-xl bg-slate-100 text-slate-700 text-xs font-bold">Bỏ qua</button>
                                </div>
                            ` : ''}
                        </div>
                    `).join('')}
                </div>
            `;
        }

        async function createReferralCode(e) {
            e.preventDefault();
            try {
                await apiFetch('/api/admin/referrals', {
                    method: 'POST',
                    body: JSON.stringify({
                        code: document.getElementById('ref-code-input').value.trim().toUpperCase(),
                        referrerName: document.getElementById('ref-name-input').value.trim(),
                        accountTier: document.getElementById('ref-tier-select').value,
                        privilegeText: document.getElementById('ref-privilege-input').value.trim()
                    })
                });
                showToast('Đã tạo mã giới thiệu mới!', 'success');
                renderAdminView();
            } catch (err) {
                showToast(err.message, 'error');
            }
        }

        async function deleteReferralCode(code) {
            try {
                await apiFetch('/api/admin/referrals/' + encodeURIComponent(code), { method: 'DELETE' });
                showToast('Đã xóa mã giới thiệu ' + code, 'success');
                renderAdminView();
            } catch (err) {
                showToast(err.message, 'error');
            }
        }

        async function adminAction(reportId, action) {
            await apiFetch(`/api/admin/reports/${reportId}/action`, { method: 'POST', body: JSON.stringify({ action }) });
            showToast('Đã xử lý báo cáo!', 'success');
            renderAdminView();
        }

        async function renderRightSidebar() {
            try {
                const [tagsRes, usersRes] = await Promise.all([apiFetch('/api/hashtags/trending'), apiFetch('/api/users/suggestions')]);
                const tags = Array.isArray(tagsRes.hashtags) ? tagsRes.hashtags : [];
                const users = Array.isArray(usersRes.users) ? usersRes.users : [];

                document.getElementById('trending-hashtags-list').innerHTML = tags.length
                    ? tags.map((item, idx) => `
                        <button onclick="exploreFilterTag='${escapeHtml(item.tag)}'; navigateTo('/explore')" class="w-full flex items-center justify-between p-2 rounded-xl hover:bg-slate-50 text-left">
                            <div><span class="text-[11px] text-slate-400 font-semibold block">Xu hướng #${idx + 1}</span><span class="font-bold text-sm text-slate-900">${escapeHtml(item.tag)}</span></div>
                            <span class="text-xs font-semibold text-slate-400">${item.count} bài</span>
                        </button>
                    `).join('')
                    : `<p class="text-xs text-slate-400 leading-relaxed">Chưa có #hashtag nào. Dùng dấu <strong>#</strong> trong bài viết để tạo chủ đề mới!</p>`;

                document.getElementById('suggested-users-list').innerHTML = users.length
                    ? users.map(u => {
                        const su = safeAuthor(u);
                        return `
                        <div class="flex items-center justify-between gap-2">
                            <button onclick="navigateTo('/u/${su.username}')" class="flex items-center gap-2.5 min-w-0 text-left">
                                <img src="${su.avatar}" class="w-10 h-10 rounded-full border border-slate-200 shrink-0 object-cover">
                                <div class="min-w-0"><div class="font-bold text-sm text-slate-900 truncate">${escapeHtml(su.displayName)}</div><div class="text-xs text-slate-500 truncate">@${su.username}</div></div>
                            </button>
                            <button onclick="toggleFollow('${u.id}')" class="px-3 py-1.5 rounded-xl text-xs font-bold shrink-0 ${u.isFollowing ? 'bg-slate-100 text-slate-700' : 'bg-slate-900 hover:bg-brand-600 text-white'}">${u.isFollowing ? 'Đang theo dõi' : 'Theo dõi'}</button>
                        </div>
                    `; }).join('')
                    : `<p class="text-xs text-slate-400 leading-relaxed">Chưa có thành viên khác đăng ký. Khi bạn bè đăng nhập Google, họ sẽ hiển thị tại đây.</p>`;
            } catch {}
        }

        let quickSearchTimer = null;
        function handleQuickSearch(val) {
            const dropdown = document.getElementById('quick-search-dropdown');
            const q = val.trim();
            if (!q) { dropdown.classList.add('hidden'); return; }
            clearTimeout(quickSearchTimer);
            quickSearchTimer = setTimeout(async () => {
                try {
                    const { users: rawUsers, hashtags: rawTags } = await apiFetch('/api/search?q=' + encodeURIComponent(q));
                    const users = Array.isArray(rawUsers) ? rawUsers : [];
                    const hashtags = Array.isArray(rawTags) ? rawTags : [];
                    dropdown.innerHTML = (!users.length && !hashtags.length)
                        ? `<div class="p-3 text-xs text-slate-400 text-center">Không tìm thấy gợi ý nào</div>`
                        : `
                            ${hashtags.map(t => `<button onclick="exploreFilterTag='${escapeHtml(t.tag)}'; navigateTo('/explore'); document.getElementById('quick-search-dropdown').classList.add('hidden')" class="w-full p-2.5 rounded-xl hover:bg-brand-50 flex items-center gap-2.5 text-left"><div class="w-8 h-8 rounded-full bg-brand-100 text-brand-700 flex items-center justify-center font-bold text-xs">#</div><div><div class="text-xs font-bold">${escapeHtml(t.tag)}</div><div class="text-[11px] text-slate-500">${t.count} bài</div></div></button>`).join('')}
                            ${users.map(u => {
                                const su = safeAuthor(u);
                                return `<button onclick="navigateTo('/u/${su.username}'); document.getElementById('quick-search-dropdown').classList.add('hidden')" class="w-full p-2.5 rounded-xl hover:bg-slate-50 flex items-center gap-2.5 text-left"><img src="${su.avatar}" class="w-8 h-8 rounded-full object-cover"><div class="min-w-0"><div class="text-xs font-bold truncate">${escapeHtml(su.displayName)}</div><div class="text-[11px] text-slate-500 truncate">@${su.username}</div></div></button>`;
                            }).join('')}
                        `;
                    dropdown.classList.remove('hidden');
                } catch {}
            }, 220);
        }

        async function toggleFollow(targetId) {
            const res = await apiFetch(`/api/users/${targetId}/follow`, { method: 'POST' });
            showToast(res.following ? 'Đã theo dõi!' : 'Đã bỏ theo dõi.');
            renderRightSidebar();
            renderCurrentRoute();
        }

        async function refreshBadges() {
            try {
                const [notifs, convs] = await Promise.all([apiFetch('/api/notifications'), apiFetch('/api/conversations')]);
                const nBadge = document.getElementById('nav-notif-badge');
                const mNDot = document.getElementById('mobile-notif-dot');
                const unreadN = notifs.unreadCount || 0;
                nBadge.textContent = unreadN;
                nBadge.classList.toggle('hidden', unreadN === 0);
                mNDot.classList.toggle('hidden', unreadN === 0);

                const convList = Array.isArray(convs.conversations) ? convs.conversations : [];
                const msgUnread = convList.reduce((s, c) => s + (c.unreadCount || 0), 0);
                const mBadge = document.getElementById('nav-msg-badge');
                const mMDot = document.getElementById('mobile-msg-dot');
                mBadge.textContent = msgUnread;
                mBadge.classList.toggle('hidden', msgUnread === 0);
                mMDot.classList.toggle('hidden', msgUnread === 0);
            } catch {}
        }

        function renderCurrentRoute() {
            if (currentRoute === '/feed') renderFeedView();
            else if (currentRoute === '/explore') updateExploreResults();
            else if (currentRoute === '/notifications') renderNotificationsView();
            else if (currentRoute === '/messages') renderMessagesView();
            else if (currentRoute === '/saved') renderSavedView();
            else if (currentRoute.startsWith('/u/')) renderProfileView(activeProfileUsername);
            else if (currentRoute === '/admin') renderAdminView();
        }

        function escapeHtml(str) {
            if (!str) return '';
            return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        }
        function formatPostContent(rawText) {
            let safe = escapeHtml(rawText);
            safe = safe.replace(/(#[a-zA-Z0-9_À-ỹ]+)/g, tag => `<button onclick="exploreFilterTag='${escapeHtml(tag)}'; navigateTo('/explore')" class="text-brand-600 font-semibold hover:underline">${tag}</button>`);
            safe = safe.replace(/@([a-zA-Z0-9_]+)/g, (full, uname) => `<button onclick="navigateTo('/u/${escapeHtml(uname)}')" class="text-sunset-600 font-semibold hover:underline">${full}</button>`);
            return safe;
        }
        function timeAgo(ts) {
            const s = Math.max(1, Math.floor((Date.now() - (ts || Date.now())) / 1000));
            if (s < 60) return 'Vừa xong';
            const m = Math.floor(s / 60); if (m < 60) return `${m} phút trước`;
            const h = Math.floor(m / 60); if (h < 24) return `${h} giờ trước`;
            return `${Math.floor(h / 24)} ngày trước`;
        }
        function openLightbox(src) {
            document.getElementById('lightbox-img').src = src;
            const lb = document.getElementById('lightbox-modal');
            lb.classList.remove('hidden'); lb.classList.add('flex');
        }
        function closeLightbox() {
            const lb = document.getElementById('lightbox-modal');
            lb.classList.add('hidden'); lb.classList.remove('flex');
        }
        function openLegalModal(type) {
            document.getElementById('legal-modal-title').textContent = type === 'terms' ? 'Điều khoản sử dụng' : 'Chính sách bảo mật';
            document.getElementById('legal-modal-body').innerHTML = type === 'terms'
                ? '<p><strong>1. Cộng đồng văn minh:</strong> Nhịp sống Đồng Nai là không gian kết nối tích cực, nghiêm cấm spam, tin giả và ngôn từ thù ghét.</p><p><strong>2. Kiểm duyệt:</strong> Ban Quản Trị có quyền ẩn bài viết vi phạm hoặc khóa tài khoản spam.</p>'
                : '<p><strong>1. Xác thực Google OAuth 2.0:</strong> Chúng tôi chỉ lưu mã định danh Google, email, tên và ảnh đại diện để xác thực danh tính thật.</p><p><strong>2. Bảo mật:</strong> Mọi phiên đăng nhập và API đều được bảo vệ bằng Cookie HttpOnly.</p>';
            const m = document.getElementById('legal-modal'); m.classList.remove('hidden'); m.classList.add('flex');
        }
        function closeLegalModal() { const m = document.getElementById('legal-modal'); m.classList.add('hidden'); m.classList.remove('flex'); }
        function showToast(msg, type = 'info') {
            const container = document.getElementById('toast-container');
            const colors = { success: 'bg-brand-700 text-white border-brand-500', error: 'bg-rose-600 text-white border-rose-400', warning: 'bg-amber-500 text-slate-950 border-amber-300', info: 'bg-slate-900 text-white border-slate-700' };
            const el = document.createElement('div');
            el.className = `pointer-events-auto px-4 py-3 rounded-2xl border shadow-xl text-xs sm:text-sm font-semibold animate-pop ${colors[type] || colors.info}`;
            el.textContent = msg;
            container.appendChild(el);
            setTimeout(() => el.remove(), 3400);
        }

        window.addEventListener('DOMContentLoaded', bootstrapApp);
    </script>
</body>
</html>
