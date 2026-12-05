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
