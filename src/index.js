export default {
  async scheduled(event, env, ctx) {
    if (env.DB && typeof ctx?.waitUntil === "function") {
      ctx.waitUntil((async () => {
        try {
          const rows = await env.DB
            .prepare(`SELECT id, content, image_url, author_email, author_name FROM posts ORDER BY rowid DESC LIMIT 200`)
            .all();
          for (const p of rows?.results || []) {
            const text = String(p.content || "");
            const badWord = /\b(dm|dmm|dcm|đm|đmm|đcm|vcl|vl|vkl|cl|cc|đéo|đĩ|điếm|lồn|cặc|buồi|chó đẻ|súc vật|óc chó|khốn nạn)\b/i.test(text);
            const badImg = /(nsfw|18\+|xxx|porn|nude|naked|khiêu dâm|khỏa thân)/i.test(String(p.image_url || ""));
            if (badImg) {
              await env.DB.prepare(`DELETE FROM posts WHERE id = ?1`).bind(p.id).run();
            } else if (badWord) {
              await env.DB.prepare(`DELETE FROM posts WHERE id = ?1`).bind(p.id).run();
            }
          }
        } catch {}
      })());
    }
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

    const colCache = globalThis.__nsdnColCacheV6 || (globalThis.__nsdnColCacheV6 = new Map());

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

    const isAdminUser = (user) => {
      if (!user?.email) return false;
      const emailLower = user.email.trim().toLowerCase();
      const envAdmins = String(env.ADMIN_EMAILS || "")
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      return envAdmins.includes(emailLower);
    };

    const globalCache = globalThis.__nsdnSchemaReadyV6 || (globalThis.__nsdnSchemaReadyV6 = new Set());

    const ensureSchema = async (db) => {
      if (!db || globalCache.has("v6")) return;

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
          status TEXT NOT NULL DEFAULT 'approved'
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
          created_at TEXT NOT NULL DEFAULT ''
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
          spam_strikes INTEGER NOT NULL DEFAULT 0,
          spam_penalty_minutes INTEGER NOT NULL DEFAULT 0,
          suspended_until TEXT DEFAULT '',
          permanently_banned INTEGER NOT NULL DEFAULT 0,
          ban_reason TEXT DEFAULT '',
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
        `CREATE TABLE IF NOT EXISTS message_groups (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL DEFAULT '',
          creator_key TEXT NOT NULL DEFAULT '',
          members_json TEXT NOT NULL DEFAULT '[]',
          created_at TEXT NOT NULL DEFAULT ''
        )`,
        `CREATE TABLE IF NOT EXISTS group_messages (
          id TEXT PRIMARY KEY,
          group_id TEXT NOT NULL,
          sender_key TEXT NOT NULL,
          sender_name TEXT DEFAULT '',
          sender_picture TEXT DEFAULT '',
          content TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL DEFAULT ''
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
      await ensureColumn(db, "user_profiles", "user_key", "TEXT DEFAULT ''");
      await ensureColumn(db, "user_profiles", "spam_strikes", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "user_profiles", "spam_penalty_minutes", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "user_profiles", "suspended_until", "TEXT DEFAULT ''");
      await ensureColumn(db, "user_profiles", "permanently_banned", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "user_profiles", "ban_reason", "TEXT DEFAULT ''");
      await ensureColumn(db, "poll_votes", "user_key", "TEXT DEFAULT ''");
      await ensureColumn(db, "post_reactions", "user_key", "TEXT DEFAULT ''");
      await ensureColumn(db, "user_profiles", "face_verified", "INTEGER NOT NULL DEFAULT 0");
      await ensureColumn(db, "user_profiles", "birth_date", "TEXT DEFAULT ''");
      await ensureColumn(db, "user_profiles", "phone", "TEXT DEFAULT ''");
      await ensureColumn(db, "user_profiles", "onboarding_completed", "INTEGER NOT NULL DEFAULT 0");

      globalCache.add("v6");
      globalCache.add("v6");
    };

    const addMinutesIso = (dateObj, minutes) =>
      new Date(dateObj.getTime() + minutes * 60 * 1000).toISOString();

    const addDaysIso = (dateObj, days) =>
      new Date(dateObj.getTime() + days * 24 * 60 * 60 * 1000).toISOString();

    const addMonthsIso = (dateObj, months) => {
      const d = new Date(dateObj.getTime());
      d.setMonth(d.getMonth() + months);
      return d.toISOString();
    };

    const normalizeText = (str = "") =>
      String(str || "")
        .trim()
        .toLowerCase()
        .replace(/\s+/g, " ");

    const ensureProfileRow = async (db, user) => {
      const uKey = getUserKey(user);
      if (!db || !uKey) return null;
      await ensureSchema(db);
      await safeRun(
        db,
        `INSERT INTO user_profiles (user_key, email, name, bio, picture, updated_at)
         VALUES (?1, ?2, ?3, '', ?4, ?5)
         ON CONFLICT(user_key) DO NOTHING`,
        [
          uKey,
          user?.email || "",
          user?.name || user?.email || "Thành viên",
          user?.picture || "",
          new Date().toISOString()
        ]
      );
      return await safeFirst(
        db,
        `SELECT * FROM user_profiles WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 LIMIT 1`,
        [uKey]
      );
    };

    // Kiểm tra tài khoản đang bị khóa tạm thời (5m/nhân lên, 1 ngày, 5 tháng) hoặc khóa vĩnh viễn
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
          message:
            row.ban_reason ||
            "Tài khoản đã bị khóa vĩnh viễn do vi phạm spam vượt quá 180 phút."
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
              `Tài khoản đang bị khóa mọi thao tác (còn khoảng ${remainMin} phút, đến ${new Date(untilMs).toLocaleString("vi-VN")}).`
          };
        }
      }

      return { locked: false };
    };
    const checkOnboardingStatus = async (db, user) => {
      const uKey = getUserKey(user);
      if (!db || !uKey) return { completed: false, faceVerified: false };
      await ensureProfileRow(db, user);

      const row = await safeFirst(
        db,
        `SELECT COALESCE(face_verified, 0) AS face_verified,
                COALESCE(birth_date, '') AS birth_date,
                COALESCE(phone, '') AS phone,
                COALESCE(email, '') AS email,
                COALESCE(onboarding_completed, 0) AS onboarding_completed
         FROM user_profiles WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 LIMIT 1`,
        [uKey]
      );

      const faceVerified = Number(row?.face_verified || 0) === 1;
      const hasInfo = Boolean(
        String(row?.birth_date || "").trim() &&
        String(row?.phone || "").trim() &&
        String(row?.email || user?.email || "").trim()
      );
      const completed = Number(row?.onboarding_completed || 0) === 1 && faceVerified && hasInfo;

      return {
        completed,
        faceVerified,
        birthDate: String(row?.birth_date || ""),
        phone: String(row?.phone || ""),
        email: String(row?.email || user?.email || "")
      };
    };

    // Áp dụng hình phạt:
    // - spam: 5 phút đầu, lặp lại nhân lên (5 -> 15 -> 45 -> 135...), vượt 180 phút => khóa vĩnh viễn
    // - profanity: xóa nội dung/tin nhắn/bình luận/bài viết ngay lập tức + khóa 1 ngày
    // - nsfw_media: xóa ảnh/video ngay lập tức + khóa 5 tháng
    const applyPunishment = async (db, user, violationType, customReason = "") => {
      const uKey = getUserKey(user);
      if (!db || !uKey) return { punished: false };

      const current = await ensureProfileRow(db, user);
      const now = new Date();
      const ts = now.toISOString();

      if (violationType === "spam") {
        const nextStrikes = Number(current?.spam_strikes || 0) + 1;
        const stepMinutes = Math.round(5 * Math.pow(3, nextStrikes - 1));
        const totalMinutes = Number(current?.spam_penalty_minutes || 0) + stepMinutes;

        if (totalMinutes > 180 || stepMinutes > 180) {
          const msg =
            customReason ||
            `Tài khoản bị khóa vĩnh viễn do lỗi spam vượt quá 180 phút (tổng mức vi phạm: ${totalMinutes} phút).`;
          await safeRun(
            db,
            `UPDATE user_profiles
             SET spam_strikes = ?1, spam_penalty_minutes = ?2, permanently_banned = 1, ban_reason = ?3, updated_at = ?4
             WHERE LOWER(user_key) = ?5 OR LOWER(email) = ?5`,
            [nextStrikes, totalMinutes, msg, ts, uKey]
          );
          return { punished: true, permanentBan: true, stepMinutes, totalMinutes, message: msg };
        }

        const untilIso = addMinutesIso(now, stepMinutes);
        const msg =
          customReason ||
          `Phát hiện spam: cấm mọi thao tác trong ${stepMinutes} phút (tích lũy ${totalMinutes}/180 phút; vượt 180 phút sẽ khóa vĩnh viễn).`;
        await safeRun(
          db,
          `UPDATE user_profiles
           SET spam_strikes = ?1, spam_penalty_minutes = ?2, suspended_until = ?3, ban_reason = ?4, updated_at = ?5
           WHERE LOWER(user_key) = ?6 OR LOWER(email) = ?6`,
          [nextStrikes, totalMinutes, untilIso, msg, ts, uKey]
        );
        return { punished: true, permanentBan: false, stepMinutes, totalMinutes, until: untilIso, message: msg };
      }

      if (violationType === "profanity") {
        const untilIso = addDaysIso(now, 1);
        const msg =
          customReason ||
          "Nội dung/tin nhắn thô tục đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 1 ngày.";
        await safeRun(
          db,
          `UPDATE user_profiles
           SET suspended_until = ?1, ban_reason = ?2, updated_at = ?3
           WHERE LOWER(user_key) = ?4 OR LOWER(email) = ?4`,
          [untilIso, msg, ts, uKey]
        );
        return { punished: true, permanentBan: false, days: 1, until: untilIso, message: msg };
      }

      if (violationType === "nsfw_media") {
        const untilIso = addMonthsIso(now, 5);
        const msg =
          customReason ||
          "Ảnh/video 18+ đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 5 tháng.";
        await safeRun(
          db,
          `UPDATE user_profiles
           SET suspended_until = ?1, ban_reason = ?2, updated_at = ?3
           WHERE LOWER(user_key) = ?4 OR LOWER(email) = ?4`,
          [untilIso, msg, ts, uKey]
        );
        return { punished: true, permanentBan: false, months: 5, until: untilIso, message: msg };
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
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json"
          },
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
        try {
          return JSON.parse(match[0]);
        } catch {
          return null;
        }
      }
    };

    // Kiểm tra văn bản (bài đăng, bình luận, tin nhắn 1-1, tin nhắn nhóm) => 'clean' | 'profanity' | 'spam'
    const inspectTextViolation = async (db, user, text, channel = "post") => {
      const clean = String(text || "").trim();
      if (!clean) return { verdict: "clean" };

      const profanityRxList = [
        /\b(dm|dmm|dcm|đm|đmm|đcm|vcl|vl|vkl|cl|cc|đéo|đĩ|điếm|lồn|cặc|buồi|chó đẻ|súc vật|óc chó|ngu si|khốn nạn)\b/i,
        /(địt|dit|đụ|du\s*má|vãi\s*(l|c|đ)|con\s*đĩ|thằng\s*khốn)/i
      ];
      for (const rx of profanityRxList) {
        if (rx.test(clean)) {
          return { verdict: "profanity", reason: "Phát hiện từ ngữ thô tục/xúc phạm." };
        }
      }

      const uKey = getUserKey(user);
      if (db && uKey) {
        const norm = normalizeText(clean);
        let recentRows = [];
        if (channel === "post") {
          recentRows = await safeAll(
            db,
            `SELECT content, created_at FROM posts WHERE LOWER(author_email) = ?1 OR LOWER(author_name) = ?1 ORDER BY rowid DESC LIMIT 6`,
            [uKey]
          );
        } else if (channel === "comment") {
          recentRows = await safeAll(
            db,
            `SELECT content, created_at FROM comments WHERE LOWER(author_email) = ?1 OR LOWER(author_name) = ?1 ORDER BY rowid DESC LIMIT 6`,
            [uKey]
          );
        } else if (channel === "group_message") {
          recentRows = await safeAll(
            db,
            `SELECT content, created_at FROM group_messages WHERE LOWER(sender_key) = ?1 ORDER BY rowid DESC LIMIT 6`,
            [uKey]
          );
        } else {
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
            if (diffSec <= 240 && norm && normalizeText(r.content || "") === norm) {
              repeatCount += 1;
            }
          }
        }
        if (rapidCount >= 3 || repeatCount >= 2) {
          return { verdict: "spam", reason: "Gửi nội dung lặp lại hoặc liên tục quá nhanh." };
        }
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
          max_tokens: 80
        });
        const parsed = parseJsonLoose(aiRes?.response ?? aiRes);
        if (parsed && ["clean", "profanity", "spam"].includes(parsed.verdict)) {
          return { verdict: parsed.verdict };
        }
      } catch {}

      return { verdict: "clean" };
    };

    // Kiểm tra ảnh/video 18+
    const inspectMedia18Plus = async ({ mediaUrl = "", mimeType = "", bytes = null }) => {
      const hint = `${mediaUrl} ${mimeType}`.toLowerCase();
      const nsfwWords = [
        "nsfw", "18+", "xxx", "porn", "nude", "naked", "sex", "erotic", "hentai", "khiêu dâm", "khỏa thân"
      ];
      if (nsfwWords.some((k) => hint.includes(k))) {
        return { is18Plus: true };
      }

      if (bytes && bytes.byteLength > 0 && bytes.byteLength <= 4 * 1024 * 1024) {
        try {
          const arr = Array.from(bytes);
          const aiRes = await runAiModel("@cf/microsoft/resnet-50", { image: arr });
          const labels = Array.isArray(aiRes) ? aiRes : aiRes?.labels || [];
          for (const item of labels) {
            const lbl = String(item?.label || "").toLowerCase();
            const score = Number(item?.score || 0);
            if (score >= 0.65 && nsfwWords.some((k) => lbl.includes(k))) {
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
        try {
          await bucket.delete(key);
        } catch {}
      }
      if (env.DB) {
        await safeRun(
          env.DB,
          `DELETE FROM media_assets WHERE media_key = ?1 OR media_url LIKE ?2`,
          [key, `%${key}`]
        );
      }
    };

    const createNotification = async ({ recipientKey, actor, type, message, targetId = "" }) => {
      if (!env.DB || !recipientKey || !message) return;
      const targetLower = String(recipientKey).trim().toLowerCase();
      const actorKey = getUserKey(actor);
      if (!targetLower || (actorKey && actorKey === targetLower)) return;

      await ensureSchema(env.DB);
      if (!(await hasColumn(env.DB, "notifications", "recipient_key"))) return;

      await safeRun(
        env.DB,
        `INSERT INTO notifications (id, recipient_key, actor_name, actor_email, actor_picture, type, message, target_id, is_read, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9)`,
        [
          crypto.randomUUID(),
          targetLower,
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

    const loadProfileMap = async (db) => {
      const map = new Map();
      if (!db) return map;
      await ensureSchema(db);
      const rows = await safeAll(
        db,
        `SELECT COALESCE(user_key, '') AS user_key,
                COALESCE(email, '') AS email,
                COALESCE(name, '') AS name,
                COALESCE(bio, '') AS bio,
                COALESCE(picture, '') AS picture
         FROM user_profiles`
      );
      for (const r of rows) {
        for (const k of [r.user_key, r.email, r.name]) {
          const cleanK = String(k || "").trim().toLowerCase();
          if (cleanK) map.set(cleanK, r);
        }
      }
      return map;
    };

    // 1. Đăng nhập Google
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
        } else {
          resolvedName = email || googleUser.name || "Thành viên";
          resolvedPicture = googlePicture;
          await safeRun(
            env.DB,
            `INSERT INTO user_profiles (user_key, email, name, bio, picture, updated_at)
             VALUES (?1, ?2, ?3, '', ?4, ?5)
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
        { ok: true, authenticated: false, loggedOut: true, user: null },
        200,
        { "Set-Cookie": clearSessionCookie() }
      );
    }

    // 2. Phục vụ ảnh từ R2 hoặc media_assets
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

    // 3. Thông tin người dùng hiện tại + trạng thái khóa
    if (url.pathname === "/api/auth/me") {
      const user = await getCurrentUser();
      if (!user) return jsonOk({ authenticated: false, user: null, lock: { locked: false } });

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
        const profMap = await loadProfileMap(env.DB);
        const saved = profMap.get(userKey);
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
            avatar_url: finalPic
          };
        }
      }

      const lock = await checkAccountLock(env.DB, user);
      return jsonOk({ authenticated: true, user: mergedUser, lock });
      const lock = await checkAccountLock(env.DB, user);
      const onboarding = await checkOnboardingStatus(env.DB, mergedUser);
      return jsonOk({ authenticated: true, user: mergedUser, lock, onboarding });
    }
if (url.pathname === "/api/onboarding/verify-face" && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user || !userKey) return jsonErr("Bạn cần đăng nhập trước khi xác thực khuôn mặt.", 401);

      const lock = await checkAccountLock(env.DB, user);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

      const body = await request.json().catch(() => ({}));
      const rawImage = String(body.image || body.photo || body.frame || "").trim();
      const base64Part = rawImage.includes(",") ? rawImage.split(",")[1] : rawImage;

      if (!base64Part || base64Part.length < 4000) {
        return jsonErr("Ảnh chụp khuôn mặt chưa rõ hoặc thiếu dữ liệu camera. Vui lòng chụp lại.", 400);
      }

      try {
        const bin = atob(base64Part);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
        const nsfw = await inspectMedia18Plus({ mimeType: "image/jpeg", bytes });
        if (nsfw.is18Plus) {
          const punished = await applyPunishment(
            env.DB,
            user,
            "nsfw_media",
            "Ảnh/video 18+ đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 5 tháng."
          );
          return jsonErr(punished.message, 403, { punishment: punished });
        }
      } catch {}

      await ensureProfileRow(env.DB, user);
      await safeRun(
        env.DB,
        `UPDATE user_profiles
         SET face_verified = 1, updated_at = ?1
         WHERE LOWER(user_key) = ?2 OR LOWER(email) = ?2`,
        [new Date().toISOString(), userKey]
      );

      const status = await checkOnboardingStatus(env.DB, user);
      return jsonOk({ ok: true, face_verified: true, onboarding: status });
    }

    if (url.pathname === "/api/onboarding/complete" && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user || !userKey) return jsonErr("Bạn cần đăng nhập trước khi cập nhật thông tin.", 401);

      const lock = await checkAccountLock(env.DB, user);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

      const body = await request.json().catch(() => ({}));
      const birthDate = String(body.birth_date || body.birthDate || body.dob || "").trim();
      const phone = String(body.phone || "").replace(/[^\d+]/g, "").trim();
      const email = String(body.email || user.email || "").trim().toLowerCase();

      if (!/^\d{4}-\d{2}-\d{2}$/.test(birthDate)) {
        return jsonErr("Vui lòng chọn ngày tháng năm sinh hợp lệ.", 400);
      }
      if (!/^\+?\d{9,15}$/.test(phone)) {
        return jsonErr("Số điện thoại không hợp lệ (cần từ 9 đến 15 chữ số).", 400);
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return jsonErr("Địa chỉ Gmail không hợp lệ.", 400);
      }

      const currentStatus = await checkOnboardingStatus(env.DB, user);
      if (!currentStatus.faceVerified) {
        return jsonErr("Vui lòng xác thực khuôn mặt trước khi lưu thông tin tài khoản.", 400);
      }

      await ensureProfileRow(env.DB, user);
      await safeRun(
        env.DB,
        `UPDATE user_profiles
         SET birth_date = ?1, phone = ?2, email = ?3, onboarding_completed = 1, updated_at = ?4
         WHERE LOWER(user_key) = ?5 OR LOWER(email) = ?5`,
        [birthDate, phone, email, new Date().toISOString(), userKey]
      );

      const nextStatus = await checkOnboardingStatus(env.DB, { ...user, email });
      return jsonOk({ ok: true, onboarding: nextStatus });
    }
    // 4. Upload ảnh (kiểm tra khóa tài khoản & xóa ngay + khóa 5 tháng nếu 18+)
    const isUploadRoute =
      url.pathname === "/api/upload" ||
      url.pathname === "/api/media" ||
      url.pathname === "/api/posts/upload";

    if (isUploadRoute && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user) return jsonErr("Bạn cần đăng nhập Google trước khi tải ảnh.", 401);

      const lock = await checkAccountLock(env.DB, user);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });
const ob = await checkOnboardingStatus(env.DB, user);
      if (!ob.completed) {
        return jsonErr(
          "Vui lòng xác thực khuôn mặt và cập nhật ngày sinh, SĐT, Gmail trước khi sử dụng.",
          403,
          { code: "ONBOARDING_REQUIRED", onboarding: ob }
        );
      }
      try {
        const contentType = request.headers.get("Content-Type") || "";
        let bytes = null;
        let mimeType = "image/jpeg";

        if (contentType.includes("multipart/form-data")) {
          const formData = await request.formData();
          let file = null;
          formData.forEach((value) => {
            if (!file && value && typeof value.arrayBuffer === "function") {
              file = value;
            }
          });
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

        const nsfwCheck = await inspectMedia18Plus({ mimeType, bytes });
        if (nsfwCheck.is18Plus) {
          const punished = await applyPunishment(
            env.DB,
            user,
            "nsfw_media",
            "Ảnh/video 18+ đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 5 tháng."
          );
          return jsonErr(punished.message, 403, { punishment: punished });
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

    // Nạp bài viết & đồng bộ tên/ảnh của người đăng
    const loadEnrichedPosts = async ({ onlyBookmarked = false, onlyLiked = false } = {}) => {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!env.DB) return [];
      await ensureSchema(env.DB);

      const profMap = await loadProfileMap(env.DB);
      const postHasStatus = await hasColumn(env.DB, "posts", "status");
      const postHasPollQ = await hasColumn(env.DB, "posts", "poll_question");
      const postHasPollOpts = await hasColumn(env.DB, "posts", "poll_options_json");
      const postHasImg = await hasColumn(env.DB, "posts", "image_url");
      const postHasLikes = await hasColumn(env.DB, "posts", "likes_count");
      const postHasReposts = await hasColumn(env.DB, "posts", "reposts_count");
      const postHasComments = await hasColumn(env.DB, "posts", "comments_count");

      const whereClause = postHasStatus ? "WHERE COALESCE(status, 'approved') != 'hidden'" : "";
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
        postHasPollOpts ? "COALESCE(poll_options_json, '[]') AS poll_options_json" : "'[]' AS poll_options_json"
      ];

      const rawPosts = await safeAll(
        env.DB,
        `SELECT ${selectCols.join(", ")} FROM posts ${whereClause} ORDER BY rowid DESC`
      );

      const commentCounts = await safeAll(
        env.DB,
        `SELECT post_id, COUNT(*) AS total FROM comments GROUP BY post_id`
      );
      const commentCountMap = new Map(
        commentCounts.map((r) => [String(r.post_id), Number(r.total) || 0])
      );

      const likeCountMap = new Map();
      const repostCountMap = new Map();
      const likedSet = new Set();
      const repostedSet = new Set();
      const bookmarkedSet = new Set();

      if (await hasColumn(env.DB, "post_reactions", "user_key")) {
        const likeRows = await safeAll(
          env.DB,
          `SELECT post_id, COUNT(*) AS total FROM post_reactions WHERE reaction_type = 'like' GROUP BY post_id`
        );
        for (const r of likeRows) likeCountMap.set(String(r.post_id), Number(r.total) || 0);

        const repostRows = await safeAll(
          env.DB,
          `SELECT post_id, COUNT(*) AS total FROM post_reactions WHERE reaction_type = 'repost' GROUP BY post_id`
        );
        for (const r of repostRows) repostCountMap.set(String(r.post_id), Number(r.total) || 0);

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

        const lookupKey = String(p.author_email || p.author_name || "").trim().toLowerCase();
        const prof = profMap.get(lookupKey) || profMap.get(String(p.author_name || "").trim().toLowerCase());

        const authorName = String(
          prof?.name || p.author_name || p.author_email || "Thành viên"
        ).trim();
        const authorPicture = String(prof?.picture || p.author_picture || "").trim();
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

      if (onlyBookmarked) return enriched.filter((item) => item.bookmarked);
      if (onlyLiked) return enriched.filter((item) => item.liked);
      return enriched;
    };

    const findRelatedPosts = (allPosts, queryText, excludePostId = "", authorEmail = "") => {
      const q = String(queryText || "").trim().toLowerCase();
      const tokens = q
        .replace(/[^\p{L}\p{N}#@\s]+/gu, " ")
        .split(/\s+/)
        .map((t) => t.trim())
        .filter((t) => t.length >= 2);
      const qTags = new Set(q.match(/#[\p{L}\p{N}_]+/gu) || []);
      const emailLower = String(authorEmail || "").trim().toLowerCase();

      return allPosts
        .filter((p) => String(p.id) !== String(excludePostId))
        .map((p) => {
          const contentLower = String(p.content || "").toLowerCase();
          const authorLower = String(p.author_name || "").toLowerCase();
          const pEmailLower = String(p.author_email || "").toLowerCase();
          const pTags = String(p.content || "").match(/#[\p{L}\p{N}_]+/gu) || [];

          let score = 0;
          if (q && contentLower.includes(q)) score += 5;
          for (const tag of qTags) {
            if (pTags.map((t) => t.toLowerCase()).includes(tag)) score += 4;
          }
          for (const tk of tokens) {
            if (contentLower.includes(tk)) score += 2;
            if (authorLower.includes(tk) || pEmailLower.includes(tk)) score += 2;
          }
          if (emailLower && pEmailLower === emailLower) score += 1;

          return { post: p, score };
        })
        .filter((item) => item.score > 0)
        .sort((a, b) => b.score - a.score)
        .slice(0, 6)
        .map((item) => item.post);
    };

    // 5. Theo dõi / bỏ theo dõi
    const followMatch = url.pathname.match(/^\/api\/users\/([^/]+)\/follow$/);
    if ((followMatch || url.pathname === "/api/follow") && request.method === "POST") {
      const currentUser = await getCurrentUser();
      const followerKey = getUserKey(currentUser);
      if (!currentUser || !followerKey) return jsonErr("Bạn cần đăng nhập Google để theo dõi.", 401);

      const lock = await checkAccountLock(env.DB, currentUser);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

      const body = await request.json().catch(() => ({}));
      const targetKey = decodeURIComponent(
        String(followMatch?.[1] || body.targetId || body.targetKey || body.userId || body.email || "").trim()
      ).toLowerCase();

      if (!targetKey || targetKey === followerKey) {
        return jsonOk({ ok: true, following: false, isFollowing: false });
      }

      await ensureSchema(env.DB);
      let following = false;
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

    // 6. Trang cá nhân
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
          currentUser?.name,
          makeHandle(currentUser?.email || currentUser?.name)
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
        const allPosts = await loadEnrichedPosts({ onlyBookmarked: false, onlyLiked: false });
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

        const profMap = await loadProfileMap(env.DB);
        const savedProfile = targetIdentifier ? profMap.get(targetIdentifier.toLowerCase()) : null;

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

        if (env.DB && profileLookupKey) {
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
          if (!isSelf && myKey) {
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
          canLogout: isOwn,
          showFollowButton: !isOwn,
          showMessageButton: !isOwn,
          showBlockButton: !isOwn,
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
          canLogout: isOwn,
          showFollowButton: !isOwn,
          showMessageButton: !isOwn,
          showBlockButton: !isOwn,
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

      const lock = await checkAccountLock(env.DB, currentUser);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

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

      if (nextPicture) {
        const imgCheck = await inspectMedia18Plus({ mediaUrl: nextPicture });
        if (imgCheck.is18Plus) {
          const punished = await applyPunishment(
            env.DB,
            currentUser,
            "nsfw_media",
            "Ảnh đại diện 18+ đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 5 tháng."
          );
          return jsonErr(punished.message, 403, { punishment: punished });
        }
      }

      const textCheck = await inspectTextViolation(env.DB, currentUser, `${nextName} ${nextBio}`, "post");
      if (textCheck.verdict === "profanity") {
        const punished = await applyPunishment(
          env.DB,
          currentUser,
          "profanity",
          "Thông tin hồ sơ chứa từ ngữ thô tục đã bị chặn/xóa ngay lập tức. Tài khoản bị khóa 1 ngày."
        );
        return jsonErr(punished.message, 403, { punishment: punished });
      }

      const updatedAt = new Date().toISOString();
      if (env.DB) {
        await ensureSchema(env.DB);
        await safeRun(
          env.DB,
          `INSERT INTO user_profiles (user_key, email, name, bio, picture, updated_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6)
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
        colCache.clear();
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
      const profilePayload = {
        ...updatedUser,
        isOwnProfile: true,
        isMe: true,
        canEdit: true,
        canLogout: true,
        showFollowButton: false,
        showMessageButton: false,
        showBlockButton: false
      };

      return jsonOk(
        { ok: true, profile: profilePayload, user: profilePayload },
        200,
        { "Set-Cookie": cookieStr }
      );
    }

    // 7. Lấy danh sách bài viết / bài đã lưu
    if (
      (url.pathname === "/api/posts" ||
        url.pathname === "/api/bookmarks" ||
        url.pathname === "/api/posts/bookmarked" ||
        url.pathname === "/api/saved") &&
      request.method === "GET"
    ) {
      const onlyBookmarked =
        url.pathname === "/api/bookmarks" ||
        url.pathname === "/api/posts/bookmarked" ||
        url.pathname === "/api/saved" ||
        url.searchParams.get("bookmarked") === "true" ||
        url.searchParams.get("saved") === "true";

      const onlyLiked =
        url.searchParams.get("liked") === "true" || url.searchParams.get("tab") === "likes";

      const limitParam = Number(url.searchParams.get("limit") || 0);
      const cursorParam = Number(url.searchParams.get("cursor") || url.searchParams.get("offset") || 0);

      try {
        const list = await loadEnrichedPosts({ onlyBookmarked, onlyLiked });
        const start = Number.isFinite(cursorParam) && cursorParam > 0 ? cursorParam : 0;
        const sliced =
          Number.isFinite(limitParam) && limitParam > 0
            ? list.slice(start, start + limitParam)
            : list.slice(start);
        const nextCursor =
          Number.isFinite(limitParam) && limitParam > 0 && start + sliced.length < list.length
            ? start + sliced.length
            : null;

        return jsonOk({
          ok: true,
          posts: sliced,
          items: sliced,
          bookmarks: sliced,
          savedPosts: sliced,
          total: list.length,
          nextCursor,
          hasMore: nextCursor !== null
        });
      } catch (err) {
        return jsonErr(String(err), 500, { posts: [], bookmarks: [] });
      }
    }

    const relatedPostMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/related$/);
    if (relatedPostMatch && request.method === "GET") {
      const postId = decodeURIComponent(relatedPostMatch[1]);
      const allPosts = await loadEnrichedPosts({ onlyBookmarked: false, onlyLiked: false });
      const target = allPosts.find((p) => String(p.id) === postId);
      const related = target
        ? findRelatedPosts(allPosts, target.content, postId, target.author_email)
        : [];
      return jsonOk({ ok: true, post: target || null, relatedPosts: related, posts: related });
    }

    // 8. Tạo bài viết mới (áp dụng khóa tài khoản, chống spam, xóa ngay nếu 18+ hoặc thô tục)
    if (url.pathname === "/api/posts" && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user) return jsonErr("Bạn cần đăng nhập Google trước khi đăng bài.", 401);

      const lock = await checkAccountLock(env.DB, user);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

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
            .slice(0, 6)
        : [];

      if (!content && !imageUrl && !pollQuestion && pollOptions.length < 2) {
        return jsonErr("Vui lòng nhập nội dung, chọn ảnh hoặc tạo thăm dò ý kiến trước khi đăng.", 400);
      }
      if (content.length > 3000) {
        return jsonErr("Nội dung bài viết tối đa 3000 ký tự.", 400);
      }

      if (imageUrl) {
        const mediaCheck = await inspectMedia18Plus({ mediaUrl: imageUrl });
        if (mediaCheck.is18Plus) {
          await deleteMediaEverywhere(imageUrl);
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
        [content, pollQuestion, ...pollOptions].filter(Boolean).join(" | "),
        "post"
      );
      if (textCheck.verdict === "profanity") {
        if (imageUrl) await deleteMediaEverywhere(imageUrl);
        const punished = await applyPunishment(
          env.DB,
          user,
          "profanity",
          "Bài viết chứa từ ngữ thô tục đã bị xóa/chặn ngay lập tức. Tài khoản bị khóa mọi thao tác trong 1 ngày."
        );
        return jsonErr(punished.message, 403, { punishment: punished });
      }
      if (textCheck.verdict === "spam") {
        const punished = await applyPunishment(env.DB, user, "spam");
        return jsonErr(punished.message, 429, { punishment: punished });
      }

      let authorName = String(user.name || user.email || "Thành viên").trim();
      let authorPicture = String(user.picture || "").trim();

      if (env.DB) {
        await ensureSchema(env.DB);
        const profMap = await loadProfileMap(env.DB);
        const savedProf = profMap.get(userKey);
        if (savedProf?.name) authorName = String(savedProf.name).trim();
        if (savedProf?.picture) authorPicture = String(savedProf.picture).trim();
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
        poll:
          pollQuestion || pollOptions.length >= 2
            ? {
                question: pollQuestion,
                options: pollOptions.map((text, idx) => ({
                  index: idx,
                  id: idx,
                  text,
                  label: text,
                  votes: 0
                })),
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
          `INSERT INTO posts (id, content, image_url, author_name, author_email, author_picture, created_at, likes_count, reposts_count, comments_count, poll_question, poll_options_json, status)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, 0, ?8, ?9, 'approved')`,
          [
            post.id,
            post.content,
            post.image_url,
            post.author_name,
            post.author_email,
            post.author_picture,
            post.created_at,
            pollQuestion,
            JSON.stringify(pollOptions)
          ]
        );
        if (!savedOk) {
          return jsonErr("Không thể lưu bài viết vào database D1.", 500);
        }
      }

      const allPosts = await loadEnrichedPosts({ onlyBookmarked: false, onlyLiked: false });
      const relatedPosts = findRelatedPosts(allPosts, content, postId, user.email || "");

      return jsonOk({ ok: true, post, relatedPosts }, 201);
    }

    // 9. Xóa bài viết + dọn ảnh
    const deletePostMatch = url.pathname.match(/^\/api\/posts\/([^/]+)$/);
    const isDeletePostRoute =
      (deletePostMatch && request.method === "DELETE") ||
      (url.pathname === "/api/posts/delete" && request.method === "POST");

    if (isDeletePostRoute) {
      const currentUser = await getCurrentUser();
      if (!currentUser) return jsonErr("Bạn cần đăng nhập để xóa bài viết.", 401);
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const lock = await checkAccountLock(env.DB, currentUser);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

      const body = request.method === "POST" ? await request.json().catch(() => ({})) : {};
      const postId = decodeURIComponent(
        String(deletePostMatch?.[1] || body.postId || body.post_id || body.id || "").trim()
      );
      if (!postId) return jsonErr("Thiếu mã bài viết cần xóa.", 400);

      await ensureSchema(env.DB);
      const postRow = await safeFirst(
        env.DB,
        `SELECT id, image_url, author_email, author_name FROM posts WHERE id = ?1 LIMIT 1`,
        [postId]
      );
      if (!postRow) return jsonErr("Không tìm thấy bài viết.", 404);
      if (!canManageOwner(currentUser, postRow.author_email, postRow.author_name)) {
        return jsonErr("Bạn chỉ có thể xóa bài viết của chính mình.", 403);
      }

      if (postRow.image_url) {
        await deleteMediaEverywhere(postRow.image_url);
      }

      await safeRun(env.DB, `DELETE FROM comments WHERE post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM post_reactions WHERE post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM poll_votes WHERE post_id = ?1`, [postId]);
      await safeRun(env.DB, `DELETE FROM posts WHERE id = ?1`, [postId]);

      return jsonOk({ ok: true, deleted: true, postId });
    }

    // 10. Bình chọn thăm dò ý kiến (Poll)
    const pollVoteMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/(?:poll\/)?vote$/);
    if (
      (pollVoteMatch || url.pathname === "/api/polls/vote" || url.pathname === "/api/poll/vote") &&
      request.method === "POST"
    ) {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user || !userKey) return jsonErr("Bạn cần đăng nhập Google để bình chọn.", 401);
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const lock = await checkAccountLock(env.DB, user);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

      const body = await request.json().catch(() => ({}));
      const postId = decodeURIComponent(
        String(pollVoteMatch?.[1] || body.postId || body.post_id || body.id || "").trim()
      );
      const optionIndex = Number(
        body.optionIndex ??
          body.option_index ??
          body.optionId ??
          body.option_id ??
          body.index ??
          body.choice ??
          -1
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

      const allPosts = await loadEnrichedPosts({ onlyBookmarked: false, onlyLiked: false });
      const updatedPost = allPosts.find((p) => String(p.id) === postId) || null;
      return jsonOk({ ok: true, poll: updatedPost?.poll || null, post: updatedPost });
    }

    // 11. Tương tác Like / Repost / Bookmark
    const reactionMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/(like|repost|bookmark|save)$/);
    const isGenericReaction = url.pathname === "/api/reactions" || url.pathname === "/api/posts/react";

    if ((reactionMatch || isGenericReaction) && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user || !userKey) return jsonErr("Bạn cần đăng nhập Google để thực hiện tương tác.", 401);

      const lock = await checkAccountLock(env.DB, user);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

      const body = await request.json().catch(() => ({}));
      const postId = decodeURIComponent(
        String(
          reactionMatch?.[1] || body.postId || body.post_id || url.searchParams.get("postId") || ""
        ).trim()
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
                ? `${user.name || user.email || "Thành viên"} đã thích bài viết của bạn.`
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

    // 12. Lấy, đăng (có kiểm duyệt tục/spam/khóa) và xóa bình luận
    const postCommentsMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/comments$/);
    const deleteCommentMatch = url.pathname.match(/^\/api\/comments\/([^/]+)$/);
    const isDeleteCommentRoute =
      (deleteCommentMatch && request.method === "DELETE") ||
      (url.pathname === "/api/comments/delete" && request.method === "POST");

    if (isDeleteCommentRoute) {
      const currentUser = await getCurrentUser();
      if (!currentUser) return jsonErr("Bạn cần đăng nhập để xóa bình luận.", 401);
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const lock = await checkAccountLock(env.DB, currentUser);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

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
        const countRow = await safeFirst(
          env.DB,
          `SELECT COUNT(*) AS total FROM comments WHERE post_id = ?1`,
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

      return jsonOk({
        ok: true,
        deleted: true,
        commentId,
        postId,
        commentsCount,
        comments_count: commentsCount
      });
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
      const profMap = await loadProfileMap(env.DB);

      const results = postId
        ? await safeAll(
            env.DB,
            `SELECT id, post_id, content,
                    COALESCE(author_name, author_email, 'Thành viên') AS author_name,
                    COALESCE(author_email, '') AS author_email,
                    COALESCE(author_picture, '') AS author_picture,
                    COALESCE(created_at, '') AS created_at
             FROM comments WHERE post_id = ?1 ORDER BY rowid ASC`,
            [postId]
          )
        : await safeAll(
            env.DB,
            `SELECT id, post_id, content,
                    COALESCE(author_name, author_email, 'Thành viên') AS author_name,
                    COALESCE(author_email, '') AS author_email,
                    COALESCE(author_picture, '') AS author_picture,
                    COALESCE(created_at, '') AS created_at
             FROM comments ORDER BY rowid ASC`
          );

      const formatted = results.map((c) => {
        const prof = profMap.get(String(c.author_email || c.author_name || "").trim().toLowerCase());
        const name = String(prof?.name || c.author_name || c.author_email || "Thành viên").trim();
        const pic = String(prof?.picture || c.author_picture || "").trim();
        return {
          ...c,
          author_name: name,
          authorName: name,
          author_handle: makeHandle(c.author_email || name),
          author_picture: pic,
          authorAvatar: pic,
          canDelete: canManageOwner(currentUser, c.author_email, name)
        };
      });

      return jsonOk({ ok: true, comments: formatted });
    }

    if (isCommentsRoute && request.method === "POST") {
      const user = await getCurrentUser();
      const userKey = getUserKey(user);
      if (!user) return jsonErr("Bạn cần đăng nhập Google trước khi bình luận.", 401);

      const lock = await checkAccountLock(env.DB, user);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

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

      const textCheck = await inspectTextViolation(env.DB, user, content, "comment");
      if (textCheck.verdict === "profanity") {
        const punished = await applyPunishment(
          env.DB,
          user,
          "profanity",
          "Bình luận thô tục đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 1 ngày."
        );
        return jsonErr(punished.message, 403, { punishment: punished });
      }
      if (textCheck.verdict === "spam") {
        const punished = await applyPunishment(env.DB, user, "spam");
        return jsonErr(punished.message, 429, { punishment: punished });
      }

      let authorName = String(user.name || user.email || "Thành viên").trim();
      let authorPicture = String(user.picture || "").trim();
      if (env.DB) {
        await ensureSchema(env.DB);
        const profMap = await loadProfileMap(env.DB);
        const prof = profMap.get(userKey);
        if (prof?.name) authorName = String(prof.name).trim();
        if (prof?.picture) authorPicture = String(prof.picture).trim();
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

        const countRow = await safeFirst(
          env.DB,
          `SELECT COUNT(*) AS total FROM comments WHERE post_id = ?1`,
          [postId]
        );
        commentsCount = Number(countRow?.total || 0);
        if (await hasColumn(env.DB, "posts", "comments_count")) {
          await safeRun(env.DB, `UPDATE posts SET comments_count = ?1 WHERE id = ?2`, [
            commentsCount,
            postId
          ]);
        }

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

      return jsonOk(
        { ok: true, comment, commentsCount, comments_count: commentsCount },
        201
      );
    }

    // 13. Hashtag xu hướng & Tìm kiếm
    if (url.pathname === "/api/hashtags/trending" && request.method === "GET") {
      if (!env.DB) return jsonOk({ hashtags: [] });
      await ensureSchema(env.DB);
      const results = await safeAll(env.DB, `SELECT content FROM posts ORDER BY rowid DESC LIMIT 500`);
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

    if (
      (url.pathname === "/api/search" || url.pathname === "/api/users/search") &&
      request.method === "GET"
    ) {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      const rawQ = String(
        url.searchParams.get("q") ||
          url.searchParams.get("query") ||
          url.searchParams.get("keyword") ||
          ""
      ).trim();
      const q = rawQ.replace(/^@+/, "").trim().toLowerCase();

      const allPosts = await loadEnrichedPosts({ onlyBookmarked: false, onlyLiked: false });
      const profMap = await loadProfileMap(env.DB);

      const peopleMap = new Map();
      for (const p of allPosts) {
        const email = String(p.author_email || "").trim();
        const name = String(p.author_name || email || "Thành viên").trim();
        const handle = makeHandle(email || name);
        const key = String(email || name).toLowerCase();
        if (!key) continue;
        const prof = profMap.get(key) || profMap.get(name.toLowerCase());
        const finalName = String(prof?.name || name).trim();
        const finalPic = String(prof?.picture || p.author_picture || "").trim();

        peopleMap.set(key, {
          id: email || key,
          email,
          name: finalName,
          displayName: finalName,
          username: handle,
          handle,
          bio: prof?.bio || "",
          picture: finalPic,
          avatar: finalPic,
          avatar_url: finalPic,
          canMessage1v1: true,
          messageTo: email || key,
          chatHref: `/messages?with=${encodeURIComponent(email || key)}`
        });
      }

      for (const [, prof] of profMap.entries()) {
        const email = String(prof.email || "").trim();
        const key = String(email || prof.user_key || prof.name || "").trim().toLowerCase();
        if (!key) continue;
        const prev = peopleMap.get(key);
        const finalName = String(prof.name || prev?.name || email || "Thành viên").trim();
        const finalPic = String(prof.picture || prev?.picture || "").trim();
        const handle = makeHandle(email || finalName);
        peopleMap.set(key, {
          id: email || key,
          email,
          name: finalName,
          displayName: finalName,
          username: handle,
          handle,
          bio: prof.bio || prev?.bio || "",
          picture: finalPic,
          avatar: finalPic,
          avatar_url: finalPic,
          canMessage1v1: true,
          messageTo: email || key,
          chatHref: `/messages?with=${encodeURIComponent(email || key)}`
        });
      }

      const allPeople = Array.from(peopleMap.values());
      if (!q) {
        return jsonOk({
          ok: true,
          users: allPeople,
          suggestions: allPeople,
          posts: allPosts.slice(0, 20),
          relatedPosts: []
        });
      }

      const matchedUsers = allPeople.filter((u) => {
        const uEmail = String(u.email || "").toLowerCase();
        const uName = String(u.name || "").toLowerCase();
        const uHandle = String(u.handle || "").toLowerCase();
        const uPrefix = uEmail.split("@")[0];
        return (
          uEmail.includes(q) ||
          uPrefix.includes(q) ||
          uName.includes(q) ||
          uHandle.includes(q)
        );
      });

      const matchedPosts = allPosts.filter((p) => {
        const content = String(p.content || "").toLowerCase();
        const author = String(p.author_name || "").toLowerCase();
        const email = String(p.author_email || "").toLowerCase();
        return content.includes(q) || author.includes(q) || email.includes(q);
      });

      const firstMatchedPost = matchedPosts[0] || null;
      const relatedPosts = findRelatedPosts(
        allPosts,
        firstMatchedPost ? `${q} ${firstMatchedPost.content}` : q,
        firstMatchedPost?.id || "",
        firstMatchedPost?.author_email || ""
      );

      return jsonOk({
        ok: true,
        query: rawQ,
        users: matchedUsers,
        suggestions: matchedUsers,
        posts: matchedPosts,
        relatedPosts,
        currentUserKey: myKey
      });
    }

    // 14. Danh sách thành viên cộng đồng
    if (
      (url.pathname === "/api/users/suggestions" || url.pathname === "/api/users") &&
      request.method === "GET"
    ) {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!env.DB) return jsonOk({ users: [] });

      await ensureSchema(env.DB);
      const profMap = await loadProfileMap(env.DB);
      const postAuthors = await safeAll(
        env.DB,
        `SELECT COALESCE(author_email, '') AS author_email,
                COALESCE(author_name, author_email, 'Thành viên') AS author_name,
                COALESCE(author_picture, '') AS author_picture,
                COUNT(*) AS posts_count
         FROM posts GROUP BY author_email, author_name, author_picture LIMIT 100`
      );

      const userMap = new Map();
      for (const a of postAuthors) {
        const key = String(a.author_email || a.author_name || "").trim().toLowerCase();
        if (!key) continue;
        const prof = profMap.get(key) || profMap.get(String(a.author_name || "").toLowerCase());
        const displayName = String(prof?.name || a.author_name || a.author_email || "Thành viên").trim();
        const pic = String(prof?.picture || a.author_picture || "").trim();
        const handle = makeHandle(a.author_email || displayName);
        userMap.set(key, {
          id: a.author_email || key,
          email: a.author_email || "",
          name: displayName,
          displayName,
          username: handle,
          handle,
          bio: prof?.bio || "",
          picture: pic,
          avatar: pic,
          avatar_url: pic,
          postsCount: Number(a.posts_count || 0),
          isSelf: Boolean(myKey && key === myKey),
          canMessage1v1: true,
          messageTo: a.author_email || key
        });
      }

      for (const [, prof] of profMap.entries()) {
        const key = String(prof.email || prof.user_key || prof.name || "").trim().toLowerCase();
        if (!key) continue;
        const prev = userMap.get(key) || { postsCount: 0 };
        const displayName = String(prof.name || prof.email || prev.name || "Thành viên").trim();
        const pic = String(prof.picture || prev.picture || "").trim();
        const handle = makeHandle(prof.email || displayName);
        userMap.set(key, {
          id: prof.email || key,
          email: prof.email || prev.email || "",
          name: displayName,
          displayName,
          username: handle,
          handle,
          bio: prof.bio || "",
          picture: pic,
          avatar: pic,
          avatar_url: pic,
          postsCount: prev.postsCount,
          isSelf: Boolean(myKey && key === myKey),
          canMessage1v1: true,
          messageTo: prof.email || key
        });
      }

      if (currentUser && myKey && !userMap.has(myKey)) {
        const handle = makeHandle(currentUser.email || currentUser.name);
        userMap.set(myKey, {
          id: currentUser.email || myKey,
          email: currentUser.email || "",
          name: currentUser.name || currentUser.email || "Thành viên",
          displayName: currentUser.name || currentUser.email || "Thành viên",
          username: handle,
          handle,
          bio: currentUser.bio || "",
          picture: currentUser.picture || "",
          avatar: currentUser.picture || "",
          avatar_url: currentUser.picture || "",
          postsCount: 0,
          isSelf: true,
          canMessage1v1: true,
          messageTo: currentUser.email || myKey
        });
      }

      const users = Array.from(userMap.values());
      return jsonOk({ ok: true, users, suggestions: users });
    }

    // 15. Thông báo
    if (url.pathname === "/api/notifications" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!myKey || !env.DB) return jsonOk({ ok: true, notifications: [], items: [], unreadCount: 0 });

      await ensureSchema(env.DB);
      const profMap = await loadProfileMap(env.DB);
      const rawNotifs = await safeAll(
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

      const notifications = rawNotifs.map((n) => {
        const prof = profMap.get(String(n.actor_email || n.actor_name || "").trim().toLowerCase());
        const actorName = String(prof?.name || n.actor_name || n.actor_email || "Thành viên").trim();
        const actorPic = String(prof?.picture || n.actor_picture || "").trim();
        return {
          ...n,
          actor_name: actorName,
          actorName,
          actor_picture: actorPic,
          actorAvatar: actorPic,
          read: Number(n.is_read || 0) === 1
        };
      });

      const unreadCount = notifications.filter((n) => Number(n.is_read || 0) === 0).length;
      return jsonOk({ ok: true, notifications, items: notifications, unreadCount });
    }

    if (
      (url.pathname === "/api/notifications/read" || url.pathname === "/api/notifications/mark-read") &&
      request.method === "POST"
    ) {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!myKey || !env.DB) return jsonOk({ ok: true, unreadCount: 0 });

      await ensureSchema(env.DB);
      await safeRun(env.DB, `UPDATE notifications SET is_read = 1 WHERE LOWER(recipient_key) = ?1`, [
        myKey
      ]);
      return jsonOk({ ok: true, unreadCount: 0 });
    }

    // 16. Tin nhắn 1-1 & Nhóm chat (áp dụng khóa tài khoản, chống spam, xóa ngay & khóa 1 ngày nếu thô tục)
    if (
      (url.pathname === "/api/conversations" || url.pathname === "/api/messages") &&
      request.method === "GET"
    ) {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!myKey || !env.DB) return jsonOk({ ok: true, conversations: [], groups: [], messages: [] });

      await ensureSchema(env.DB);
      const profMap = await loadProfileMap(env.DB);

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
        const prof = profMap.get(otherKey);
        convMap.set(otherKey, {
          id: otherKey,
          peerKey: otherKey,
          email: otherKey.includes("@") ? otherKey : "",
          name: String(prof?.name || (sKey !== myKey ? r.sender_name : "") || otherKey).trim(),
          picture: String(prof?.picture || (sKey !== myKey ? r.sender_picture : "") || "").trim(),
          isGroup: false,
          lastMessage: r.content || "",
          updatedAt: r.created_at || ""
        });
      }

      const groupRows = await safeAll(
        env.DB,
        `SELECT id, name, creator_key, members_json, created_at FROM message_groups ORDER BY rowid DESC LIMIT 50`
      );
      const groups = [];
      for (const g of groupRows) {
        let members = [];
        try {
          members = JSON.parse(g.members_json || "[]");
        } catch {}
        const memberSet = new Set(members.map((m) => String(m || "").trim().toLowerCase()));
        if (memberSet.has(myKey) || String(g.creator_key || "").toLowerCase() === myKey) {
          groups.push({
            id: g.id,
            name: g.name,
            creatorKey: g.creator_key,
            members: Array.from(memberSet),
            isGroup: true,
            createdAt: g.created_at || ""
          });
        }
      }

      const conversations = [...groups, ...Array.from(convMap.values())];
      return jsonOk({ ok: true, conversations, groups, canCreateGroup: true });
    }

    if (url.pathname === "/api/messages" && request.method === "POST") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!currentUser || !myKey) return jsonErr("Bạn cần đăng nhập Google để nhắn tin.", 401);

      const lock = await checkAccountLock(env.DB, currentUser);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

      const body = await request.json().catch(() => ({}));
      const recipientKey = String(body.recipient || body.to || body.peer || body.userId || "")
        .trim()
        .toLowerCase();
      const content = String(body.content || body.text || body.message || "").trim();

      if (!recipientKey) return jsonErr("Thiếu người nhận tin nhắn.", 400);
      if (!content) return jsonErr("Nội dung tin nhắn không được để trống.", 400);

      const msgCheck = await inspectTextViolation(env.DB, currentUser, content, "direct_message");
      if (msgCheck.verdict === "profanity") {
        const punished = await applyPunishment(
          env.DB,
          currentUser,
          "profanity",
          "Tin nhắn thô tục đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 1 ngày."
        );
        return jsonErr(punished.message, 403, { punishment: punished });
      }
      if (msgCheck.verdict === "spam") {
        const punished = await applyPunishment(env.DB, currentUser, "spam");
        return jsonErr(punished.message, 429, { punishment: punished });
      }

      await ensureSchema(env.DB);
      const profMap = await loadProfileMap(env.DB);
      const myProf = profMap.get(myKey);
      const senderName = String(myProf?.name || currentUser.name || currentUser.email || "Thành viên").trim();
      const senderPicture = String(myProf?.picture || currentUser.picture || "").trim();

      const msg = {
        id: crypto.randomUUID(),
        sender_key: myKey,
        recipient_key: recipientKey,
        sender_name: senderName,
        sender_picture: senderPicture,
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
        actor: { ...currentUser, name: senderName, picture: senderPicture },
        type: "message",
        message: `${senderName} đã gửi tin nhắn cho bạn.`,
        targetId: myKey
      });

      return jsonOk({ ok: true, message: msg }, 201);
    }

    if (url.pathname === "/api/groups" && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!myKey || !env.DB) return jsonOk({ ok: true, groups: [] });

      await ensureSchema(env.DB);
      const groupRows = await safeAll(
        env.DB,
        `SELECT id, name, creator_key, members_json, created_at FROM message_groups ORDER BY rowid DESC LIMIT 50`
      );
      const groups = groupRows
        .map((g) => {
          let members = [];
          try {
            members = JSON.parse(g.members_json || "[]");
          } catch {}
          const normMembers = Array.from(
            new Set(members.map((m) => String(m || "").trim().toLowerCase()).filter(Boolean))
          );
          return {
            id: g.id,
            name: g.name,
            creatorKey: g.creator_key,
            members: normMembers,
            isGroup: true,
            createdAt: g.created_at || ""
          };
        })
        .filter((g) => g.members.includes(myKey) || String(g.creatorKey || "").toLowerCase() === myKey);

      return jsonOk({ ok: true, groups });
    }

    if (url.pathname === "/api/groups" && request.method === "POST") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!currentUser || !myKey) return jsonErr("Bạn cần đăng nhập Google để tạo nhóm.", 401);
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const lock = await checkAccountLock(env.DB, currentUser);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

      const body = await request.json().catch(() => ({}));
      const groupName = String(body.name || body.groupName || body.title || "").trim();
      const rawMembers = Array.isArray(body.members)
        ? body.members
        : String(body.members || "")
            .split(/[,\n;]/)
            .map((s) => s.trim());

      if (!groupName) return jsonErr("Vui lòng nhập tên nhóm.", 400);

      const nameCheck = await inspectTextViolation(env.DB, currentUser, groupName, "group_message");
      if (nameCheck.verdict === "profanity") {
        const punished = await applyPunishment(
          env.DB,
          currentUser,
          "profanity",
          "Tên nhóm chứa từ ngữ thô tục đã bị chặn/xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 1 ngày."
        );
        return jsonErr(punished.message, 403, { punishment: punished });
      }

      const memberSet = new Set(
        [myKey, ...rawMembers.map((m) => String(m || "").trim().toLowerCase()).filter(Boolean)]
      );

      await ensureSchema(env.DB);
      const group = {
        id: `grp-${crypto.randomUUID().slice(0, 10)}`,
        name: groupName,
        creatorKey: myKey,
        members: Array.from(memberSet),
        isGroup: true,
        createdAt: new Date().toISOString()
      };

      await safeRun(
        env.DB,
        `INSERT INTO message_groups (id, name, creator_key, members_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)`,
        [group.id, group.name, group.creatorKey, JSON.stringify(group.members), group.createdAt]
      );

      return jsonOk({ ok: true, group }, 201);
    }

    const groupMsgMatch = url.pathname.match(/^\/api\/groups\/([^/]+)\/messages$/);
    if (groupMsgMatch && request.method === "GET") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!myKey || !env.DB) return jsonOk({ ok: true, messages: [] });

      const groupId = decodeURIComponent(groupMsgMatch[1]);
      await ensureSchema(env.DB);
      const messages = await safeAll(
        env.DB,
        `SELECT id, group_id, sender_key,
                COALESCE(sender_name, sender_key, 'Thành viên') AS sender_name,
                COALESCE(sender_picture, '') AS sender_picture,
                COALESCE(content, '') AS content,
                COALESCE(created_at, '') AS created_at
         FROM group_messages WHERE group_id = ?1 ORDER BY rowid ASC LIMIT 150`,
        [groupId]
      );

      return jsonOk({ ok: true, groupId, messages });
    }

    if (groupMsgMatch && request.method === "POST") {
      const currentUser = await getCurrentUser();
      const myKey = getUserKey(currentUser);
      if (!currentUser || !myKey) return jsonErr("Bạn cần đăng nhập Google để gửi tin nhắn nhóm.", 401);
      if (!env.DB) return jsonErr("Chưa gắn database D1.", 500);

      const lock = await checkAccountLock(env.DB, currentUser);
      if (lock.locked) return jsonErr(lock.message, 403, { lock });

      const groupId = decodeURIComponent(groupMsgMatch[1]);
      const body = await request.json().catch(() => ({}));
      const content = String(body.content || body.text || body.message || "").trim();
      if (!content) return jsonErr("Nội dung tin nhắn không được để trống.", 400);

      const msgCheck = await inspectTextViolation(env.DB, currentUser, content, "group_message");
      if (msgCheck.verdict === "profanity") {
        const punished = await applyPunishment(
          env.DB,
          currentUser,
          "profanity",
          "Tin nhắn nhóm thô tục đã bị xóa ngay lập tức. Tài khoản bị khóa mọi thao tác trong 1 ngày."
        );
        return jsonErr(punished.message, 403, { punishment: punished });
      }
      if (msgCheck.verdict === "spam") {
        const punished = await applyPunishment(env.DB, currentUser, "spam");
        return jsonErr(punished.message, 429, { punishment: punished });
      }

      await ensureSchema(env.DB);
      const profMap = await loadProfileMap(env.DB);
      const myProf = profMap.get(myKey);
      const senderName = String(myProf?.name || currentUser.name || currentUser.email || "Thành viên").trim();
      const senderPicture = String(myProf?.picture || currentUser.picture || "").trim();

      const msg = {
        id: crypto.randomUUID(),
        group_id: groupId,
        sender_key: myKey,
        sender_name: senderName,
        sender_picture: senderPicture,
        content,
        created_at: new Date().toISOString()
      };

      await safeRun(
        env.DB,
        `INSERT INTO group_messages (id, group_id, sender_key, sender_name, sender_picture, content, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
        [
          msg.id,
          msg.group_id,
          msg.sender_key,
          msg.sender_name,
          msg.sender_picture,
          msg.content,
          msg.created_at
        ]
      );

      const grp = await safeFirst(
        env.DB,
        `SELECT name, members_json FROM message_groups WHERE id = ?1 LIMIT 1`,
        [groupId]
      );
      if (grp?.members_json) {
        let members = [];
        try {
          members = JSON.parse(grp.members_json || "[]");
        } catch {}
        for (const m of members) {
          const mKey = String(m || "").trim().toLowerCase();
          if (mKey && mKey !== myKey) {
            await createNotification({
              recipientKey: mKey,
              actor: { ...currentUser, name: senderName, picture: senderPicture },
              type: "group_message",
              message: `${senderName} trong nhóm "${grp.name || "Nhóm chat"}": ${content.slice(0, 60)}`,
              targetId: groupId
            });
          }
        }
      }

      return jsonOk({ ok: true, message: msg }, 201);
    }

    if (env.ASSETS && typeof env.ASSETS.fetch === "function") {
      const assetRes = await env.ASSETS.fetch(request);
      return withCors(assetRes);
    }

    return jsonErr("Không tìm thấy đường dẫn.", 404);
  }
};
