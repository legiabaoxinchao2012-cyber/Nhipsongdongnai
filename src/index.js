export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Route tạm để kiểm tra biến môi trường lúc chạy
    if (url.pathname === "/debug-oauth") {
      return Response.json({
        hasClientId: Boolean(env.GOOGLE_CLIENT_ID),
        clientIdPreview: env.GOOGLE_CLIENT_ID
          ? `${env.GOOGLE_CLIENT_ID.slice(0, 15)}...${env.GOOGLE_CLIENT_ID.slice(-28)}`
          : null,
        hasClientSecret: Boolean(env.GOOGLE_CLIENT_SECRET),
        hasDB: Boolean(env.DB),
        origin: url.origin
      });
    }

    // 1. Chuyển hướng người dùng sang trang đăng nhập Google
    if (url.pathname === "/auth/google") {
      if (!env.GOOGLE_CLIENT_ID) {
        return new Response("Thiếu biến môi trường GOOGLE_CLIENT_ID trên Cloudflare.", {
          status: 500,
          headers: { "Content-Type": "text/plain; charset=utf-8" }
        });
      }

      const redirectUri = `${url.origin}/auth/google/callback`;
      const googleAuthUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
      googleAuthUrl.searchParams.set("client_id", (env.GOOGLE_CLIENT_ID || "").trim());
      googleAuthUrl.searchParams.set("redirect_uri", redirectUri);
      googleAuthUrl.searchParams.set("response_type", "code");
      googleAuthUrl.searchParams.set("scope", "openid email profile");
      googleAuthUrl.searchParams.set("prompt", "select_account");

      return Response.redirect(googleAuthUrl.toString(), 302);
    }

    // 2. Nhận mã code từ Google trả về sau khi chọn tài khoản
    if (url.pathname === "/auth/google/callback") {
      const code = url.searchParams.get("code");
      const error = url.searchParams.get("error");

      if (error) {
        return new Response(`Đăng nhập Google bị hủy hoặc lỗi: ${error}`, {
          status: 400,
          headers: { "Content-Type": "text/plain; charset=utf-8" }
        });
      }

      if (!code) {
        return new Response("Không nhận được mã xác thực từ Google.", {
          status: 400,
          headers: { "Content-Type": "text/plain; charset=utf-8" }
        });
      }

      // Đổi code lấy access_token
      const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          code,
          client_id: (env.GOOGLE_CLIENT_ID || "").trim(),
          client_secret: (env.GOOGLE_CLIENT_SECRET || "").trim(),
          redirect_uri: `${url.origin}/auth/google/callback`,
          grant_type: "authorization_code"
        })
      });

      const tokenData = await tokenRes.json();
      if (!tokenData.access_token) {
        return new Response(
          `Không đổi được token từ Google: ${JSON.stringify(tokenData)}`,
          {
            status: 500,
            headers: { "Content-Type": "text/plain; charset=utf-8" }
          }
        );
      }

      // Lấy thông tin user từ Google
      const userRes = await fetch("https://www.googleapis.com/oauth2/v2/userinfo", {
        headers: { Authorization: `Bearer ${tokenData.access_token}` }
      });
      const googleUser = await userRes.json();

      // Lưu thông tin user vào cookie đơn giản để quay về trang chủ
      const sessionPayload = btoa(
        unescape(
          encodeURIComponent(
            JSON.stringify({
              id: googleUser.id,
              email: googleUser.email,
              name: googleUser.name,
              picture: googleUser.picture
            })
          )
        )
      );

      return new Response(null, {
        status: 302,
        headers: {
          Location: "/",
          "Set-Cookie": `nsdn_session=${sessionPayload}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`
        }
      });
    }

    // Helper đọc user từ cookie
    const getCurrentUser = () => {
      const cookieHeader = request.headers.get("Cookie") || "";
      const match = cookieHeader.match(/(?:^|;\s*)nsdn_session=([^;]+)/);
      if (!match) return null;
      try {
        return JSON.parse(decodeURIComponent(escape(atob(match[1]))));
      } catch {
        return null;
      }
    };

    // Helper đảm bảo bảng posts tồn tại và đủ cột
    const ensurePostsTable = async (db) => {
      await db
        .prepare(
          `CREATE TABLE IF NOT EXISTS posts (
            id TEXT PRIMARY KEY,
            content TEXT NOT NULL DEFAULT '',
            author_name TEXT DEFAULT '',
            author_email TEXT DEFAULT '',
            author_picture TEXT DEFAULT '',
            created_at TEXT NOT NULL DEFAULT ''
          )`
        )
        .run();

      const info = await db.prepare("PRAGMA table_info(posts)").all();
      const existingCols = new Set((info.results || []).map((c) => c.name));

      const neededCols = [
        ["content", "TEXT NOT NULL DEFAULT ''"],
        ["author_name", "TEXT DEFAULT ''"],
        ["author_email", "TEXT DEFAULT ''"],
        ["author_picture", "TEXT DEFAULT ''"],
        ["created_at", "TEXT NOT NULL DEFAULT ''"]
      ];

      for (const [colName, colDef] of neededCols) {
        if (!existingCols.has(colName)) {
          await db.prepare(`ALTER TABLE posts ADD COLUMN ${colName} ${colDef}`).run();
        }
      }
    };

    // Helper đảm bảo bảng comments tồn tại và đủ cột
    const ensureCommentsTable = async (db) => {
      await db
        .prepare(
          `CREATE TABLE IF NOT EXISTS comments (
            id TEXT PRIMARY KEY,
            post_id TEXT NOT NULL DEFAULT '',
            content TEXT NOT NULL DEFAULT '',
            author_name TEXT DEFAULT '',
            author_email TEXT DEFAULT '',
            author_picture TEXT DEFAULT '',
            created_at TEXT NOT NULL DEFAULT ''
          )`
        )
        .run();

      const info = await db.prepare("PRAGMA table_info(comments)").all();
      const existingCols = new Set((info.results || []).map((c) => c.name));

      const neededCols = [
        ["post_id", "TEXT NOT NULL DEFAULT ''"],
        ["content", "TEXT NOT NULL DEFAULT ''"],
        ["author_name", "TEXT DEFAULT ''"],
        ["author_email", "TEXT DEFAULT ''"],
        ["author_picture", "TEXT DEFAULT ''"],
        ["created_at", "TEXT NOT NULL DEFAULT ''"]
      ];

      for (const [colName, colDef] of neededCols) {
        if (!existingCols.has(colName)) {
          await db.prepare(`ALTER TABLE comments ADD COLUMN ${colName} ${colDef}`).run();
        }
      }
    };

    // 3. Kiểm tra trạng thái đăng nhập hiện tại
    if (url.pathname === "/api/auth/me") {
      const user = getCurrentUser();
      return Response.json({ authenticated: Boolean(user), user });
    }

    // 4. Lấy danh sách bài viết và tạo bài viết mới
    if (url.pathname === "/api/posts" && request.method === "GET") {
      if (env.DB) {
        try {
          await ensurePostsTable(env.DB);
          const { results } = await env.DB.prepare(
            "SELECT id, content, author_name, author_email, author_picture, created_at FROM posts ORDER BY rowid DESC"
          ).all();

          return Response.json({ posts: results || [] });
        } catch (err) {
          return Response.json({ posts: [], error: String(err) }, { status: 500 });
        }
      }
      return Response.json({ posts: [] });
    }

    if (url.pathname === "/api/posts" && request.method === "POST") {
      const user = getCurrentUser();
      if (!user) {
        return Response.json(
          { error: "Bạn cần đăng nhập Google trước khi đăng bài." },
          { status: 401 }
        );
      }

      let body = {};
      try {
        body = await request.json();
      } catch {
        return Response.json({ error: "Dữ liệu gửi lên không hợp lệ." }, { status: 400 });
      }

      const content = (body.content || body.text || body.body || "").trim();
      if (!content) {
        return Response.json({ error: "Nội dung bài viết không được để trống." }, { status: 400 });
      }

      const post = {
        id: crypto.randomUUID(),
        content,
        author_name: user.name || "Thành viên",
        author_email: user.email || "",
        author_picture: user.picture || "",
        created_at: new Date().toISOString()
      };

      if (env.DB) {
        try {
          await ensurePostsTable(env.DB);
          await env.DB.prepare(
            `INSERT INTO posts (id, content, author_name, author_email, author_picture, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
          )
            .bind(
              post.id,
              post.content,
              post.author_name,
              post.author_email,
              post.author_picture,
              post.created_at
            )
            .run();
        } catch (err) {
          return Response.json(
            { error: `Lỗi lưu bài vào database D1: ${String(err)}` },
            { status: 500 }
          );
        }
      }

      return Response.json({ ok: true, post }, { status: 201 });
    }

    // 5. Lấy và đăng bình luận cho bài viết (/api/posts/:id/comments hoặc /api/comments)
    const postCommentsMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/comments$/);
    const isCommentsRoute = Boolean(postCommentsMatch) || url.pathname === "/api/comments";

    if (isCommentsRoute && request.method === "GET") {
      const postIdFromPath = postCommentsMatch ? decodeURIComponent(postCommentsMatch[1]) : "";
      const postId = (postIdFromPath || url.searchParams.get("postId") || url.searchParams.get("post_id") || "").trim();

      if (env.DB) {
        try {
          await ensureCommentsTable(env.DB);
          const { results } = postId
            ? await env.DB.prepare(
                "SELECT id, post_id, content, author_name, author_email, author_picture, created_at FROM comments WHERE post_id = ?1 ORDER BY rowid ASC"
              )
                .bind(postId)
                .all()
            : await env.DB.prepare(
                "SELECT id, post_id, content, author_name, author_email, author_picture, created_at FROM comments ORDER BY rowid ASC"
              ).all();

          return Response.json({ comments: results || [] });
        } catch (err) {
          return Response.json({ comments: [], error: String(err) }, { status: 500 });
        }
      }

      return Response.json({ comments: [] });
    }

    if (isCommentsRoute && request.method === "POST") {
      const user = getCurrentUser();
      if (!user) {
        return Response.json(
          { error: "Bạn cần đăng nhập Google trước khi bình luận." },
          { status: 401 }
        );
      }

      let body = {};
      try {
        body = await request.json();
      } catch {
        return Response.json({ error: "Dữ liệu bình luận không hợp lệ." }, { status: 400 });
      }

      const postIdFromPath = postCommentsMatch ? decodeURIComponent(postCommentsMatch[1]) : "";
      const postId = (postIdFromPath || body.postId || body.post_id || "").trim();
      const content = (body.content || body.text || body.comment || "").trim();

      if (!postId) {
        return Response.json({ error: "Thiếu mã bài viết cần bình luận." }, { status: 400 });
      }
      if (!content) {
        return Response.json({ error: "Nội dung bình luận không được để trống." }, { status: 400 });
      }

      const comment = {
        id: crypto.randomUUID(),
        post_id: postId,
        content,
        author_name: user.name || "Thành viên",
        author_email: user.email || "",
        author_picture: user.picture || "",
        created_at: new Date().toISOString()
      };

      if (env.DB) {
        try {
          await ensureCommentsTable(env.DB);
          await env.DB.prepare(
            `INSERT INTO comments (id, post_id, content, author_name, author_email, author_picture, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`
          )
            .bind(
              comment.id,
              comment.post_id,
              comment.content,
              comment.author_name,
              comment.author_email,
              comment.author_picture,
              comment.created_at
            )
            .run();
        } catch (err) {
          return Response.json(
            { error: `Lỗi lưu bình luận vào D1: ${String(err)}` },
            { status: 500 }
          );
        }
      }

      return Response.json({ ok: true, comment }, { status: 201 });
    }

    if (url.pathname === "/api/hashtags/trending" && request.method === "GET") {
      return Response.json({ hashtags: [] });
    }

    if (url.pathname === "/api/users/suggestions" && request.method === "GET") {
      return Response.json({ users: [] });
    }

    if (url.pathname === "/api/notifications" && request.method === "GET") {
      return Response.json({ notifications: [], unreadCount: 0 });
    }

    if (url.pathname === "/api/conversations" && request.method === "GET") {
      return Response.json({ conversations: [] });
    }

    return env.ASSETS.fetch(request);
  }
};
