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

      const userRes = await fetch("https://www.googleapis.com/oauth2/v2/userinfo", {
        headers: { Authorization: `Bearer ${tokenData.access_token}` }
      });
      const googleUser = await userRes.json();

      const sessionPayload = btoa(
        unescape(
          encodeURIComponent(
            JSON.stringify({
              id: googleUser.id || googleUser.email || "me",
              email: googleUser.email || "",
              name: googleUser.name || "Thành viên",
              picture: googleUser.picture || "",
              bio: ""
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

    const getCurrentUser = () => {
      const cookieHeader = request.headers.get("Cookie") || "";
      const match = cookieHeader.match(/(?:^|;\s*)nsdn_session=([^;]+)/);
      if (!match) return null;
      try {
        const parsed = JSON.parse(decodeURIComponent(escape(atob(match[1]))));
        if (!parsed || (!parsed.email && !parsed.name && !parsed.id)) return null;
        return {
          ...parsed,
          id: parsed.id || parsed.email || "me"
        };
      } catch {
        return null;
      }
    };

    const buildSessionCookie = (userObj) => {
      const payload = btoa(unescape(encodeURIComponent(JSON.stringify(userObj))));
      return `nsdn_session=${payload}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`;
    };

    const getUserKey = (user) => (user?.email || user?.id || user?.name || "").trim().toLowerCase();

    const ensurePostsTable = async (db) => {
      await db
        .prepare(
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
            comments_count INTEGER NOT NULL DEFAULT 0
          )`
        )
        .run();

      const info = await db.prepare("PRAGMA table_info(posts)").all();
      const existingCols = new Set((info.results || []).map((c) => c.name));

      const neededCols = [
        ["content", "TEXT NOT NULL DEFAULT ''"],
        ["image_url", "TEXT DEFAULT ''"],
        ["author_name", "TEXT DEFAULT ''"],
        ["author_email", "TEXT DEFAULT ''"],
        ["author_picture", "TEXT DEFAULT ''"],
        ["created_at", "TEXT NOT NULL DEFAULT ''"],
        ["likes_count", "INTEGER NOT NULL DEFAULT 0"],
        ["reposts_count", "INTEGER NOT NULL DEFAULT 0"],
        ["comments_count", "INTEGER NOT NULL DEFAULT 0"]
      ];

      for (const [colName, colDef] of neededCols) {
        if (!existingCols.has(colName)) {
          await db.prepare(`ALTER TABLE posts ADD COLUMN ${colName} ${colDef}`).run();
        }
      }
    };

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
    };

    const ensureReactionsTable = async (db) => {
      await db
        .prepare(
          `CREATE TABLE IF NOT EXISTS post_reactions (
            id TEXT PRIMARY KEY,
            post_id TEXT NOT NULL,
            user_key TEXT NOT NULL,
            reaction_type TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT ''
          )`
        )
        .run();
    };

    const ensureProfilesTable = async (db) => {
      await db
        .prepare(
          `CREATE TABLE IF NOT EXISTS user_profiles (
            user_key TEXT PRIMARY KEY,
            email TEXT DEFAULT '',
            name TEXT DEFAULT '',
            bio TEXT DEFAULT '',
            picture TEXT DEFAULT '',
            updated_at TEXT NOT NULL DEFAULT ''
          )`
        )
        .run();
    };

    const ensureFollowsTable = async (db) => {
      await db
        .prepare(
          `CREATE TABLE IF NOT EXISTS user_follows (
            id TEXT PRIMARY KEY,
            follower_key TEXT NOT NULL,
            target_key TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT ''
          )`
        )
        .run();
    };

    // 3. Kiểm tra trạng thái đăng nhập hiện tại (kèm bio/tên/ảnh mới nhất từ D1)
    if (url.pathname === "/api/auth/me") {
      const user = getCurrentUser();
      if (!user) {
        return Response.json({ authenticated: false, user: null });
      }
      const userKey = getUserKey(user);
      let mergedUser = { ...user, id: user.id || user.email || "me", bio: user.bio || "" };
      if (env.DB && userKey) {
        try {
          await ensureProfilesTable(env.DB);
          const savedProfile = await env.DB.prepare(
            `SELECT name, bio, picture FROM user_profiles WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 LIMIT 1`
          )
            .bind(userKey)
            .first();
          if (savedProfile) {
            mergedUser = {
              ...mergedUser,
              name: savedProfile.name || mergedUser.name,
              bio: savedProfile.bio ?? mergedUser.bio,
              picture: savedProfile.picture || mergedUser.picture,
              avatar: savedProfile.picture || mergedUser.picture
            };
          }
        } catch {}
      }
      return Response.json({ authenticated: true, user: mergedUser });
    }

    // 4. Upload ảnh (tự nhận mọi field file trong FormData hoặc base64)
    const isUploadRoute =
      url.pathname === "/api/upload" ||
      url.pathname === "/api/media" ||
      url.pathname === "/api/posts/upload";

    if (isUploadRoute && request.method === "POST") {
      const user = getCurrentUser();
      if (!user) {
        return Response.json(
          { error: "Bạn cần đăng nhập Google trước khi tải ảnh." },
          { status: 401 }
        );
      }

      try {
        const contentType = request.headers.get("Content-Type") || "";
        let dataUrl = "";

        if (contentType.includes("multipart/form-data")) {
          const formData = await request.formData();
          let file = null;

          for (const [, value] of formData.entries()) {
            if (value && typeof value.arrayBuffer === "function") {
              file = value;
              break;
            }
          }

          if (!file) {
            return Response.json(
              { error: "Không tìm thấy tệp ảnh trong dữ liệu gửi lên." },
              { status: 400 }
            );
          }

          if (file.size > 2 * 1024 * 1024) {
            return Response.json(
              { error: "Ảnh tải lên tối đa 2MB." },
              { status: 400 }
            );
          }

          const bytes = new Uint8Array(await file.arrayBuffer());
          let binary = "";
          for (let i = 0; i < bytes.length; i += 1) {
            binary += String.fromCharCode(bytes[i]);
          }
          const mime = file.type || "image/jpeg";
          dataUrl = `data:${mime};base64,${btoa(binary)}`;
        } else {
          const body = await request.json().catch(() => ({}));
          dataUrl = (body.image || body.url || body.dataUrl || body.base64 || "").trim();
        }

        if (!dataUrl) {
          return Response.json({ error: "Dữ liệu ảnh trống." }, { status: 400 });
        }

        return Response.json({
          ok: true,
          url: dataUrl,
          image_url: dataUrl,
          imageUrl: dataUrl,
          picture: dataUrl,
          avatar: dataUrl
        });
      } catch (err) {
        return Response.json(
          { error: `Lỗi tải ảnh: ${String(err)}` },
          { status: 500 }
        );
      }
    }

    // Helper build danh sách bài viết kèm counts + reaction của user
    const loadEnrichedPosts = async (onlyBookmarked = false) => {
      const user = getCurrentUser();
      const userKey = getUserKey(user);

      if (!env.DB) return [];

      await ensurePostsTable(env.DB);
      await ensureCommentsTable(env.DB);
      await ensureReactionsTable(env.DB);

      const { results: rawPosts } = await env.DB.prepare(
        `SELECT id, content, COALESCE(image_url, '') AS image_url,
                author_name, author_email, author_picture, created_at,
                COALESCE(likes_count, 0) AS likes_count,
                COALESCE(reposts_count, 0) AS reposts_count,
                COALESCE(comments_count, 0) AS comments_count
         FROM posts ORDER BY rowid DESC`
      ).all();

      const { results: commentCounts } = await env.DB.prepare(
        `SELECT post_id, COUNT(*) AS total FROM comments GROUP BY post_id`
      ).all();
      const commentCountMap = new Map(
        (commentCounts || []).map((r) => [String(r.post_id), Number(r.total) || 0])
      );

      const { results: likeCounts } = await env.DB.prepare(
        `SELECT post_id, COUNT(*) AS total FROM post_reactions WHERE reaction_type = 'like' GROUP BY post_id`
      ).all();
      const likeCountMap = new Map(
        (likeCounts || []).map((r) => [String(r.post_id), Number(r.total) || 0])
      );

      const { results: repostCounts } = await env.DB.prepare(
        `SELECT post_id, COUNT(*) AS total FROM post_reactions WHERE reaction_type = 'repost' GROUP BY post_id`
      ).all();
      const repostCountMap = new Map(
        (repostCounts || []).map((r) => [String(r.post_id), Number(r.total) || 0])
      );

      let userLikedSet = new Set();
      let userRepostedSet = new Set();
      let userBookmarkedSet = new Set();

      if (userKey) {
        const { results: myReactions } = await env.DB.prepare(
          `SELECT post_id, reaction_type FROM post_reactions WHERE LOWER(user_key) = ?1`
        )
          .bind(userKey)
          .all();

        for (const r of myReactions || []) {
          const pid = String(r.post_id);
          if (r.reaction_type === "like") userLikedSet.add(pid);
          if (r.reaction_type === "repost") userRepostedSet.add(pid);
          if (r.reaction_type === "bookmark") userBookmarkedSet.add(pid);
        }
      }

      const enriched = (rawPosts || []).map((p) => {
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

        const liked = userLikedSet.has(pid);
        const reposted = userRepostedSet.has(pid);
        const bookmarked = userBookmarkedSet.has(pid);
        const images = p.image_url ? [p.image_url] : [];

        return {
          ...p,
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
          isBookmarked: bookmarked
        };
      });

      if (onlyBookmarked) {
        return enriched.filter((item) => item.bookmarked);
      }

      return enriched;
    };

    // 5. Theo dõi / bỏ theo dõi thành viên (/api/users/:id/follow hoặc /api/follow)
    const followMatch = url.pathname.match(/^\/api\/users\/([^/]+)\/follow$/);
    if ((followMatch || url.pathname === "/api/follow") && request.method === "POST") {
      const currentUser = getCurrentUser();
      const followerKey = getUserKey(currentUser);
      if (!currentUser || !followerKey) {
        return Response.json(
          { error: "Bạn cần đăng nhập Google để theo dõi." },
          { status: 401 }
        );
      }

      const body = await request.json().catch(() => ({}));
      const targetKey = decodeURIComponent(
        (followMatch?.[1] || body.targetId || body.userId || body.email || "").trim()
      ).toLowerCase();

      if (!targetKey || targetKey === followerKey) {
        return Response.json({ ok: true, following: false, isFollowing: false });
      }

      if (env.DB) {
        await ensureFollowsTable(env.DB);
        const existing = await env.DB.prepare(
          `SELECT id FROM user_follows WHERE follower_key = ?1 AND target_key = ?2 LIMIT 1`
        )
          .bind(followerKey, targetKey)
          .first();

        let following = false;
        if (existing?.id) {
          await env.DB.prepare(`DELETE FROM user_follows WHERE id = ?1`).bind(existing.id).run();
          following = false;
        } else {
          await env.DB.prepare(
            `INSERT INTO user_follows (id, follower_key, target_key, created_at) VALUES (?1, ?2, ?3, ?4)`
          )
            .bind(crypto.randomUUID(), followerKey, targetKey, new Date().toISOString())
            .run();
          following = true;
        }

        return Response.json({ ok: true, following, isFollowing: following });
      }

      return Response.json({ ok: true, following: false, isFollowing: false });
    }

    // 6. Đọc và cập nhật trang cá nhân (/api/profile, /api/me/profile, /api/users/me, /api/users/:id)
    const userProfileMatch = url.pathname.match(/^\/api\/users\/([^/]+)(?:\/profile)?$/);
    const isProfileRoute =
      url.pathname === "/api/profile" ||
      url.pathname === "/api/me/profile" ||
      Boolean(userProfileMatch);

    if (isProfileRoute && request.method === "GET") {
      const currentUser = getCurrentUser();
      const rawParam = decodeURIComponent(userProfileMatch?.[1] || "").trim().toLowerCase();
      const queryTarget = (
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
        const allPosts = await loadEnrichedPosts(false);
        const matchingPosts = targetIdentifier
          ? allPosts.filter((p) => {
              const pEmail = (p.author_email || "").toLowerCase();
              const pHandle = pEmail.split("@")[0];
              const pName = (p.author_name || "").toLowerCase();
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
          await ensureProfilesTable(env.DB);
          savedProfile = await env.DB.prepare(
            `SELECT name, bio, picture, email, user_key FROM user_profiles
             WHERE LOWER(user_key) = ?1 OR LOWER(email) = ?1 OR LOWER(name) = ?1 LIMIT 1`
          )
            .bind(targetIdentifier.toLowerCase())
            .first();
        }

        const samplePost = matchingPosts[0] || null;
        const resolvedName =
          savedProfile?.name ||
          (isSelf ? currentUser?.name : "") ||
          samplePost?.author_name ||
          targetIdentifier ||
          "Thành viên";
        const resolvedEmail =
          savedProfile?.email ||
          (isSelf ? currentUser?.email || "" : samplePost?.author_email || "");
        const resolvedPicture =
          savedProfile?.picture ||
          (isSelf ? currentUser?.picture : "") ||
          samplePost?.author_picture ||
          "";

        const profile = {
          id:
            savedProfile?.email ||
            (isSelf ? currentUser?.id || currentUser?.email : "") ||
            samplePost?.author_email ||
            targetIdentifier ||
            "member",
          name: resolvedName,
          displayName: resolvedName,
          bio: savedProfile?.bio ?? (isSelf ? currentUser?.bio || "" : ""),
          email: resolvedEmail,
          picture: resolvedPicture,
          avatar: resolvedPicture,
          isOwnProfile: Boolean(isSelf && currentUser),
          is_own_profile: Boolean(isSelf && currentUser),
          isMe: Boolean(isSelf && currentUser),
          canEdit: Boolean(isSelf && currentUser),
          postsCount: matchingPosts.length
        };

        return Response.json({
          ok: true,
          profile,
          user: profile,
          isOwnProfile: profile.isOwnProfile,
          canEdit: profile.canEdit,
          posts: matchingPosts
        });
      } catch (err) {
        return Response.json({ error: String(err), posts: [] }, { status: 500 });
      }
    }

    if (
      isProfileRoute &&
      (request.method === "PUT" || request.method === "POST" || request.method === "PATCH")
    ) {
      const currentUser = getCurrentUser();
      const userKey = getUserKey(currentUser);
      if (!currentUser || !userKey) {
        return Response.json(
          { error: "Bạn cần đăng nhập Google trước khi chỉnh sửa trang cá nhân." },
          { status: 401 }
        );
      }

      let body = {};
      try {
        body = await request.json();
      } catch {
        return Response.json({ error: "Dữ liệu gửi lên không hợp lệ." }, { status: 400 });
      }

      const nextName = String(
        body.name ?? body.displayName ?? body.display_name ?? currentUser.name ?? ""
      ).trim();
      const nextBio = String(body.bio ?? body.description ?? "").trim();
      const nextPicture = String(
        body.picture ?? body.avatar ?? body.avatar_url ?? body.image_url ?? currentUser.picture ?? ""
      ).trim();

      if (!nextName) {
        return Response.json({ error: "Tên hiển thị không được để trống." }, { status: 400 });
      }

      const updatedAt = new Date().toISOString();

      if (env.DB) {
        try {
          await ensureProfilesTable(env.DB);
          await env.DB.prepare(
            `INSERT INTO user_profiles (user_key, email, name, bio, picture, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(user_key) DO UPDATE SET
               name = excluded.name,
               bio = excluded.bio,
               picture = excluded.picture,
               updated_at = excluded.updated_at`
          )
            .bind(userKey, currentUser.email || "", nextName, nextBio, nextPicture, updatedAt)
            .run();

          await ensurePostsTable(env.DB);
          if (currentUser.email) {
            await env.DB.prepare(
              `UPDATE posts SET author_name = ?1, author_picture = ?2 WHERE LOWER(author_email) = ?3`
            )
              .bind(nextName, nextPicture, currentUser.email.toLowerCase())
              .run();
          }
        } catch (err) {
          return Response.json(
            { error: `Lỗi lưu hồ sơ vào database D1: ${String(err)}` },
            { status: 500 }
          );
        }
      }

      const updatedUser = {
        ...currentUser,
        name: nextName,
        bio: nextBio,
        picture: nextPicture,
        avatar: nextPicture
      };

      return Response.json(
        {
          ok: true,
          profile: { ...updatedUser, isOwnProfile: true, canEdit: true },
          user: { ...updatedUser, isOwnProfile: true, canEdit: true }
        },
        {
          status: 200,
          headers: {
            "Set-Cookie": buildSessionCookie(updatedUser)
          }
        }
      );
    }

    // 7. Lấy danh sách bài viết hoặc bài viết đã lưu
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

      try {
        const posts = await loadEnrichedPosts(onlyBookmarked);
        return Response.json({ posts, bookmarks: posts });
      } catch (err) {
        return Response.json({ posts: [], bookmarks: [], error: String(err) }, { status: 500 });
      }
    }

    // 8. Tạo bài viết mới (hỗ trợ kèm ảnh)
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
      const rawImage =
        body.image_url ||
        body.imageUrl ||
        body.image ||
        (Array.isArray(body.images) ? body.images[0] : "") ||
        "";
      const imageUrl = String(rawImage || "").trim();

      if (!content && !imageUrl) {
        return Response.json(
          { error: "Vui lòng nhập nội dung hoặc chọn ảnh trước khi đăng." },
          { status: 400 }
        );
      }

      const post = {
        id: crypto.randomUUID(),
        content,
        image_url: imageUrl,
        imageUrl,
        images: imageUrl ? [imageUrl] : [],
        author_name: user.name || "Thành viên",
        author_email: user.email || "",
        author_picture: user.picture || "",
        created_at: new Date().toISOString(),
        likes_count: 0,
        likesCount: 0,
        comments_count: 0,
        commentsCount: 0,
        reposts_count: 0,
        repostsCount: 0,
        liked: false,
        reposted: false,
        bookmarked: false
      };

      if (env.DB) {
        try {
          await ensurePostsTable(env.DB);
          await env.DB.prepare(
            `INSERT INTO posts (id, content, image_url, author_name, author_email, author_picture, created_at, likes_count, reposts_count, comments_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, 0)`
          )
            .bind(
              post.id,
              post.content,
              post.image_url,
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

    // 9. Xử lý cử chỉ Like / Repost / Bookmark cho bài viết
    const reactionMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/(like|repost|bookmark)$/);
    const isGenericReaction = url.pathname === "/api/reactions" || url.pathname === "/api/posts/react";

    if ((reactionMatch || isGenericReaction) && request.method === "POST") {
      const user = getCurrentUser();
      const userKey = getUserKey(user);
      if (!user || !userKey) {
        return Response.json(
          { error: "Bạn cần đăng nhập Google để thực hiện tương tác." },
          { status: 401 }
        );
      }

      let body = {};
      try {
        body = await request.json();
      } catch {
        body = {};
      }

      const postId = decodeURIComponent(
        (reactionMatch?.[1] || body.postId || body.post_id || url.searchParams.get("postId") || "").trim()
      );
      const rawType = (reactionMatch?.[2] || body.type || body.action || url.searchParams.get("type") || "")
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

      if (!postId || !reactionType) {
        return Response.json({ error: "Thiếu postId hoặc loại cử chỉ hợp lệ." }, { status: 400 });
      }

      if (!env.DB) {
        return Response.json({ error: "Chưa gắn database D1 (env.DB)." }, { status: 500 });
      }

      try {
        await ensurePostsTable(env.DB);
        await ensureReactionsTable(env.DB);

        const existing = await env.DB.prepare(
          `SELECT id FROM post_reactions WHERE post_id = ?1 AND LOWER(user_key) = ?2 AND reaction_type = ?3 LIMIT 1`
        )
          .bind(postId, userKey, reactionType)
          .first();

        let active = false;
        if (existing?.id) {
          await env.DB.prepare(`DELETE FROM post_reactions WHERE id = ?1`).bind(existing.id).run();
          active = false;
        } else {
          await env.DB.prepare(
            `INSERT INTO post_reactions (id, post_id, user_key, reaction_type, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)`
          )
            .bind(crypto.randomUUID(), postId, userKey, reactionType, new Date().toISOString())
            .run();
          active = true;
        }

        const countRow = await env.DB.prepare(
          `SELECT COUNT(*) AS total FROM post_reactions WHERE post_id = ?1 AND reaction_type = ?2`
        )
          .bind(postId, reactionType)
          .first();

        const count = Number(countRow?.total) || 0;

        if (reactionType === "like") {
          await env.DB.prepare(`UPDATE posts SET likes_count = ?1 WHERE id = ?2`)
            .bind(count, postId)
            .run();
        } else if (reactionType === "repost") {
          await env.DB.prepare(`UPDATE posts SET reposts_count = ?1 WHERE id = ?2`)
            .bind(count, postId)
            .run();
        }

        return Response.json({
          ok: true,
          postId,
          type: reactionType,
          active,
          bookmarked: reactionType === "bookmark" ? active : undefined,
          count,
          likes_count: reactionType === "like" ? count : undefined,
          reposts_count: reactionType === "repost" ? count : undefined
        });
      } catch (err) {
        return Response.json(
          { error: `Lỗi cập nhật tương tác: ${String(err)}` },
          { status: 500 }
        );
      }
    }

    // 10. Lấy và đăng bình luận cho bài viết + tự cập nhật số bình luận
    const postCommentsMatch = url.pathname.match(/^\/api\/posts\/([^/]+)\/comments$/);
    const isCommentsRoute = Boolean(postCommentsMatch) || url.pathname === "/api/comments";

    if (isCommentsRoute && request.method === "GET") {
      const postIdFromPath = postCommentsMatch ? decodeURIComponent(postCommentsMatch[1]) : "";
      const postId = (
        postIdFromPath ||
        url.searchParams.get("postId") ||
        url.searchParams.get("post_id") ||
        ""
      ).trim();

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

      let commentsCount = 0;

      if (env.DB) {
        try {
          await ensurePostsTable(env.DB);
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

          const countRow = await env.DB.prepare(
            `SELECT COUNT(*) AS total FROM comments WHERE post_id = ?1`
          )
            .bind(postId)
            .first();

          commentsCount = Number(countRow?.total) || 0;
          await env.DB.prepare(`UPDATE posts SET comments_count = ?1 WHERE id = ?2`)
            .bind(commentsCount, postId)
            .run();
        } catch (err) {
          return Response.json(
            { error: `Lỗi lưu bình luận vào D1: ${String(err)}` },
            { status: 500 }
          );
        }
      }

      return Response.json(
        { ok: true, comment, commentsCount, comments_count: commentsCount },
        { status: 201 }
      );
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
