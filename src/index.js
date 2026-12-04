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

    // 3. Kiểm tra trạng thái đăng nhập hiện tại
    if (url.pathname === "/api/auth/me") {
      const cookieHeader = request.headers.get("Cookie") || "";
      const match = cookieHeader.match(/(?:^|;\s*)nsdn_session=([^;]+)/);

      if (!match) {
        return Response.json({ authenticated: false, user: null });
      }

      try {
        const user = JSON.parse(decodeURIComponent(escape(atob(match[1]))));
        return Response.json({ authenticated: true, user });
      } catch {
        return Response.json({ authenticated: false, user: null });
      }
    }

    if (url.pathname === "/api/posts" && request.method === "GET") {
      return Response.json({ posts: [] });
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
