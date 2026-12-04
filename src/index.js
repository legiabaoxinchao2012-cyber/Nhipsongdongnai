export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/auth/me") {
      return Response.json({ authenticated: false });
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
