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
