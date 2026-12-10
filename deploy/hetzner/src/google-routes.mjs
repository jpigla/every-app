const oauthRules = {
  "www.googleapis.com": {
    GET: /^\/webmasters\/v3\/sites$/,
    // siteUrl is one encoded component. A URL may contain /, query and port.
    POST: /^\/webmasters\/v3\/sites\/(?:[A-Za-z0-9_.!~*'()-]|%[0-9a-fA-F]{2})+\/searchAnalytics\/query$/,
  },
  "searchconsole.googleapis.com": { POST: /^\/v1\/urlInspection\/index:inspect$/ },
  "openidconnect.googleapis.com": { GET: /^\/v1\/userinfo$/ },
  "analyticsadmin.googleapis.com": {
    GET: /^\/(?:v1beta\/(?:accountSummaries|properties\/\d+(?:\/(?:keyEvents|customDimensions|customMetrics))?)|v1alpha\/properties\/\d+\/dataStreams(?:\/\d+\/enhancedMeasurementSettings)?)$/,
  },
  "analyticsdata.googleapis.com": { POST: /^\/v1beta\/properties\/\d+:runReport$/ },
};
const mapRules = {
  POST: /^\/v1\/createSession$/,
  GET: /^\/(?:tile\/v1\/viewport|v1\/2dtiles\/\d+\/\d+\/\d+)$/,
};

export function googleRoute(path, search, method, values) {
  const match = /^\/api\/integrations\/(google-workspace|google-maps)\/([a-z.]+)(\/[^?#]*)$/.exec(path);
  if (!match) return null;
  const [, provider, host, pathname] = match;
  const maps = provider === "google-maps";
  if (maps ? (host !== "tile.googleapis.com" || !mapRules[method]?.test(pathname)) :
      (!Object.hasOwn(oauthRules, host) || !oauthRules[host][method]?.test(pathname))) return null;
  const upstream = new URL(`https://${host}`);
  upstream.pathname = pathname;
  upstream.search = search;
  // Never send a caller's alternative API key or token to Google.
  for (const key of ["key", "access_token", "oauth_token", "callback"]) {
    if (upstream.searchParams.has(key)) return null;
  }
  if (maps && values.GOOGLE_MAPS_API_KEY) upstream.searchParams.set("key", values.GOOGLE_MAPS_API_KEY);
  return { upstream, id: maps ? "google-maps" : "google-workspace", maps, oauth: !maps, auth: maps && values.GOOGLE_MAPS_API_KEY ? { headers: {} } : null };
}
