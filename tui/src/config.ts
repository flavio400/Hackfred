
function stripTrailingSlash(url: string): string {
  return url.endsWith("/") ? url.slice(0, -1) : url;
}

export const BACKEND_URL = stripTrailingSlash(
  process.env.PENTEST_BACKEND_URL?.trim() || "http://127.0.0.1:8089",
);

export const WS_URL = BACKEND_URL.replace(/^http/, "ws") + "/ws";

export const DEFAULT_PASSWORD = process.env.PENTEST_PASSWORD?.trim() || "";
