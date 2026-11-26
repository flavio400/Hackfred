
import { BACKEND_URL, WS_URL } from "../config";
import { getState, setState } from "./state";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

type TokenListener = (authenticated: boolean) => void;

const TOKEN_KEY = "auth.token";
const EXPIRES_KEY = "auth.expires_at";

class ApiClient {
  private token: string | null = null;
  private expiresAt: number | null = null;
  private listeners: Set<TokenListener> = new Set();

  constructor() {
    const token = getState<string | null>(TOKEN_KEY, null);
    const expiresAt = getState<number | null>(EXPIRES_KEY, null);
    const valid = !!token && (expiresAt == null || expiresAt * 1000 > Date.now());
    if (valid) {
      this.token = token;
      this.expiresAt = expiresAt;
    } else if (token !== null || expiresAt !== null) {
      setState(TOKEN_KEY, null);
      setState(EXPIRES_KEY, null);
    }
  }

  get authenticated(): boolean {
    return !!this.token;
  }

  get tokenExpiresAt(): number | null {
    return this.expiresAt;
  }

  onAuthChange(fn: TokenListener): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private notify() {
    for (const fn of this.listeners) fn(this.authenticated);
  }

  setToken(token: string, expiresAt: number) {
    this.token = token;
    this.expiresAt = expiresAt;
    this.notify();
  }

  clearToken() {
    this.token = null;
    this.expiresAt = null;
    this.notify();
  }

  async login(password: string): Promise<void> {
    const res = await fetch(BACKEND_URL + "/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
      signal: AbortSignal.timeout(8000), // backend che non risponde: non restare bloccati sullo spinner
    });
    if (!res.ok) {
      if (res.status === 401) throw new ApiError(401, "Password errata.");
      throw new ApiError(res.status, "Errore di connessione al backend.");
    }
    const data = await res.json();
    this.setToken(data.token, data.expires_at);
  }

  wsUrl(): string {
    const sep = WS_URL.includes("?") ? "&" : "?";
    return this.token ? WS_URL + sep + "token=" + encodeURIComponent(this.token) : WS_URL;
  }

  async request<T = any>(path: string, opts: RequestInit = {}): Promise<T> {
    const headers: Record<string, string> = {
      ...(opts.headers as Record<string, string> | undefined),
    };
    if (this.token) headers["Authorization"] = "Bearer " + this.token;
    if (opts.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const res = await fetch(BACKEND_URL + path, { ...opts, headers });
    if (res.status === 401) {
      this.clearToken();
      throw new ApiError(401, "Sessione scaduta: effettua di nuovo il login.");
    }
    if (!res.ok) {
      const text = await res.text().catch(() => res.statusText);
      throw new ApiError(res.status, text || `HTTP ${res.status}`);
    }
    if (res.status === 204) return undefined as T;
    return res.json();
  }

  get<T = any>(path: string): Promise<T> {
    return this.request<T>(path, { method: "GET" });
  }

  post<T = any>(path: string, body?: unknown): Promise<T> {
    return this.request<T>(path, {
      method: "POST",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }

  patch<T = any>(path: string, body?: unknown): Promise<T> {
    return this.request<T>(path, {
      method: "PATCH",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }

  delete<T = any>(path: string): Promise<T> {
    return this.request<T>(path, { method: "DELETE" });
  }

  async getBuffer(path: string): Promise<Buffer> {
    const headers: Record<string, string> = {};
    if (this.token) headers["Authorization"] = "Bearer " + this.token;
    const res = await fetch(BACKEND_URL + path, { method: "GET", headers });
    if (res.status === 401) {
      this.clearToken();
      throw new ApiError(401, "Sessione scaduta: effettua di nuovo il login.");
    }
    if (!res.ok) throw new ApiError(res.status, await res.text().catch(() => res.statusText));
    return Buffer.from(await res.arrayBuffer());
  }

  async uploadFile(path: string, file: { name: string; data: Buffer }, fields: Record<string, string> = {}): Promise<any> {
    const form = new FormData();
    form.append("file", new Blob([new Uint8Array(file.data)]), file.name);
    for (const [k, v] of Object.entries(fields)) form.append(k, v);
    const headers: Record<string, string> = {};
    if (this.token) headers["Authorization"] = "Bearer " + this.token;
    const res = await fetch(BACKEND_URL + path, { method: "POST", body: form, headers });
    if (res.status === 401) {
      this.clearToken();
      throw new ApiError(401, "Sessione scaduta: effettua di nuovo il login.");
    }
    if (!res.ok) throw new ApiError(res.status, await res.text());
    return res.json();
  }
}

export const api = new ApiClient();

// operation_update/hunt_*/chat_update/agent_reasoning/ecc. La UI reagisce

export type WsEvent = { type: string; [k: string]: any };
type WsListener = (ev: WsEvent) => void;
type WsStatusListener = (connected: boolean) => void;

class WsClient {
  private ws: WebSocket | null = null;
  private listeners: Set<WsListener> = new Set();
  private shouldRun = false;
  private retryMs = 1000;
  private statusListeners: Set<WsStatusListener> = new Set();
  private _connected = false;

  get connected(): boolean {
    return this._connected;
  }

  onStatus(fn: WsStatusListener): () => void {
    this.statusListeners.add(fn);
    return () => this.statusListeners.delete(fn);
  }

  private setConnected(v: boolean) {
    if (this._connected === v) return;
    this._connected = v;
    for (const fn of this.statusListeners) fn(v);
  }

  start() {
    if (this.shouldRun) return;
    this.shouldRun = true;
    this.connect();
  }

  stop() {
    this.shouldRun = false;
    this.ws?.close();
    this.ws = null;
    this.setConnected(false);
  }

  on(fn: WsListener): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private connect() {
    if (!this.shouldRun || !api.authenticated) return;
    let socket: WebSocket;
    try {
      socket = new WebSocket(api.wsUrl());
    } catch {
      this.scheduleRetry();
      return;
    }
    this.ws = socket;
    socket.onopen = () => {
      this.retryMs = 1000;
      this.setConnected(true);
    };
    socket.onmessage = (ev: any) => {
      try {
        const data = JSON.parse(ev.data);
        for (const fn of this.listeners) fn(data);
      } catch {
      }
    };
    socket.onclose = () => {
      this.ws = null;
      this.setConnected(false);
      this.scheduleRetry();
    };
    socket.onerror = () => {
      socket.close();
    };
  }

  private scheduleRetry() {
    if (!this.shouldRun) return;
    setTimeout(() => this.connect(), this.retryMs);
    this.retryMs = Math.min(this.retryMs * 1.5, 15000);
  }
}

export const wsClient = new WsClient();

export function apiErrorText(e: unknown): string {
  const raw = (e as any)?.message ?? String(e);
  try {
    const d = JSON.parse(raw)?.detail;
    if (typeof d === "string") return d;
    if (d !== undefined && d !== null) return JSON.stringify(d);
  } catch {
  }
  return raw;
}
