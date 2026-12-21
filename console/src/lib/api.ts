import { apiUrl } from './config';

export class ApiError extends Error {
  status: number;
  detail: string;
  payload?: unknown;
  constructor(status: number, detail: string, payload?: unknown) {
    super(`HTTP ${status}: ${detail}`);
    this.status = status;
    this.detail = detail;
    this.payload = payload;
  }
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (method !== 'GET') headers['X-Oddleaf-Request'] = 'console';
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  const resp = await fetch(apiUrl(path), {
    method,
    headers,
    credentials: 'same-origin',
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (resp.status === 401 && path.startsWith('/v1/')) window.dispatchEvent(new Event('oddleaf-unauthorized'));
  if (!resp.ok) {
    let detail = resp.statusText;
    let payload: unknown = undefined;
    try {
      const data = (await resp.json()) as {
        detail?: string | { message?: string; error?: string; [k: string]: unknown };
        error?: string;
        message?: string;
      };
      payload = data.detail ?? data;
      if (typeof data.detail === 'string' && data.detail.trim()) {
        detail = data.detail;
      } else if (data.detail && typeof data.detail === 'object') {
        detail = data.detail.message || data.detail.error || JSON.stringify(data.detail);
      } else if (typeof data.error === 'string' && data.error.trim()) {
        detail = data.error;
      } else if (typeof data.message === 'string' && data.message.trim()) {
        detail = data.message;
      }
    } catch {
      // ignore non-json error body
    }
    throw new ApiError(resp.status, detail, payload);
  }
  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

export const apiGet = <T>(path: string) => request<T>('GET', path);
export const apiPost = <T>(path: string, body?: unknown) => request<T>('POST', path, body);
export const apiPut = <T>(path: string, body?: unknown) => request<T>('PUT', path, body);
export const apiDelete = <T>(path: string) => request<T>('DELETE', path);

export interface StreamHandlers {
  onAlert?: (data: unknown) => void;
  onLog?: (data: unknown) => void;
  onAudit?: (data: unknown) => void;
  onCalibration?: (data: unknown) => void;
  onStatusChange?: (state: 'connected' | 'reconnecting') => void;
}

export function subscribeStream(handlers: StreamHandlers): () => void {
  const url = apiUrl('/v1/stream');
  const es = new EventSource(url, { withCredentials: true });

  es.onopen = () => handlers.onStatusChange?.('connected');
  es.onerror = () => handlers.onStatusChange?.('reconnecting');

  const bind = (eventName: string, fn?: (data: unknown) => void) => {
    if (!fn) return;
    es.addEventListener(eventName, (ev) => {
      try {
        fn(JSON.parse((ev as MessageEvent).data));
      } catch {
        // ignore malformed keepalive or frame
      }
    });
  };

  bind('alert', handlers.onAlert);
  bind('log', handlers.onLog);
  bind('audit', handlers.onAudit);
  bind('calibration', handlers.onCalibration);

  return () => {
    es.close();
  };
}
