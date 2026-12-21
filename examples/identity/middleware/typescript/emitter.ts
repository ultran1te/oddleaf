/**
 * Oddleaf Server-Side Identity Context Emitter (TypeScript / Node.js >= 20)
 *
 * SECURITY & RELIABILITY GUARANTEES:
 * - SERVER-ONLY: Explicitly refuses to initialize in browser environments (`window`).
 *   Never emit trusted identity facts from a browser!
 * - Strictly asynchronous, bounded queue, drop-on-full, and failure-isolated:
 *   turning Oddleaf off or saturating the collector NEVER affects HTTP status,
 *   response headers, response body, or application auth decisions.
 * - Zero raw secrets: NEVER pass Authorization headers, cookies, API keys, passwords,
 *   or raw emails into ResolvedIdentity.
 */

export type PrincipalKind = "human" | "workload" | "unknown";

export interface ResolvedIdentity {
  /** Must be true ONLY when backend authentication actually succeeded. */
  authenticated: boolean;
  /** Opaque account or workload ID (never a raw secret or email). */
  principalId: string;
  principalKind?: PrincipalKind;
  /** Optional delegated actor (e.g., API key owning account separate from consuming workload). */
  delegatedActorId?: string;
  /** Optional client / API key identifier (never the secret value). */
  clientId?: string;
  /** Optional opaque session identifier (collector HMAC-hashes before export). */
  sessionId?: string;
  /** Verified scoped roles for this request only. */
  roles?: readonly string[];
  /** Actor's active application tenant ID. */
  activeTenant?: string;
  /** Verified owner tenant ID of the accessed resource (distinct from activeTenant). */
  resourceOwnerTenant?: string;
  /** Gateway-generated unguessable request ID (>= 16 chars). */
  requestId: string;
  /** Optional normalized route template (e.g. "/api/v1/orders/{id}"). */
  routeTemplate?: string;
}

export interface EmitterConfig {
  /** Local authenticated collector assertion URL (mTLS HTTPS or local trusted loopback/UDS proxy). */
  endpointUrl: string;
  /** Configured IdentitySource metadata.name (e.g. "orders-app"). */
  sourceId: string;
  /** Configured peerRef bound on the collector. */
  peerRef: string;
  /** Bound API service name (e.g. "orders-api"). */
  service: string;
  /** Bounded in-memory queue capacity; excess events drop immediately (default 2048). */
  maxQueueSize?: number;
  /** Hard per-flush HTTP timeout in ms (default 500ms). */
  flushTimeoutMs?: number;
  /** Periodic background flush interval in ms (default 100ms). */
  flushIntervalMs?: number;
  /** Short-lived assertion TTL in ms (default 60000ms). */
  assertionTtlMs?: number;
}

interface WireAssertion {
  source_id: string;
  peer_ref: string;
  service: string;
  request_id: string;
  method: string;
  route_template?: string;
  issued_at_ms: number;
  expires_at_ms: number;
  auth_confirmed: boolean;
  context: {
    authenticated: boolean;
    issued_at_ms: number;
    session_id?: string;
    principal: {
      id: string;
      kind: PrincipalKind;
      roles: string[];
      delegated_actor_id?: string;
      client_id?: string;
    };
    context?: { active_tenant: string };
    resource?: { owner_tenant: string };
  };
}

export class OddleafIdentityEmitter {
  private readonly cfg: Required<EmitterConfig>;
  private readonly queue: WireAssertion[] = [];
  private timer: ReturnType<typeof setInterval> | null = null;
  private flushing = false;
  public dropped = 0;
  public sent = 0;
  public errors = 0;

  constructor(config: EmitterConfig) {
    if (typeof (globalThis as Record<string, unknown>).window !== "undefined") {
      throw new Error(
        "OddleafIdentityEmitter is strictly server-side; never emit trusted identity assertions from a browser."
      );
    }
    this.cfg = {
      endpointUrl: config.endpointUrl,
      sourceId: config.sourceId,
      peerRef: config.peerRef,
      service: config.service,
      maxQueueSize: config.maxQueueSize ?? 2048,
      flushTimeoutMs: config.flushTimeoutMs ?? 500,
      flushIntervalMs: config.flushIntervalMs ?? 100,
      assertionTtlMs: config.assertionTtlMs ?? 60_000,
    };

    this.timer = setInterval(() => {
      void this.flush();
    }, this.cfg.flushIntervalMs);
    if (typeof (this.timer as { unref?: () => void }).unref === "function") {
      (this.timer as { unref: () => void }).unref();
    }
  }

  /**
   * Non-blocking enqueue of a minimized application identity assertion.
   * Returns false if dropped due to queue saturation or unauthenticated state.
   */
  public emit(method: string, id: ResolvedIdentity): boolean {
    if (!id.authenticated || !id.principalId || id.requestId.length < 16) {
      return false;
    }
    if (this.queue.length >= this.cfg.maxQueueSize) {
      this.dropped += 1;
      return false;
    }

    const nowMs = Date.now();
    const assertion: WireAssertion = {
      source_id: this.cfg.sourceId,
      peer_ref: this.cfg.peerRef,
      service: this.cfg.service,
      request_id: id.requestId,
      method: method.toUpperCase(),
      route_template: id.routeTemplate,
      issued_at_ms: nowMs,
      expires_at_ms: nowMs + this.cfg.assertionTtlMs,
      auth_confirmed: true,
      context: {
        authenticated: true,
        issued_at_ms: nowMs,
        ...(id.sessionId ? { session_id: id.sessionId } : {}),
        principal: {
          id: id.principalId,
          kind: id.principalKind ?? "unknown",
          roles: id.roles ? [...id.roles] : [],
          ...(id.delegatedActorId ? { delegated_actor_id: id.delegatedActorId } : {}),
          ...(id.clientId ? { client_id: id.clientId } : {}),
        },
        ...(id.activeTenant ? { context: { active_tenant: id.activeTenant } } : {}),
        ...(id.resourceOwnerTenant ? { resource: { owner_tenant: id.resourceOwnerTenant } } : {}),
      },
    };

    this.queue.push(assertion);
    if (this.queue.length >= 64) {
      void this.flush();
    }
    return true;
  }

  /** Failure-isolated async flush: swallows network errors so app requests never fail. */
  public async flush(): Promise<void> {
    if (this.flushing || this.queue.length === 0) {
      return;
    }
    this.flushing = true;
    try {
      const batch = this.queue.splice(0, 64);
      const resp = await fetch(this.cfg.endpointUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ assertions: batch }),
        signal: AbortSignal.timeout(this.cfg.flushTimeoutMs),
      });
      if (resp.ok) {
        this.sent += batch.length;
      } else {
        this.errors += 1;
      }
    } catch {
      this.errors += 1;
    } finally {
      this.flushing = false;
    }
  }

  public async close(): Promise<void> {
    if (this.timer !== null) {
      clearInterval(this.timer);
      this.timer = null;
    }
    await this.flush();
  }
}

/**
 * Express / Connect-compatible middleware factory.
 * Calls `resolve(req, res)` ONLY after the response finishes, never mutating status,
 * headers, body, or application auth decisions.
 */
export function createOddleafIdentityMiddleware<
  Req extends { method?: string; headers?: Record<string, string | string[] | undefined> },
  Res extends { once(event: "finish", cb: () => void): void }
>(
  emitter: OddleafIdentityEmitter,
  resolve: (req: Req, res: Res) => ResolvedIdentity | null | undefined
): (req: Req, res: Res, next: (err?: unknown) => void) => void {
  return (req, res, next) => {
    res.once("finish", () => {
      try {
        const resolved = resolve(req, res);
        if (resolved && resolved.authenticated) {
          emitter.emit(req.method ?? "GET", resolved);
        }
      } catch {
        // Strictly failure-isolated: never throw into HTTP server event loop.
      }
    });
    next();
  };
}
