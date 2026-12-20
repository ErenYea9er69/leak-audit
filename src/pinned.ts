import { lookup as dnsLookup } from "node:dns";
import { request, type RequestOptions } from "node:https";
import { Readable } from "node:stream";
import { createBrotliDecompress, createGunzip, createInflate } from "node:zlib";
import { OutOfScopeError, TransportError } from "./errors.js";
import { isPublicAddress } from "./resolve.js";

// The transport the guard uses on the real network. It closes the DNS-rebinding gap that a separate "resolve, check,
// then let fetch resolve again" cannot: here the address is checked INSIDE the connection's own lookup, and the
// socket connects to exactly the addresses that passed. There is no second resolution an attacker's DNS server could
// answer differently. Redirects are never followed (the guard judges every hop), and every request opens a new
// connection, so no earlier connection is reused.
//
// This file owns the https and dns modules. It sends only what the guard handed it.

export interface Record_ {
  address: string;
  family: number;
}

export interface PinnedOptions {
  /** Test seam: the one place a name becomes addresses. Default: the OS resolver, every A and AAAA record. */
  resolver?: (host: string) => Promise<readonly Record_[]>;
  /** Test seam, so a test can reach a server on 127.0.0.1. Production code passes nothing: only public addresses connect. */
  isAllowed?: (address: string) => boolean;
  /** Test seam: extra trusted CA (the self-signed certificate of the test server). */
  ca?: string | Buffer;
}

export type Transport = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

const osResolver = (host: string): Promise<readonly Record_[]> =>
  new Promise((resolve, reject) => {
    dnsLookup(host, { all: true, verbatim: true }, (err, records) => (err ? reject(err) : resolve(records)));
  });

const NO_BODY_STATUS = new Set([101, 204, 205, 304]);

export function createPinnedTransport(opts: PinnedOptions = {}): Transport {
  const resolver = opts.resolver ?? osResolver;
  const allowed = opts.isAllowed ?? isPublicAddress;

  // Node calls this when it is about to connect. Whatever it returns is what the socket connects to.
  const lookup = (host: string, options: { all?: boolean }, callback: (...args: unknown[]) => void): void => {
    resolver(host).then(
      (records) => {
        const bad = records.find((r) => !allowed(r.address));
        if (records.length === 0 || bad !== undefined) {
          callback(new OutOfScopeError(`${host} resolves to a non-public address; refusing to connect`));
          return;
        }
        if (options.all === true) callback(null, records.map((r) => ({ address: r.address, family: r.family })));
        else callback(null, records[0]!.address, records[0]!.family);
      },
      (cause: unknown) => callback(new TransportError(`DNS lookup for ${host} failed: ${(cause as Error).message}`)),
    );
  };

  return async (input, init) => {
    if (typeof input !== "string" && !(input instanceof URL)) throw new TransportError("the pinned transport takes a URL, not a Request object");
    const url = new URL(input);
    if (url.protocol !== "https:") throw new TransportError(`only https is allowed, got ${url.protocol}`);
    const method = (init?.method ?? "GET").toUpperCase();
    const headers: Record<string, string> = { "accept-encoding": "gzip, deflate, br", ...(init?.headers as Record<string, string> | undefined) };
    const body = init?.body;
    if (body !== undefined && body !== null && typeof body !== "string") throw new TransportError("the pinned transport sends string bodies only");

    const options: RequestOptions = {
      method,
      headers,
      lookup: lookup as RequestOptions["lookup"],
      agent: false, // a new connection per request: no pooled socket outlives the check that opened it
      ...(opts.ca !== undefined ? { ca: opts.ca } : {}),
      ...(init?.signal ? { signal: init.signal } : {}),
    };

    return new Promise<Response>((resolve, reject) => {
      const req = request(url, options, (res) => {
        try {
          const status = res.statusCode ?? 0;
          const out = new Headers();
          for (const [name, value] of Object.entries(res.headers)) {
            if (Array.isArray(value)) for (const v of value) out.append(name, v);
            else if (value !== undefined) out.set(name, value);
          }
          if (NO_BODY_STATUS.has(status) || method === "HEAD") {
            res.resume();
            resolve(new Response(null, { status, headers: out }));
            return;
          }
          let stream: Readable = res;
          const encoding = (res.headers["content-encoding"] ?? "").toLowerCase();
          const decoder = encoding === "gzip" ? createGunzip() : encoding === "deflate" ? createInflate() : encoding === "br" ? createBrotliDecompress() : null;
          if (decoder !== null) {
            stream = res.pipe(decoder);
            res.on("error", (e) => decoder.destroy(e));
            // The caller stops reading at its size cap and destroys the decoder. The raw response would then sit paused
            // with its socket open until the request timeout (15 s), keeping the process alive. Close it with the decoder.
            decoder.once("close", () => {
              if (!res.destroyed) res.destroy();
            });
            out.delete("content-encoding");
            out.delete("content-length");
          }
          resolve(new Response(Readable.toWeb(stream) as ReadableStream<Uint8Array>, { status, headers: out }));
        } catch (e) {
          res.destroy();
          reject(new TransportError(`unusable response: ${(e as Error).message}`));
        }
      });
      req.on("error", reject);
      if (typeof body === "string") req.write(body);
      req.end();
    });
  };
}
