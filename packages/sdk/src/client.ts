/**
 * @ghostdrive/sdk: a person's Ghostdrive node as memory for an agent, in a few lines.
 *
 *   const gd = new Ghostdrive({ url: 'http://127.0.0.1:5369', token });
 *   const kept = await gd.remember('Lease', 'The lease runs until 30 June 2027.');
 *   const hits = await gd.recall('when does the lease end?');
 *
 * Everything goes through the node's local HTTP API with its bearer token; the node encrypts before it stores and
 * decrypts on read, so the agent handles plaintext only on the person's machine. A read capability is permission:
 * whoever holds one can read that file and nothing else. Messages are sealed and opened in this process with the
 * vault keys you pass in (`keys`); without them `messages` explains what is missing. Works in Node 20+ and in
 * browsers that are allowed origins of the node (`ghostdrive api allow <origin>`).
 */
import { KeyRing, localNodeTarget, loopbackTarget, proveLoopbackNode, openMessage, sealMessage, type Envelope, type MessageBody, type VaultEntry } from '@ghostdrive/protocol';

export interface GhostdriveOptions {
  /** The node's API, e.g. `http://127.0.0.1:5369`. */
  readonly url: string;
  /** The bearer token from `<repo>/api.token` (`ghostdrive api token`). */
  readonly token: string;
  /** The vault keys, for sending and reading messages (`KeyRing.fromRootMaterial(root)`; in Node, `connectLocal` fills this). */
  readonly keys?: KeyRing;
  /** Replace the global fetch (tests, custom agents). */
  readonly fetch?: typeof fetch;
  /**
   * Before every call, ask the node to prove it holds the token (GET /v1/proof) and send nothing unless it does.
   * On by default for a node on this computer: another account or app could hold its fixed port.
   */
  readonly prove?: boolean;
  /**
   * The node runs on this computer (connectLocal), even when `url` is one of its LAN or VPN IPs: it is proved
   * with the address-bound proof like a loopback URL, since another account could bind that address too.
   */
  readonly local?: boolean;
}

/** A URL on one of this computer's own addresses, as the address its node signs. */
const localTargetOf = (base: string): { base: string; address: string } | null => {
  try { const u = new URL(base); return localNodeTarget(u.hostname, Number(u.port || 80)); } catch { return null; }
};
const toHex = (b: ArrayBuffer | Uint8Array): string => Array.from(b instanceof Uint8Array ? b : new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');

/**
 * Checks that the server at `base` holds `token`, sending a nonce only. A node on this computer must sign the exact
 * address it is dialled at (proof v2, @ghostdrive/protocol), so another program on a different loopback address cannot
 * relay the nonce to it; pass a canonical `loopbackTarget(base).base`. Elsewhere the unbound v1 proof.
 */
export async function proveNode(base: string, token: string, f: typeof fetch = fetch, local = false): Promise<'ok' | 'down' | 'mismatch'> {
  const target = loopbackTarget(base) ?? (local ? localTargetOf(base) : null);
  if (target) return proveLoopbackNode(target, token, f);
  const nonce = toHex(crypto.getRandomValues(new Uint8Array(32)));
  let r: Response;
  try { r = await f(`${base}/v1/proof?nonce=${nonce}`, { redirect: 'error', signal: AbortSignal.timeout(3000) }); } catch { return 'down'; }
  try {
    if (!r.ok) return 'mismatch';
    const proof = ((await r.json()) as { proof?: unknown }).proof;
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', enc.encode(token), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const want = toHex(await crypto.subtle.sign('HMAC', key, enc.encode(`ghostdrive-node-proof/v1\n${nonce}`)));
    const got = typeof proof === 'string' ? proof : '';
    let diff = got.length ^ want.length;
    for (let i = 0; i < want.length; i++) diff |= (got.charCodeAt(i) || 0) ^ want.charCodeAt(i);
    return diff === 0 ? 'ok' : 'mismatch';
  } catch { return 'mismatch'; }
}

export interface Kept {
  /** The read capability: keep it to read the text back, or hand it to another agent. */
  readonly cap: string;
  readonly cid: string;
  readonly name: string;
  readonly size: number;
}

export interface FileInfo {
  readonly name: string;
  readonly cap: string;
  readonly cid: string;
  readonly mime: string;
  readonly size: number;
  /** When the node indexed it (ms since epoch). */
  readonly created: number;
}

export interface Recalled {
  /** 0..1; semantic hits come scored by the index, keyword hits by term overlap. */
  readonly score: number;
  readonly title: string;
  readonly text: string;
  /** Where it came from: a note, a thread, a file (semantic), or a memory file's capability (keyword). */
  readonly ref: string;
  readonly kind: string;
  readonly updated?: number;
  /** The shared vault the passage belongs to, when it is not the person's own. */
  readonly group?: { readonly id: string; readonly name: string };
}

export interface RecallResult {
  readonly query: string;
  /** `semantic`: the node's memory index answered. `keyword`: memory is off on this node; the SDK matched words in the files `remember` wrote. */
  readonly source: 'semantic' | 'keyword';
  readonly hits: readonly Recalled[];
}

export interface NodeStatus {
  readonly peerId: string;
  readonly addresses: readonly string[];
  readonly peers: number;
  readonly keyId: string;
  readonly exchange: Record<string, number>;
}

export interface NodeIdentity {
  readonly ghostId: string;
  readonly boxKey: string;
}

export interface ReceivedMessage {
  readonly id: string;
  readonly from: string;
  readonly text: string;
  readonly at: number;
  readonly boxKey: string;
  readonly alias?: string;
  readonly cap?: string;
  readonly receivedAt?: number;
}

export class GhostdriveError extends Error {
  constructor(message: string, readonly status?: number) { super(message); this.name = 'GhostdriveError'; }
}

const MEMORY_DIR = 'memory/';
const KEYWORD_SCAN_LIMIT = 200;

export function slugify(s: string): string {
  return s.toLowerCase().normalize('NFKD').replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'memory';
}

/** The body `remember` writes: a Markdown file with the title as heading and optional tags in the header. */
export function memoryMarkdown(title: string, text: string, tags?: readonly string[]): string {
  return `# ${title}\n${tags?.length ? `tags: ${tags.join(', ')}\n` : ''}\n${text}\n`;
}

/** Function words that carry no memory of their own; a question's "when does the" should not match every note. */
const STOP = new Set(['the', 'and', 'for', 'are', 'but', 'not', 'you', 'all', 'any', 'can', 'had', 'her', 'was', 'one', 'our', 'out', 'has', 'his', 'how', 'its', 'may', 'who', 'did', 'does', 'what', 'when', 'where', 'which', 'with', 'that', 'this', 'from', 'have', 'into', 'will', 'your', 'about', 'there', 'their', 'they', 'them', 'then', 'than', 'were', 'been', 'being', 'should', 'would', 'could']);
const words = (s: string): string[] => s.toLowerCase().normalize('NFKD').split(/[^\p{L}\p{N}]+/u).filter((w) => w.length > 2 && !STOP.has(w));

/** Term overlap of a query with a text, 0..1: the share of distinct query words that appear in the text. */
export function keywordScore(query: string, text: string): number {
  const q = [...new Set(words(query))];
  if (q.length === 0) return 0;
  const t = new Set(words(text));
  const hit = q.filter((w) => t.has(w)).length;
  return Math.round((hit / q.length) * 1000) / 1000;
}

export class Ghostdrive {
  private readonly base: string;
  private readonly fetchImpl: typeof fetch;
  private readonly proving: boolean;
  readonly files: Files;
  readonly messages: Messages;

  constructor(private readonly opts: GhostdriveOptions) {
    const here = loopbackTarget(opts.url) ?? (opts.local ? localTargetOf(opts.url) : null);
    this.proving = opts.prove ?? (here !== null || opts.local === true);
    // a node on this computer is always dialled at the one address its proof names (localhost as 127.0.0.1)
    this.base = this.proving && here ? here.base : opts.url.replace(/\/+$/, '');
    this.fetchImpl = opts.fetch ?? fetch;
    this.files = new Files(this);
    this.messages = new Messages(this, opts.keys);
  }

  /** Low level: one API call. Throws GhostdriveError with the node's message. */
  async call(method: string, path: string, body?: unknown, raw?: Uint8Array): Promise<Response> {
    if (this.proving) {
      const proof = await proveNode(this.base, this.opts.token, this.fetchImpl, this.opts.local === true);
      if (proof === 'down') throw new GhostdriveError(`cannot reach the Ghostdrive node at ${this.base}; start it with \`ghostdrive daemon\``);
      if (proof === 'mismatch') throw new GhostdriveError(`the program at ${this.base} did not prove it holds this token (a wrong token, or another program holds the node's port), so the token was not sent`, 401);
    }
    let res: Response;
    try {
      res = await this.fetchImpl(`${this.base}${path}`, {
        method,
        headers: { Authorization: `Bearer ${this.opts.token}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
        body: raw !== undefined ? (raw as unknown as BodyInit) : body !== undefined ? JSON.stringify(body) : null,
      });
    } catch (err) {
      throw new GhostdriveError(`cannot reach the Ghostdrive node at ${this.base}; start it with \`ghostdrive daemon\` (${err instanceof Error ? err.message : String(err)})`);
    }
    if (!res.ok) {
      const parsed = (await res.json().catch(() => ({}))) as { error?: string };
      throw new GhostdriveError(parsed.error ?? `HTTP ${res.status}`, res.status);
    }
    return res;
  }

  async json<T>(method: string, path: string, body?: unknown): Promise<T> {
    return (await this.call(method, path, body)).json() as Promise<T>;
  }

  /** Keep a text as an encrypted Markdown file under `memory/`; returns its read capability. */
  async remember(title: string, text: string, opts: { tags?: readonly string[] } = {}): Promise<Kept> {
    if (!title.trim()) throw new GhostdriveError('a title is required');
    if (!text.trim()) throw new GhostdriveError('nothing to remember: the text is empty');
    const name = `${MEMORY_DIR}${slugify(title)}-${Date.now().toString(36)}.md`;
    return this.files.add(name, memoryMarkdown(title.trim(), text, opts.tags), { mime: 'text/markdown' });
  }

  /**
   * What the person's vault knows about a question. Semantic, through the node's memory index, when the node is a
   * backup device with memory on (`ghostdrive backup on`); otherwise a keyword match over the memory files this
   * SDK (and the MCP server) wrote, so recall works on a fresh node too. `source` says which.
   */
  async recall(query: string, opts: { k?: number; minScore?: number } = {}): Promise<RecallResult> {
    if (!query.trim()) throw new GhostdriveError('a query is required');
    const k = Math.min(50, Math.max(1, opts.k ?? 8));
    try {
      const r = await this.json<{ hits: { score: number; kind: string; ref: string; title: string; text: string; updated?: number; group?: { id: string; name: string } }[] }>(
        'POST', '/v1/search', { query, k, ...(opts.minScore !== undefined ? { minScore: opts.minScore } : {}) },
      );
      return { query, source: 'semantic', hits: r.hits.map((h) => ({ score: h.score, kind: h.kind, ref: h.ref, title: h.title, text: h.text, ...(h.updated !== undefined ? { updated: h.updated } : {}), ...(h.group ? { group: h.group } : {}) })) };
    } catch (err) {
      if (!(err instanceof GhostdriveError) || err.status !== 503) throw err;
    }
    const recent = (await this.files.list({ query: MEMORY_DIR, limit: KEYWORD_SCAN_LIMIT })).filter((f) => f.name.startsWith(MEMORY_DIR));
    const minScore = opts.minScore ?? 0.34;
    const scored: Recalled[] = [];
    for (const f of recent) {
      const text = await this.files.readText(f.cap);
      const score = keywordScore(query, text);
      if (score < minScore) continue;
      const title = /^#\s+(.+)$/m.exec(text)?.[1]?.trim() ?? f.name;
      scored.push({ score, kind: 'memory', ref: f.cap, title, text: text.replace(/^#.*\n(tags:.*\n)?\n?/, '').trim(), updated: f.created });
    }
    scored.sort((a, b) => b.score - a.score || (b.updated ?? 0) - (a.updated ?? 0));
    return { query, source: 'keyword', hits: scored.slice(0, k) };
  }

  status(): Promise<NodeStatus> { return this.json<NodeStatus>('GET', '/v1/status'); }

  async identity(): Promise<NodeIdentity> {
    const r = await this.json<{ ghostId: string; boxKey: string }>('GET', '/v1/identity');
    return { ghostId: r.ghostId, boxKey: r.boxKey };
  }
}

export class Files {
  constructor(private readonly gd: Ghostdrive) {}

  /** Store a file (text or bytes); returns its read capability. Up to 1 GB in one call. */
  async add(name: string, content: string | Uint8Array, opts: { mime?: string; policy?: 'convergent' | 'random' } = {}): Promise<Kept> {
    const bytes = typeof content === 'string' ? new TextEncoder().encode(content) : content;
    const mime = opts.mime ?? (typeof content === 'string' ? 'text/plain' : 'application/octet-stream');
    const q = `name=${encodeURIComponent(name)}&mime=${encodeURIComponent(mime)}${opts.policy ? `&policy=${opts.policy}` : ''}`;
    const r = await (await this.gd.call('POST', `/v1/add?${q}`, undefined, bytes)).json() as { cap: string; cid: string; size: number };
    return { cap: r.cap, cid: r.cid, name, size: r.size };
  }

  /** The bytes of a file, by capability, with the MIME type the manifest records. */
  async read(cap: string): Promise<{ bytes: Uint8Array; mime: string }> {
    const res = await this.gd.call('POST', '/v1/cat', { cap });
    return { bytes: new Uint8Array(await res.arrayBuffer()), mime: res.headers.get('content-type') ?? 'application/octet-stream' };
  }

  async readText(cap: string): Promise<string> {
    return new TextDecoder().decode((await this.read(cap)).bytes);
  }

  stat(cap: string): Promise<{ name: string; mime: string; size: number; chunks: number; blocks: number }> {
    return this.gd.json('POST', '/v1/stat', { cap });
  }

  /** Files in the vault, newest first; `query` filters by name (case-insensitive substring). */
  async list(opts: { query?: string; limit?: number } = {}): Promise<FileInfo[]> {
    const all = await this.gd.json<VaultEntry[]>('GET', '/v1/ls');
    const q = (opts.query ?? '').trim().toLowerCase();
    return all.filter((e) => !q || e.name.toLowerCase().includes(q)).sort((a, b) => b.created - a.created).slice(0, opts.limit ?? 50)
      .map((e) => ({ name: e.name, cap: e.capString, cid: e.cid, mime: e.mime, size: e.size, created: e.created }));
  }
}

export class Messages {
  constructor(private readonly gd: Ghostdrive, private readonly keys?: KeyRing) {}

  private need(): KeyRing {
    if (!this.keys) throw new GhostdriveError('messages need the vault keys: new Ghostdrive({ ..., keys }) or connectLocal() in Node');
    return this.keys;
  }

  /** Seal a text (and optionally a file capability) to a Ghost ID and hand it to the node for delivery. */
  async send(to: string, text: string, opts: { boxKey?: string; cap?: string } = {}): Promise<{ id: string; state: string; detail?: string }> {
    const keys = this.need();
    const [identity, mailbox] = await Promise.all([keys.identity(), keys.mailbox()]);
    let boxKey = opts.boxKey;
    if (!boxKey) {
      const found = await this.gd.json<{ record?: { boxKey: string } }>('POST', '/v1/lookup', { ghostId: to }).catch(() => null);
      boxKey = found?.record?.boxKey;
      if (!boxKey) throw new GhostdriveError('nobody is receiving for that Ghost ID right now; pass their mailbox key as boxKey');
    }
    const body: Omit<MessageBody, 'boxKey'> = { text, at: Date.now(), ...(opts.cap ? { cap: opts.cap } : {}) };
    // Sealing is where a malformed mailbox key (a string, but not a key) and an over-long text are refused,
    // by the protocol's IdentityError. The SDK's errors are GhostdriveError (docs/SDK.md), so name it here
    // instead of leaking the protocol's error type to a caller catching GhostdriveError.
    let envelope: Envelope;
    try { envelope = await sealMessage(identity, mailbox, { ghostId: to, boxKey }, body); } catch (err) {
      throw new GhostdriveError(`messages.send could not seal the message: ${err instanceof Error ? err.message : String(err)}`);
    }
    const r = await this.gd.json<{ ok: true; id: string; state: string; detail?: string }>('POST', '/v1/send', { envelope, at: Date.now() });
    return { id: r.id, state: r.state, ...(r.detail ? { detail: r.detail } : {}) };
  }

  /** Messages received for this node's Ghost ID, opened here. Ones that cannot be opened are skipped. */
  async inbox(): Promise<ReceivedMessage[]> {
    const keys = this.need();
    const [identity, mailbox] = await Promise.all([keys.identity(), keys.mailbox()]);
    const items = await this.gd.json<{ id: string; envelope: Envelope; receivedAt?: number }[]>('GET', '/v1/inbox');
    const out: ReceivedMessage[] = [];
    for (const it of items) {
      try {
        const opened = await openMessage(it.envelope, { ghostId: identity.ghostId, mailbox });
        const b = opened.body;
        out.push({ id: it.id, from: it.envelope.from, text: b.text, at: b.at, boxKey: b.boxKey, ...(b.alias ? { alias: b.alias } : {}), ...(b.cap ? { cap: b.cap } : {}), ...(it.receivedAt !== undefined ? { receivedAt: it.receivedAt } : {}) });
      } catch { /* not for us or damaged */ }
    }
    return out;
  }

  /** Delete handled messages from the node's inbox. */
  async remove(ids: readonly string[]): Promise<void> {
    for (const id of ids) await this.gd.call('DELETE', `/v1/inbox/${encodeURIComponent(id)}`);
  }
}
