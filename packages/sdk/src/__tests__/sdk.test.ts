import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Server } from 'node:http';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { KeyRing, MemoryBlockstore } from '@ghostdrive/protocol';
import { GhostNode, createApiServer } from '@ghostdrive/node';
import { Ghostdrive, GhostdriveError, keywordScore, memoryMarkdown, slugify } from '../client.js';
import { connectLocal } from '../node.js';

let node: GhostNode;
let api: Server;
let gd: Ghostdrive;
let dir = '';
let port = 0;
const TOKEN = 'sdk-test-token';
const vaultRoot = new Uint8Array(randomBytes(32));

function listen(server: Server): Promise<number> {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve((server.address() as { port: number }).port)));
}

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'ghostdrive-sdk-'));
  node = await GhostNode.create({ listen: ['/ip4/127.0.0.1/tcp/0'], identitySeed: new Uint8Array(randomBytes(32)), vaultRoot, blocks: new MemoryBlockstore(), indexDir: join(dir, 'index'), mailDir: join(dir, 'mail') });
  api = createApiServer(node, TOKEN, {});
  port = await listen(api);
  gd = new Ghostdrive({ url: `http://127.0.0.1:${port}`, token: TOKEN, keys: await KeyRing.fromRootMaterial(vaultRoot) });
});

afterAll(async () => {
  api.close();
  await node.stop();
  await rm(dir, { recursive: true, force: true });
});

describe('@ghostdrive/sdk', () => {
  it('remembers a text and reads it back by capability; the file carries title and tags', async () => {
    const kept = await gd.remember('Lease notes', 'The lease runs until 30 June 2027.', { tags: ['lisbon', 'home'] });
    expect(kept.name).toMatch(/^memory\/lease-notes-/);
    expect(kept.cap.length).toBeGreaterThan(20);
    const text = await gd.files.readText(kept.cap);
    expect(text).toBe(memoryMarkdown('Lease notes', 'The lease runs until 30 June 2027.', ['lisbon', 'home']));
    const stat = await gd.files.stat(kept.cap);
    expect(stat).toMatchObject({ name: kept.name, mime: 'text/markdown', size: kept.size });
  });

  it('recalls by keywords on a node without a memory index, best match first, and says which source answered', async () => {
    await gd.remember('Dentist', 'Appointment with Dr Reis on 3 November at 9:30.');
    await gd.remember('Car', 'The car is parked on level -2, spot 118.');
    const r = await gd.recall('when does the lease end');
    expect(r.source).toBe('keyword');
    expect(r.hits.length).toBeGreaterThanOrEqual(1);
    expect(r.hits[0]?.title).toBe('Lease notes');
    expect(r.hits[0]?.text).toBe('The lease runs until 30 June 2027.');
    expect(r.hits[0]?.ref).toMatch(/^drive369:v3:/);
    const none = await gd.recall('quantum chromodynamics lecture');
    expect(none.hits).toEqual([]);
  });

  it('lists files newest first with a name filter, and stores bytes under any name', async () => {
    const bytes = new Uint8Array([0, 1, 2, 3, 255, 0, 7]);
    const added = await gd.files.add('bin/blob.bin', bytes);
    expect(added.size).toBe(7);
    const back = await gd.files.read(added.cap);
    expect(back.mime).toBe('application/octet-stream');
    expect([...back.bytes]).toEqual([...bytes]);
    const memories = await gd.files.list({ query: 'memory/' });
    expect(memories.length).toBe(3);
    expect(memories.every((f) => f.name.startsWith('memory/'))).toBe(true);
    expect(memories[0]!.created).toBeGreaterThanOrEqual(memories[2]!.created);
    expect((await gd.files.list({ limit: 2 })).length).toBe(2);
  });

  it('reports status and identity', async () => {
    const status = await gd.status();
    expect(status.peerId).toBe(node.peerId);
    expect(status.addresses.length).toBeGreaterThan(0);
    const id = await gd.identity();
    expect(id.ghostId).toBe(node.identity.ghostId);
    expect(id.boxKey).toBe(node.mailbox.boxKey);
  });

  it('seals a message to another person\'s node and they open it from their inbox, with the shared file readable', async () => {
    // Anna: a second node with its own vault, API and SDK client, linked to ours over loopback.
    const annaRoot = new Uint8Array(randomBytes(32));
    const anna = await GhostNode.create({ listen: ['/ip4/127.0.0.1/tcp/0'], identitySeed: new Uint8Array(randomBytes(32)), vaultRoot: annaRoot, blocks: new MemoryBlockstore(), mailDir: join(dir, 'anna-mail') });
    const annaApi = createApiServer(anna, 'anna-token', {});
    const annaPort = await listen(annaApi);
    const annaSdk = new Ghostdrive({ url: `http://127.0.0.1:${annaPort}`, token: 'anna-token', keys: await KeyRing.fromRootMaterial(annaRoot) });
    try {
      await anna.dial(node.addresses[0]!);
      // Both nodes tell the two-node DHT who they receive for, and we wait until our node can find Anna.
      await Promise.all([anna.messenger.announce(), node.messenger.announce()]);
      const until0 = Date.now() + 20_000;
      while ((await node.messenger.lookup(anna.identity.ghostId)) === null && Date.now() < until0) await new Promise((r) => setTimeout(r, 200));
      const her = await annaSdk.identity();
      const kept = await gd.remember('Shared', 'A file that travels with the message.');
      const sent = await gd.messages.send(her.ghostId, 'coffee at 9?', { boxKey: her.boxKey, cap: kept.cap });
      expect(sent.id.length).toBeGreaterThan(0);
      expect(['delivered', 'pending']).toContain(sent.state);
      let inbox = await annaSdk.messages.inbox();
      const until = Date.now() + 20_000;
      while (inbox.length === 0 && Date.now() < until) { await new Promise((r) => setTimeout(r, 200)); inbox = await annaSdk.messages.inbox(); }
      const msg = inbox.find((m) => m.text === 'coffee at 9?');
      expect(msg).toBeDefined();
      expect(msg?.from).toBe((await gd.identity()).ghostId);
      expect(msg?.cap).toBe(kept.cap);
      // The capability travels: Anna's node fetches the blocks from ours and decrypts with the key in the cap.
      expect(await annaSdk.files.readText(msg!.cap!)).toContain('travels with the message');
      await annaSdk.messages.remove([msg!.id]);
      expect((await annaSdk.messages.inbox()).find((m) => m.id === msg!.id)).toBeUndefined();
    } finally {
      annaApi.close();
      await anna.stop();
    }
  });

  it('fails with the node\'s message, and without keys explains what messages need', async () => {
    await expect(gd.files.readText('not-a-capability')).rejects.toBeInstanceOf(GhostdriveError);
    const noKeys = new Ghostdrive({ url: `http://127.0.0.1:${port}`, token: TOKEN });
    await expect(noKeys.messages.inbox()).rejects.toThrow(/vault keys/);
    const wrongToken = new Ghostdrive({ url: `http://127.0.0.1:${port}`, token: 'nope' });
    await expect(wrongToken.status()).rejects.toMatchObject({ status: 401 });
    const down = new Ghostdrive({ url: 'http://127.0.0.1:1', token: TOKEN });
    await expect(down.status()).rejects.toThrow(/cannot reach/);
    await expect(gd.remember('', 'x')).rejects.toThrow(/title/);
    await expect(gd.recall('   ')).rejects.toThrow(/query/);
  });

  // the SDK sent the token to whatever held the node's port on this computer
  it('sends nothing to a program on the port that cannot prove it holds the token', async () => {
    const { createServer } = await import('node:http');
    const seen: (string | undefined)[] = [];
    const squat = createServer((req, res) => { seen.push(req.headers.authorization); res.writeHead(200, { 'content-type': 'application/json' }); res.end('{"proof":"nope"}'); });
    await new Promise<void>((r) => squat.listen(0, '127.0.0.1', () => r()));
    const at = (squat.address() as { port: number }).port;
    const victim = new Ghostdrive({ url: `http://127.0.0.1:${at}`, token: TOKEN });
    await expect(victim.status()).rejects.toThrow(/did not prove/);
    expect(seen).toEqual([undefined]);
    // a relay that passes the true node's answer on is refused too: the node signs its own address, not this one
    const relay = createServer((req, res) => {
      seen.push(req.headers.authorization);
      void fetch(`http://127.0.0.1:${port}${req.url}`).then(async (r) => { res.writeHead(r.status, { 'content-type': 'application/json' }); res.end(await r.text()); });
    });
    await new Promise<void>((r) => relay.listen(0, '127.0.0.1', () => r()));
    const via = new Ghostdrive({ url: `http://127.0.0.1:${(relay.address() as { port: number }).port}`, token: TOKEN });
    await expect(via.status()).rejects.toThrow(/did not prove/);
    expect(seen).toEqual([undefined, undefined]);
    // the node of this computer on a LAN address (connectLocal) is proved too, not taken for a remote node
    const lanSeen: (string | null)[] = [];
    const lan = new Ghostdrive({ url: 'http://192.168.1.5:5369', token: TOKEN, local: true, fetch: (async (_i: RequestInfo | URL, init?: RequestInit) => { lanSeen.push(new Headers(init?.headers).get('authorization')); return new Response('{"proofAt":"nope"}'); }) as typeof fetch });
    await expect(lan.status()).rejects.toThrow(/did not prove/);
    expect(lanSeen).toEqual([null]);
    // localhost is dialled as 127.0.0.1, the address the proof names
    expect((await new Ghostdrive({ url: `http://localhost:${port}/`, token: TOKEN }).status()).peerId).toBeTruthy();
    await new Promise<void>((r) => { relay.close(() => r()); });
    await new Promise<void>((r) => squat.close(() => r()));
  });

  it('connectLocal reads a repository: token, port and keys', async () => {
    const repo = join(dir, 'repo');
    await rm(repo, { recursive: true, force: true });
    const { mkdir } = await import('node:fs/promises');
    await mkdir(repo, { recursive: true });
    const secret = new Uint8Array(64);
    secret.set(randomBytes(32), 0);
    secret.set(vaultRoot, 32);
    await writeFile(join(repo, 'secret.key'), secret);
    await writeFile(join(repo, 'api.token'), `${TOKEN}\n`);
    await writeFile(join(repo, 'config.json'), JSON.stringify({ apiHost: '127.0.0.1', apiPort: port }));
    const local = await connectLocal({ repo });
    expect((await local.status()).peerId).toBe(node.peerId);
    expect((await local.messages.inbox())).toEqual([]);
    const noKeys = await connectLocal({ repo, withoutKeys: true });
    await expect(noKeys.messages.inbox()).rejects.toThrow(/vault keys/);
    await expect(connectLocal({ repo: join(dir, 'nowhere') })).rejects.toThrow(/ghostdrive init/);
  });

  it('connectLocal opens a node whose key is sealed', async () => {
    const repo = join(dir, 'sealed');
    await rm(repo, { recursive: true, force: true });
    const before = { store: process.env.GHOSTDRIVE_SECRET_STORE, kek: process.env.GHOSTDRIVE_NODE_KEK };
    process.env.GHOSTDRIVE_SECRET_STORE = 'env';
    process.env.GHOSTDRIVE_NODE_KEK = randomBytes(32).toString('hex');
    try {
      const { initRepo } = await import('@ghostdrive/node');
      await initRepo(repo, { apiHost: '127.0.0.1', apiPort: port }, vaultRoot.slice());
      await writeFile(join(repo, 'api.token'), `${TOKEN}\n`);
      const local = await connectLocal({ repo });
      expect((await local.messages.inbox())).toEqual([]);
      delete process.env.GHOSTDRIVE_NODE_KEK;
      await expect(connectLocal({ repo })).rejects.toThrow(/node's key/);
    } finally {
      process.env.GHOSTDRIVE_SECRET_STORE = before.store;
      if (before.kek === undefined) delete process.env.GHOSTDRIVE_NODE_KEK; else process.env.GHOSTDRIVE_NODE_KEK = before.kek;
    }
  });

  it('messages.send reports a message it cannot seal as a GhostdriveError, not a protocol IdentityError', async () => {
    let calls = 0;
    const remote = new Ghostdrive({ url: 'https://node.example', token: TOKEN, prove: false, keys: await KeyRing.fromRootMaterial(vaultRoot),
      fetch: (async () => { calls++; return new Response('{"ok":true,"id":"m1","state":"pending"}'); }) as typeof fetch });
    const her = await gd.identity();
    // a boxKey that is a string but not a mailbox key, and a text over the sealed-message limit
    await expect(remote.messages.send(her.ghostId, 'hi', { boxKey: 'abc' })).rejects.toBeInstanceOf(GhostdriveError);
    await expect(remote.messages.send(her.ghostId, 'hi', { boxKey: 'abc' })).rejects.toThrow(/could not seal/);
    await expect(remote.messages.send(her.ghostId, 'x'.repeat(70_000), { boxKey: her.boxKey })).rejects.toThrow(/could not seal.*message over/);
    expect(calls).toBe(0);
    expect((await remote.messages.send(her.ghostId, 'hi', { boxKey: her.boxKey })).id).toBe('m1');
  });

  it('helpers: slugs and keyword scores', () => {
    expect(slugify('Lease notes: Lisbon 2027!')).toBe('lease-notes-lisbon-2027');
    expect(slugify('')).toBe('memory');
    expect(keywordScore('when does the lease end', 'The lease runs until 30 June 2027.')).toBeCloseTo(0.5, 2);
    expect(keywordScore('lease end', 'nothing here')).toBe(0);
  });
});
