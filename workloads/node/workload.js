#!/usr/bin/env node
// Node.js-driver workload: drives a CQL cluster through a fixed sequence of
// operations to produce protocol fixtures and functional checks for the Envoy
// CQL proxy. It mirrors workloads/gocql/main.go and workloads/python/workload.py
// step for step: handshake/auth, USE, DDL + schema agreement, simple
// (unprepared) and prepared statements, batches (logged, unlogged, counter,
// oversized -> warning), paging, LWT, counters, IN, ALLOW FILTERING, token
// ranges, SAI, INSERT JSON, tracing and the main error classes (syntax,
// invalid, unauthorized, bad credentials).
//
// Driver-specific shapes worth having in fixtures (cassandra-driver 4.10.0):
//   * The driver speaks protocol v1-v4 and the DSE versions only. It has no v5
//     segment framing, so --proto 5 is refused by the driver before any
//     connection is made, and with --proto 0 it starts at DSE v2 (0x42) and
//     drops to v4 on the server's protocol error.
//   * It has no protocol compression, so --compress is refused too.
//   * Unprepared statements with parameters go out as QUERY with bound values
//     (types guessed or taken from hints), unlike the Python driver's
//     client-side interpolation.
//   * A batch is prepared or unprepared as a whole.
//   * Topology comes from system.local and legacy system.peers; every peer is
//     dialled on the one configured port.
//
// Steps that are expected to fail log their error and continue; any unexpected
// failure exits non-zero.
'use strict';

const fs = require('fs');
const cassandra = require('cassandra-driver');
const { types } = cassandra;
const codes = types.responseErrorCodes;

const ORDER_A = types.Uuid.fromString('11111111-1111-1111-1111-111111111111');
const ORDER_B = types.Uuid.fromString('22222222-2222-2222-2222-222222222222');
const USER_ID = types.Uuid.fromString('33333333-3333-3333-3333-333333333333');

const INSERT_LINE = 'INSERT INTO line_items (tenant_id, order_id, line, sku, qty) VALUES (?, ?, ?, ?, ?)';
const P = { prepare: true };

const args = {
  hosts: '172.30.42.11', port: 9042, dc: 'dc1', proto: 4, compress: 'none',
  user: 'app_rw', pass: 'app_rw_pw', 'ro-user': 'app_ro', 'ro-pass': 'app_ro_pw',
  scenario: 'full', duration: 600, 'interval-ms': 20, verbose: false,
  // TLS: off unless --tls-ca is given.
  'tls-ca': '', 'tls-cert': '', 'tls-key': '', 'tls-server-name': '', 'tls-verify-host': 'true',
};
let failed = false;

function log(msg) { process.stderr.write(msg + '\n'); }

function parseArgs(argv) {
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-v' || a === '--verbose') { args.verbose = true; continue; }
    const k = a.replace(/^--/, '');
    if (!a.startsWith('--') || !(k in args) || i + 1 >= argv.length) {
      log(`usage: workload.js [--hosts h1,h2] [--port n] [--dc dc1] [--proto 0|3|4] [--compress none]
                   [--user u] [--pass p] [--ro-user u] [--ro-pass p]
                   [--scenario full|badcreds|handshake|failover] [--duration s] [--interval-ms n] [-v]
                   [--tls-ca ca.pem [--tls-cert c.pem --tls-key k.pem] [--tls-server-name n] [--tls-verify-host true|false]]`);
      process.exit(2);
    }
    const v = argv[++i];
    args[k] = ['port', 'proto', 'duration', 'interval-ms'].includes(k) ? parseInt(v, 10) : v;
  }
}

// The driver hands sslOptions to tls.connect(). The chain is always verified
// (rejectUnauthorized). The name Node checks is --tls-server-name if set,
// otherwise the address of the connection (contact point or discovered peer),
// which needs an IP SAN in the certificate; Node sends no SNI for an address.
function sslOptions() {
  if (!args['tls-ca']) return undefined;
  const o = { ca: [fs.readFileSync(args['tls-ca'])], rejectUnauthorized: true };
  if (args['tls-cert']) {
    o.cert = fs.readFileSync(args['tls-cert']);
    o.key = fs.readFileSync(args['tls-key']);
  }
  if (args['tls-server-name']) o.servername = args['tls-server-name'];
  if (args['tls-verify-host'] !== 'true') o.checkServerIdentity = () => undefined;
  return o;
}

function newClient(user, password) {
  const client = new cassandra.Client({
    sslOptions: sslOptions(),
    contactPoints: args.hosts.split(','),
    localDataCenter: args.dc,
    keyspace: 'testbed',
    authProvider: new cassandra.auth.PlainTextAuthProvider(user, password),
    // maxVersion 0 = driver default negotiation; a version pins the first attempt.
    protocolOptions: { port: args.port, maxVersion: args.proto },
    pooling: { coreConnectionsPerHost: { [types.distance.local]: 1, [types.distance.remote]: 1 } },
    queryOptions: {
      consistency: types.consistencies.localQuorum,
      serialConsistency: types.consistencies.localSerial,
    },
    socketOptions: { connectTimeout: 10000, readTimeout: 10000 },
  });
  if (args.verbose) {
    client.on('log', (level, cls, message, info) => {
      if (level !== 'verbose') { log(`      ${level} ${cls}: ${message}${info ? ' ' + info : ''}`); }
    });
  }
  return client;
}

// Run a step that is expected to succeed.
async function must(name, f) {
  try {
    await f();
  } catch (e) {
    log(`FAIL  ${name.padEnd(28)} ${e.name}: ${e.message}`);
    failed = true;
    return;
  }
  log(`ok    ${name}`);
}

// Run a step that is expected to fail with the given server error code.
async function expectErr(name, f, code) {
  try {
    await f();
  } catch (e) {
    if (e.code === code) {
      log(`ok    ${name.padEnd(28)} (expected error: ${e.name}: ${String(e.message).slice(0, 100)})`);
    } else {
      log(`FAIL  ${name.padEnd(28)} wrong error ${e.name}: ${e.message}`);
      failed = true;
    }
    return;
  }
  log(`FAIL  ${name.padEnd(28)} expected an error, got none`);
  failed = true;
}

async function countRows(rs) {
  let n = 0;
  // Async iteration fetches the following pages (one request per page).
  for await (const _ of rs) { n++; } // eslint-disable-line no-unused-vars
  return n;
}

async function schema(c) {
  // DDL goes out as unprepared QUERY; the driver then waits for schema
  // agreement on the same connection.
  for (const t of ['line_items', 'users', 'page_views']) {
    await must('drop ' + t, () => c.execute('DROP TABLE IF EXISTS ' + t));
  }
  // Composite partition key: the shape partition-key authz must handle.
  await must('create line_items', () => c.execute(
    `CREATE TABLE line_items (
        tenant_id text, order_id uuid, line int, sku text, qty int,
        PRIMARY KEY ((tenant_id, order_id), line))`));
  await must('create users', () => c.execute(
    'CREATE TABLE users (id uuid PRIMARY KEY, name text, email text)'));
  await must('create users SAI index', () => c.execute(
    "CREATE INDEX users_email_idx ON users (email) USING 'sai'"));
  await must('create page_views', () => c.execute(
    `CREATE TABLE page_views (
        tenant_id text, day date, hits counter, PRIMARY KEY (tenant_id, day))`));
}

async function writes(c) {
  await must('insert prepared', async () => {
    for (let i = 1; i <= 25; i++) {
      await c.execute(INSERT_LINE, ['acme', ORDER_A, i, `sku-${i}`, i % 5], P);
    }
    await c.execute(INSERT_LINE, ['globex', ORDER_B, 1, 'sku-g', 7], P);
  });
  await must('insert simple (literals)', () => c.execute(
    'INSERT INTO line_items (tenant_id, order_id, line, sku, qty) ' +
    "VALUES ('initech', 22222222-2222-2222-2222-222222222222, 1, 'sku-i', 9)"));
  // Unprepared with parameters: QUERY with bound values, types from hints.
  await must('insert simple (bound values)', () => c.execute(
    INSERT_LINE, ['initech', ORDER_B, 2, 'sku-i2', 8],
    { hints: ['text', 'uuid', 'int', 'text', 'int'] }));
  await must('insert json', () => c.execute(
    'INSERT INTO users JSON ?',
    [`{"id": "${USER_ID}", "name": "Ada", "email": "ada@example.com"}`], P));
  await must('update prepared', () => c.execute(
    'UPDATE line_items SET qty = ? WHERE tenant_id = ? AND order_id = ? AND line = ?',
    [42, 'acme', ORDER_A, 1], P));
  await must('delete prepared', () => c.execute(
    'DELETE FROM line_items WHERE tenant_id = ? AND order_id = ? AND line = ?',
    ['acme', ORDER_A, 25], P));
}

async function reads(c) {
  await must('select paged (page size 5)', async () => {
    const rs = await c.execute(
      'SELECT line, sku, qty FROM line_items WHERE tenant_id = ? AND order_id = ?',
      ['acme', ORDER_A], { prepare: true, fetchSize: 5 });
    const n = await countRows(rs);
    if (n !== 24) { throw new Error(`got ${n} rows, want 24`); }
  });
  await must('select paged simple (page 10)', async () => {
    const rs = await c.execute(
      "SELECT line, sku, qty FROM line_items WHERE tenant_id = 'acme' " +
      'AND order_id = 11111111-1111-1111-1111-111111111111', [], { fetchSize: 10 });
    const n = await countRows(rs);
    if (n !== 24) { throw new Error(`got ${n} rows, want 24`); }
  });
  await must('select IN on partition key', () => c.execute(
    'SELECT * FROM line_items WHERE tenant_id = ? AND order_id IN (?, ?)', ['acme', ORDER_A, ORDER_B], P));
  await must('select ALLOW FILTERING scan', () => c.execute(
    'SELECT * FROM line_items WHERE qty > ? ALLOW FILTERING', [3], P));
  await must('select token range', () => c.execute(
    'SELECT * FROM line_items WHERE token(tenant_id, order_id) > ? LIMIT 5',
    [types.Long.fromString('-9223372036854775807')], P));
  await must('select via SAI index', () => c.execute(
    'SELECT * FROM users WHERE email = ?', ['ada@example.com'], P));
  await must('select json', () => c.execute('SELECT JSON * FROM users WHERE id = ?', [USER_ID], P));
}

async function batches(c) {
  await must('logged batch', () => c.batch([
    { query: INSERT_LINE, params: ['acme', ORDER_B, 1, 'b-1', 1] },
    { query: INSERT_LINE, params: ['acme', ORDER_B, 2, 'b-2', 2] },
    { query: 'UPDATE users SET name = ? WHERE id = ?', params: ['Ada L.', USER_ID] },
  ], { prepare: true, logged: true }));
  // Unprepared batch: query strings on the wire, one with bound values
  // (types from hints) and one with literals only.
  await must('unlogged batch', () => c.batch([
    { query: INSERT_LINE, params: ['acme', ORDER_B, 3, 'b-3', 3] },
    { query: 'INSERT INTO line_items (tenant_id, order_id, line, sku, qty) ' +
             "VALUES ('acme', 22222222-2222-2222-2222-222222222222, 4, 'b-4', 4)" },
  ], { prepare: false, logged: false, hints: [['text', 'uuid', 'int', 'text', 'int'], []] }));
  // Above batch_size_warn_threshold (5 KiB) and spanning several partitions
  // (Cassandra skips the size check for single-partition batches): the
  // response carries the warning flag (protocol v4 on).
  await must('oversized batch (warning)', async () => {
    const pad = 'x'.repeat(400);
    const qs = [];
    for (let i = 100; i < 120; i++) {
      qs.push({ query: INSERT_LINE, params: [`bulk-${i}`, ORDER_A, i, pad, 0] });
    }
    const rs = await c.batch(qs, { prepare: true, logged: false });
    if (c.controlConnection.protocolVersion >= 4 && !(rs.info.warnings && rs.info.warnings.length)) {
      throw new Error('expected a server warning');
    }
  });
}

async function lwtAndCounters(c) {
  const lwt = 'INSERT INTO users (id, name, email) VALUES (?, ?, ?) IF NOT EXISTS';
  await must('LWT insert (applied)', async () => {
    const rs = await c.execute(lwt,
      [types.Uuid.fromString('44444444-4444-4444-4444-444444444444'), 'Grace', 'grace@example.com'], P);
    if (!rs.wasApplied()) { throw new Error('expected applied=true'); }
  });
  // Not applied: the response returns the existing row (the "LWT read leak").
  await must('LWT insert (not applied)', async () => {
    const rs = await c.execute(lwt, [USER_ID, 'Mallory', 'm@example.com'], P);
    if (rs.wasApplied()) { throw new Error('expected applied=false'); }
  });
  await must('LWT update (IF name = ?)', async () => {
    const rs = await c.execute('UPDATE users SET name = ? WHERE id = ? IF name = ?',
      ['Ada Lovelace', USER_ID, 'Ada L.'], P);
    if (!rs.wasApplied()) { throw new Error('expected applied=true'); }
  });
  // The date type is a v4 type. Under v3 the server describes the column as a
  // custom type, which the driver only encodes from raw bytes.
  const day = s => {
    const d = types.LocalDate.fromString(s);
    return c.controlConnection.protocolVersion >= 4 ? d : d.toBuffer();
  };
  await must('counter update', () => c.execute(
    'UPDATE page_views SET hits = hits + 1 WHERE tenant_id = ? AND day = ?', ['acme', day('2026-12-01')], P));
  await must('counter batch', () => c.batch([
    { query: 'UPDATE page_views SET hits = hits + 2 WHERE tenant_id = ? AND day = ?', params: ['acme', day('2026-12-02')] },
    { query: 'UPDATE page_views SET hits = hits + 3 WHERE tenant_id = ? AND day = ?', params: ['globex', day('2026-12-02')] },
  ], { prepare: true, counter: true }));
  await must('counter read', () => c.execute(
    'SELECT hits FROM page_views WHERE tenant_id = ? AND day = ?', ['acme', day('2026-12-02')], P));
}

async function tracing(c) {
  await must('traced select', async () => {
    const rs = await c.execute('SELECT * FROM users WHERE id = ?', [USER_ID], { prepare: true, traceQuery: true });
    // Reads system_traces.sessions / events (retried until the trace is complete).
    const trace = await c.metadata.getTrace(rs.info.traceId);
    if (args.verbose && trace) {
      for (const e of trace.events) { log(`      trace ${e.source} ${e.activity}`); }
    }
  });
}

async function errorPaths(c) {
  await expectErr('syntax error', () => c.execute('SELEC * FROM users'), codes.syntaxError);
  await expectErr('invalid (no such table)', () => c.execute(
    'SELECT * FROM no_such_table WHERE id = ?', [USER_ID], { hints: ['uuid'] }), codes.invalid);
  await expectErr('invalid on PREPARE', () => c.execute(
    'SELECT * FROM no_such_table WHERE id = ?', [USER_ID], P), codes.invalid);
}

async function useKeyspace(c) {
  // Explicit USE on top of the keyspace set at connect: the driver sees the
  // SET_KEYSPACE result and switches the other connections as they are used.
  await must('USE system', () => c.execute('USE system'));
  await must('select local (after USE)', () => c.execute('SELECT cluster_name FROM local'));
  await must('USE testbed', () => c.execute('USE testbed'));
}

async function unauthorized() {
  const ro = newClient(args['ro-user'], args['ro-pass']);
  try {
    await ro.connect();
  } catch (e) {
    log(`FAIL  connect as ${args['ro-user']}: ${e.message}`);
    failed = true;
    return;
  }
  try {
    await must('read as read-only role', () => ro.execute('SELECT * FROM users WHERE id = ?', [USER_ID], P));
    await expectErr('write as read-only role', () => ro.execute(
      'INSERT INTO users (id, name) VALUES (?, ?)',
      [types.Uuid.fromString('55555555-5555-5555-5555-555555555555'), 'Eve'], P), codes.unauthorized);
  } finally {
    await ro.shutdown();
  }
}

function evt(msg) { log(`EVT ${Date.now()} ${msg}`); }

// One prepared read after another for --duration seconds, reporting what the
// driver sees, for scripts/proxied.sh failover (which kills a node meanwhile).
// Lines are "EVT <epoch ms> <kind> ...":
//   ready hosts=<n>                   client connected
//   down <addr> / up <addr>           the driver's view of a host changed
//   err <ms> <error>                  a request failed after <ms>
//   tick ok=<n> err=<n> max_ms=<x>    once a second
//   first <addr>                      <addr> answered a request, its first or the first in over a second
//   idle <addr> <epoch ms>            <addr> has answered nothing for a second; its last answer was then
// The table testbed.failover_probe is created by the harness.
async function failover(c) {
  c.on('hostDown', h => evt(`down ${h.address}`));
  c.on('hostUp', h => evt(`up ${h.address}`));
  c.on('hostAdd', h => evt(`added ${h.address}`));
  c.on('hostRemove', h => evt(`removed ${h.address}`));
  evt(`ready hosts=${c.hosts.length}`);
  const end = Date.now() + args.duration * 1000;
  let ok = 0, errs = 0, maxMs = 0, i = 0, nextTick = Date.now() + 1000;
  const last = new Map(), idle = new Set();  // when each host last answered
  while (Date.now() < end) {
    const start = process.hrtime.bigint();
    let failure = null;
    try {
      const rs = await c.execute('SELECT v FROM failover_probe WHERE id = ?', [i % 64], P);
      ok++;
      const h = rs.info && rs.info.queriedHost;
      if (h) {
        if (Date.now() - (last.get(h) || 0) > 1000) { evt(`first ${h}`); }
        last.set(h, Date.now());
        idle.delete(h);
      }
    } catch (e) {
      failure = e;
      errs++;
    }
    const ms = Number(process.hrtime.bigint() - start) / 1e6;
    if (failure) {
      evt(`err ${ms.toFixed(1)} ${failure.name}: ${String(failure.message).replace(/\s+/g, ' ').slice(0, 200)}`);
    }
    i++;
    maxMs = Math.max(maxMs, ms);
    for (const [h, t] of last) {
      if (Date.now() - t > 1000 && !idle.has(h)) { evt(`idle ${h} ${t}`); idle.add(h); }
    }
    if (Date.now() > nextTick) {
      evt(`tick ok=${ok} err=${errs} max_ms=${maxMs.toFixed(1)}`);
      ok = 0; errs = 0; maxMs = 0; nextTick += 1000;
    }
    await new Promise(r => setTimeout(r, args['interval-ms']));
  }
}

async function main() {
  parseArgs(process.argv.slice(2));
  if (args.compress !== 'none') {
    log(`FAIL  cassandra-driver ${cassandra.version} has no protocol compression (--compress ${args.compress})`);
    return 2;
  }
  if (args.proto && !types.protocolVersion.isSupported(args.proto)) {
    // The Client constructor would throw the same way (protocolOptions.maxVersion invalid).
    log(`FAIL  cassandra-driver ${cassandra.version} does not support protocol v${args.proto}; nothing sent`);
    return 2;
  }

  if (args.scenario === 'badcreds') {
    const bad = newClient(args.user, 'definitely-wrong');
    try {
      await bad.connect();
    } catch (e) {
      log(`ok    bad credentials rejected: ${String(e.message).slice(0, 200)}`);
      return 0;
    } finally {
      await bad.shutdown();
    }
    log('FAIL  bad credentials were accepted');
    return 1;
  }
  if (!['full', 'handshake', 'failover'].includes(args.scenario)) {
    log(`unknown --scenario ${args.scenario}`);
    return 2;
  }

  const c = newClient(args.user, args.pass);
  try {
    await c.connect();
  } catch (e) {
    log(`FAIL  connect: ${e.name}: ${e.message} ${JSON.stringify(e.innerErrors || {})}`);
    await c.shutdown();
    return 1;
  }
  const hosts = c.hosts.values().map(h => `${h.address}${h.isUp() ? '' : ' (down)'}`).sort();
  log(`ok    connect (protocol v${c.controlConnection.protocolVersion}, ${hosts.length} hosts: ${JSON.stringify(hosts)})`);
  try {
    if (args.scenario === 'handshake') {
      // Pool warmup is on by default, so connect() has already opened one
      // connection to every host.
      const state = c.getState();
      log(`ok    handshake (open connections: ${JSON.stringify(
        state.getConnectedHosts().map(h => `${h.address}=${state.getOpenConnections(h)}`).sort())})`);
      return 0;
    }
    if (args.scenario === 'failover') {
      await failover(c);
      log('workload complete');
      return 0;
    }
    await schema(c);
    await writes(c);
    await reads(c);
    await batches(c);
    await lwtAndCounters(c);
    await tracing(c);
    await errorPaths(c);
    await useKeyspace(c);
    await unauthorized();
  } finally {
    await c.shutdown();
  }
  if (failed) { return 1; }
  log('workload complete');
  return 0;
}

main().then(rc => process.exit(rc), e => { log(`FAIL  ${e.stack || e}`); process.exit(1); });
