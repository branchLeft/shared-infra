import { spawn } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  docker,
  ensureImage,
  probeEngineSync,
  removeByName,
  takeSlot,
  type Slot,
} from '../edge/dockerHarness';
import {
  tenantAdminOption,
  tenantGlobalOptions,
  tenantProxyLines,
  tenantRouteLookup,
} from './tenants';

// Why: render.md, "How a change is served". The entry program, unmodified and as root, publishes and
// withdraws against a stock Caddy that holds the renderer's own lookup, proxy and admin lines, with
// the Compose service's own hardening (read-only root, no capabilities). The test CA is Caddy's
// internal one (`local_certs`): no certificate is ever requested from a live authority.

const CADDY_IMAGE =
  'caddy:2.11.4-alpine@sha256:5f5c8640aae01df9654968d946d8f1a56c497f1dd5c5cda4cf95ab7c14d58648';
// Already pinned for this repository's Molecule scenarios.
const PYTHON_IMAGE =
  'python:3.12-slim@sha256:09f7da3bc104798d0afb40bc08d23ab2da20a76130cec1f2ef170848f5d85217';
const LABEL = 'branchleft.agent=edge-t-reload-test';
const ENTRY_DIR = join(__dirname, 'entry');

// A network of its own, so a workstation network already on the estate's plan does not stop it.
const SUBNET = '10.199.37.0/24';
const CADDY_IP = '10.199.37.10';
const BACKEND_IP = '10.199.37.201';
const LETTERS = ['a', 'b', 'c', 'd', 'e', 'f'];
const host = (letter: string) => `${letter}.tenants.test`;
const portOf = (letter: string) => 40000 + LETTERS.indexOf(letter);

const engine = probeEngineSync();
if (!engine.up && process.env.CI) {
  throw new Error(`docker is required for the live-Caddy reload check in CI: ${engine.reason}`);
}
if (!engine.up) {
  console.warn(`SKIPPED: the live-Caddy reload check did not run (${engine.reason}). CI runs it.`);
}

/** The Caddyfile under test: the renderer's own admin, global option, lookup and proxy lines. */
function caddyfile(): string {
  const indent = (text: string, tabs: number) =>
    text
      .split('\n')
      .map((line) => '\t'.repeat(tabs) + line)
      .join('\n');
  return [
    '{',
    '\tlocal_certs',
    ...tenantAdminOption(),
    ...tenantGlobalOptions('http://127.0.0.1:9000/'),
    '}',
    ':443 {',
    '\ttls {',
    '\t\ton_demand',
    '\t}',
    '\troute {',
    indent(tenantRouteLookup().join('\n'), 2),
    indent(tenantProxyLines().join('\n'), 2),
    '\t}',
    '}',
    // The stand-in certificate check: it admits every name a test publishes.
    'http://:9000 {',
    ...LETTERS.flatMap((letter, i) => [
      `\t@served${i} query domain=${host(letter)}`,
      `\trespond @served${i} 200`,
    ]),
    '\trespond 403',
    '}',
    '',
  ].join('\n');
}

/** One backend per name, on the app host's address: `backend-<letter>`, and a slow `/stream`. */
const BACKENDS = `
import http.server, threading, time

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        letter = self.server.letter
        if self.path == "/stream":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(30):
                data = f"chunk{i};".encode()
                self.wfile.write(f"{len(data):x}\\r\\n".encode() + data + b"\\r\\n")
                self.wfile.flush()
                time.sleep(0.2)
            self.wfile.write(b"0\\r\\n\\r\\n")
            return
        body = f"backend-{letter}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

for i, letter in enumerate("abcdef"):
    server = Server(("0.0.0.0", 40000 + i), Handler)
    server.letter = letter
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # Colour b of each name: the port the descriptor's ports.b names, 100 above ports.a.
    other = Server(("0.0.0.0", 40100 + i), Handler)
    other.letter = letter + "-b"
    threading.Thread(target=other.serve_forever, daemon=True).start()
while True:
    time.sleep(3600)
`;

/** A run that dies the way a SIGKILL ends it: after the files are written, as Caddy is asked to load. */
const KILL_AT_LOAD = `
import os, signal, sys
sys.path.insert(0, "/opt/prog")
import branchleft_edge_entry as bee

real = bee.admin_request

def admin_request(method, path, *args, **kwargs):
    if path == "/load":
        os.kill(os.getpid(), signal.SIGKILL)
    return real(method, path, *args, **kwargs)

bee.admin_request = admin_request
sys.exit(bee.main(["branchleft-edge-entry", *sys.argv[1:]], stdin=sys.stdin.buffer))
`;

type Answer = { kind: 'answer'; status: number; body: string } | { kind: 'handshake-refused' };

/** One HTTPS request: the handshake names `sni`, the Host header names `host`. */
function get(port: number, sni: string, hostHeader: string, path = '/'): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = request(
      {
        host: '127.0.0.1',
        port,
        servername: sni,
        rejectUnauthorized: false,
        path,
        headers: { host: hostHeader },
        timeout: 5_000,
        agent: false,
      },
      (res) => {
        let body = '';
        res.on('data', (d: Buffer) => (body += d.toString()));
        res.on('end', () => resolve({ kind: 'answer', status: res.statusCode ?? 0, body }));
      }
    );
    req.on('timeout', () => req.destroy(new Error('no answer from the container within 5s')));
    req.on('error', (error: NodeJS.ErrnoException) => {
      const code = String(error.code ?? '');
      if (code === 'ECONNRESET' || code === 'EPROTO' || code.startsWith('ERR_SSL')) {
        resolve({ kind: 'handshake-refused' });
      } else {
        reject(error);
      }
    });
    req.end();
  });
}

interface Ran {
  status: number | null;
  stdout: string;
  stderr: string;
}

/** The docker client with stdin, killed after `ms`. */
function client(args: string[], input = '', ms = 90_000): Promise<Ran> {
  return new Promise((resolve) => {
    const child = spawn('docker', args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d: Buffer) => (stdout += d.toString()));
    child.stderr.on('data', (d: Buffer) => (stderr += d.toString()));
    const timer = setTimeout(() => child.kill('SIGKILL'), ms);
    child.on('close', (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
    child.stdin.on('error', () => undefined);
    child.stdin.end(input);
  });
}

describe.skipIf(!engine.up)(
  'a change reaches the real Caddy before the program says it is done',
  () => {
    const dir = mkdtempSync(join(tmpdir(), 'edge-t-reload-'));
    const id = `${process.pid}`;
    const names = {
      network: `bl-edge-t-reload-net-${id}`,
      caddy: `bl-edge-t-reload-caddy-${id}`,
      backends: `bl-edge-t-reload-backends-${id}`,
    };
    const etc = join(dir, 'etc-branchleft');
    const routesDir = join(etc, 'edge-tenants');
    const descriptors = join(dir, 'descriptors');
    const admin = join(dir, 'admin');
    const caddyDir = join(dir, 'caddy');
    const helper = join(dir, 'helper');
    let slot: Slot | undefined;
    let port = 0;

    const routesFile = () => readFileSync(join(routesDir, 'routes.map'), 'utf8');
    const writeData = (path: string, body: string) => {
      // A new file moved over the old: the runner makes it root's, and the test may not write that one.
      writeFileSync(`${path}.new`, body);
      chmodSync(`${path}.new`, 0o644);
      renameSync(`${path}.new`, path);
    };
    const setTargets = (hosts: unknown) =>
      writeData(join(etc, 'edge-targets.json'), JSON.stringify({ appHostIps: hosts }));
    const descriptor = (letter: string, ip = BACKEND_IP, live?: 'a' | 'b') =>
      JSON.stringify({
        version: 1,
        kind: 'tenant',
        slug: letter,
        siteUrl: `https://${host(letter)}`,
        hostname: { kind: 'theirs', fqdn: host(letter) },
        appHostIp: ip,
        ports: { a: portOf(letter), b: portOf(letter) + 100, health: portOf(letter) + 200 },
        ...(live ? { live } : {}),
      });

    /** The program as the host runs it: as root, its files at their real paths, no network. */
    const entry = (args: string[], input = '', script = '/opt/prog/branchleft_edge_entry.py') =>
      client(
        [
          'run',
          '--rm',
          '--init',
          '-i',
          '--network',
          'none',
          '-v',
          `${ENTRY_DIR}:/opt/prog:ro`,
          '-v',
          `${helper}:/opt/helper:ro`,
          '-v',
          `${etc}:/etc/branchleft`,
          '-v',
          `${descriptors}:/var/lib/branchleft/edge-descriptors`,
          '-v',
          `${admin}:/var/lib/branchleft/edge-admin`,
          '-v',
          `${caddyDir}:/opt/branchleft/edge/caddy:ro`,
          PYTHON_IMAGE,
          'sh',
          '-c',
          // What the edge_stack role makes true on the host: the two files are root's.
          'chown 0:0 /etc/branchleft/edge-zones.json /etc/branchleft/edge-targets.json 2>/dev/null; exec python "$@"',
          'sh',
          script,
          ...args,
        ],
        input
      );
    const publish = (letter: string, ip = BACKEND_IP, live?: 'a' | 'b') =>
      entry(['publish', letter], descriptor(letter, ip, live));
    const withdraw = (letter: string) => entry(['withdraw', letter]);
    const served = async (letter: string) => get(port, host(letter), host(letter));
    const backend = (letter: string) => ({
      kind: 'answer',
      status: 200,
      body: `backend-${letter}`,
    });
    const backendB = (letter: string) => ({
      kind: 'answer',
      status: 200,
      body: `backend-${letter}-b`,
    });

    const startCaddy = async () => {
      const made = await docker(
        [
          'run',
          '-d',
          '--rm',
          '--name',
          names.caddy,
          '--label',
          LABEL,
          '--network',
          names.network,
          '--ip',
          CADDY_IP,
          '-p',
          '127.0.0.1::443',
          // The Compose service's own settings (hetzner/edge-t/stack/compose.yml).
          '--read-only',
          '--cap-drop',
          'ALL',
          '--cap-add',
          'NET_BIND_SERVICE',
          '--security-opt',
          'no-new-privileges:true',
          '--tmpfs',
          '/tmp',
          '-v',
          '/data',
          '-v',
          '/config',
          '-v',
          `${caddyDir}:/etc/caddy:ro`,
          '-v',
          `${routesDir}:/etc/caddy-tenants:ro`,
          '-v',
          `${admin}:/run/caddy-admin`,
          CADDY_IMAGE,
        ],
        30_000
      );
      if (made.status !== 0) throw new Error(`caddy did not start: ${made.stderr}`);
      const mapped = await docker(['port', names.caddy, '443/tcp'], 15_000);
      port = Number(mapped.stdout.trim().split('\n')[0]?.split(':').pop());
      for (let i = 0; ; i += 1) {
        try {
          if ((await served('a')).kind === 'answer') break;
        } catch (e) {
          if (i >= 100) throw new Error(`caddy did not answer: ${String(e)}`);
        }
        await new Promise((r) => setTimeout(r, 200));
      }
    };

    afterAll(async () => {
      try {
        await removeByName(names.caddy);
        await removeByName(names.backends);
        // The socket's directory is root's and 0700, as the role makes it: the runner cannot
        // delete it, so a root container removes it first.
        await client(
          ['run', '--rm', '-v', `${dir}:/work`, PYTHON_IMAGE, 'rm', '-rf', '/work/admin'],
          '',
          60_000
        );
        await docker(['network', 'rm', names.network], 10_000);
      } finally {
        slot?.release();
        rmSync(dir, { recursive: true, force: true });
      }
    }, 60_000);

    beforeAll(async () => {
      slot = await takeSlot({ waitMs: 120_000, label: 'edge-t-reload-test' });
      await ensureImage(CADDY_IMAGE);
      await ensureImage(PYTHON_IMAGE);
      for (const path of [etc, routesDir, descriptors, admin, caddyDir, helper]) {
        mkdirSync(path, { recursive: true });
      }
      writeFileSync(
        join(etc, 'edge-zones.json'),
        JSON.stringify({ platformZone: 'sites.tenants.test', ownedDomains: ['tenants.example'] })
      );
      chmodSync(join(etc, 'edge-zones.json'), 0o644);
      setTargets([BACKEND_IP]);
      writeFileSync(join(helper, 'backends.py'), BACKENDS);
      writeFileSync(join(helper, 'kill_at_load.py'), KILL_AT_LOAD);
      writeFileSync(join(caddyDir, 'Caddyfile'), caddyfile());
      // The directory of the socket is root's and only root's, as the role makes it. The Caddy
      // container has no capability to enter a directory that belongs to someone else.
      const prepared = await client([
        'run',
        '--rm',
        '-v',
        `${admin}:/admin`,
        PYTHON_IMAGE,
        'sh',
        '-c',
        'chown 0:0 /admin && chmod 0700 /admin',
      ]);
      if (prepared.status !== 0)
        throw new Error(`the admin directory was not made: ${prepared.stderr}`);
      const net = await docker(['network', 'create', '--subnet', SUBNET, names.network], 15_000);
      if (net.status !== 0) throw new Error(`no test network: ${net.stderr}`);
      const started = await docker(
        [
          'run',
          '-d',
          '--rm',
          '--name',
          names.backends,
          '--label',
          LABEL,
          '--network',
          names.network,
          '--ip',
          BACKEND_IP,
          '-v',
          `${helper}:/opt/helper:ro`,
          PYTHON_IMAGE,
          'python',
          '/opt/helper/backends.py',
        ],
        30_000
      );
      if (started.status !== 0) throw new Error(`no backends: ${started.stderr}`);
      // `docker run -d` returns before the backends listen. Caddy answers 502 for a backend that
      // is not up yet, and the readiness loop in startCaddy takes any answer, so wait here for
      // every backend port to serve before any test sends a request.
      const listening = await docker(
        [
          'exec',
          names.backends,
          'python',
          '-c',
          [
            'import time, urllib.request',
            `ports = [p for base in (40000, 40100) for p in range(base, base + ${LETTERS.length})]`,
            'deadline = time.time() + 60',
            'for port in ports:',
            '    while True:',
            '        try:',
            "            urllib.request.urlopen(f'http://127.0.0.1:{port}/', timeout=2).read()",
            '            break',
            '        except Exception:',
            '            if time.time() > deadline:',
            "                raise SystemExit(f'backend port {port} did not answer')",
            '            time.sleep(0.2)',
          ].join('\n'),
        ],
        90_000
      );
      if (listening.status !== 0) throw new Error(`backends did not listen: ${listening.stderr}`);
      await startCaddy();
    }, 240_000);

    const T = 120_000;

    it(
      'serves a published name from its backend as soon as the program exits 0',
      async () => {
        const done = await publish('a');
        expect(done).toMatchObject({ status: 0 });
        expect(await served('a')).toEqual(backend('a'));
      },
      T
    );

    it(
      'serves a second name and leaves the first as it was',
      async () => {
        expect(await publish('b')).toMatchObject({ status: 0 });
        expect(await served('b')).toEqual(backend('b'));
        expect(await served('a')).toEqual(backend('a'));
      },
      T
    );

    it(
      'serves colour b on its own port when the descriptor names b as live, and colour a no longer',
      async () => {
        expect(await publish('c')).toMatchObject({ status: 0 });
        expect(await served('c')).toEqual(backend('c'));
        expect(await publish('c', BACKEND_IP, 'b')).toMatchObject({ status: 0 });
        expect(await served('c')).toEqual(backendB('c'));
        const lines = routesFile().split('\n');
        expect(lines).toContain(`${host('c')} ${BACKEND_IP}:${portOf('c') + 100}`);
        expect(lines).not.toContain(`${host('c')} ${BACKEND_IP}:${portOf('c')}`);
        expect(await served('a')).toEqual(backend('a'));
        expect(await withdraw('c')).toMatchObject({ status: 0 });
        expect(await served('c')).toMatchObject({ kind: 'answer', status: 503 });
      },
      T
    );

    it(
      'stops serving a withdrawn name as soon as the program exits 0',
      async () => {
        expect(await withdraw('a')).toMatchObject({ status: 0 });
        const gone = await served('a');
        expect(gone).toMatchObject({ kind: 'answer', status: 503 });
        expect(JSON.stringify(gone)).not.toContain('backend-');
        expect(await served('b')).toEqual(backend('b'));
      },
      T
    );

    it(
      'is done when a withdrawn name is withdrawn again, and when the name never was',
      async () => {
        expect(await withdraw('a')).toMatchObject({ status: 0 });
        expect(await withdraw('c')).toMatchObject({ status: 0 });
        expect(await served('b')).toEqual(backend('b'));
      },
      T
    );

    it(
      'refuses an address that is not an app host’s, such as the container’s own',
      async () => {
        const own = await publish('c', CADDY_IP);
        expect(own.status).toBe(1);
        expect(own.stderr).toContain('appHostIp');
        expect(await served('c')).toMatchObject({ kind: 'answer', status: 503 });
        expect(routesFile()).not.toContain(host('c'));
      },
      T
    );

    it(
      'refuses every verb while the addresses file is missing, and changes nothing',
      async () => {
        const before = routesFile();
        renameSync(join(etc, 'edge-targets.json'), join(dir, 'targets.away'));
        try {
          expect((await publish('c')).status).toBe(3);
          expect((await withdraw('b')).status).toBe(3);
          expect((await entry(['routes'])).status).toBe(3);
        } finally {
          renameSync(join(dir, 'targets.away'), join(etc, 'edge-targets.json'));
        }
        expect(routesFile()).toBe(before);
        expect(await served('b')).toEqual(backend('b'));
      },
      T
    );

    it(
      'keeps the old routes, on disk and in memory, when Caddy refuses the configuration',
      async () => {
        const before = routesFile();
        const good = readFileSync(join(caddyDir, 'Caddyfile'), 'utf8');
        writeFileSync(
          join(caddyDir, 'Caddyfile'),
          `${good}\n:8443 {\n\tthis_is_not_a_directive\n}\n`
        );
        try {
          const refused = await publish('c');
          expect(refused.status).toBe(3);
          expect(refused.stderr).toContain('Caddy refused the configuration');
        } finally {
          writeFileSync(join(caddyDir, 'Caddyfile'), good);
        }
        expect(routesFile()).toBe(before);
        expect(existsSync(join(descriptors, 'c.json'))).toBe(false);
        expect(await served('b')).toEqual(backend('b'));
        expect(await served('c')).toMatchObject({ kind: 'answer', status: 503 });
        // And the same request, once the Caddyfile is good, is done.
        expect(await publish('c')).toMatchObject({ status: 0 });
        expect(await served('c')).toEqual(backend('c'));
      },
      T
    );

    it(
      'repairs a run that was killed between the write and the reload',
      async () => {
        const killed = await entry(
          ['publish', 'd'],
          descriptor('d'),
          '/opt/helper/kill_at_load.py'
        );
        expect(killed.status).toBe(137);
        expect(routesFile()).toContain(host('d'));
        expect(await served('d')).toMatchObject({ kind: 'answer', status: 503 });
        // The next run, whoever's it is and with nothing of its own to change, serves it.
        expect(await entry(['routes'])).toMatchObject({ status: 0 });
        expect(await served('d')).toEqual(backend('d'));
      },
      T
    );

    it(
      'serves two runs at once, one after the other, and both end served',
      async () => {
        const [one, two] = await Promise.all([publish('e'), publish('f')]);
        expect(one.status).toBe(0);
        expect(two.status).toBe(0);
        expect(await served('e')).toEqual(backend('e'));
        expect(await served('f')).toEqual(backend('f'));
        for (const letter of ['b', 'c', 'd']) expect(await served(letter)).toEqual(backend(letter));
      },
      T
    );

    it(
      'does not cut a response another customer is reading when it reloads',
      async () => {
        expect(await withdraw('f')).toMatchObject({ status: 0 });
        const chunks: string[] = [];
        const streaming = new Promise<number>((resolve, reject) => {
          const req = request(
            {
              host: '127.0.0.1',
              port,
              servername: host('b'),
              rejectUnauthorized: false,
              path: '/stream',
              headers: { host: host('b') },
              agent: false,
            },
            (res) => {
              res.on('data', (d: Buffer) => chunks.push(d.toString()));
              res.on('end', () => resolve(res.statusCode ?? 0));
              res.on('error', reject);
            }
          );
          req.on('error', reject);
          req.end();
        });
        await new Promise((r) => setTimeout(r, 1_000));
        expect(chunks.length).toBeGreaterThan(0);
        expect(await publish('f')).toMatchObject({ status: 0 });
        expect(await served('f')).toEqual(backend('f'));
        expect(chunks.length).toBeLessThan(30);
        expect(await streaming).toBe(200);
        expect(chunks.join('').match(/chunk\d+;/g)).toHaveLength(30);
      },
      T
    );

    it(
      'puts nothing in the way of a run when Caddy is down, and the next run completes it',
      async () => {
        const before = routesFile();
        await docker(['kill', names.caddy], 15_000);
        const down = await publish('a');
        expect(down.status).toBe(3);
        expect((await withdraw('b')).status).toBe(3);
        expect(routesFile()).toBe(before);
        expect(existsSync(join(descriptors, 'a.json'))).toBe(false);
        expect(existsSync(join(descriptors, 'b.json'))).toBe(true);
        await startCaddy();
        expect(await served('b')).toEqual(backend('b'));
        expect(await publish('a')).toMatchObject({ status: 0 });
        expect(await served('a')).toEqual(backend('a'));
      },
      T
    );

    it(
      'keeps the admin interface off every network, and the socket root’s alone',
      async () => {
        // No listener on Caddy's own address, from a container on the same network.
        const reach = await docker(
          [
            'run',
            '--rm',
            '--network',
            names.network,
            PYTHON_IMAGE,
            'python',
            '-c',
            `import socket,sys\nfor p in (2019, 2020):\n    s=socket.socket(); s.settimeout(3)\n    sys.exit(1) if s.connect_ex(("${CADDY_IP}", p)) == 0 else None`,
          ],
          40_000
        );
        expect(reach.status).toBe(0);
        // Nor on its own loopback.
        const inside = await docker(
          [
            'exec',
            names.caddy,
            'wget',
            '-q',
            '-O',
            '/dev/null',
            '-T',
            '3',
            'http://127.0.0.1:2019/config/',
          ],
          15_000
        );
        expect(inside.status).not.toBe(0);
        const published = await docker(['port', names.caddy], 15_000);
        expect(published.stdout).not.toContain('2019');
        // The directory is root's and 0700, so the runner cannot stat the socket in it. Read the
        // type and mode from a root container on the same mount, which can.
        const look = await client(
          [
            'run',
            '--rm',
            '-v',
            `${admin}:/admin`,
            PYTHON_IMAGE,
            'stat',
            '-c',
            '%F|%a',
            '/admin',
            '/admin/admin.sock',
          ],
          '',
          60_000
        );
        expect(look.status).toBe(0);
        const [dirLine, sockLine] = look.stdout.trim().split('\n');
        const [sockType, sockMode] = sockLine.split('|');
        const [, dirMode] = dirLine.split('|');
        expect(sockType).toBe('socket');
        expect(Number.parseInt(sockMode, 8) & 0o077).toBe(0);
        expect(Number.parseInt(dirMode, 8) & 0o077).toBe(0);
      },
      T
    );
  }
);
