// Hand-off to the Windows host runner (tools/Invoke-C360HostTests.ps1, scheduled task on the Docker host, every 2 minutes).
// The container can't see Windows trust stores or run certutil, so it drops a request file; the runner on the
// host answers with a result file. Shared folder: data/tests (<repo>\data\tests on the host). No network
// listener, no remoting: just two folders.
import { mkdir, writeFile, readFile, readdir, stat, rename } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import path from 'node:path';

const ID = /^[0-9a-f-]{36}$/;

export function createHostQueue(dir) {
  const req = path.join(dir, 'requests'), res = path.join(dir, 'results');
  return {
    dir,
    async submit(payload) {
      await mkdir(req, { recursive: true });
      const id = randomUUID();
      const body = { id, requestedAt: new Date().toISOString(), ...payload };
      // Write then rename, so the runner (which only reads *.json) never sees a half-written file.
      await writeFile(path.join(req, `${id}.json.tmp`), JSON.stringify(body));
      await rename(path.join(req, `${id}.json.tmp`), path.join(req, `${id}.json`));
      return { id, state: 'queued' };
    },
    async result(id) {
      if (!ID.test(id)) return null;
      try { return { state: 'done', ...JSON.parse((await readFile(path.join(res, `${id}.json`), 'utf8')).replace(/^\uFEFF/, '')) }; } catch { /* not done */ }
      try { await stat(path.join(req, `${id}.json`)); return { id, state: 'queued' }; } catch { return null; }
    },
    // When did the runner last check in? (It touches results/.heartbeat each run.)
    async heartbeat() {
      try { const s = await stat(path.join(res, '.heartbeat')); return s.mtime.toISOString(); } catch { return null; }
    },
    async pending() {
      try { return (await readdir(req)).filter(f => f.endsWith('.json')).length; } catch { return 0; }
    }
  };
}
