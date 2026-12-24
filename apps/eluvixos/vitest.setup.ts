import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

if (!process.env.AXONWALL_STATE_DIR) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'axonwall-vitest-state-'));
  fs.writeFileSync(path.join(dir, '.password_changed'), 'vitest\n', 'utf8');
  process.env.AXONWALL_STATE_DIR = dir;
}
