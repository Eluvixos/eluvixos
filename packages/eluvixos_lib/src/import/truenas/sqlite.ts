import type { ImportReport } from '../types.js';
import { buildTruenasReport } from './index.js';
import {
  assertSafeInputPath,
  extractFreenasDbFromTar,
  isSqliteFile,
  loadTruenasSqliteSource,
  readTruenasSqliteDb,
} from './sqlite-reader.js';

export {
  assertSafeInputPath,
  extractFreenasDbFromTar,
  isSqliteFile,
  loadTruenasSqliteSource,
  readTruenasSqliteDb,
};

/**
 * Node-only entry point: import a TrueNAS `freenas-v1.db` SQLite database file
 * (or a `.tar`/`.tar.gz` backup archive containing `freenas-v1.db`) strictly
 * read-only into an `ImportReport` with typed `core-nas` `DesiredState`.
 */
export function importTruenasSqliteFile(filePath: string): ImportReport {
  const data = loadTruenasSqliteSource(filePath);
  const lower = filePath.toLowerCase();
  const isArchive = lower.endsWith('.tar') || lower.endsWith('.tar.gz') || lower.endsWith('.tgz');
  return buildTruenasReport(
    data,
    null,
    isArchive ? 'TrueNAS Backup Archive (freenas-v1.db)' : 'TrueNAS SQLite Database (freenas-v1.db)',
  );
}
