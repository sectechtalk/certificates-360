// Reads collector envelopes (*.json) from the inbox folder. Bad files are reported, never fatal.
import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { validateEnvelope } from './model.mjs';

export async function loadInbox(dir) {
  const envelopes = [], rejected = [];
  let names = [];
  try { names = (await readdir(dir)).filter(n => n.toLowerCase().endsWith('.json')); }
  catch (err) { if (err.code !== 'ENOENT') throw err; }
  for (const name of names.sort()) {
    try {
      const text = (await readFile(path.join(dir, name), 'utf8')).replace(/^﻿/, '');   // PowerShell 5 writes a BOM
      const e = JSON.parse(text);
      const problems = validateEnvelope(e);
      if (problems.length) rejected.push({ file: name, problems }); else envelopes.push(e);
    } catch (err) { rejected.push({ file: name, problems: [err.message] }); }
  }
  return { envelopes, rejected };
}

// Cheap fingerprint of the inbox (names, sizes, modified times) for caching.
export async function inboxSignature(dir) {
  let names = [];
  try { names = (await readdir(dir)).filter(n => n.toLowerCase().endsWith('.json')).sort(); }
  catch (err) { if (err.code !== 'ENOENT') throw err; }
  const parts = await Promise.all(names.map(async n => { const s = await stat(path.join(dir, n)); return `${n}:${s.size}:${s.mtimeMs}`; }));
  return parts.join('|');
}
