// Saves targets (sites waiting for or holding proof of ownership) and scans.
// Uses Supabase when it is configured, otherwise JSON files in the data folder, so the app
// also runs on a laptop with no database at all.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createClient } from '@supabase/supabase-js';
import config from './config.js';

const TABLES = { targets: 'ss_targets', scans: 'ss_scans' };
const now = () => new Date().toISOString();
export const newId = () => crypto.randomUUID();

/* ---------- File store ---------- */
class FileStore {
  constructor(dir) {
    this.dir = dir;
    this.cache = {};
  }
  file(name) {
    return path.join(this.dir, `${name}.json`);
  }
  load(name) {
    if (!this.cache[name]) {
      try {
        this.cache[name] = JSON.parse(fs.readFileSync(this.file(name), 'utf8'));
      } catch {
        this.cache[name] = [];
      }
    }
    return this.cache[name];
  }
  save(name) {
    fs.mkdirSync(this.dir, { recursive: true });
    const tmp = `${this.file(name)}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.cache[name]));
    fs.renameSync(tmp, this.file(name));
  }
  async insert(name, row) {
    const full = { id: newId(), created_at: now(), ...row };
    this.load(name).push(full);
    this.save(name);
    return structuredClone(full);
  }
  async get(name, id) {
    const row = this.load(name).find((r) => r.id === id);
    return row ? structuredClone(row) : null;
  }
  async update(name, id, patch) {
    const row = this.load(name).find((r) => r.id === id);
    if (!row) return null;
    Object.assign(row, patch);
    this.save(name);
    return structuredClone(row);
  }
  async remove(name, filter) {
    this.cache[name] = this.load(name).filter((r) => !Object.entries(filter).every(([k, v]) => r[k] === v));
    this.save(name);
  }
  async list(name, filter = {}, { order = 'created_at', ascending = false, limit = 200, since, columns } = {}) {
    let rows = this.load(name).filter((r) => Object.entries(filter).every(([k, v]) => r[k] === v));
    if (since) rows = rows.filter((r) => r.created_at >= since);
    rows.sort((a, b) => (a[order] < b[order] ? -1 : 1) * (ascending ? 1 : -1));
    rows = rows.slice(0, limit);
    if (columns && columns !== '*') {
      const keep = columns.split(',');
      rows = rows.map((r) => Object.fromEntries(keep.map((k) => [k, r[k]])));
    }
    return structuredClone(rows);
  }
  async lease(name, id, ms) {
    const row = this.load(name).find((r) => r.id === id);
    if (!row) return false;
    if (row.lease_until && row.lease_until > now()) return false;
    row.lease_until = new Date(Date.now() + ms).toISOString();
    this.save(name);
    return true;
  }
}

/* ---------- Supabase store ---------- */
class SupabaseStore {
  constructor(url, key) {
    this.db = createClient(url, key, { auth: { persistSession: false } });
  }
  table(name) {
    return this.db.from(TABLES[name]);
  }
  static check({ data, error }) {
    if (error) throw new Error(`Database: ${error.message}`);
    return data;
  }
  async insert(name, row) {
    return SupabaseStore.check(await this.table(name).insert(row).select().single());
  }
  async get(name, id) {
    return SupabaseStore.check(await this.table(name).select('*').eq('id', id).maybeSingle());
  }
  async update(name, id, patch) {
    return SupabaseStore.check(await this.table(name).update(patch).eq('id', id).select('*').maybeSingle());
  }
  async remove(name, filter) {
    let q = this.table(name).delete();
    for (const [k, v] of Object.entries(filter)) q = q.eq(k, v);
    SupabaseStore.check(await q);
  }
  async list(name, filter = {}, { order = 'created_at', ascending = false, limit = 200, since, columns = '*' } = {}) {
    let q = this.table(name).select(columns);
    for (const [k, v] of Object.entries(filter)) q = q.eq(k, v);
    if (since) q = q.gte('created_at', since);
    return SupabaseStore.check(await q.order(order, { ascending }).limit(limit));
  }
  async lease(name, id, ms) {
    const until = new Date(Date.now() + ms).toISOString();
    const data = SupabaseStore.check(
      await this.table(name).update({ lease_until: until }).eq('id', id).or(`lease_until.is.null,lease_until.lt.${now()}`).select('id'),
    );
    return data.length > 0;
  }
}

let backend = null;
export function useStore(custom) {
  backend = custom;
}
function db() {
  if (!backend) {
    backend =
      config.supabase.url && config.supabase.secretKey
        ? new SupabaseStore(config.supabase.url, config.supabase.secretKey)
        : new FileStore(config.dataDir);
  }
  return backend;
}
export function fileStore(dir) {
  return new FileStore(dir);
}

export const targets = {
  create: (row) => db().insert('targets', { ...row, updated_at: now() }),
  get: (id) => db().get('targets', id),
  update: (id, patch) => db().update('targets', id, { ...patch, updated_at: now() }),
  list: (filter = {}) => db().list('targets', filter, { limit: 50 }),
  remove: (id) => db().remove('targets', { id }),
};

// The list view leaves out the heavy columns.
const SCAN_LIST = 'id,created_at,updated_at,host,url,status,step,visitor,summary,counts,featured,error';

export const scans = {
  create: (row) => db().insert('scans', { ...row, updated_at: now() }),
  get: (id) => db().get('scans', id),
  update: (id, patch) => db().update('scans', id, { ...patch, updated_at: now() }),
  list: (filter = {}, opts = {}) => db().list('scans', filter, { limit: 60, columns: SCAN_LIST, ...opts }),
  countSince: async (filter, since) => (await db().list('scans', filter, { since, limit: 1000, columns: 'id' })).length,
  lease: (id, ms = 280_000) => db().lease('scans', id, ms),
  release: (id) => db().update('scans', id, { lease_until: null }),
  remove: (id) => db().remove('scans', { id }),
};
