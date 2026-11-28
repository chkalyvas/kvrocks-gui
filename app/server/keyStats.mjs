// Key statistics: scans the keyspace once on the server (TYPE + size per key, pipelined)
// and groups keys into patterns, so the browser only receives the summary.

const SIZE_CMD = { string: 'strlen', hash: 'hlen', list: 'llen', set: 'scard', zset: 'zcard', stream: 'xlen' };
const BATCH = 1000;
const DISTINCT_LIMIT = 10; // a key segment with this many sibling values becomes "*"

// A segment that looks like an identifier becomes a wildcard, keeping a textual prefix:
// cve-2026-1234 -> cve-*, CWE-79 -> CWE-*, 2026-05 -> *, a UUID -> *
export function idSegment(s) {
  if (/^\d+$/.test(s) || /^\d{4}(-\d{2}){0,2}$/.test(s)) return '*';
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return '*';
  if (/\d/.test(s)) {
    const m = s.match(/^([A-Za-z_]+-)/);
    if (m) return `${m[1]}*`;
  }
  return s;
}

// Collapse segments that vary a lot between otherwise identical keys
// (microsoft:products, oracle:products, ... -> *:products). Segments that occur in fewer than
// RARE keys at their position are ignored when comparing keys, so vendor:product:vulnerabilities
// collapses even for vendors with a single product. Id prefixes (cve-*) and protected keys
// (matching the preset's index pattern) stay as they are.
const RARE = 3;
export function collapse(segs, protectedRows) {
  const keep = (s, i, k) => s[i].endsWith('*') || protectedRows[k];
  // ids without digits (cisco-sa-ise-inf-disc-lfwvccu): many values sharing a "word-" prefix
  const prefixes = new Map();
  segs.forEach((s, k) => s.forEach((v, i) => {
    const m = !v.endsWith('*') && !protectedRows[k] && v.match(/^([A-Za-z_]+-)/);
    if (!m) return;
    const c = `${s.length}|${i}|${m[1]}`;
    if (!prefixes.has(c)) prefixes.set(c, new Set());
    prefixes.get(c).add(v);
  }));
  segs.forEach((s, k) => s.forEach((v, i) => {
    const m = !v.endsWith('*') && !protectedRows[k] && v.match(/^([A-Za-z_]+-)/);
    if (m && prefixes.get(`${s.length}|${i}|${m[1]}`).size >= DISTINCT_LIMIT) s[i] = `${m[1]}*`;
  }));
  for (let pass = 0; pass < 2; pass++) {
    const counts = new Map();
    segs.forEach(s => s.forEach((v, i) => {
      const c = `${s.length}|${i}|${v}`;
      counts.set(c, (counts.get(c) || 0) + 1);
    }));
    const rare = (s, j) => s[j] !== '*' && counts.get(`${s.length}|${j}|${s[j]}`) < RARE;
    const maxLen = Math.max(0, ...segs.map(s => s.length));
    for (let i = maxLen - 1; i >= 0; i--) {
      const groups = new Map();
      segs.forEach((s, k) => {
        if (s.length < 2 || i >= s.length || keep(s, i, k)) return;
        const sig = `${s.length}|${s.map((x, j) => (j === i ? '\u0000' : rare(s, j) ? '\u0002' : x)).join('\u0001')}`;
        let g = groups.get(sig);
        if (!g) groups.set(sig, g = { values: new Set(), members: [] });
        g.values.add(s[i]);
        g.members.push(k);
      });
      for (const g of groups.values()) {
        if (g.values.size >= DISTINCT_LIMIT) g.members.forEach((k) => { segs[k][i] = '*'; });
      }
    }
  }
  return segs.map(s => s.join(':'));
}

async function scanNode(node, match, budget, out) {
  const stream = node.scanStream({ match, count: BATCH });
  let truncated = false;
  for await (const keys of stream) {
    if (!keys.length) continue;
    const batch = keys.slice(0, Math.max(0, budget - out.length));
    const types = await node.pipeline(batch.map(k => ['type', k])).exec();
    const typed = batch.map((key, i) => ({ key, type: types[i][1] || 'unknown' }));
    const sized = typed.filter(r => SIZE_CMD[r.type]);
    const sizes = await node.pipeline(sized.map(r => [SIZE_CMD[r.type], r.key])).exec();
    sized.forEach((r, i) => { r.size = Number(sizes[i][1]) || 0; });
    out.push(...typed);
    if (out.length >= budget) {
      truncated = true;
      stream.destroy();
      break;
    }
  }
  return truncated;
}

// indexPattern: regex (from a dataset preset) of the sorted sets to list as indexes;
// without it the largest sorted sets are listed.
const LARGEST_ZSETS = 50;
function indexRegex(src) {
  if (!src) return null;
  if (typeof src !== 'string' || src.length > 300) throw new Error('Invalid index pattern');
  return new RegExp(src);
}

export async function keyStats(client, { nid, match = '*', limit = 200000, indexPattern = '' } = {}) {
  const indexRe = indexRegex(indexPattern);
  const started = Date.now();
  let nodes = client.isCluster ? client.nodes('master') : [client];
  if (nid) nodes = nodes.filter(n => `${n.options.host}:${n.options.port}` === nid);
  if (!nodes.length) throw new Error('No node to scan');

  const max = Math.min(Math.max(Number(limit) || 200000, 100), 2000000);
  const records = [];
  let truncated = false;
  for (const node of nodes) {
    if (await scanNode(node, match || '*', max, records)) { truncated = true; break; }
  }

  // ---- totals
  const byType = {};
  records.forEach((r) => { byType[r.type] = (byType[r.type] || 0) + 1; });

  // ---- patterns
  const protectedRows = records.map(r => !!indexRe && indexRe.test(r.key));
  const names = collapse(records.map(r => r.key.split(':').map(idSegment)), protectedRows);
  const patterns = new Map();
  records.forEach((r, i) => {
    let p = patterns.get(names[i]);
    if (!p) patterns.set(names[i], p = { pattern: names[i], count: 0, types: {}, members: 0, samples: [], largest: null });
    p.count++;
    p.types[r.type] = (p.types[r.type] || 0) + 1;
    if (r.type !== 'string') p.members += r.size || 0;
    if (p.samples.length < 3) p.samples.push(r.key);
    if (r.size !== undefined && (!p.largest || r.size > p.largest.size)) p.largest = { key: r.key, size: r.size };
  });

  // ---- largest collections
  const largest = records.filter(r => r.type !== 'string' && r.size)
    .sort((a, b) => b.size - a.size).slice(0, 30);

  // ---- index sorted sets (preset pattern, sorted by name) or the largest sorted sets, with score range
  const indexes = indexRe
    ? records.filter(r => r.type === 'zset' && indexRe.test(r.key)).sort((a, b) => a.key.localeCompare(b.key))
    : records.filter(r => r.type === 'zset').sort((a, b) => b.size - a.size).slice(0, LARGEST_ZSETS);
  if (indexes.length) {
    const ranges = await Promise.all(indexes.map(r => Promise.all([
      client.zrange(r.key, 0, 0, 'WITHSCORES'),
      client.zrange(r.key, -1, -1, 'WITHSCORES'),
    ]).catch(() => [[], []])));
    indexes.forEach((r, i) => {
      const [lo, hi] = ranges[i];
      r.min = lo[1] !== undefined ? Number(lo[1]) : null;
      r.max = hi[1] !== undefined ? Number(hi[1]) : null;
      r.newest = hi[0];
    });
  }

  return {
    scanned: records.length,
    truncated,
    limit: max,
    match: match || '*',
    nodes: nodes.map(n => `${n.options.host}:${n.options.port}`),
    ms: Date.now() - started,
    byType,
    patterns: [...patterns.values()].sort((a, b) => b.count - a.count),
    largest,
    indexes,
    indexMode: indexRe ? 'pattern' : 'largest',
  };
}
