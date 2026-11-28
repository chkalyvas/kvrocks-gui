import test from 'node:test';
import assert from 'node:assert/strict';
import { idSegment, collapse } from '../server/keyStats.mjs';

const patterns = (keys, protectedRows = keys.map(() => false)) =>
  collapse(keys.map(k => k.split(':').map(idSegment)), protectedRows);

test('numbers, dates and UUIDs become *', () => {
  assert.equal(idSegment('12345'), '*');
  assert.equal(idSegment('2026'), '*');
  assert.equal(idSegment('2026-05'), '*');
  assert.equal(idSegment('2026-05-01'), '*');
  assert.equal(idSegment('123e4567-e89b-12d3-a456-426614174000'), '*');
  assert.equal(idSegment('123E4567-E89B-12D3-A456-426614174000'), '*');
});

test('word-123 keeps its prefix, words without digits stay', () => {
  assert.equal(idSegment('cve-2026-1234'), 'cve-*');
  assert.equal(idSegment('CWE-79'), 'CWE-*');
  assert.equal(idSegment('products'), 'products');
  assert.equal(idSegment('cisco-sa-ise'), 'cisco-sa-ise');
});

test('ten sibling values collapse a segment', () => {
  const keys = Array.from({ length: 10 }, (_, i) => `vendor${String.fromCharCode(97 + i)}:products`);
  assert.deepEqual([...new Set(patterns(keys))], ['*:products']);
});

test('nine sibling values do not collapse a segment', () => {
  const keys = Array.from({ length: 9 }, (_, i) => `vendor${String.fromCharCode(97 + i)}:products`);
  assert.deepEqual(patterns(keys), keys);
});

test('segments of protected keys are kept', () => {
  const keys = Array.from({ length: 10 }, (_, i) => `vendor${String.fromCharCode(97 + i)}:products`);
  assert.deepEqual(patterns(keys, keys.map(() => true)), keys);
});
