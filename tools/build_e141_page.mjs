#!/usr/bin/env node
// Build a private, self-contained qualification page without any stock firmware.
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve, relative, sep, isAbsolute } from 'node:path';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = name => readFileSync(resolve(root, name), 'utf8').replaceAll('\r\n', '\n');
const [flag, out, ...extra] = process.argv.slice(2);
if (flag !== '--allow-unverified-candidate' || !out?.endsWith('.html') || extra.length) {
  throw new Error('Usage: node tools/build_e141_page.mjs --allow-unverified-candidate /private/path/e141.html');
}
const dest = relative(resolve(root, 'docs'), resolve(out));
if (!dest.startsWith('..' + sep) && !isAbsolute(dest)) {
  throw new Error('Keep the candidate outside the public docs directory');
}
const index = JSON.parse(read('docs/patches/index.json'));
const row = index.unsupported_regions_seeking_contributors.find(r => r.input.file === '705E141.dat');
const patch = JSON.parse(read('docs/patches/705E141_rb3_b5.json'));
const [hook, body] = patch.ops;
const payload = Buffer.from(body.hex, 'hex');
if (index.releases.some(r => r.input.file === '705E141.dat') ||
    patch.hardware_verified !== false || patch.bootloader_modified !== false ||
    patch.build_id !== 'RB3-DEDICATED-BACKUP-FINAL-E141-V5.1' ||
    patch.input.file !== '705E141.dat' || patch.output.file !== '705RB3B5.dat' ||
    patch.input.sha256 !== '707d40103806f15d757767c0859315200a58322b6f0e32a3e7c87d8467db74c6' ||
    patch.input.sha256 !== row.input.sha256 || patch.input.md5 !== row.input.md5 ||
    patch.output.sha256 !== row.port_status.candidate_output_sha256 ||
    patch.output.payload_sha256 !== row.port_status.candidate_payload_sha256 ||
    patch.ops.length !== 2 || Number(hook.at) !== 0x20071ea8 || hook.expected_orig_hex !== 'dfe9ffeb' ||
    hook.hex.length !== 8 || Number(body.at) !== 0x2036b000 || payload.length > 0x4000 ||
    createHash('sha256').update(payload).digest('hex') !== patch.output.payload_sha256 ||
    !payload.includes(patch.build_id)) {
  throw new Error('Refused an inconsistent E141 candidate');
}

// Resolve the small local module graph to data URLs for file:// workers.
function moduleURL(name) {
  const source = read('docs/js/' + name).replace(/from '\.\/(codec|md5)\.js'/g,
    (_, dep) => "from '" + moduleURL(dep + '.js') + "'");
  return 'data:text/javascript;base64,' + Buffer.from(source).toString('base64');
}
const html = read('tools/e141_offline.html')
  .replace('@@PATCH_JS@@', moduleURL('patch.js'))
  .replace('@@CODEC_JS@@', moduleURL('codec.js'))
  .replace('@@PATCH_JSON@@', () => JSON.stringify(patch).replaceAll('<', '\\u003c'))
  .replace('@@LICENSES@@', () => (read('LICENSE') + '\n' + read('THIRD_PARTY_NOTICES.md'))
    .replaceAll('&', '&amp;').replaceAll('<', '&lt;'));
writeFileSync(out, html, { flag: 'wx' });
console.log('E141 experimental offline page (no firmware included):', resolve(out));
