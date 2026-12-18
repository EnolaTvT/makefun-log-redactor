// Fastest Log Secret Redactor: mask API keys, emails, then card numbers,
// in the brief's exact order, leaving every other byte untouched.
//
// The input is valid UTF-8 and every pattern character is ASCII, so the
// program works on the raw bytes decoded as latin1: each byte becomes the
// code point of the same value, bytes >= 0x80 are non-word characters to
// the patterns exactly as the decoded non-ASCII characters are, and
// re-encoding as latin1 restores the untouched bytes exactly. That skips
// UTF-8 decode/encode of up to 4 MiB.
//
// Keys and cards use the brief's own regular expressions: V8's engine
// scans them faster than a hand-written loop. The email pattern is the
// slow one -- its local part backtracks at every word character -- so
// emails are matched by a scanner with identical semantics: for each
// '@', the local part is the maximal run of local characters ending
// there, and the domain match ends at the last dot that still has two
// or more letters after it (the greedy domain part giving back as
// little as possible), followed by all consecutive letters.
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';

const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-') LOCAL[c.charCodeAt(0)] = 1;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-') DOMAIN[c.charCodeAt(0)] = 1;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz') LETTER[c.charCodeAt(0)] = 1;

function redactEmails(s) {
  let pos = s.indexOf('@');
  if (pos < 0) return s;
  const parts = [];
  let cursor = 0; // s[0..cursor) is already copied into parts
  while (pos >= 0) {
    let ls = pos;
    while (ls > cursor && LOCAL[s.charCodeAt(ls - 1)]) ls--;
    if (ls === pos) { pos = s.indexOf('@', pos + 1); continue; }
    let de = pos + 1;
    while (de < s.length && DOMAIN[s.charCodeAt(de)]) de++;
    let dot = -1;
    for (let i = de - 1; i >= pos + 2; i--) {
      if (s.charCodeAt(i) === 46 && LETTER[s.charCodeAt(i + 1)] && LETTER[s.charCodeAt(i + 2)]) { dot = i; break; }
    }
    if (dot < 0) { pos = s.indexOf('@', pos + 1); continue; }
    let te = dot + 1;
    while (te < s.length && LETTER[s.charCodeAt(te)]) te++;
    parts.push(s.slice(cursor, ls), '[EMAIL]');
    cursor = te;
    pos = s.indexOf('@', cursor);
  }
  if (parts.length === 0) return s;
  parts.push(s.slice(cursor));
  return parts.join('');
}

const name = readdirSync('/input').sort()[0];
let text = readFileSync('/input/' + name, 'latin1');
// Cheap presence guards: on a log with no keys or no digit run they skip
// a full regex scan; on a dense log they find a hit almost at once.
if (text.includes('sk_') || text.includes('pk_') || text.includes('mfk_')) {
  text = text.replace(/(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');
}
text = redactEmails(text);
if (/\d{4}/.test(text)) {
  text = text.replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');
}
mkdirSync('/output', { recursive: true });
const dot = name.lastIndexOf('.');
writeFileSync('/output/' + (dot > 0 ? name.slice(0, dot) : name) + '.out', Buffer.from(text, 'latin1'));
