'use strict';

// Certificate Authority for PawsOff's transparent proxy.
//
// Generates a local root CA and per-domain TLS certificates for intercepting
// AI API traffic. All keys and certs live in ~/.pawsoff/ca/ and never leave
// this machine. Uses Node.js crypto with minimal ASN.1 DER encoding — zero
// external dependencies.

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

// ── ASN.1 DER encoding ──────────────────────────────────────────────────
// Minimal encoder: only the tags and structures needed for X.509 v3 certs.

function derLen(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v >>>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

/** Wrap content bytes in a DER tag. */
function der(tag, ...parts) {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
}

const SEQ     = (...a) => der(0x30, ...a);
const SET     = (...a) => der(0x31, ...a);
const BOOL    = (v) => der(0x01, Buffer.from([v ? 0xff : 0x00]));
const NULL_   = Buffer.from([0x05, 0x00]);
const UTF8    = (s) => der(0x0c, Buffer.from(s, 'utf8'));
const OCTETS  = (buf) => der(0x04, buf);

function INT(value) {
  let buf;
  if (typeof value === 'number') {
    if (value === 0) { buf = Buffer.from([0]); }
    else {
      const bytes = [];
      let v = value;
      while (v > 0) { bytes.unshift(v & 0xff); v = Math.floor(v / 256); }
      buf = Buffer.from(bytes);
    }
  } else {
    buf = value; // Buffer
  }
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0]), buf]);
  return der(0x02, buf);
}

function BITS(buf) {
  return der(0x03, Buffer.from([0x00]), buf); // 0 unused bits
}

function OID(str) {
  const p = str.split('.').map(Number);
  const bytes = [40 * p[0] + p[1]];
  for (let i = 2; i < p.length; i++) {
    let n = p[i];
    if (n < 128) { bytes.push(n); continue; }
    const groups = [];
    while (n > 0) { groups.unshift(n & 0x7f); n >>>= 7; }
    for (let j = 0; j < groups.length - 1; j++) groups[j] |= 0x80;
    bytes.push(...groups);
  }
  return der(0x06, Buffer.from(bytes));
}

function UTCTIME(d) {
  // UTCTime: YYMMDDHHMMSSZ (13 chars)
  const iso = d.toISOString();             // "2026-12-09T10:30:00.000Z"
  const yy = iso.slice(2, 4);             // "26"
  const rest = iso.slice(5, 19).replace(/[-T:]/g, ''); // "1209103000"
  return der(0x17, Buffer.from(yy + rest + 'Z', 'ascii'));
}

const EXPLICIT = (n, ...a) => der(0xa0 | n, ...a);

// ── OID constants ────────────────────────────────────────────────────────

const SHA256_RSA = '1.2.840.113549.1.1.11';
const OID_CN     = '2.5.4.3';
const OID_O      = '2.5.4.10';
const EXT_BASIC  = '2.5.29.19';
const EXT_KU     = '2.5.29.15';
const EXT_SAN    = '2.5.29.17';
const EXT_SKI    = '2.5.29.14';
const EXT_AKI    = '2.5.29.35';

const SIG_ALG = SEQ(OID(SHA256_RSA), NULL_);

// ── Certificate helpers ──────────────────────────────────────────────────

function rdnName(cn, org) {
  const rdns = [];
  if (org) rdns.push(SET(SEQ(OID(OID_O), UTF8(org))));
  rdns.push(SET(SEQ(OID(OID_CN), UTF8(cn))));
  return SEQ(...rdns);
}

/** Build a single X.509v3 extension. */
function ext(oid, critical, value) {
  const parts = [OID(oid)];
  if (critical) parts.push(BOOL(true));
  parts.push(OCTETS(value));
  return SEQ(...parts);
}

/** Extract raw public key bits from SPKI DER and return their SHA-1 hash (SKI). */
function publicKeyHash(spkiDer) {
  let off = 0;
  const readLen = () => {
    const first = spkiDer[off++];
    if (first < 0x80) return first;
    let n = 0;
    const count = first & 0x7f;
    for (let i = 0; i < count; i++) n = (n << 8) | spkiDer[off++];
    return n;
  };
  // Skip outer SEQUENCE tag + length
  off++; readLen();
  // Skip AlgorithmIdentifier (SEQUENCE)
  off++; const algLen = readLen(); off += algLen;
  // BIT STRING: tag, length, unused-bits byte, then the key bytes
  off++; const bitsLen = readLen();
  off++; // skip unused-bits byte (0x00)
  const keyBytes = spkiDer.slice(off, off + bitsLen - 1);
  return crypto.createHash('sha1').update(keyBytes).digest();
}

function toPEM(label, derBuf) {
  const b64 = derBuf.toString('base64');
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

// ── Certificate builder ──────────────────────────────────────────────────

function buildCert({ serial, issuer, subject, notBefore, notAfter, pubSpki, extensions, signerKey }) {
  const tbs = SEQ(
    EXPLICIT(0, INT(2)),                             // version: v3
    INT(serial),                                     // serialNumber
    SIG_ALG,                                         // signature algorithm
    issuer,                                          // issuer DN
    SEQ(UTCTIME(notBefore), UTCTIME(notAfter)),      // validity
    subject,                                         // subject DN
    pubSpki,                                         // subjectPublicKeyInfo (raw DER)
    EXPLICIT(3, SEQ(...extensions))                  // v3 extensions
  );
  const sig = crypto.sign('sha256', tbs, signerKey);
  return SEQ(tbs, SIG_ALG, BITS(sig));
}

// ── Paths ────────────────────────────────────────────────────────────────

const CA_DIR  = path.join(require('./redact').pawsoffHome(), 'ca');
const CA_CERT = path.join(CA_DIR, 'pawsoff-ca.crt');
const CA_KEY  = path.join(CA_DIR, 'pawsoff-ca.key');

// ── CA generation ────────────────────────────────────────────────────────

function generateCA() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f; // ensure positive integer

  const now    = new Date();
  const expiry = new Date(now);
  expiry.setFullYear(expiry.getFullYear() + 10);

  const name = rdnName('PawsOff Local CA', 'PawsOff');
  const ski  = publicKeyHash(publicKey);

  // Key Usage: keyCertSign (bit 5 = 0x04) + cRLSign (bit 6 = 0x02) → 0x06, 1 unused bit
  const certDer = buildCert({
    serial,
    issuer:  name,
    subject: name,
    notBefore: now,
    notAfter:  expiry,
    pubSpki: publicKey,
    extensions: [
      ext(EXT_BASIC, true, SEQ(BOOL(true))),                // CA:TRUE
      ext(EXT_KU,    true, der(0x03, Buffer.from([1, 0x06]))), // keyCertSign + cRLSign
      ext(EXT_SKI,   false, OCTETS(ski)),
    ],
    signerKey: privateKey,
  });

  const certPem = toPEM('CERTIFICATE', certDer);
  fs.mkdirSync(CA_DIR, { recursive: true, mode: 0o700 });
  fs.writeFileSync(CA_CERT, certPem, { mode: 0o644 });
  fs.writeFileSync(CA_KEY, privateKey, { mode: 0o600 });

  return { cert: certPem, key: privateKey, certPath: CA_CERT, ski };
}

/** Load existing CA or generate a new one. */
function ensureCA() {
  if (fs.existsSync(CA_CERT) && fs.existsSync(CA_KEY)) {
    const cert = fs.readFileSync(CA_CERT, 'utf8');
    const key  = fs.readFileSync(CA_KEY, 'utf8');
    const pubDer = crypto.createPublicKey(key).export({ type: 'spki', format: 'der' });
    return { cert, key, certPath: CA_CERT, ski: publicKeyHash(pubDer) };
  }
  return generateCA();
}

// ── Host certificate generation ──────────────────────────────────────────

const hostCertCache = new Map();

/** Generate (or return cached) TLS cert for a hostname, signed by our CA. */
function getHostCert(hostname, caData) {
  if (hostCertCache.has(hostname)) return hostCertCache.get(hostname);
  const result = generateHostCert(hostname, caData);
  hostCertCache.set(hostname, result);
  return result;
}

function generateHostCert(hostname, caData) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding:  { type: 'spki',  format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;

  const now    = new Date();
  const expiry = new Date(now);
  expiry.setFullYear(expiry.getFullYear() + 1);

  const issuerName  = rdnName('PawsOff Local CA', 'PawsOff');
  const subjectName = rdnName(hostname);
  const hostSki     = publicKeyHash(publicKey);

  // SAN: dNSName (context tag [2] implicit)
  const sanValue = SEQ(der(0x82, Buffer.from(hostname, 'ascii')));

  // Key Usage: digitalSignature (bit 0 = 0x80) + keyEncipherment (bit 2 = 0x20) → 0xa0, 5 unused bits
  const certDer = buildCert({
    serial,
    issuer:  issuerName,
    subject: subjectName,
    notBefore: now,
    notAfter:  expiry,
    pubSpki: publicKey,
    extensions: [
      ext(EXT_BASIC, true,  SEQ(BOOL(false))),                   // CA:FALSE
      ext(EXT_KU,    true,  der(0x03, Buffer.from([5, 0xa0]))),  // digitalSignature + keyEncipherment
      ext(EXT_SAN,   false, sanValue),                           // SAN: dNSName
      ext(EXT_SKI,   false, OCTETS(hostSki)),
      ext(EXT_AKI,   false, SEQ(der(0x80, caData.ski))),         // AKI → CA's SKI
    ],
    signerKey: caData.key,
  });

  return { cert: toPEM('CERTIFICATE', certDer), key: privateKey };
}

// ── macOS Keychain management ────────────────────────────────────────────

function trustCA() {
  const caData = ensureCA();
  try {
    // -d: admin cert store (system-wide). -r trustRoot: trust as root CA.
    // This will prompt for the admin password via the macOS UI.
    execFileSync('security', [
      'add-trusted-cert', '-d', '-r', 'trustRoot',
      '-k', '/Library/Keychains/System.keychain',
      caData.certPath,
    ], { stdio: 'inherit' });
    return { ok: true };
  } catch (e) {
    return {
      ok: false,
      error: e.message,
      hint: `Try: sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "${caData.certPath}"`,
    };
  }
}

function untrustCA() {
  if (!fs.existsSync(CA_CERT)) return { ok: true };
  try {
    execFileSync('security', [
      'remove-trusted-cert', '-d', CA_CERT,
    ], { stdio: 'inherit' });
    return { ok: true };
  } catch (e) {
    return {
      ok: false,
      error: e.message,
      hint: `Try: sudo security remove-trusted-cert -d "${CA_CERT}"`,
    };
  }
}

function isTrusted() {
  if (!fs.existsSync(CA_CERT)) return false;
  try {
    const out = execFileSync('security', [
      'find-certificate', '-c', 'PawsOff Local CA', '-a', '-Z',
    ], { stdio: 'pipe' }).toString();
    return out.includes('PawsOff');
  } catch {
    return false;
  }
}

module.exports = {
  ensureCA, getHostCert, generateHostCert,
  trustCA, untrustCA, isTrusted,
  CA_CERT, CA_KEY, CA_DIR,
};
