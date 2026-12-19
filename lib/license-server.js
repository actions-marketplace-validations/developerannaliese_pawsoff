'use strict';

// License key generation and verification.
// Keys are HMAC-signed JSON payloads: base64url(payload).base64url(signature)
// The signing secret is stored server-side only. The verification key ships
// with PawsOff so licenses can be checked offline.
//
// Flow:
//   1. Customer pays via Stripe → webhook calls generateLicense()
//   2. License key is emailed or returned in the checkout success page
//   3. Customer saves it to ~/.pawsoff/license.key
//   4. PawsOff checks it on every gated feature via requireFeature()

const crypto = require('crypto');

// In production, this comes from an environment variable on the license server.
// For development/testing, use a deterministic test secret.
const SIGNING_SECRET = process.env.PAWSOFF_LICENSE_SECRET || 'pawsoff-dev-signing-secret-do-not-use-in-production';

function generateLicense(opts) {
  const payload = {
    tier: opts.tier || 'pro',
    org: opts.org || null,
    orgId: opts.orgId || null,
    seats: opts.seats || 1,
    email: opts.email || null,
    stripeCustomerId: opts.stripeCustomerId || null,
    stripeSubscriptionId: opts.stripeSubscriptionId || null,
    issuedAt: new Date().toISOString(),
    expires: opts.expires || null, // null = never expires (until subscription cancelled)
  };

  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = crypto.createHmac('sha256', SIGNING_SECRET).update(payloadB64).digest('base64url');

  return {
    key: `${payloadB64}.${signature}`,
    payload,
  };
}

function verifyLicense(licenseKey) {
  if (!licenseKey || typeof licenseKey !== 'string') {
    return { valid: false, reason: 'empty' };
  }

  const parts = licenseKey.trim().split('.');
  if (parts.length !== 2) {
    return { valid: false, reason: 'malformed' };
  }

  const [payloadB64, signature] = parts;

  // Verify HMAC signature
  const expected = crypto.createHmac('sha256', SIGNING_SECRET).update(payloadB64).digest('base64url');
  if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
    return { valid: false, reason: 'invalid signature' };
  }

  // Decode payload
  let payload;
  try {
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString());
  } catch (e) {
    return { valid: false, reason: 'corrupt payload' };
  }

  // Check expiration
  if (payload.expires && new Date(payload.expires) < new Date()) {
    return { valid: false, reason: 'expired', payload };
  }

  return { valid: true, payload };
}

// Activate a license key: verify it and save to ~/.pawsoff/license.key
function activateLicense(licenseKey, env) {
  const result = verifyLicense(licenseKey);
  if (!result.valid) {
    return { activated: false, reason: result.reason };
  }

  const fs = require('fs');
  const path = require('path');
  const home = (env || process.env).PAWSOFF_HOME || path.join(require('os').homedir(), '.pawsoff');
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(home, 'license.key'), licenseKey.trim(), { mode: 0o600 });

  return {
    activated: true,
    tier: result.payload.tier,
    org: result.payload.org,
    expires: result.payload.expires,
  };
}

// Generate a trial license (14 days)
function generateTrialLicense(email) {
  const expires = new Date();
  expires.setDate(expires.getDate() + 14);
  return generateLicense({
    tier: 'pro',
    email,
    expires: expires.toISOString(),
  });
}

module.exports = { generateLicense, verifyLicense, activateLicense, generateTrialLicense };
