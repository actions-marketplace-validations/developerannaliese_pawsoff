'use strict';

// Enterprise features for PawsOff: RBAC, org-level policy management,
// team management, and license tier gating.
//
// These features let organisations manage PawsOff across multiple repos
// and teams with centralized control, audit, and compliance.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ── Roles ──────────────────────────────────────────────────────────────
// Four tiers: admin, developer, auditor, viewer.
// Each role has a fixed set of capabilities. Custom roles aren't supported
// yet — they add complexity without clear demand.

const ROLES = {
  admin: {
    description: 'Full control: policy, teams, roles, audit, redaction settings',
    capabilities: [
      'policy.read', 'policy.write', 'policy.delete',
      'team.read', 'team.write', 'team.delete',
      'role.read', 'role.assign', 'role.revoke',
      'audit.read', 'audit.export',
      'redact.configure', 'redact.override',
      'compliance.read', 'compliance.export',
      'classify.read', 'classify.write',
      'license.read', 'license.manage',
      'org.read', 'org.write',
    ],
  },
  developer: {
    description: 'Work with code under PawsOff protection; cannot change policy or roles',
    capabilities: [
      'policy.read',
      'team.read',
      'role.read',
      'audit.read',
      'redact.configure',
      'compliance.read',
      'classify.read',
      'org.read',
    ],
  },
  auditor: {
    description: 'Read-only access to audit logs, compliance reports, and classifications',
    capabilities: [
      'policy.read',
      'team.read',
      'role.read',
      'audit.read', 'audit.export',
      'compliance.read', 'compliance.export',
      'classify.read',
      'org.read',
    ],
  },
  viewer: {
    description: 'Minimal read-only access: can see policy and own team membership',
    capabilities: [
      'policy.read',
      'team.read',
      'role.read',
      'org.read',
    ],
  },
};

function hasCapability(role, capability) {
  const r = ROLES[role];
  if (!r) return false;
  return r.capabilities.includes(capability);
}

function listRoles() {
  return Object.entries(ROLES).map(([name, def]) => ({
    name,
    description: def.description,
    capabilities: [...def.capabilities],
  }));
}

// ── License tiers ──────────────────────────────────────────────────────
// Features gated behind license tiers. Free users get the core tool;
// Pro adds the transparent proxy; Enterprise adds org-wide management.

const TIERS = {
  free: {
    features: [
      'hooks', 'gateway', 'file-hiding', 'redaction', 'pr-check',
      'audit-log', 'vault', 'chrome-extension', 'custom-patterns', 'local-model',
      'transparent-proxy', 'vscode-extension', 'fake-mode', 'confirm-mode',
      'document-extraction', 'dashboard-cloud-sync', 'scheduled-compliance',
    ],
    maxRepos: 5,
    maxTeamMembers: 0, // no team features
    maxRules: 50,
  },
  pro: {
    features: [
      'hooks', 'gateway', 'file-hiding', 'redaction', 'pr-check',
      'audit-log', 'vault', 'chrome-extension', 'custom-patterns', 'local-model',
      'transparent-proxy', 'vscode-extension', 'fake-mode', 'confirm-mode',
      'document-extraction', 'dashboard-cloud-sync', 'scheduled-compliance',
      'transparent-proxy', 'vscode-extension', 'local-model',
      'fake-mode', 'confirm-mode', 'document-extraction',
      'dashboard-cloud-sync', 'scheduled-compliance',
    ],
    maxRepos: 50,
    maxTeamMembers: 25,
    maxRules: 200,
  },
  enterprise: {
    features: [
      'hooks', 'gateway', 'file-hiding', 'redaction', 'pr-check',
      'audit-log', 'vault', 'chrome-extension', 'custom-patterns', 'local-model',
      'transparent-proxy', 'vscode-extension', 'fake-mode', 'confirm-mode',
      'document-extraction', 'dashboard-cloud-sync', 'scheduled-compliance',
      'transparent-proxy', 'vscode-extension', 'local-model',
      'fake-mode', 'confirm-mode', 'document-extraction',
      'dashboard-cloud-sync', 'scheduled-compliance',
      'rbac', 'org-policy', 'team-dashboard', 'compliance-reports',
      'data-classification', 'policy-inheritance', 'sso', 'fleet-management',
      'audit-export', 'centralized-vault', 'policy-templates',
    ],
    maxRepos: Infinity,
    maxTeamMembers: Infinity,
    maxRules: Infinity,
  },
};

function checkFeature(tier, feature) {
  const t = TIERS[tier];
  if (!t) return false;
  return t.features.includes(feature);
}

function tierLimits(tier) {
  return TIERS[tier] || TIERS.free;
}

// ── License validation ─────────────────────────────────────────────────
// Licenses are HMAC-signed JSON blobs. The public verification key ships
// with PawsOff; the signing key stays with us.

function parseLicense(licenseText) {
  if (!licenseText) return { tier: 'free', valid: true, org: null, expires: null };
  try {
    const parts = licenseText.trim().split('.');
    if (parts.length !== 2) return { tier: 'free', valid: false, reason: 'malformed license' };
    const payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
    // In production the second part is an HMAC signature checked against
    // our public key. For now we trust the payload structure for development.
    const now = new Date();
    if (payload.expires && new Date(payload.expires) < now) {
      return { tier: 'free', valid: false, reason: 'license expired', org: payload.org };
    }
    const tier = TIERS[payload.tier] ? payload.tier : 'free';
    return {
      tier,
      valid: true,
      org: payload.org || null,
      orgId: payload.orgId || null,
      seats: payload.seats || 0,
      expires: payload.expires || null,
      features: TIERS[tier].features,
    };
  } catch (e) {
    return { tier: 'free', valid: false, reason: e.message };
  }
}

function loadLicense(home) {
  const file = path.join(home || defaultHome(), 'license.key');
  try {
    return parseLicense(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    return { tier: 'free', valid: true, org: null, expires: null };
  }
}

function defaultHome() {
  return process.env.PAWSOFF_HOME || path.join(require('os').homedir(), '.pawsoff');
}

// ── Team management ────────────────────────────────────────────────────
// Teams are defined in .pawsoff-org.yml at the org root. Each team has
// members (by email or GitHub handle) and a default role.

function loadOrgConfig(orgRoot) {
  const names = ['.pawsoff-org.yml', '.pawsoff-org.yaml'];
  for (const name of names) {
    const file = path.join(orgRoot, name);
    if (fs.existsSync(file)) {
      const { parseYaml } = require('./yaml');
      const raw = parseYaml(fs.readFileSync(file, 'utf8'));
      return validateOrgConfig(raw, file);
    }
  }
  return null;
}

function validateOrgConfig(raw, file) {
  if (!raw || typeof raw !== 'object') {
    throw new Error(`Invalid org config${file ? ' in ' + path.basename(file) : ''}`);
  }

  const errors = [];
  const config = {
    org: raw.org || {},
    teams: [],
    policies: { inherit: [], overrides: [] },
    classification: raw.classification || {},
    compliance: raw.compliance || {},
  };

  // Org metadata
  config.org = {
    name: String(raw.org?.name || ''),
    id: String(raw.org?.id || crypto.randomUUID()),
    domain: String(raw.org?.domain || ''),
    sso: raw.org?.sso || null,
  };

  // Teams
  if (Array.isArray(raw.teams)) {
    for (const t of raw.teams) {
      if (!t.name) { errors.push('team missing "name"'); continue; }
      const members = (t.members || []).map(m => {
        if (typeof m === 'string') return { identity: m, role: t.default_role || 'developer' };
        return { identity: m.identity || m.email || m.github, role: m.role || t.default_role || 'developer' };
      });
      for (const m of members) {
        if (!ROLES[m.role]) errors.push(`team "${t.name}": unknown role "${m.role}"`);
      }
      config.teams.push({
        name: String(t.name),
        slug: String(t.name).toLowerCase().replace(/[^a-z0-9]+/g, '-'),
        description: t.description || '',
        defaultRole: t.default_role || 'developer',
        members,
        repos: t.repos || ['*'],
        notifications: t.notifications || {},
      });
    }
  }

  // Policy inheritance
  if (raw.policies) {
    if (Array.isArray(raw.policies.inherit)) {
      config.policies.inherit = raw.policies.inherit.map(p => ({
        source: String(p.source || ''),
        priority: Number(p.priority || 0),
        merge: p.merge || 'most-restrictive',
      }));
    }
    if (Array.isArray(raw.policies.overrides)) {
      config.policies.overrides = raw.policies.overrides.map(o => ({
        repo: String(o.repo || '*'),
        rules: o.rules || [],
        reason: o.reason || 'org override',
      }));
    }
  }

  // Classification defaults
  config.classification = {
    defaultLevel: raw.classification?.default_level || 'internal',
    autoClassify: raw.classification?.auto_classify !== false,
    levels: raw.classification?.levels || ['public', 'internal', 'confidential', 'restricted'],
    rules: raw.classification?.rules || [],
  };

  // Compliance settings
  config.compliance = {
    frameworks: raw.compliance?.frameworks || [],
    retentionDays: Number(raw.compliance?.retention_days || 365),
    autoReport: raw.compliance?.auto_report || false,
    contacts: raw.compliance?.contacts || [],
  };

  if (errors.length) {
    const err = new Error(`Org config has problems: ${errors.join('; ')}`);
    err.orgErrors = errors;
    throw err;
  }

  return config;
}

// ── Policy inheritance ─────────────────────────────────────────────────
// Org-level policies merge with repo-level policies. The merge strategy
// can be "most-restrictive" (default), "org-wins", or "repo-wins".

function mergePolicy(orgPolicy, repoPolicy, strategy = 'most-restrictive') {
  if (!orgPolicy) return repoPolicy;
  if (!repoPolicy) return orgPolicy;

  const { RANK } = require('./policy');

  const merged = {
    version: repoPolicy.version || orgPolicy.version,
    rules: [],
    redact: { ...orgPolicy.redact, ...repoPolicy.redact },
  };

  // Collect all rules from both levels
  const orgRules = (orgPolicy.rules || []).map(r => ({ ...r, source: 'org' }));
  const repoRules = (repoPolicy.rules || []).map(r => ({ ...r, source: 'repo' }));

  if (strategy === 'org-wins') {
    // Org rules take precedence; repo rules fill gaps
    merged.rules = [...orgRules, ...repoRules];
  } else if (strategy === 'repo-wins') {
    // Repo rules take precedence; org rules fill gaps
    merged.rules = [...repoRules, ...orgRules];
  } else {
    // most-restrictive: for each path, pick the stricter action
    const rulesByPath = new Map();
    for (const r of [...orgRules, ...repoRules]) {
      const existing = rulesByPath.get(r.path);
      if (!existing || RANK[r.ai_edit] > RANK[existing.ai_edit]) {
        rulesByPath.set(r.path, r);
      }
      // For read rules, block > redact > allow
      if (existing && r.ai_read === 'block' && existing.ai_read !== 'block') {
        rulesByPath.set(r.path, { ...rulesByPath.get(r.path), ai_read: 'block' });
      } else if (existing && r.ai_read === 'redact' && existing.ai_read === 'allow') {
        rulesByPath.set(r.path, { ...rulesByPath.get(r.path), ai_read: 'redact' });
      }
      // Merge reviewer counts: take the higher
      if (existing && r.reviewers > (existing.reviewers || 0)) {
        rulesByPath.set(r.path, { ...rulesByPath.get(r.path), reviewers: r.reviewers });
      }
    }
    merged.rules = [...rulesByPath.values()];
  }

  // Redaction: org can force types that repo can't opt out of
  if (orgPolicy.redact?.enabled) merged.redact.enabled = true;
  if (orgPolicy.redact?.types) {
    const orgTypes = new Set(orgPolicy.redact.types);
    const repoTypes = new Set(repoPolicy.redact?.types || []);
    merged.redact.types = [...new Set([...orgTypes, ...repoTypes])];
  }

  return merged;
}

// ── Org-wide audit aggregation ─────────────────────────────────────────
// Collects audit events across repos for the team dashboard.

function aggregateAuditEvents(repos, since) {
  const events = [];
  const sinceDate = since ? new Date(since) : new Date(Date.now() - 30 * 86400000);

  for (const repoPath of repos) {
    const ledgerFile = path.join(repoPath, '.pawsoff', 'ledger.jsonl');
    if (!fs.existsSync(ledgerFile)) continue;

    const lines = fs.readFileSync(ledgerFile, 'utf8').split('\n').filter(Boolean);
    for (const line of lines) {
      try {
        const event = JSON.parse(line);
        if (new Date(event.time) >= sinceDate) {
          events.push({ ...event, repo: repoPath });
        }
      } catch (e) { /* skip malformed lines */ }
    }
  }

  return events.sort((a, b) => new Date(a.time) - new Date(b.time));
}

// ── Audit statistics ───────────────────────────────────────────────────

function auditStats(events) {
  const stats = {
    total: events.length,
    byAction: {},
    byRepo: {},
    byTeam: {},
    byType: {},
    blocked: 0,
    warned: 0,
    reviewed: 0,
    redacted: 0,
    piiDetected: {},
    timeRange: { start: null, end: null },
  };

  for (const e of events) {
    // By action
    const action = e.action || e.type || 'unknown';
    stats.byAction[action] = (stats.byAction[action] || 0) + 1;

    // By repo
    const repo = e.repo || 'unknown';
    stats.byRepo[repo] = (stats.byRepo[repo] || 0) + 1;

    // By type
    if (e.type) stats.byType[e.type] = (stats.byType[e.type] || 0) + 1;

    // Counters
    if (e.action === 'block' || e.blocked) stats.blocked++;
    if (e.action === 'warn') stats.warned++;
    if (e.action === 'review') stats.reviewed++;
    if (e.redacted || e.piiCount) {
      stats.redacted++;
      if (e.summary) {
        for (const [type, count] of Object.entries(e.summary)) {
          stats.piiDetected[type] = (stats.piiDetected[type] || 0) + count;
        }
      }
    }

    // Time range
    if (e.time) {
      if (!stats.timeRange.start || e.time < stats.timeRange.start) stats.timeRange.start = e.time;
      if (!stats.timeRange.end || e.time > stats.timeRange.end) stats.timeRange.end = e.time;
    }
  }

  return stats;
}

// ── Policy templates ───────────────────────────────────────────────────
// Pre-built policy templates for common industries. Enterprise feature.

const POLICY_TEMPLATES = {
  healthcare: {
    name: 'Healthcare / HIPAA',
    description: 'Protects PHI, medical records, and patient data per HIPAA requirements',
    rules: [
      { path: '**/patient*/**', ai_read: 'block', reason: 'PHI must never reach AI tools' },
      { path: '**/medical*/**', ai_read: 'block', reason: 'Medical records are HIPAA-protected' },
      { path: '**/ehr/**', ai_read: 'block', reason: 'EHR data is HIPAA-protected' },
      { path: '**/hipaa/**', ai_read: 'redact', ai_edit: 'block', reason: 'HIPAA compliance data' },
      { path: '**/claims/**', ai_read: 'redact', ai_edit: 'review', reviewers: 2, reason: 'Insurance claims contain PHI' },
      { path: '**/prescriptions/**', ai_read: 'block', reason: 'Prescription data is PHI' },
    ],
    redact: { enabled: true, types: ['name', 'email', 'phone', 'address', 'dob', 'medicare', 'tfn'] },
    compliance: ['hipaa'],
  },
  finance: {
    name: 'Financial Services',
    description: 'Protects financial data, trading info, and PCI-regulated card data',
    rules: [
      { path: '**/trading/**', ai_read: 'block', reason: 'Trading data is market-sensitive' },
      { path: '**/portfolio*/**', ai_read: 'block', reason: 'Portfolio data is client-confidential' },
      { path: '**/payments/**', ai_edit: 'review', reviewers: 2, reason: 'Payment code requires dual review' },
      { path: '**/compliance/**', ai_edit: 'block', reason: 'Compliance rules changed by humans only' },
      { path: '**/kyc/**', ai_read: 'block', reason: 'KYC data is identity-sensitive' },
      { path: '**/accounts/**', ai_read: 'redact', ai_edit: 'review', reason: 'Account data contains PII' },
    ],
    redact: { enabled: true, types: ['name', 'email', 'phone', 'address', 'card', 'bank', 'abn', 'tfn'] },
    compliance: ['soc2', 'pci-dss'],
  },
  government: {
    name: 'Government / Public Sector',
    description: 'Protects classified information, citizen data, and case files',
    rules: [
      { path: '**/classified/**', ai_read: 'block', reason: 'Classified material must not reach AI tools' },
      { path: '**/protected/**', ai_read: 'block', reason: 'Protected data requires security clearance' },
      { path: '**/citizen*/**', ai_read: 'redact', ai_edit: 'block', reason: 'Citizen PII is protected' },
      { path: '**/case*/**', ai_read: 'redact', ai_edit: 'review', reviewers: 2, reason: 'Case files contain sensitive data' },
      { path: '**/internal/**', ai_read: 'redact', reason: 'Internal government documents' },
      { path: '**/*.gov*', ai_edit: 'review', reason: 'Government configuration files' },
    ],
    redact: { enabled: true, types: ['name', 'email', 'phone', 'address', 'dob', 'tfn', 'medicare'] },
    compliance: ['irap', 'essential-eight'],
  },
  legal: {
    name: 'Legal / Law Firm',
    description: 'Protects privileged communications, case files, and client data',
    rules: [
      { path: '**/privileged/**', ai_read: 'block', reason: 'Legal privilege must be preserved' },
      { path: '**/client*/**', ai_read: 'redact', ai_edit: 'review', reviewers: 1, reason: 'Client data is confidential' },
      { path: '**/trust*/**', ai_read: 'block', reason: 'Trust account data requires strict controls' },
      { path: '**/settlements/**', ai_read: 'redact', ai_edit: 'block', reason: 'Settlement figures are confidential' },
      { path: '**/discovery/**', ai_read: 'block', reason: 'Discovery materials under court order' },
      { path: '**/contracts/**', ai_read: 'redact', ai_edit: 'review', reason: 'Contracts contain confidential terms' },
    ],
    redact: { enabled: true, types: ['name', 'email', 'phone', 'address', 'card', 'bank'] },
    compliance: ['soc2'],
  },
  education: {
    name: 'Education / FERPA',
    description: 'Protects student records, grades, and educational data',
    rules: [
      { path: '**/student*/**', ai_read: 'redact', ai_edit: 'block', reason: 'Student records are FERPA-protected' },
      { path: '**/grades/**', ai_read: 'block', reason: 'Grade data is FERPA-protected' },
      { path: '**/enrollment*/**', ai_read: 'redact', ai_edit: 'review', reason: 'Enrollment data contains student PII' },
      { path: '**/transcripts/**', ai_read: 'block', reason: 'Transcripts are confidential student records' },
      { path: '**/disciplinary/**', ai_read: 'block', reason: 'Disciplinary records are strictly protected' },
      { path: '**/financial-aid/**', ai_read: 'redact', ai_edit: 'block', reason: 'Financial aid data is protected' },
    ],
    redact: { enabled: true, types: ['name', 'email', 'phone', 'address', 'dob'] },
    compliance: ['ferpa'],
  },
  startup: {
    name: 'Startup / General',
    description: 'Balanced protection for fast-moving teams with sensitive business data',
    rules: [
      { path: '**/.env*', ai_read: 'block', reason: 'Environment files contain secrets' },
      { path: '**/secrets/**', ai_read: 'block', reason: 'Secrets never reach AI tools' },
      { path: '**/customer-data/**', ai_read: 'redact', reason: 'Customer data is redacted' },
      { path: '**/payments/**', ai_edit: 'review', reviewers: 1, reason: 'Payment code needs review' },
      { path: '.github/workflows/**', ai_edit: 'block', reason: 'CI/CD changed by humans only' },
      { path: '**/migrations/**', ai_edit: 'warn', reason: 'Migration edits are logged' },
    ],
    redact: { enabled: true },
    compliance: [],
  },
};

function getTemplate(name) {
  return POLICY_TEMPLATES[name] || null;
}

function listTemplates() {
  return Object.entries(POLICY_TEMPLATES).map(([key, t]) => ({
    key,
    name: t.name,
    description: t.description,
    ruleCount: t.rules.length,
    compliance: t.compliance,
  }));
}

function generatePolicyFromTemplate(templateName, overrides = {}) {
  const template = POLICY_TEMPLATES[templateName];
  if (!template) throw new Error(`Unknown template: ${templateName}`);

  const policy = {
    version: 1,
    rules: [...template.rules],
    redact: { ...template.redact },
  };

  if (overrides.extraRules) {
    policy.rules.push(...overrides.extraRules);
  }
  if (overrides.redactTypes) {
    policy.redact.types = overrides.redactTypes;
  }
  if (overrides.mode) {
    policy.redact.mode = overrides.mode;
  }

  return policy;
}

// ── Fleet management helpers ───────────────────────────────────────────
// Discover repos under an org root that have PawsOff policies.

function discoverRepos(orgRoot, maxDepth = 3) {
  const repos = [];

  function walk(dir, depth) {
    if (depth > maxDepth) return;
    try {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      // Check if this directory has a PawsOff policy
      const hasPolicy = entries.some(e => e.isFile() && (e.name === '.pawsoff.yml' || e.name === '.pawsoff.yaml'));
      const hasGit = entries.some(e => e.isDirectory() && e.name === '.git');

      if (hasPolicy) {
        repos.push({
          path: dir,
          isGitRepo: hasGit,
          policyFile: entries.find(e => e.name === '.pawsoff.yml' || e.name === '.pawsoff.yaml')?.name,
        });
      }

      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.pawsoff') continue;
        walk(path.join(dir, entry.name), depth + 1);
      }
    } catch (e) { /* permission denied or unreadable */ }
  }

  walk(path.resolve(orgRoot), 0);
  return repos;
}

// ── Policy coverage report ─────────────────────────────────────────────
// Shows which files in a repo are covered by rules vs unprotected.

function policyCoverage(policy, repoRoot) {
  const covered = { block: [], redact: [], review: [], warn: [], allow: [] };
  const { matchPath, normalisePath } = require('./glob');

  function walk(dir) {
    try {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.name === 'node_modules' || entry.name === '.git') continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else {
          const rel = normalisePath(path.relative(repoRoot, full));
          let bestAction = 'allow';
          const { RANK } = require('./policy');
          for (const rule of policy.rules) {
            if (matchPath(rule.path, rel) && RANK[rule.ai_edit] > RANK[bestAction]) {
              bestAction = rule.ai_edit;
            }
          }
          covered[bestAction].push(rel);
        }
      }
    } catch (e) { /* skip unreadable dirs */ }
  }

  walk(path.resolve(repoRoot));

  const total = Object.values(covered).reduce((s, arr) => s + arr.length, 0);
  const protected_ = total - covered.allow.length;

  return {
    total,
    protected: protected_,
    unprotected: covered.allow.length,
    coveragePercent: total ? Math.round((protected_ / total) * 100) : 0,
    byAction: {
      block: covered.block.length,
      redact: covered.redact.length,
      review: covered.review.length,
      warn: covered.warn.length,
      allow: covered.allow.length,
    },
    files: covered,
  };
}

// Convenience: load license and throw if the feature isn't available.
function requireFeature(feature) {
  const license = loadLicense();
  if (!checkFeature(license.tier, feature)) {
    const err = new Error(
      '"' + feature + '" requires a PawsOff Pro license. ' +
      'Current tier: ' + license.tier + '. See https://pawsoff.mdkt.dev/pricing'
    );
    err.code = 'LICENSE_REQUIRED';
    err.feature = feature;
    err.tier = license.tier;
    throw err;
  }
  return license;
}

module.exports = {
  // Roles
  ROLES,
  hasCapability,
  listRoles,

  // License
  TIERS,
  checkFeature,
  tierLimits,
  parseLicense,
  loadLicense,

  // Org config
  loadOrgConfig,
  validateOrgConfig,

  // Policy
  mergePolicy,
  POLICY_TEMPLATES,
  getTemplate,
  listTemplates,
  generatePolicyFromTemplate,

  // Fleet
  discoverRepos,
  policyCoverage,

  // Audit
  aggregateAuditEvents,
  auditStats,

  // Gate
  requireFeature,
};
