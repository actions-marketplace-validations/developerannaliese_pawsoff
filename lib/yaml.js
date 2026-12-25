'use strict';

// A small parser for the subset of YAML that .pawsoff.yml uses:
// top-level keys, scalar values, lists of scalars, and lists of flat maps.
// JSON is accepted too. No dependencies.

function stripComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") {
      quote = c;
    } else if (c === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseScalar(raw) {
  const s = String(raw).trim();
  if (s === '' || s === '~' || s === 'null') return null;
  if ((s[0] === '"' && s.endsWith('"') && s.length > 1) || (s[0] === "'" && s.endsWith("'") && s.length > 1)) {
    return s.slice(1, -1);
  }
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(',').map((x) => parseScalar(x));
  }
  return s;
}

const KEY = /^([A-Za-z0-9_\-]+):(?:\s+(.*)|\s*)$/;

function parseYaml(text) {
  const trimmed = String(text).trim();
  if (trimmed.startsWith('{')) return JSON.parse(trimmed);

  const root = {};
  let curKey = null;      // current top-level key (e.g. "rules", "redact")
  let curSubKey = null;   // current sub-key within a map value (e.g. "allow" inside "redact")
  let subKeyIndent = -1;  // indent of the sub-key line
  let curItem = null;
  let itemIndent = -1;
  const lines = String(text).split(/\r?\n/);

  lines.forEach((original, idx) => {
    const line = stripComment(original).replace(/\s+$/, '');
    if (!line.trim()) return;
    if (/^\t/.test(line)) throw new Error(`Line ${idx + 1}: use spaces, not tabs`);
    const indent = line.match(/^ */)[0].length;
    const t = line.trim();

    if (indent === 0) {
      const m = t.match(KEY);
      if (!m) throw new Error(`Line ${idx + 1}: expected "key: value", got "${t}"`);
      curKey = m[1];
      curItem = null;
      curSubKey = null;
      subKeyIndent = -1;
      root[curKey] = m[2] === undefined || m[2] === '' ? null : parseScalar(m[2]);
      return;
    }
    if (curKey === null) throw new Error(`Line ${idx + 1}: indented line before any key`);

    if (t === '-' || t.startsWith('- ')) {
      // List item: decide where it belongs
      const rest = t.slice(1).trim();
      const kv = rest.match(KEY);

      // If we have an active sub-key and this list item is deeper than the sub-key,
      // it belongs to the sub-key's list.
      if (curSubKey !== null && indent > subKeyIndent) {
        const container = root[curKey];
        if (container && typeof container === 'object' && !Array.isArray(container)) {
          if (!Array.isArray(container[curSubKey])) container[curSubKey] = [];
          if (kv && !/^["']/.test(rest)) {
            curItem = {};
            curItem[kv[1]] = kv[2] === undefined ? null : parseScalar(kv[2]);
            container[curSubKey].push(curItem);
            itemIndent = indent;
          } else {
            curItem = null;
            container[curSubKey].push(parseScalar(rest));
          }
          return;
        }
      }

      // Otherwise it belongs to the top-level key
      if (!Array.isArray(root[curKey])) root[curKey] = [];
      curSubKey = null;
      subKeyIndent = -1;
      if (kv && !/^["']/.test(rest)) {
        curItem = {};
        curItem[kv[1]] = kv[2] === undefined ? null : parseScalar(kv[2]);
        root[curKey].push(curItem);
        itemIndent = indent;
      } else {
        curItem = null;
        root[curKey].push(parseScalar(rest));
      }
      return;
    }

    const kv = t.match(KEY);
    if (kv) {
      const value = kv[2] === undefined ? null : parseScalar(kv[2]);
      if (curItem && indent > itemIndent) {
        curItem[kv[1]] = value;
      } else {
        if (root[curKey] === null || typeof root[curKey] !== 'object' || Array.isArray(root[curKey])) {
          root[curKey] = {};
        }
        root[curKey][kv[1]] = value;
        // Track sub-keys that have no inline value (they might have list items below)
        if (value === null) {
          curSubKey = kv[1];
          subKeyIndent = indent;
        } else {
          curSubKey = null;
          subKeyIndent = -1;
        }
        curItem = null;
      }
      return;
    }
    throw new Error(`Line ${idx + 1}: can't read "${t}"`);
  });

  return root;
}

// Write a policy object back to YAML. Minimal but correct for .pawsoff.yml.
function writeYaml(obj) {
  const lines = [];
  const scalar = (v) => {
    if (v === null || v === undefined) return 'null';
    if (v === true) return 'true';
    if (v === false) return 'false';
    if (typeof v === 'number') return String(v);
    if (typeof v === 'string' && /^[\w./*-]+$/.test(v)) return v;
    return JSON.stringify(v);
  };
  const inlineArray = (arr) => '[' + arr.map(scalar).join(', ') + ']';

  const writeArrayItems = (arr, baseIndent) => {
    for (const item of arr) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const entries = Object.entries(item);
        if (entries.length) {
          const firstVal = Array.isArray(entries[0][1]) ? inlineArray(entries[0][1]) : scalar(entries[0][1]);
          lines.push(`${baseIndent}- ${entries[0][0]}: ${firstVal}`);
          for (let i = 1; i < entries.length; i++) {
            const v = Array.isArray(entries[i][1]) ? inlineArray(entries[i][1]) : scalar(entries[i][1]);
            lines.push(`${baseIndent}  ${entries[i][0]}: ${v}`);
          }
        }
      } else {
        lines.push(`${baseIndent}- ${scalar(item)}`);
      }
    }
  };

  for (const [key, val] of Object.entries(obj)) {
    if (val === null || val === undefined) continue;
    if (Array.isArray(val)) {
      lines.push(`${key}:`);
      writeArrayItems(val, '  ');
    } else if (val && typeof val === 'object') {
      lines.push(`${key}:`);
      for (const [k, v] of Object.entries(val)) {
        if (Array.isArray(v)) {
          // Check if this is a simple scalar array or array of objects
          if (v.length && v[0] && typeof v[0] === 'object' && !Array.isArray(v[0])) {
            // Array of objects: write as list of maps
            lines.push(`  ${k}:`);
            writeArrayItems(v, '    ');
          } else {
            lines.push(`  ${k}: ${inlineArray(v)}`);
          }
        } else {
          lines.push(`  ${k}: ${scalar(v)}`);
        }
      }
    } else {
      lines.push(`${key}: ${scalar(val)}`);
    }
  }
  return lines.join('\n') + '\n';
}

module.exports = { parseYaml, parseScalar, writeYaml };
