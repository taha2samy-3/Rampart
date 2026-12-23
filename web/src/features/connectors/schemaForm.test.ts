import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  type ConfigObject,
  type JsonSchema,
  connectorYaml,
  fieldKind,
  getAt,
  hasForm,
  pairsText,
  parseLines,
  parsePairs,
  pluginSchema,
  prune,
  secretTemplateOf,
  setAt,
} from './schemaForm';

// The same files the Go test sends to the server's dry run (internal/query/connector_form_test.go): what the form
// writes here, byte for byte, is what the server is shown to accept. Tests run from web/.
const fixture = (name: string) => readFileSync(`../internal/query/testdata/connector-form/${name}`, 'utf8');
const webhookFixture = fixture('webhook.yaml');
const emailFixture = fixture('email.yaml');

describe('connectorYaml (D190)', () => {
  it('writes the webhook resource the server accepts', () => {
    const config: ConfigObject = {
      url: 'https://siem.example.com/rampart',
      format: 'raw',
      secretRef: { name: 'siem-key', key: 'secret' },
      headers: { 'X-Env': 'prod', 'X-Team': 'appsec: core' },
    };
    expect(connectorYaml({ name: 'siem-hook', type: 'webhook', configKey: 'webhook', config })).toBe(webhookFixture);
  });

  it('writes the email resource the server accepts: a bare integer and a flow list', () => {
    const config: ConfigObject = {
      smtp: { host: 'smtp.example.com', port: 465, tlsMode: 'implicit', credentialsSecretRef: { name: 'smtp-creds' } },
      from: 'rampart@example.com',
      to: ['appsec@example.com', 'oncall@example.com'],
    };
    expect(connectorYaml({ name: 'email-appsec', type: 'email', configKey: 'email', config })).toBe(emailFixture);
  });

  it('leaves out what is empty, and writes {} for a block with nothing set', () => {
    const y = connectorYaml({ name: 'x', type: 'webhook', configKey: 'webhook', config: { url: '', headers: {}, secretRef: { name: '', key: '' }, to: [] } });
    expect(y).toContain('  webhook: {}\n');
    expect(y).not.toContain('url');
    expect(y).not.toContain('secretRef');
  });

  it('quotes every string, so YAML 1.1 words and comments stay strings', () => {
    const y = connectorYaml({ name: 'yes', type: 'slack', configKey: 'slack', config: { defaultChannel: '#appsec', note: 'no', n: 'null' } });
    expect(y).toContain('  name: "yes"\n');
    expect(y).toContain('    defaultChannel: "#appsec"\n');
    expect(y).toContain('    note: "no"\n');
    expect(y).toContain('    n: "null"\n');
  });

  it('escapes quotes, backslashes and newlines in values, and quotes keys that are not plain', () => {
    const y = connectorYaml({ name: 'a', type: 'webhook', configKey: 'webhook', config: { headers: { 'X Odd Key': 'say "hi"\\\nnext', 'X-Ok': 'v' } } });
    expect(y).toContain('      "X Odd Key": "say \\"hi\\"\\\\\\nnext"\n');
    expect(y).toContain('      X-Ok: "v"\n');
    expect(y.split('\n').every((l) => !l.startsWith('next'))).toBe(true);
  });

  it('appends the example Secret template after the Connector', () => {
    const example = 'kind: Connector\nmetadata: {name: s}\n---\napiVersion: v1\nkind: Secret\n';
    expect(secretTemplateOf(example)).toBe('apiVersion: v1\nkind: Secret\n');
    expect(secretTemplateOf('kind: Connector\n')).toBe('');
    const y = connectorYaml({ name: 's', type: 'slack', configKey: 'slack', config: {}, secretTemplate: secretTemplateOf(example) });
    expect(y.endsWith('  slack: {}\n---\napiVersion: v1\nkind: Secret\n')).toBe(true);
  });
});

describe('fieldKind', () => {
  it('draws each schema as the right control', () => {
    const cases: [JsonSchema, string][] = [
      [{ type: 'string', enum: ['a'] }, 'enum'],
      [{ type: 'string', enum: [] }, 'string'],
      [{ type: 'string' }, 'string'],
      [{ type: 'integer' }, 'number'],
      [{ type: 'number' }, 'number'],
      [{ type: 'boolean' }, 'boolean'],
      [{ type: 'array', items: { type: 'string' } }, 'lines'],
      [{ type: 'array', items: { type: 'object' } }, 'json'],
      [{ type: 'object', additionalProperties: { type: 'string' } }, 'pairs'],
      [{ type: 'object', additionalProperties: { type: 'object', properties: { name: { type: 'string' } } } }, 'json'],
      [{ type: 'object', properties: { a: { type: 'string' } } }, 'object'],
      [{ type: 'object', properties: {} }, 'json'],
      [{ type: 'object' }, 'json'],
      [{}, 'json'],
    ];
    for (const [s, want] of cases) expect([s, fieldKind(s)]).toEqual([s, want]);
    expect(hasForm(undefined)).toBe(false);
    expect(hasForm({ type: 'object' })).toBe(false);
    expect(hasForm({ type: 'object', properties: { a: { type: 'string' } } })).toBe(true);
  });
});

describe('values', () => {
  it('setAt changes a copy, makes the objects on the way, and removes on undefined', () => {
    const before: ConfigObject = { smtp: { host: 'a' }, from: 'x' };
    const after = setAt(before, ['smtp', 'port'], 25);
    expect(after).toEqual({ smtp: { host: 'a', port: 25 }, from: 'x' });
    expect(before).toEqual({ smtp: { host: 'a' }, from: 'x' });
    expect(setAt({}, ['a', 'b', 'c'], 'v')).toEqual({ a: { b: { c: 'v' } } });
    expect(setAt({ a: 'scalar' }, ['a', 'b'], 1)).toEqual({ a: { b: 1 } });
    expect(setAt(after, ['from'], undefined)).toEqual({ smtp: { host: 'a', port: 25 } });
    expect(setAt(after, [], 'ignored')).toBe(after);
    expect(getAt(after, ['smtp', 'port'])).toBe(25);
    expect(getAt(after, ['from', 'deeper'])).toBeUndefined();
    expect(getAt(after, ['missing', 'x'])).toBeUndefined();
  });

  it('parseLines keeps the non-empty lines, trimmed', () => {
    expect(parseLines(' a@x \n\n b@x\n  \n')).toEqual(['a@x', 'b@x']);
    expect(parseLines('')).toEqual([]);
  });

  it('parsePairs splits at the first colon and refuses a line without a key', () => {
    expect(parsePairs('critical: P1\nurl: https://x:8443/a\n\n')).toEqual({ value: { critical: 'P1', url: 'https://x:8443/a' } });
    expect(parsePairs('empty:')).toEqual({ value: { empty: '' } });
    expect(parsePairs('a: 1\nno colon here').error).toBe('Line 2 is not "key: value"');
    expect(parsePairs(': value').error).toBe('Line 1 is not "key: value"');
    expect(pairsText({ critical: 'P1', high: 'P2' })).toBe('critical: P1\nhigh: P2');
    expect(pairsText(undefined)).toBe('');
    expect(pairsText(['a'])).toBe('');
    // what pairsText writes, parsePairs reads back
    expect(parsePairs(pairsText({ a: 'b: c', d: 'e' })).value).toEqual({ a: 'b: c', d: 'e' });
  });

  it('prune keeps false and 0, and drops empty strings, lists, objects and non-finite numbers', () => {
    expect(prune({ a: '', b: [], c: {}, d: { e: '' }, f: false, g: 0, h: ['', 'x'], i: NaN, j: null })).toEqual({ f: false, g: 0, h: ['x'] });
    expect(prune({})).toBeUndefined();
    expect(prune('')).toBeUndefined();
  });
});

describe('pluginSchema', () => {
  const pkgs = [
    { name: 'google-chat', kind: 'notifier', secrets: ['webhookUrl'], config_schema: { type: 'object', required: ['space'], properties: { space: { type: 'string' } } } },
    { name: 'plain', kind: 'notifier', secrets: [] },
    { name: 'broken', kind: 'notifier', secrets: [], error: 'does not validate' },
  ];

  it('offers the packages that validate, and nothing else before one is chosen', () => {
    const s = pluginSchema(pkgs, undefined);
    expect(s.properties?.name?.enum).toEqual(['google-chat', 'plain']);
    expect(Object.keys(s.properties ?? {})).toEqual(['name']);
    expect(s.required).toEqual(['name']);
  });

  it("follows the chosen package: its config schema, and a Secret reference per secret it reads", () => {
    const s = pluginSchema(pkgs, 'google-chat');
    expect(s.properties?.config).toEqual(pkgs[0]!.config_schema);
    const secrets = s.properties?.secrets;
    expect(Object.keys(secrets?.properties ?? {})).toEqual(['webhookUrl']);
    expect(secrets?.properties?.webhookUrl?.required).toEqual(['name', 'key']);
  });

  it('a package without a config schema gets a JSON config, and no secrets block when it reads none', () => {
    const s = pluginSchema(pkgs, 'plain');
    expect(fieldKind(s.properties!.config!)).toBe('json');
    expect(s.properties?.secrets).toBeUndefined();
  });

  it('a package that does not validate is never chosen', () => {
    expect(Object.keys(pluginSchema(pkgs, 'broken').properties ?? {})).toEqual(['name']);
  });
});
