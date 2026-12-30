import { fireEvent, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

async function openType(name: string) {
  await userEvent.click(await screen.findByRole('button', { name: 'Add a notifier' }));
  const catalogue = await screen.findByRole('dialog', { name: 'Connector catalogue' });
  await userEvent.click(await within(catalogue).findByText(name));
  return screen.findByRole('dialog', { name: `Configure ${name}` });
}

async function yamlOf(dialog: HTMLElement) {
  await userEvent.click(within(dialog).getByRole('button', { name: 'YAML' }));
  const text = (within(dialog).getByLabelText('Connector resource (YAML)') as HTMLTextAreaElement).value;
  await userEvent.click(within(dialog).getByRole('button', { name: 'Form' }));
  return text;
}

// D190: the connector form is generated from the type's config_schema; it writes the resource, never a secret value.
describe('connector form from the config schema', () => {
  it("starts from the example's values, draws each field by its type, and writes the YAML", async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    const { container } = renderApp('/notifiers');
    const dialog = await openType('Email (SMTP)');

    expect(within(dialog).getByRole('button', { name: 'Form' })).toHaveAttribute('aria-pressed', 'true');
    expect(within(dialog).getByLabelText(/Connector name/)).toHaveValue('email-appsec');
    expect(within(dialog).getByLabelText(/^host/)).toHaveValue('smtp.example.com');
    expect(within(dialog).getByLabelText(/^port/)).toHaveValue(587);
    expect(within(dialog).getByLabelText(/^port/)).toHaveAttribute('type', 'number');
    const mode = within(dialog).getByLabelText(/^tlsMode/) as HTMLSelectElement;
    expect([...mode.options].map((o) => o.value)).toEqual(['', 'starttls', 'implicit', 'insecure']);
    expect(mode).toHaveValue('starttls');
    expect(within(dialog).getByLabelText(/^to/)).toHaveValue('appsec@example.com');
    expect(within(dialog).getByRole('checkbox', { name: /tls/ })).not.toBeChecked();
    // required fields say so, and the secret is a reference to a Secret, never its value
    expect(within(dialog).getByText('from').parentElement).toHaveTextContent('from (required)');
    expect(container.querySelector('input[type="password"]')).toBeNull();

    await userEvent.clear(within(dialog).getByLabelText(/^port/));
    await userEvent.type(within(dialog).getByLabelText(/^port/), '465');
    await userEvent.selectOptions(mode, 'implicit');
    await userEvent.type(within(dialog).getByLabelText(/^to/), '\noncall@example.com');
    await userEvent.clear(within(dialog).getByLabelText(/Connector name/));
    await userEvent.type(within(dialog).getByLabelText(/Connector name/), 'mail-sec');

    const y = await yamlOf(dialog);
    expect(y).toContain('  name: "mail-sec"\n');
    expect(y).toContain('  type: "email"\n  email:\n');
    expect(y).toContain('      port: 465\n');
    expect(y).toContain('      tlsMode: "implicit"\n');
    expect(y).toContain('    to: ["appsec@example.com","oncall@example.com"]\n');
    expect(y).toContain('---\napiVersion: v1\nkind: Secret\n'); // the example's Secret template stays
    expect(await axe(container)).toHaveNoViolations();
  });

  it('validates what the form wrote, and does not save', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'admin' });
    renderApp('/notifiers');
    const dialog = await openType('Email (SMTP)');
    await userEvent.selectOptions(within(dialog).getByLabelText(/^tlsMode/), 'insecure');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Validate' }));
    await within(dialog).findByRole('status');
    const post = calls.find((c) => c.method === 'POST' && c.url.endsWith('/api/v1/connectors/validate'));
    expect(post).toBeDefined();
    expect(calls.some((c) => c.method === 'POST' && c.url.endsWith('/api/v1/connectors'))).toBe(false);
  });

  it('does not offer the check to a member who may not manage integrations', async () => {
    mockFetch({ loggedIn: true, role: 'viewer' });
    renderApp('/notifiers');
    const dialog = await openType('Email (SMTP)');
    expect(within(dialog).getByRole('button', { name: 'Copy YAML' })).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'Validate' })).toBeNull();
  });

  it('choosing the default for an optional enum leaves the field out', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    renderApp('/notifiers');
    const dialog = await openType('Email (SMTP)');
    await userEvent.selectOptions(within(dialog).getByLabelText(/^tlsMode/), '');
    expect(await yamlOf(dialog)).not.toContain('tlsMode');
  });

  it('a map is edited as "key: value" lines, and a line without a key is reported, not guessed', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    renderApp('/notifiers');
    const dialog = await openType('Generic webhook');
    const headers = within(dialog).getByLabelText(/^headers/);
    fireEvent.change(headers, { target: { value: 'X-Env: prod\nX-Url: https://a:8443/x' } });
    expect(within(dialog).queryByRole('alert')).toBeNull();
    let y = await yamlOf(dialog);
    expect(y).toContain('    headers:\n      X-Env: "prod"\n      X-Url: "https://a:8443/x"\n');

    fireEvent.change(within(dialog).getByLabelText(/^headers/), { target: { value: 'X-Env: prod\nbroken line' } });
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Line 2 is not "key: value"');
    expect(within(dialog).getByLabelText(/^headers/)).toHaveAttribute('aria-invalid', 'true');
    y = await yamlOf(dialog);
    expect(y).toContain('X-Url'); // the last valid value is kept
  });

  it('a type whose schema has no fields opens on the YAML, as before', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    renderApp('/notifiers');
    const dialog = await openType('Slack');
    expect(within(dialog).queryByRole('button', { name: 'Form' })).toBeNull();
    expect(within(dialog).getByLabelText('Connector resource (YAML)')).toHaveValue('kind: Connector\nmetadata: {name: slack-appsec}\nspec:\n  type: slack\n');
  });

  it("a plugin connector's form follows the package: notifier packages only, its config schema, a Secret reference per secret", async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    const { container } = renderApp('/notifiers');
    const dialog = await openType('Installed package');

    const pkg = (await within(dialog).findByLabelText(/^name \(required\)/)) as HTMLSelectElement;
    // google-chat is a notifier; acme-wasm is a parser and does not validate: never offered
    expect([...pkg.options].map((o) => o.value)).toEqual(['', 'google-chat']);
    expect(within(dialog).queryByLabelText(/^space/)).toBeNull();

    await userEvent.selectOptions(pkg, 'google-chat');
    const space = await within(dialog).findByLabelText(/^space/);
    expect(within(dialog).getByText('The space to post in')).toBeInTheDocument();
    expect([...(within(dialog).getByLabelText(/^style/) as HTMLSelectElement).options].map((o) => o.value)).toEqual(['', 'card', 'text']);
    const secrets = within(dialog).getByRole('group', { name: 'secrets' });
    const ref = within(secrets).getByRole('group', { name: /webhookUrl/ });
    await userEvent.type(within(ref).getByLabelText(/^name/), 'chat-hook');
    await userEvent.type(within(ref).getByLabelText(/^key/), 'url');
    await userEvent.type(space, 'spaces/AAA');

    const y = await yamlOf(dialog);
    expect(y).toContain('  plugin:\n    name: "google-chat"\n');
    expect(y).toContain('    config:\n      space: "spaces/AAA"\n');
    expect(y).toContain('    secrets:\n      webhookUrl:\n        name: "chat-hook"\n        key: "url"\n');
    expect(container.querySelector('input[type="password"]')).toBeNull();
    expect(await axe(container)).toHaveNoViolations();

    // choosing no package clears what the package before asked for
    await userEvent.selectOptions(within(dialog).getByRole('combobox', { name: /^name/ }), '');
    expect(within(dialog).queryByLabelText(/^space/)).toBeNull();
    expect(await yamlOf(dialog)).toContain('  plugin: {}\n');
  });

  it('says so when the packages cannot be loaded', async () => {
    mockFetch({ loggedIn: true, role: 'admin', packages: 'error' });
    renderApp('/notifiers');
    const dialog = await openType('Installed package');
    expect(await within(dialog).findByText('The installed packages could not be loaded.')).toBeInTheDocument();
  });
});

// D190 closes what D189 left: the plugin entry was filed under notifiers, so a tracker package had no form on
// Ticketing. It is now on both pages, and each page offers only the packages of its kind.
describe('plugin connectors on Ticketing', () => {
  it('offers tracker packages only, with the package config', async () => {
    mockFetch({
      loggedIn: true, role: 'admin',
      packages: [
        { name: 'redmine', kind: 'tracker', runtime: 'declarative', version: '1.0.0', egress: ['redmine.example.com'], secrets: ['apiKey'], config: ['baseUrl'], used_by: [], updated_at: '2026-12-23T10:00:00Z',
          config_schema: { type: 'object', required: ['baseUrl'], properties: { baseUrl: { type: 'string' } } } },
        { name: 'google-chat', kind: 'notifier', runtime: 'declarative', version: '1.0.0', egress: [], secrets: [], config: [], used_by: [], updated_at: '2026-12-23T10:00:00Z' },
      ],
    });
    const { container } = renderApp('/ticketing?tab=bindings');
    await userEvent.click(await screen.findByRole('button', { name: 'Add a connection' }));
    const catalogue = await screen.findByRole('dialog', { name: 'Connector catalogue' });
    expect(within(catalogue).queryByText('Email (SMTP)')).toBeNull();
    await userEvent.click(within(catalogue).getByText('Installed package'));
    const dialog = await screen.findByRole('dialog', { name: 'Configure Installed package' });
    const pkg = within(dialog).getByRole('combobox', { name: /^name/ }) as HTMLSelectElement;
    await vi.waitFor(() => expect([...pkg.options].map((o) => o.value)).toEqual(['', 'redmine']));
    await userEvent.selectOptions(pkg, 'redmine');
    await userEvent.type(await within(dialog).findByLabelText(/^baseUrl/), 'https://redmine.example.com');
    expect(within(dialog).getByRole('group', { name: /apiKey/ })).toBeInTheDocument();
    expect(await yamlOf(dialog)).toContain('    name: "redmine"\n    config:\n      baseUrl: "https://redmine.example.com"\n');
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says so when no package of the kind is installed', async () => {
    mockFetch({ loggedIn: true, role: 'admin' }); // the default packages: a notifier and a parser
    renderApp('/ticketing?tab=bindings');
    await userEvent.click(await screen.findByRole('button', { name: 'Add a connection' }));
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Connector catalogue' })).getByText('Installed package'));
    const dialog = await screen.findByRole('dialog', { name: 'Configure Installed package' });
    expect(await within(dialog).findByText('No package of this kind is installed. Install an IntegrationPackage first.')).toBeInTheDocument();
  });
});
