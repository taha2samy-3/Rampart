import { useId, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { get, listIntegrationPackages, post, qk } from '@/api';
import { ProblemError } from '@/api/client';
import { useAccess } from '@/app/useAccess';
import { Button, Dialog, DialogContent, Input, Spinner } from '@/components';
import { SchemaFields } from './SchemaFields';
import {
  type ConfigObject,
  type ConfigValue,
  type JsonSchema,
  type PluginPackage,
  connectorYaml,
  hasForm,
  pluginSchema,
  secretTemplateOf,
  setAt,
} from './schemaForm';

/** The kinds the catalogue files a connector type under (internal/domain/connector_catalogue.go). */
export type ConnectorKind = 'tracker' | 'notifier' | 'source';

/** One connector type, as GET /api/v1/connectors/catalogue describes it (D82). */
export interface CatalogueEntry {
  type: string;
  name: string;
  kind: ConnectorKind;
  directions: string[];
  description: string;
  config_key: string;
  config_schema: JsonSchema;
  secrets: { field: string; holds: string; purpose: string }[];
  example: string;
  /** The example's metadata.name and spec.<config_key> block: where the form starts (D190). */
  example_name?: string;
  example_config?: ConfigObject;
}

interface ValidateResult {
  valid: boolean;
  reason?: string;
  error?: string;
}

/**
 * The connector catalogue (D82). Connectors are Kubernetes resources: this dialog helps write one and checks it
 * against the server's own validation, then the user applies it with kubectl, GitOps or `rampart apply -f`.
 * It never creates a connector and never asks for a secret value: those go in the Secret, applied the same way.
 */
export function ConnectorCatalogueDialog({
  open,
  onOpenChange,
  kindFilter,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Show only the types of this catalogue kind: Ticketing shows trackers, Notifiers shows notifiers. */
  kindFilter?: ConnectorKind;
}) {
  const [selected, setSelected] = useState<CatalogueEntry | null>(null);
  const [yaml, setYaml] = useState('');
  const [result, setResult] = useState<ValidateResult | null>(null);
  const [checking, setChecking] = useState(false);
  const mayCheck = useAccess().can(undefined, 'integrations.manage'); // the check looks addresses up from the server (docs/16 D278)
  const [mode, setMode] = useState<'form' | 'yaml'>('form');
  const [name, setName] = useState('');
  const [config, setConfig] = useState<ConfigObject>({});
  const yamlRef = useRef('');
  const validateSeq = useRef(0);
  const yamlId = useId();
  const nameId = useId();

  const updateYaml = (next: string) => {
    yamlRef.current = next;
    validateSeq.current += 1;
    setChecking(false);
    setYaml(next);
  };

  const catalogue = useQuery({
    queryKey: [...qk.connectors.all(), 'catalogue'],
    queryFn: ({ signal }) => get<{ items: CatalogueEntry[] }>('/api/v1/connectors/catalogue', { signal }),
    enabled: open,
  });

  // A plugin connector's form follows the package it uses: its config schema and the secrets it reads (D190).
  const isPlugin = selected?.type === 'plugin';
  const packages = useQuery({
    queryKey: qk.connectors.packages(),
    queryFn: ({ signal }) => listIntegrationPackages(signal),
    enabled: open && isPlugin,
  });
  const schema: JsonSchema | undefined = useMemo(() => {
    if (!selected) return undefined;
    if (!isPlugin) return selected.config_schema;
    const all: PluginPackage[] = packages.data ?? [];
    // a plugin connector is a tracker or a notifier, as its package is; a parser package is never a connector
    const wanted = all.filter((p) => (kindFilter ? p.kind === kindFilter : p.kind === 'tracker' || p.kind === 'notifier'));
    const chosen = typeof config.name === 'string' ? config.name : undefined;
    return pluginSchema(wanted, chosen);
  }, [selected, isPlugin, packages.data, config.name, kindFilter]);
  const formable = hasForm(schema);

  const write = (entry: CatalogueEntry, nextName: string, nextConfig: ConfigObject) =>
    updateYaml(connectorYaml({
      name: nextName,
      type: entry.type,
      configKey: entry.config_key,
      config: nextConfig,
      secretTemplate: secretTemplateOf(entry.example),
      exampleConfig: entry.example_config,
    }));

  const changeField = (path: string[], v: ConfigValue | undefined) => {
    if (!selected) return;
    let next = setAt(config, path, v);
    // choosing another package clears the config and secrets of the one before
    if (isPlugin && path.length === 1 && path[0] === 'name') next = v === undefined ? {} : { name: v };
    setConfig(next);
    setResult(null);
    write(selected, name, next);
  };

  const changeName = (v: string) => {
    setName(v);
    setResult(null);
    if (selected) write(selected, v, config);
  };

  const close = (next: boolean) => {
    if (!next) {
      setSelected(null);
      setResult(null);
    }
    onOpenChange(next);
  };

  const choose = (e: CatalogueEntry) => {
    setSelected(e);
    setResult(null);
    const startName = e.example_name ?? '';
    const startConfig = e.type === 'plugin' ? {} : (e.example_config ?? {});
    setName(startName);
    setConfig(startConfig);
    // The form starts from the example's own values; a type without a form starts from the example's YAML.
    if (hasForm(e.config_schema) || e.type === 'plugin') {
      setMode('form');
      write(e, startName, startConfig);
    } else {
      setMode('yaml');
      updateYaml(e.example);
    }
  };

  const validate = async () => {
    const sent = yamlRef.current;
    const seq = ++validateSeq.current;
    setChecking(true);
    setResult(null);
    try {
      const res = await post<ValidateResult>('/api/v1/connectors/validate', { resource: sent });
      if (seq === validateSeq.current && yamlRef.current === sent) setResult(res);
    } catch (err) {
      if (seq === validateSeq.current && yamlRef.current === sent) {
        setResult({ valid: false, error: err instanceof ProblemError ? err.problem.title : 'The server could not check the resource.' });
      }
    } finally {
      if (seq === validateSeq.current) setChecking(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent
        title={selected ? `Configure ${selected.name}` : 'Connector catalogue'}
        description={
          selected
            ? selected.description
            : `Connectors are Kubernetes resources. Pick a type to get a resource the server accepts, ${mayCheck ? 'check it here, ' : ''}then apply it.`
        }
      >
        {!selected ? (
          catalogue.isLoading ? (
            <Spinner label="Loading connector types" />
          ) : catalogue.isError ? (
            <p role="alert" className="text-15 text-ink-2">
              The connector catalogue could not be loaded.
            </p>
          ) : (
            <ul className="flex flex-col divide-y divide-rule" aria-label="Connector types">
              {(catalogue.data?.items ?? [])
                // a plugin connector is a tracker or a notifier as its package is, so its entry is on both pages
                .filter((e) => !kindFilter || e.kind === kindFilter || e.type === 'plugin')
                .map((e) => (
                <li key={e.type}>
                  <button
                    type="button"
                    onClick={() => choose(e)}
                    className="flex w-full flex-col items-start gap-0.5 px-1 py-2.5 text-start hover:bg-chrome focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
                  >
                    <span className="text-15 font-medium text-ink">{e.name}</span>
                    <span className="text-14 text-ink-2">
                      {e.type === 'plugin' ? (kindFilter ?? 'tracker or notifier') : e.kind}, {(e.directions ?? []).join(' or ')}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )
        ) : (
          <div className="flex flex-col gap-3">
            <div>
              <h3 className="mb-1 text-14 font-medium text-ink">Secrets it reads</h3>
              <ul className="flex flex-col gap-1 text-14 text-ink-2">
                {selected.secrets.map((s) => (
                  <li key={s.field}>
                    <code>{s.field}</code>: {s.holds} ({s.purpose})
                  </li>
                ))}
              </ul>
              <p className="mt-1 text-14 text-ink-2">
                Put the values in the Secret and apply it yourself. This page never asks for them.
              </p>
            </div>

            {formable && (
              <div role="group" aria-label="Edit as" className="flex gap-1">
                <Button variant={mode === 'form' ? 'secondary' : 'ghost'} aria-pressed={mode === 'form'} onClick={() => setMode('form')}>
                  Form
                </Button>
                <Button variant={mode === 'yaml' ? 'secondary' : 'ghost'} aria-pressed={mode === 'yaml'} onClick={() => setMode('yaml')}>
                  YAML
                </Button>
              </div>
            )}

            {formable && mode === 'form' ? (
              <div className="flex max-h-[50vh] flex-col gap-2.5 overflow-y-auto pe-1">
                <p className="text-14 text-ink-2">
                  The fields come from the schema the server decodes. Changing a field rewrites the YAML; edits made in the YAML view are replaced.
                </p>
                {isPlugin && packages.isLoading && <Spinner label="Loading packages" />}
                {isPlugin && packages.isError && (
                  <p role="alert" className="text-14 text-ink-2">
                    The installed packages could not be loaded.
                  </p>
                )}
                {isPlugin && packages.isSuccess && (schema?.properties?.name?.enum ?? []).length === 0 && (
                  <p className="text-14 text-ink-2">No package of this kind is installed. Install an IntegrationPackage first.</p>
                )}
                <div className="flex flex-col gap-1">
                  <label htmlFor={nameId} className="text-14 font-medium text-ink">
                    Connector name <span className="text-ink-2">(required)</span>
                  </label>
                  <Input id={nameId} value={name} onChange={(e) => changeName(e.target.value)} />
                </div>
                <SchemaFields key={`${selected.type}:${String(config.name ?? '')}`} schema={schema!} value={config} onChange={changeField} />
              </div>
            ) : (
              <div className="flex flex-col gap-1">
                <label htmlFor={yamlId} className="text-14 font-medium text-ink">
                  Connector resource (YAML)
                </label>
                <textarea
                  id={yamlId}
                  rows={14}
                  spellCheck={false}
                  value={yaml}
                  onChange={(ev) => {
                    updateYaml(ev.target.value);
                    setResult(null);
                  }}
                  className="resize-y rounded-ctl border border-rule bg-surface px-3 py-2 font-mono text-14 text-ink focus:outline-none focus:ring-1 focus:ring-accent"
                />
              </div>
            )}

            {result && (
              <p role="status" className="text-15 text-ink">
                {result.valid
                  ? 'The server accepts this resource. Replace the placeholders, then apply it: kubectl apply -f connector.yaml'
                  : `Not accepted${result.reason ? ` (${result.reason})` : ''}: ${result.error ?? ''}`}
              </p>
            )}

            <div className="flex justify-between gap-2">
              <Button variant="ghost" onClick={() => setSelected(null)}>
                Back
              </Button>
              <div className="flex gap-2">
                <Button
                  variant="secondary"
                  onClick={() => {
                    void navigator.clipboard?.writeText(yaml);
                  }}
                >
                  Copy YAML
                </Button>
                {mayCheck && (
                  <Button variant="primary" onClick={() => void validate()} disabled={checking}>
                    {checking ? 'Checking…' : 'Validate'}
                  </Button>
                )}
              </div>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
