import { useId, useState } from 'react';
import { Input } from '@/components';
import {
  type ConfigObject,
  type ConfigValue,
  type JsonSchema,
  fieldKind,
  getAt,
  pairsText,
  parseLines,
  parsePairs,
} from './schemaForm';

const textarea =
  'resize-y rounded-ctl border border-rule bg-surface px-2.5 py-1.5 font-mono text-14 text-ink focus:outline-none focus:ring-1 focus:ring-accent';

/**
 * The fields of one object schema (D190). Each field writes its value at its path in the config; the parent turns
 * the config into the resource. A value the form cannot draw as a field is edited as JSON, so nothing is hidden.
 */
export function SchemaFields({
  schema,
  value,
  path = [],
  onChange,
}: {
  schema: JsonSchema;
  value: ConfigObject;
  path?: string[];
  onChange: (path: string[], v: ConfigValue | undefined) => void;
}) {
  const required = new Set(schema.required ?? []);
  const names = Object.keys(schema.properties ?? {}).sort((a, b) => Number(required.has(b)) - Number(required.has(a)) || a.localeCompare(b));
  return (
    <div className="flex flex-col gap-2.5">
      {names.map((name) => (
        <SchemaField
          key={[...path, name].join('.')}
          name={name}
          schema={schema.properties![name]!}
          required={required.has(name)}
          value={getAt(value, [...path, name])}
          root={value}
          path={[...path, name]}
          onChange={onChange}
        />
      ))}
    </div>
  );
}

function Label({ htmlFor, name, required, description }: { htmlFor: string; name: string; required: boolean; description?: string }) {
  return (
    <label htmlFor={htmlFor} className="flex flex-col gap-0.5 text-14 font-medium text-ink">
      <span>
        {name}
        {required && <span className="text-ink-2"> (required)</span>}
      </span>
      {description && <span className="font-normal text-ink-2">{description}</span>}
    </label>
  );
}

function SchemaField({
  name,
  schema,
  required,
  value,
  root,
  path,
  onChange,
}: {
  name: string;
  schema: JsonSchema;
  required: boolean;
  value: ConfigValue | undefined;
  root: ConfigObject;
  path: string[];
  onChange: (path: string[], v: ConfigValue | undefined) => void;
}) {
  const id = useId();
  const kind = fieldKind(schema);
  const [text, setText] = useState(() =>
    kind === 'lines'
      ? (Array.isArray(value) ? value.map(String).join('\n') : '')
      : kind === 'pairs'
        ? pairsText(value)
        : kind === 'json'
          ? value === undefined ? '' : JSON.stringify(value, null, 2)
          : '',
  );
  const [error, setError] = useState<string | undefined>();
  const errId = `${id}-error`;

  switch (kind) {
    case 'object':
      return (
        <fieldset className="flex flex-col gap-2 rounded-ctl border border-rule px-3 pb-3 pt-1">
          <legend className="px-1 text-14 font-medium text-ink">
            {name}
            {required && <span className="text-ink-2"> (required)</span>}
          </legend>
          {schema.description && <p className="text-14 text-ink-2">{schema.description}</p>}
          <SchemaFields schema={schema} value={root} path={path} onChange={onChange} />
        </fieldset>
      );
    case 'boolean':
      return (
        <label className="flex items-center gap-2 text-14 font-medium text-ink">
          <input type="checkbox" checked={value === true} onChange={(e) => onChange(path, e.target.checked ? true : undefined)} />
          {name}
          {schema.description && <span className="font-normal text-ink-2">{schema.description}</span>}
        </label>
      );
    case 'enum': {
      const options = schema.enum ?? [];
      const current = typeof value === 'string' ? value : '';
      return (
        <div className="flex flex-col gap-1">
          <Label htmlFor={id} name={name} required={required} description={schema.description} />
          <select
            id={id}
            value={current}
            onChange={(e) => onChange(path, e.target.value === '' ? undefined : e.target.value)}
            className="h-8 rounded-ctl border border-rule bg-surface px-2.5 text-15 text-ink"
          >
            <option value="">{required ? 'Choose one' : 'Default'}</option>
            {current !== '' && !options.includes(current) && <option value={current}>{current} (not allowed)</option>}
            {options.map((o) => (
              <option key={o} value={o}>
                {o}
              </option>
            ))}
          </select>
        </div>
      );
    }
    case 'number':
      return (
        <div className="flex flex-col gap-1">
          <Label htmlFor={id} name={name} required={required} description={schema.description} />
          <Input
            id={id}
            type="number"
            step={schema.type === 'integer' ? 1 : 'any'}
            value={typeof value === 'number' ? String(value) : ''}
            onChange={(e) => onChange(path, e.target.value === '' ? undefined : Number(e.target.value))}
          />
        </div>
      );
    case 'string':
      return (
        <div className="flex flex-col gap-1">
          <Label htmlFor={id} name={name} required={required} description={schema.description} />
          <Input id={id} value={typeof value === 'string' ? value : ''} onChange={(e) => onChange(path, e.target.value === '' ? undefined : e.target.value)} />
        </div>
      );
    default: {
      const hint = kind === 'lines' ? 'One per line.' : kind === 'pairs' ? 'One "key: value" per line.' : 'JSON.';
      return (
        <div className="flex flex-col gap-1">
          <Label htmlFor={id} name={name} required={required} description={[schema.description, hint].filter(Boolean).join(' ')} />
          <textarea
            id={id}
            rows={kind === 'json' ? 4 : 3}
            spellCheck={false}
            value={text}
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? errId : undefined}
            onChange={(e) => {
              const t = e.target.value;
              setText(t);
              if (kind === 'lines') {
                setError(undefined);
                onChange(path, parseLines(t));
              } else if (kind === 'pairs') {
                const p = parsePairs(t);
                setError(p.error);
                if (!p.error) onChange(path, p.value);
              } else if (t.trim() === '') {
                setError(undefined);
                onChange(path, undefined);
              } else {
                try {
                  onChange(path, JSON.parse(t) as ConfigValue);
                  setError(undefined);
                } catch {
                  setError('Not valid JSON; the resource keeps the last valid value.');
                }
              }
            }}
            className={textarea}
          />
          {error && (
            <p id={errId} role="alert" className="text-14 text-critical">
              {error}
            </p>
          )}
        </div>
      );
    }
  }
}
