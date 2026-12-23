import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { en } from '@/lib/i18n/en';

// A run says why it failed with a code of the server. A code without a text would show "Send the run id to support".
describe('the reasons a run can fail for', () => {
  const source = readFileSync(resolve(__dirname, '../../../../internal/ingest/processor.go'), 'utf8');
  const codes = [...source.matchAll(/ErrCode\w+\s*=\s*"(\w+)"/g)].map((m) => m[1]!);

  it('are all read from the server', () => {
    expect(codes).toContain('format_not_accepted');
    expect(codes.length).toBeGreaterThan(10);
  });

  it.each(codes)('%s has a text', (code) => {
    expect((en.ingestion.errors as Record<string, string>)[code]).toBeTruthy();
  });
});
