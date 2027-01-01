import { IconCluster, IconFile, IconTerminal } from '@/components/icons';
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { getApplicationSources, qk, toProblem } from '@/api';
import type { ApplicationPage } from '@/api/types';
import {
  Button,
  EmptyState,
  ProblemMessage,
  Skeleton,
  Table,
  TBody,
  Td,
  Th,
  THead,
  Tr,
  Tabs,
  TabsList,
  TabsTrigger,
  TabsContent,
} from '@/components';
import { IconCheck, IconCopy, IconRefresh } from '@/components/icons';
import { absoluteDate } from '@/lib/format';
import { cn } from '@/lib/cn';

interface SnippetBlockProps {
  code: string;
  language?: string;
}

function SnippetBlock({ code, language = 'yaml' }: SnippetBlockProps) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState(false);

  const onCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // clipboard blocked
    }
  };

  return (
    <div className="relative mt-3 rounded-ctl border border-rule bg-surface font-mono text-14">
      <div className="flex items-center justify-between border-b border-rule bg-chrome/50 px-3 py-1.5 text-14 text-ink-2">
        <span>{language.toUpperCase()}</span>
        <Button variant="ghost" className="h-6 px-2 text-14" onClick={onCopy} aria-label={t('common.copy')}>
          {copied ? <IconCheck className="size-3.5 text-accent" /> : <IconCopy className="size-3.5" />}
          <span>{copied ? t('common.copied') : t('common.copy')}</span>
        </Button>
      </div>
      <pre className="overflow-x-auto p-3 text-ink leading-relaxed">
        <code>{code}</code>
      </pre>
    </div>
  );
}

/** Quotes an untrusted value for safe copy-paste into a POSIX shell command. */
export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function ApplicationSourcesSection({ app }: { app: ApplicationPage }) {
  const { t } = useTranslation();
  const [snippetTab, setSnippetTab] = useState<'k8s' | 'helm' | 'ci'>('k8s');

  const { data: sources, isPending, isError, error, refetch, isFetching } = useQuery({
    queryKey: qk.applications.sources(app.id),
    queryFn: ({ signal }) => getApplicationSources(app.id, signal),
    retry: false,
  });

  const slug = app.slug || app.name.toLowerCase().replace(/[^a-z0-9]/g, '-');
  const branch = app.branch || 'main';

  // The federation rules are the server's own: the provider binds the token to the job's repository and branch, and
  // the ids are the ones that a renamed repository keeps (D22, D80). A rule by the repository's name is refused.
  const auth = (pad: string) =>
    [
      'auth:',
      '  federation:',
      '    issuer: https://token.actions.githubusercontent.com',
      '    provider: github',
      '    boundClaims:',
      '      repository_id: "<repository id>"',
      '      repository_owner_id: "<owner id>"',
    ].map((l) => pad + l).join('\n');

  const k8sSnippet = `apiVersion: rampart.aspm.dev/v1alpha1
kind: ScanSource
metadata:
  name: ${slug}-ci
  namespace: <tenant namespace>
spec:
  applicationRef:
    name: ${slug}
  type: upload
  categories: [sast, sca, secret]
${auth('  ')}`;

  const helmSnippet = `bootstrap:
  enabled: true
  scanSources:
    - name: ${slug}-ci
      type: upload
      categories: [sast, sca, secret]
      applicationRef:
        name: ${slug}
${auth('      ')}`;

  const ciSnippet = `# RAMPART_TOKEN holds an ingest token.
rampart upload results.sarif --parser sarif \\
  --server ${shellQuote(window.location.origin)} \\
  --app ${shellQuote(slug)} --source ${shellQuote(`${slug}-ci`)} --branch ${shellQuote(branch)}

# The same without the rampart command
curl --fail -X POST ${shellQuote(`${window.location.origin}/ingest/v1/reports`)} \\
  -H "Authorization: Bearer $RAMPART_TOKEN" \\
  -F parser=sarif -F ${shellQuote(`application=${slug}`)} \\
  -F ${shellQuote(`source=${slug}-ci`)} -F ${shellQuote(`branch=${branch}`)} \\
  -F file=@results.sarif`;

  if (isPending) {
    return (
      <div role="status" className="space-y-4 p-4" aria-busy="true" aria-label={t('common.loading')}>
        <Skeleton className="h-6 w-48" />
        <Skeleton className="h-32 w-full" />
      </div>
    );
  }

  if (isError) {
    const p = toProblem(error);
    return (
      <div className="p-4">
        <ProblemMessage
          problem={p}
          title={t('appSources.failed')}
          onRetry={() => void refetch()}
        />
      </div>
    );
  }

  const hasSources = sources && sources.length > 0;

  return (
    <section aria-labelledby="sources-heading" className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule pb-3">
        <div>
          <h2 id="sources-heading" className="text-16 font-semibold text-ink">
            {t('appSources.title')}
          </h2>
          <p className="mt-0.5 text-14 text-ink-2">
            {t('appSources.intro')}
          </p>
        </div>
        <Button
          variant="secondary"
          className="h-8 text-14"
          onClick={() => void refetch()}
          disabled={isFetching}
        >
          <IconRefresh className={cn('size-3.5', isFetching && 'animate-spin')} />
          <span>{t('appSources.refresh')}</span>
        </Button>
      </div>

      {!hasSources ? (
        <div className="rounded-ctl border border-rule bg-surface/50 p-6">
          <EmptyState
            title={t('appSources.emptyTitle')}
            className="p-0"
          >
            <p className="mt-1 text-15 text-ink-2">
              {t('appSources.emptyBody')}
            </p>

            <div className="mt-6">
              <Tabs value={snippetTab} onValueChange={(v) => setSnippetTab(v as 'k8s' | 'helm' | 'ci')}>
                <TabsList label={t('appSources.ways')}>
                  <TabsTrigger value="k8s" icon={IconCluster}>{t('appSources.wayResource')}</TabsTrigger>
                  <TabsTrigger value="helm" icon={IconFile}>{t('appSources.wayHelm')}</TabsTrigger>
                  <TabsTrigger value="ci" icon={IconTerminal}>{t('appSources.wayCi')}</TabsTrigger>
                </TabsList>

                <TabsContent value="k8s" forceMount className="data-[state=inactive]:hidden focus-visible:outline-none">
                  <SnippetBlock code={k8sSnippet} language="yaml" />
                </TabsContent>

                <TabsContent value="helm" forceMount className="data-[state=inactive]:hidden focus-visible:outline-none">
                  <SnippetBlock code={helmSnippet} language="yaml" />
                </TabsContent>

                <TabsContent value="ci" forceMount className="data-[state=inactive]:hidden focus-visible:outline-none">
                  <SnippetBlock code={ciSnippet} language="bash" />
                </TabsContent>
              </Tabs>
            </div>
          </EmptyState>
        </div>
      ) : (
        <Table stack aria-label={t('appSources.title')}>
          <colgroup><col /><col className="w-[92px]" /><col className="w-[92px]" /><col className="w-[206px]" /><col className="w-[183px]" /><col className="w-[69px]" /><col className="w-[126px]" /></colgroup>
          <THead>
            <tr>
              <Th>{t('appSources.source')}</Th>
              <Th>{t('appSources.state')}</Th>
              <Th>{t('appSources.type')}</Th>
              <Th>{t('appSources.finds')}</Th>
              <Th>{t('appSources.signsIn')}</Th>
              <Th align="end">{t('appSources.runs')}</Th>
              <Th align="end">{t('appSources.last')}</Th>
            </tr>
          </THead>
          <TBody>
            {sources.map((src) => (
              <Tr key={src.id} className="h-[53px]">
                <Td title={src.name}>
                  <span className="block truncate font-medium">{src.name}</span>
                  {src.scanner_family && <span className="block truncate text-14 text-ink-2">{src.scanner_family}</span>}
                </Td>
                <Td className={src.active ? undefined : 'text-ink-2'}>{t(src.active ? 'appSources.on' : 'appSources.off')}</Td>
                <Td className="text-ink-2">{t(`appSources.types.${src.type || 'upload'}`, { defaultValue: src.type })}</Td>
                <Td className="whitespace-normal py-1.5 text-ink-2">{src.categories.join(', ')}</Td>
                <Td className="whitespace-normal py-1.5 text-ink-2">{t(`appSources.auth.${src.auth_type}`, { defaultValue: t('appSources.auth.token') })}</Td>
                <Td align="end">{src.total_runs}</Td>
                <Td align="end" className="text-ink-2">{src.last_scan_at ? absoluteDate(src.last_scan_at) : t('appSources.never')}</Td>
              </Tr>
            ))}
          </TBody>
        </Table>
      )}
    </section>
  );
}
