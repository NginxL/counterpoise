// The counterpoise documentation site: https://gregmking.github.io/counterpoise/
import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';
import starlightLinksValidator from 'starlight-links-validator';
import starlightTypeDoc, { typeDocSidebarGroup } from 'starlight-typedoc';

const GITHUB = 'https://github.com/gregmking/counterpoise';

export default defineConfig({
  site: 'https://gregmking.github.io',
  base: '/counterpoise',
  trailingSlash: 'always',
  integrations: [
    starlight({
      title: 'counterpoise',
      description:
        'Policy-driven, assumption-diverse post-quantum signing and encryption for Node.js: declare what must hold, not which algorithm to call.',
      social: [{ icon: 'github', label: 'GitHub', href: GITHUB }],
      editLink: { baseUrl: `${GITHUB}/edit/main/website/` },
      lastUpdated: true,
      plugins: [
        starlightLinksValidator({ errorOnLocalLinks: true }),
        starlightTypeDoc({
          entryPoints: ['../src/index.ts'],
          tsconfig: '../tsconfig.json',
          output: 'reference/api',
          sidebar: { label: 'API', collapsed: true },
          typeDoc: {
            // TypeDoc bundles TypeScript 6, which no longer loads @types/node by default and
            // deprecates the package's esModuleInterop: false. Docs-only overrides.
            compilerOptions: { types: ['node'], ignoreDeprecations: '6.0' },
            excludeInternal: true,
            excludePrivate: true,
            gitRevision: 'main',
            sourceLinkTemplate: `${GITHUB}/blob/{gitRevision}/{path}#L{line}`,
            readme: 'none',
            entryFileName: 'index',
          },
        }),
      ],
      sidebar: [
        {
          label: 'Getting started',
          items: ['introduction', 'installation', 'quick-start'],
        },
        {
          label: 'Concepts',
          items: [
            'concepts/how-it-works',
            'concepts/assumption-classes',
            'concepts/policies',
            'concepts/signatures',
            'concepts/envelopes',
            'concepts/batch-signing',
            'concepts/key-lifecycle',
            'concepts/guarantees',
          ],
        },
        {
          label: 'Guides',
          items: [
            'guides/signing-releases',
            'guides/policy-files-in-ci',
            'guides/responding-to-an-advisory',
            'guides/migrating-encrypted-records',
            'guides/authenticated-messages',
            'guides/kms-provider',
          ],
        },
        {
          label: 'Reference',
          items: [
            'reference/cli',
            'reference/policy-presets',
            'reference/policy-documents',
            'reference/policy-findings',
            'reference/algorithms',
            'reference/wire-formats',
            typeDocSidebarGroup,
          ],
        },
        { label: 'Design', items: ['design'] },
      ],
    }),
  ],
});
