// @ts-check
import { readFileSync } from 'node:fs';
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';

// The rule groups come from the catalog, so the sidebar cannot drift from the rules.
// Regenerate after adding a rule: sh scripts/rule-catalog.sh
const ruleCatalog = JSON.parse(
	readFileSync(new URL('./src/rule-catalog.json', import.meta.url), 'utf8'),
);
const ruleGroups = ruleCatalog.categories
	.map((category) => ({
		label: category.label,
		items: ruleCatalog.rules
			.filter((rule) => rule.category === category.slug)
			.map((rule) => rule.doc),
	}))
	.filter((group) => group.items.length > 0);

const sidebar = [
	{
		label: 'Getting Started',
		items: [
			'getting-started/installation',
			'getting-started/quick-start',
			'getting-started/configuration',
			'getting-started/output',
		],
	},
	{
		label: 'Rules',
		items: ['rules', ...ruleGroups],
	},
	{
		label: 'Guides',
		items: [
			'guides/metrics',
			'guides/precision',
			'guides/mcp',
			'guides/studio',
			'guides/place',
			'guides/trace',
			'guides/outside-roblox',
			'guides/compiled-output',
			'guides/semantics',
			'guides/coding-agents',
			'guides/github-action',
			'guides/custom-rules',
			'guides/fixes',
			'guides/stability',
			'guides/limitations',
			'changelog',
		],
	},
];

const jsonLd = {
	'@context': 'https://schema.org',
	'@type': 'SoftwareApplication',
	name: 'Plut',
	applicationCategory: 'DeveloperApplication',
	operatingSystem: 'Linux, macOS, Windows',
	description:
		'A precise static security analyzer for Luau and Roblox projects. It follows client-controlled values to the server state they should never reach.',
	url: 'https://xopoiii.github.io/Plut/',
	codeRepository: 'https://github.com/XopoIII/Plut',
	license: 'https://github.com/XopoIII/Plut/blob/main/LICENSE-MIT',
	author: { '@type': 'Person', name: 'XopoIII' },
};

export default defineConfig({
	site: 'https://xopoiii.github.io',
	base: '/Plut',
	integrations: [
		starlight({
			title: 'Plut',
			disable404Route: true,
			description:
				'Plut is a static security analyzer for Luau and Roblox projects. It follows client-controlled values to the server state they should never reach.',
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/XopoIII/Plut' }],
			editLink: { baseUrl: 'https://github.com/XopoIII/Plut/edit/main/docs/' },
			lastUpdated: true,
			customCss: ['./src/styles/custom.css'],
			plugins: [starlightLinksValidator()],
			head: [
				{ tag: 'meta', attrs: { name: 'keywords', content: 'Plut, Luau, Roblox, static analysis, security, taint analysis, client to server, trust boundary, SARIF, MCP' } },
				{ tag: 'meta', attrs: { name: 'author', content: 'XopoIII' } },
				{ tag: 'meta', attrs: { name: 'robots', content: 'index, follow' } },
				{ tag: 'meta', attrs: { property: 'og:type', content: 'website' } },
				{ tag: 'meta', attrs: { property: 'og:title', content: 'Plut - static security analyzer for Luau and Roblox' } },
				{ tag: 'meta', attrs: { property: 'og:description', content: 'Follow client data to the server state it should never reach. Precise static analysis for Luau and Roblox projects.' } },
				{ tag: 'meta', attrs: { property: 'og:url', content: 'https://xopoiii.github.io/Plut/' } },
				{ tag: 'meta', attrs: { name: 'twitter:card', content: 'summary_large_image' } },
				{ tag: 'meta', attrs: { name: 'twitter:title', content: 'Plut - static security analyzer for Luau and Roblox' } },
				{ tag: 'meta', attrs: { name: 'twitter:description', content: 'Follow client data to the server state it should never reach.' } },
				{ tag: 'script', attrs: { type: 'application/ld+json' }, content: JSON.stringify(jsonLd) },
			],
			sidebar,
		}),
	],
});
