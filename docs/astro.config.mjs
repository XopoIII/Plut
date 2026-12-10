// @ts-check
import { readFileSync } from 'node:fs';
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightBlog from 'starlight-blog';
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
			'guides/comparison',
			'about',
			'changelog',
		],
	},
];

// Fill these in after creating the properties in each console. The tokens are public:
// they only prove that the person who controls this repository asked for verification.
const verification = {
	google: '',
	bing: '',
	yandex: '',
};

const verificationTags = [
	verification.google && {
		tag: 'meta',
		attrs: { name: 'google-site-verification', content: verification.google },
	},
	verification.bing && {
		tag: 'meta',
		attrs: { name: 'msvalidate.01', content: verification.bing },
	},
	verification.yandex && {
		tag: 'meta',
		attrs: { name: 'yandex-verification', content: verification.yandex },
	},
].filter(Boolean);

const siteUrl = 'https://xopoiii.github.io/Plut/';
const ogImage = `${siteUrl}og.png`;

const jsonLd = {
	'@context': 'https://schema.org',
	'@type': 'SoftwareApplication',
	name: 'Plut',
	applicationCategory: 'DeveloperApplication',
	operatingSystem: 'Linux, macOS, Windows',
	description:
		'A precise static security analyzer for Luau and Roblox projects. It follows client-controlled values to the server state they should never reach.',
	url: siteUrl,
	image: ogImage,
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
			favicon: '/favicon.svg',
			disable404Route: true,
			description:
				'Plut is a static security analyzer for Luau and Roblox projects. It follows client-controlled values to the server state they should never reach.',
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/XopoIII/Plut' }],
			editLink: { baseUrl: 'https://github.com/XopoIII/Plut/edit/main/docs/' },
			lastUpdated: true,
			customCss: ['./src/styles/custom.css'],
			components: { Head: './src/components/Head.astro' },
			plugins: [
				starlightBlog({
					title: 'Blog',
					postCount: 10,
					recentPostCount: 5,
					authors: {
						xopoiii: {
							name: 'XopoIII',
							url: 'https://github.com/XopoIII',
						},
					},
					metrics: { readingTime: true },
				}),
				starlightLinksValidator(),
			],
			head: [
				{ tag: 'meta', attrs: { name: 'keywords', content: 'Plut, Luau, Roblox, static analysis, security, taint analysis, client to server, trust boundary, SARIF, MCP' } },
				{ tag: 'meta', attrs: { name: 'author', content: 'XopoIII' } },
				{ tag: 'meta', attrs: { name: 'robots', content: 'index, follow' } },
				...verificationTags,
				{ tag: 'script', attrs: { type: 'application/ld+json' }, content: JSON.stringify(jsonLd) },
			],
			sidebar,
		}),
	],
});
