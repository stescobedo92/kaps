import starlight from "@astrojs/starlight";
// @ts-check
import { defineConfig, passthroughImageService } from "astro/config";

// https://astro.build/config
export default defineConfig({
	// Add site configuration for GitHub Pages
	site: "https://stescobedo92.github.io",
	base: "kaps",
	image: {
		service: passthroughImageService(),
	},
	integrations: [
		starlight({
			title: "KAPS",
			defaultLocale: "root",
			locales: {
				root: {
					label: "English",
					lang: "en",
				},
				// Spanish docs in `src/content/docs/es/`
				es: {
					label: "Español",
				},
			},
			social: {
				github: "https://github.com/stescobedo92/kaps",
			},
			sidebar: [
				{
					label: "Start here",
					translations: { es: "Empieza aquí" },
					items: [
						{
							label: "Installation",
							translations: { es: "Instalación" },
							slug: "guides/installation",
						},
						{
							label: "Features",
							translations: { es: "Características" },
							slug: "guides/features",
						},
						{
							label: "Upgrading from 0.1.0",
							translations: { es: "Actualizar desde 0.1.0" },
							slug: "guides/upgrading",
						},
					],
				},
				{
					label: "Guides",
					translations: { es: "Guías" },
					items: [
						{
							label: "Encrypt and decrypt",
							translations: { es: "Cifrar y descifrar" },
							slug: "guides/usage",
						},
						{
							label: "Encrypted backups",
							translations: { es: "Copias de seguridad" },
							slug: "guides/backups",
						},
						{
							label: "Share with your team",
							translations: { es: "Compartir con tu equipo" },
							slug: "guides/sharing",
						},
						{
							label: "Secrets for programs",
							translations: { es: "Secretos para programas" },
							slug: "guides/secrets",
						},
						{
							label: "Scripts and CI",
							translations: { es: "Scripts y CI" },
							slug: "guides/automation",
						},
					],
				},
				{
					label: "Reference",
					translations: { es: "Referencia" },
					items: [
						{
							label: "Commands",
							translations: { es: "Comandos" },
							slug: "reference/commands",
						},
						{
							label: "Security",
							translations: { es: "Seguridad" },
							slug: "reference/security",
						},
					],
				},
			],
		}),
	],
});
