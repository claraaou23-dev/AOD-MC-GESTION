# AOD-MC-GESTION — Cloudflare Worker + D1

Cette version conserve l'interface AOD existante et ajoute une authentification serveur, des sessions HttpOnly, des comptes individuels, des permissions stockées dans D1 et une sauvegarde commune des données.

## Fichiers

- `public/index.html` : interface AOD reliée à l'API.
- `src/worker.js` : API Worker (authentification, permissions, comptes, données, journal).
- `migrations/0001_init.sql` : tables D1.
- `wrangler.toml` : configuration du Worker et binding D1.

## Avant toute mise en ligne

1. Fais une sauvegarde JSON des données actuelles depuis l'ancienne interface AOD. Le stockage `localStorage` de l'ancien site n'est pas transféré automatiquement vers D1.
2. Dans Cloudflare D1, ouvre `aod-mc-gestion-db` et récupère son identifiant (Database ID).
3. Remplace `REMPLACER_PAR_L_ID_D1_CLOUDFLARE` dans `wrangler.toml` par cet identifiant.
4. Applique `migrations/0001_init.sql` à la base D1 (Cloudflare Dashboard > D1 > base > Console SQL, ou `npx wrangler d1 migrations apply aod-mc-gestion-db --remote`).
5. Définis le secret `SETUP_KEY` sur le Worker. Choisis une longue valeur aléatoire et garde-la privée. Avec Wrangler : `npx wrangler secret put SETUP_KEY`.
6. Déploie le Worker avec cette configuration et son dossier `public` (les fichiers statiques sont servis par le binding `ASSETS`).
7. Ouvre le site. Dans « Première installation », saisis la même clé `SETUP_KEY` et crée le compte administrateur initial. Cette opération n'est possible que tant qu'aucun compte n'existe.
8. Connecte-toi, puis crée les comptes des membres/responsables dans « Gestion des accès ».
9. Importe la sauvegarde JSON exportée à l'étape 1 depuis Paramètres > Importer une sauvegarde.
10. Une fois le compte administrateur créé, supprime le secret `SETUP_KEY` des secrets du Worker si tu veux fermer complètement la route d'initialisation.

## Important pour le déploiement

Le dépôt GitHub actuel semble être configuré comme un site statique. Le simple remplacement de `index.html` ne suffit pas pour exécuter `src/worker.js`. Le projet Cloudflare doit être déployé comme Worker avec assets statiques et le binding D1 nommé exactement `DB`. Si tu utilises un déploiement Git connecté, configure-le pour utiliser ce `wrangler.toml` et le répertoire `public`.

## Sécurité / limites à traiter avant usage réel

- Les mots de passe sont dérivés avec PBKDF2-SHA-256 (310 000 itérations), jamais stockés en clair.
- Les sessions sont des cookies `HttpOnly`, `Secure`, `SameSite=Strict`, avec expiration de 7 jours; seul le hash du jeton est stocké dans D1.
- Les permissions `read`, `writeData`, `manageAccounts` et `deleteActivity` sont contrôlées dans le Worker.
- Le contenu principal est conservé dans un document JSON unique D1 pour garder la compatibilité avec la structure actuelle de l'interface. Pour une forte utilisation simultanée, il faudra ensuite normaliser les données en tables métier et gérer les conflits d'écriture.
- Il faut activer les sauvegardes D1 et limiter l'accès au dépôt GitHub. Ne jamais placer un mot de passe, un jeton, ou `SETUP_KEY` dans GitHub.
- Les permissions de lecture sont appliquées par l'API, mais le filtrage fin des écrans (par section) reste une amélioration à faire avant d'accorder des accès différenciés complexes.
