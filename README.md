# CART3R — confirmation manuelle de numéro

## Fonctionnement
1. Le visiteur saisit un pseudo et son numéro au format international.
2. La demande apparaît dans l'espace administrateur (`/admin.html`).
3. L'administrateur génère un code à 6 chiffres et l'envoie lui-même par SMS.
4. Le visiteur saisit le code. S'il est correct, le numéro passe au statut « Vérifié ».

Le code expire après 10 minutes et cinq tentatives maximum sont autorisées. Le code n'est stocké que sous forme de hachage côté serveur. Il n'est jamais envoyé à un tableau de bord après sa saisie.

## Installation
- Créer un projet Node.js sur Replit.
- Importer les fichiers de ce dossier.
- Dans les Secrets / variables d'environnement, définir `ADMIN_PASSWORD` et `SESSION_SECRET` avec deux valeurs longues et uniques.
- Installer les dépendances avec `npm install`.
- Lancer avec `npm start`.

## Important avant une mise en production
Cette version de départ stocke les demandes en mémoire : elles disparaissent au redémarrage du serveur. Ajoute une base de données persistante, HTTPS et une politique de confidentialité avant toute utilisation réelle. N'utilise pas ce site pour demander des mots de passe ou des codes de connexion Snapchat. La mention d'indépendance figure en bas de page.
