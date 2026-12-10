# Kubic CLI

> Outil d'automatisation pour la gestion de projets Kubernetes avec Argo CD et Vault sur Kubic

Kubic CLI simplifie la création et la gestion de projets Kubernetes en automatisant la configuration de :
- 🗂️ **GitOps** : Arborescence de manifests pour Argo CD
- 🔐 **Vault** : Policies, AppRoles et secrets
- 📦 **Harbor** : Projet privé, robots CI et cluster, comptes développeurs
- ☸️ **Kubernetes** : Namespaces, ServiceAccounts et RoleBindings
- 🔑 **Accès développeurs** : Génération automatique de tokens et kubeconfigs

---

## Installation

### Prérequis

- Docker ≥ 20.x
- Git ≥ 2.x
- Accès à un cluster Kubernetes
- (Optionnel) Accès à une instance Vault

### Configuration

#### 1. Cloner le repository

```bash
git clone https://github.com/votre-org/kubic-cli.git
cd kubic-cli
```

#### 2. Créer la structure de secrets

```bash
mkdir -p secrets
```

Créer `secrets/.env` avec vos variables d'environnement :

```bash
# Vault (optionnel)
VAULT_ADDR=https://vault.example.com
VAULT_TOKEN=your-vault-token
# CA privée de Vault (optionnel), comme pour la CLI vault : Vault joint par un tunnel ou derrière une CA interne
VAULT_CACERT=/path/to/vault-ca.crt

# Kubernetes API
KUBE_API=https://kubernetes.example.com:6443
KUBE_API_TOKEN=your-k8s-admin-token

# Argo CD (optionnel)
ARGOCD_URL=https://argocd.example.com
ARGOCD_TOKEN=your-argocd-token

# Harbor (optionnel, compte admin)
HARBOR_URL=https://registry.example.com
HARBOR_USER=admin
HARBOR_PASSWORD=your-harbor-admin-password
```

Créer `secrets/ca.crt` avec le certificat CA de votre cluster Kubernetes.

#### 3. Configurer votre dépôt GitOps

Par défaut, l'outil cherche la structure GitOps dans `shared-k8s-prd/`. Vous pouvez :

**Option A : Créer un dossier local**
```bash
mkdir -p shared-k8s-prd/apps
mkdir -p shared-k8s-prd/helm/argocd/templates/{k8s-accounts,repository,vault}
```

**Option B : Utiliser un submodule Git**
```bash
git submodule add git@github.com:votre-org/gitops-repo.git shared-k8s-prd
```

**Option C : Spécifier un autre chemin**
```bash
export KUBIC_CLI_GITOPS_PATH=/path/to/your/gitops
```

#### Structure GitOps attendue

```
shared-k8s-prd/
├── apps/
│   └── <project-name>/
│       ├── dev.json
│       └── prod.json
└── helm/
    └── argocd/
        └── templates/
            ├── argocd-cm.yaml
            ├── argocd-rbac-cm.yaml
            ├── k8s-accounts/
            ├── repository/
            └── vault/
```

---

## Utilisation rapide

### Créer un nouveau projet

```bash
./kubic-cli create-project myapp \
  --repo-url git@github.com:org/myapp-chart.git \
  --envs dev,staging,prod \
  --devs alice,bob
```

**Ce qui est créé :**
- ✅ Fichiers JSON dans `apps/myapp/` pour chaque environnement
- ✅ Namespaces Kubernetes (`myapp-dev`, `myapp-staging`, `myapp-prod`)
- ✅ Secrets Vault (Repository, credentials Argo CD)
- ✅ ServiceAccounts et RoleBindings pour alice et bob
- ✅ Configuration Argo CD (comptes, RBAC)
- ✅ Vault policies et userpass pour les développeurs
- ✅ External Secrets : clé `externalSecrets` du JSON, store Vault et rôle/policy `eso-<ns>` (voir plus bas)
- ✅ AppProjects et isolation réseau du dépôt GitOps régénérés (`scripts/gen-appprojects.py`, `scripts/gen-isolation.py`)
- ✅ Harbor, si `HARBOR_URL`, `HARBOR_USER` et `HARBOR_PASSWORD` sont fournis : projet privé, robots `gitlab-ci` et `k8s`, clé `dockerconfigjson` dans `kv/<slug>/shared`, comptes des développeurs avec `--harbor-users` (voir « Harbor » plus bas)

Mode par défaut `--eso` : aucune pièce argocd-vault-plugin (AVP) n'est créée pour un nouveau projet (pas d'AppRole, pas de `kv/argocd/avp/<slug>`, pas de `vault-token-<slug>.yaml`, pas de `vaultCredentials` dans les JSON). `--avp` garde l'ancien modèle à l'identique, sans étape ESO (voir « AVP ou ESO » plus bas).

Relancer `create-project` sur un projet existant est sans risque : seul ce qui manque est créé (c'est ainsi qu'on migre une app existante vers External Secrets). `--dry-run` affiche les actions prévues sans rien écrire (fichiers, Vault, cluster). Si une vérification Vault (policy, AppRole, secrets AVP, kv, userpass, rôle `eso-<ns>`) échoue pour une autre raison qu'une absence (403, 5xx, Vault scellé, réseau…), la commande s'arrête avec une erreur claire au lieu de recréer ou d'écraser l'objet concerné : seul un 404 est interprété comme « n'existe pas », jamais une autre erreur. Les objets déjà écrits avant l'erreur restent en place ; la relance reprend là où elle s'est arrêtée.

### Ajouter un environnement

```bash
./kubic-cli add-environment myapp --envs preprod          # mode du projet (ESO ou AVP)
./kubic-cli add-environment myapp --envs preprod --eso    # forcer ESO sur un projet resté en AVP
```

Mêmes modes que `create-project`, pour les seuls nouveaux environnements. Sans `--eso` ni `--avp`, le mode du projet est suivi : AVP dès qu'un JSON de `apps/<app>/` a un `vaultCredentials`, ESO sinon (affiché en `[INFO] Mode détecté`). Forcer `--eso` sur un projet AVP affiche un avertissement : le nouvel environnement est rendu sans AVP, ses `<path:...>` ne sont plus résolus.

### Ajouter un développeur

```bash
./kubic-cli add-dev myapp --devs charlie
```

Côté Vault, `add-dev` suit le mode du projet : sur un projet ESO (aucun `vaultCredentials` dans les JSON), aucune pièce AVP n'est créée.

Côté Harbor, `add-dev` ne fait rien sans `--harbor-users`. Avec : un compte Harbor par développeur de `--devs`, membre `projectAdmin` du projet (créé s'il manque, sans robots).

### Générer les tokens et kubeconfigs

Après avoir déployé via GitOps (commit → push → ArgoCD sync) :

```bash
./kubic-cli setup-devs myapp \
  --devs alice,bob,charlie \
  --cluster-ca secrets/ca.crt \
  --write-kubeconfig ./configs/ \
  --duration 2160h
```

**Résultat :**
- 🎫 Tokens Kubernetes générés via `TokenRequest`, valides 3 mois (`--duration 2160h` par défaut)
- 📄 Kubeconfigs multi-environnements créés dans `./configs/`
- 🔗 Liens Password Pusher pour partager les credentials de manière sécurisée

---

## Commandes disponibles

| Commande | Description |
|----------|-------------|
| `create-project` | Crée un nouveau projet avec environnements et développeurs |
| `add-environment` | Ajoute des environnements à un projet existant |
| `add-dev` | Ajoute des développeurs à un projet existant |
| `setup-devs` | Génère tokens K8s et kubeconfigs pour développeurs existants |

Toutes les commandes sont **idempotentes** et peuvent être relancées sans risque.

### External Secrets (ESO)

Activé par défaut par `create-project`, comme Vault. Pour chaque environnement :

- clé `"externalSecrets": {"paths": ["<app>/shared", "<app>/<env>"]}` dans `apps/<app>/<env>.json` (chemins KV v2 sans `kv/data/`). Ajoutée seulement si absente : une clé existante n'est jamais modifiée, on y ajoute des chemins à la main ;
- `helm/argocd/templates/external-secrets/<ns>.yaml` (store Vault du namespace) ;
- dans Vault, policy `eso-<ns>` (lecture seule sur ces chemins) et rôle `auth/kubernetes/role/eso-<ns>` (SA `external-secrets-vault` du namespace). Diff puis écriture de la seule partie divergente ; les policies sont comparées par leur sens.

Le JSON est la source de vérité. Refusés : le namespace `external-secrets` de l'opérateur, tout chemin hors de `<app>/`, tout rôle visant le ServiceAccount de l'opérateur. Les valeurs des secrets ne sont jamais lues, ni par l'étape ESO ni par la vérification Vault : l'existence d'un secret KV est lue dans `kv/metadata` (une version courante supprimée compte comme absente et est recréée). Les ExternalSecrets restent écrits par chaque équipe dans sa chart.

```bash
./kubic-cli create-project myapp --repo-url ... --envs preprod,prod --dry-run   # lecture seule
./kubic-cli create-project myapp --repo-url ... --envs preprod,prod             # applique
```

### Harbor

Activé par `create-project` dès que l'URL, le compte et le mot de passe admin sont fournis (`--harbor-url`/`HARBOR_URL`, `--harbor-user`/`HARBOR_USER`, `--harbor-password`/`HARBOR_PASSWORD`). Sinon `[INFO]` et aucun appel ; `--skip-harbor` l'ignore explicitement. Le mot de passe admin n'est jamais affiché.

- projet **privé** `<slug>`, quota par défaut ;
- robots de niveau projet, sans expiration : `gitlab-ci` (repository pull + push, pour la CI) et `k8s` (repository pull, pour le cluster). Le nom réel (`robot$<slug>+gitlab-ci`, `robot$<slug>+k8s` avec le préfixe par défaut) est lu dans la réponse de Harbor ;
- quand le robot `k8s` vient d'être créé : clé `dockerconfigjson` ajoutée à `kv/<slug>/shared` (les autres clés sont conservées), valeur `{"auths":{"<hôte du registre>":{"auth":"<base64(nom:secret)>"}}}`, prête pour un ExternalSecret de type `kubernetes.io/dockerconfigjson`. Robot déjà existant (son secret n'est plus lisible), Vault non configuré ou `--skip-vault` : `[WARN]` et rien n'est écrit ;
- avec `--harbor-users` : pour chaque développeur de `--devs`, un compte `<login>` (email `<login>@<harbor_email_domain>`, mot de passe aléatoire) ajouté membre `projectAdmin` du projet.

Les secrets des robots et les mots de passe des comptes créés passent par Password Pusher, tous ensemble dans un seul lien. Rien d'existant n'est modifié : un robot existant n'est jamais régénéré, un compte existant garde son mot de passe, un membre existant garde son rôle. Comme pour Vault, seul un 404 vaut « absent » : toute autre erreur de lecture (401, 403, 5xx, réseau) arrête la commande avec `[ERROR] Harbor : …`. `--dry-run` n'écrit rien, ni dans Harbor ni dans Vault.

Le domaine des emails se règle par `harbor_email_domain` dans `config.toml` ou `KUBIC_CLI_HARBOR_EMAIL_DOMAIN` (ex. `example.org`). Sans valeur, `--harbor-users` s'arrête avant toute écriture.

```bash
./kubic-cli create-project myapp --repo-url ... --devs alice,bob --harbor-users
./kubic-cli add-dev myapp --devs charlie --harbor-users
```

### AVP ou ESO (`--eso` / `--avp`)

| | `--eso` (défaut) | `--avp` |
|---|---|---|
| JSON `apps/<app>/<env>.json` | `externalSecrets`, pas de `vaultCredentials` | `vaultCredentials: vault-token-<slug>`, pas d'`externalSecrets` |
| Vault | policy `<slug>`, kv `<slug>/*`, userpass, policy/rôle `eso-<ns>` | policy `<slug>`, kv `<slug>/*`, userpass, AppRole `<slug>` et `kv/argocd/avp/<slug>` |
| GitOps | store `external-secrets/<ns>.yaml` | `vault/vault-token-<slug>.yaml` |

**Prérequis du mode `--eso` :** sur shared-k8s-prd, une app sans `vaultCredentials` doit être rendue sans AVP (plugin `helm-plain`), sinon elle retombe sur le credential AVP par défaut (lecture de tout `kv/*`). Ce changement de la plateforme doit être déployé avant de créer un projet en `--eso`. Une chart en `--eso` n'a donc plus accès aux placeholders `<path:...>` : ses secrets passent par des ExternalSecret.

Les relances ne font qu'ajouter :
- `--eso` sur un projet AVP existant ajoute l'ESO et ne touche ni à l'AppRole, ni à `kv/argocd/avp/<slug>`, ni au fichier `vault-token`, ni au `vaultCredentials` des JSON. C'est le chemin de migration : le retrait de l'AVP se fait ensuite à la main.
- `--avp` sur un projet ESO ajoute les pièces AVP (et le `vaultCredentials` manquant d'un JSON existant) sans rien retirer à l'ESO.

### Aide détaillée

```bash
./kubic-cli --help
./kubic-cli create-project --help
./kubic-cli add-dev --help
```

---

## Workflows typiques

### Workflow 1 : Nouveau projet complet

```bash
# 1. Créer le projet
./kubic-cli create-project myapp \
  --repo-url git@github.com:org/myapp.git \
  --envs dev,prod \
  --devs alice,bob

# 2. Déployer via GitOps
cd shared-k8s-prd
git add .
git commit -m "Add myapp project"
git push
# → Attendre ArgoCD sync

# 3. Générer les accès développeurs
./kubic-cli setup-devs myapp \
  --devs alice,bob \
  --cluster-ca secrets/ca.crt \
  --write-kubeconfig ./configs/

# 4. Distribuer les kubeconfigs
# Les fichiers sont dans ./configs/alice.kubeconfig et ./configs/bob.kubeconfig
```

### Workflow 2 : Ajouter un environnement

```bash
# 1. Ajouter l'environnement
./kubic-cli add-environment myapp --envs staging

# 2. Déployer
cd shared-k8s-prd && git add . && git commit -m "Add staging" && git push

# 3. Régénérer les kubeconfigs (auto-détection du nouvel environnement)
./kubic-cli setup-devs myapp --devs alice,bob --cluster-ca secrets/ca.crt --write-kubeconfig ./configs/
```

### Workflow 3 : Ajouter un développeur

```bash
# 1. Ajouter le développeur
./kubic-cli add-dev myapp --devs charlie

# 2. Déployer
cd shared-k8s-prd && git add . && git commit -m "Add charlie" && git push

# 3. Générer ses accès
./kubic-cli setup-devs myapp --devs charlie --cluster-ca secrets/ca.crt --write-kubeconfig ./configs/
```

---

## Configuration avancée

### Variables d'environnement

Toutes les options peuvent être définies via variables d'environnement :

| Variable | Description |
|----------|-------------|
| `VAULT_ADDR` | URL de Vault |
| `VAULT_TOKEN` | Token admin Vault |
| `KUBE_API` | URL du serveur API Kubernetes |
| `KUBE_API_TOKEN` | Token Bearer pour l'API Kubernetes |
| `ARGOCD_URL` | URL du serveur Argo CD |
| `ARGOCD_TOKEN` | Token Bearer admin Argo CD |
| `KUBIC_CLI_GITOPS_PATH` | Chemin du dépôt GitOps (défaut: `shared-k8s-prd`) |
| `KUBIC_CLI_YAML_HEADER` | Header ajouté aux fichiers YAML générés |

### Fichier de configuration

Créer `secrets/config.toml` (optionnel) :

```toml
yaml_header = "# Generated by kubic-cli\n"
gitops_path = "my-gitops-repo"
pw_push_url = "https://pwpush.com/p.json"
```

### Kubeconfig multi-environnements

Les kubeconfigs générés contiennent des contextes pour tous les environnements :

```bash
# Lister les contextes disponibles
kubectl config get-contexts --kubeconfig configs/alice.kubeconfig

# Changer de contexte
kubectl config use-context alice-dev@kubic --kubeconfig configs/alice.kubeconfig
kubectl config use-context alice-prod@kubic --kubeconfig configs/alice.kubeconfig
```

---

## Architecture et sécurité

### Séparation des responsabilités

**Commandes de création/modification** (écrivent dans GitOps + Vault) :
- `create-project` : Création initiale
- `add-environment` : Ajout d'environnements
- `add-dev` : Ajout de développeurs

**Commande de génération** (readonly pour GitOps) :
- `setup-devs` : Génération des tokens et kubeconfigs

### Bonnes pratiques

✅ **Ne commitez jamais** :
- Les fichiers dans `secrets/`
- Les kubeconfigs générés
- Les tokens ou mots de passe

✅ **Utilisez git-crypt** pour chiffrer les secrets si vous devez les versionner

✅ **Rotation des tokens** : Les tokens K8s expirent toujours (3 mois par défaut, configurable via `--duration`). Le dépôt GitOps ne contient aucun token : `k8s-accounts/user-<dev>.yaml` ne déclare que le ServiceAccount et ses RoleBindings, sans Secret `kubernetes.io/service-account-token`

✅ **Password Pusher** : Partagez les credentials via les liens auto-expirables générés

---

## Options utiles

### Skip Vault

Si vous n'utilisez pas Vault :

```bash
./kubic-cli create-project myapp \
  --repo-url git@... \
  --envs dev,prod \
  --skip-vault
```

### Personnaliser le nom du cluster

```bash
./kubic-cli setup-devs myapp \
  --devs alice \
  --cluster-name production-cluster \
  --cluster-ca secrets/ca.crt \
  --write-kubeconfig ./configs/
```

### Durée personnalisée des tokens

```bash
# Token valide 30 jours (720 heures)
./kubic-cli setup-devs myapp \
  --devs alice \
  --duration 720h \
  --cluster-ca secrets/ca.crt \
  --write-kubeconfig ./configs/
```

Formats acceptés : `<nombre><s|m|h|d>` (ex. `2160h`, `90d`). Une durée vide, nulle (`0`, `0h`) ou illisible est refusée : aucun token sans expiration.

### Renouveler un token expiré

Le token d'un développeur expire au bout de 3 mois. Pour le renouveler, relancer `setup-devs` : un nouveau token et un nouveau kubeconfig sont générés, sans aucune modification du dépôt GitOps.

```bash
./kubic-cli setup-devs myapp \
  --devs alice \
  --cluster-ca secrets/ca.crt \
  --write-kubeconfig ./configs/
```

Envoyer ensuite au développeur le nouveau lien Password Pusher (ou `configs/alice.kubeconfig`).

### Afficher le kubeconfig dans le terminal

```bash
./kubic-cli setup-devs myapp \
  --devs alice \
  --cluster-ca secrets/ca.crt \
  --write-kubeconfig -
```

---

## Dépannage

### "ServiceAccount not found"

Le ServiceAccount n'a pas encore été créé dans le cluster. Assurez-vous que :
1. Les fichiers GitOps ont été committés et pushés
2. Argo CD a synchronisé l'application
3. Le ServiceAccount existe : `kubectl get sa -n default`

### "Aucun environnement détecté"

La commande `setup-devs` n'a pas trouvé de RoleBindings. Vérifiez que :
1. Le développeur a été ajouté avec `create-project` ou `add-dev`
2. Les fichiers GitOps ont été déployés
3. Le fichier `user-{dev}.yaml` existe dans `k8s-accounts/`

### "--cluster-ca est requis"

Le certificat CA est nécessaire pour générer des tokens. Assurez-vous que `secrets/ca.crt` existe ou utilisez `--cluster-ca /path/to/ca.crt`.

---

## Développement

### Lancer les tests

```bash
docker build -t kubic-cli:local .
docker run --rm kubic-cli:local pytest
```

### Structure du projet

```
kubic-cli/
├── kubic_cli/              # Code source Python
│   ├── main.py            # Commandes CLI (Typer)
│   ├── vault.py           # Intégration Vault
│   ├── gitops.py          # Gestion fichiers GitOps
│   ├── utils.py           # Fonctions utilitaires
│   ├── config.py          # Configuration
│   ├── cred.py            # Gestion credentials
│   └── templates/         # Templates Jinja2
├── tests/                  # Tests unitaires
├── Dockerfile             # Image Docker
└── kubic-cli              # Wrapper shell
```

---

## Contribution

Les contributions sont les bienvenues ! Merci de :

1. Fork le projet
2. Créer une branche pour votre feature (`git checkout -b feature/amazing`)
3. Commiter vos changements (`git commit -m 'Add amazing feature'`)
4. Pousser vers la branche (`git push origin feature/amazing`)
5. Ouvrir une Pull Request

---

## License

MIT

---

## Support

- 📖 Documentation : Consultez `./kubic-cli <command> --help`
- 🐛 Issues : [GitHub Issues](https://github.com/CentraleSupelec/kubic-cli/issues)
- 💬 Discussions : [GitHub Discussions](https://github.com/CentraleSupelec/kubic-cli/discussions)

---

**Fait avec ❤️ pour simplifier la gestion de projet Kubic**
