import os
import secrets
import string
import requests
import typer
from typing import List, Optional

from .cred import collect

__all__ = ["request", "get_or_none", "kv_exists", "provision"]


def request(method: str, url: str, token: str, json=None, verify: bool = True):
    # Same variable as the vault CLI: a private CA (e.g. Vault reached through a kubectl tunnel).
    if verify is True and os.environ.get("VAULT_CACERT"):
        verify = os.environ["VAULT_CACERT"]
    headers = {"X-Vault-Token": token}
    try:
        r = requests.request(method, url, json=json, headers=headers, timeout=10, verify=verify)
    except requests.RequestException as e:
        # Clean error for the callers (no traceback); the message holds the URL, never the token.
        raise RuntimeError(f"Vault {method} {url} : {e.__class__.__name__}: {e}") from None
    if not r.ok:
        raise RuntimeError(f"Vault {method} {url} -> {r.status_code}: {r.text}")
    return r.json() if r.text else {}


def get_or_none(method: str, url: str, token: str, verify: bool = True):
    """GET/LIST a Vault path to check existence. None means genuinely absent (404).

    Any other failure (403, 5xx, network error, sealed Vault...) is NOT absence: it is
    re-raised so the caller aborts instead of silently recreating/overwriting credentials
    that may well still exist.
    """
    try:
        return request(method, url, token, verify=verify)
    except RuntimeError as e:
        if "-> 404" in str(e):
            return None
        raise RuntimeError(f"Impossible de vérifier l'existence de {url} : {e}") from e


def kv_exists(base: str, path: str, token: str, verify: bool = True) -> bool:
    """Does KV v2 secret <path> hold a live current version? Read from kv/metadata only: the value
    is never fetched. A soft-deleted or destroyed current version counts as absent (a GET on
    kv/data would answer 404 too), so it gets recreated. Any error other than 404 is re-raised."""
    meta = get_or_none("GET", f"{base}/kv/metadata/{path}", token, verify=verify)
    if meta is None:
        return False
    data = meta.get("data", {})
    current = data.get("versions", {}).get(str(data.get("current_version")))
    if current is None:
        return True
    return not current.get("deletion_time") and not current.get("destroyed")


def provision(slug: str, envs: List[str], addr: str, token: str, verify: bool = True, devs: Optional[List[str]] = None,
              dry_run: bool = False, avp: bool = True):
    """Regroupe toute la logique Vault (policy, approle, kv, userpass).

    L'existence des secrets KV est lue via kv/metadata (valeurs jamais lues), en dry-run comme en réel.
    dry_run : aucune écriture.
    avp : False = pas d'AppRole ni de kv/argocd/avp/<slug> (mode ESO) ; un existant n'est jamais touché.
    """

    base = addr.rstrip("/") + "/v1"
    pre = "[DRY-RUN] " if dry_run else ""

    # Policy - Vérifier si elle existe avant de la recréer
    if get_or_none("GET", f"{base}/sys/policies/acl/{slug}", token, verify=verify) is not None:
        typer.echo(f"[EXISTS] Vault policy {slug}")
    else:
        policy_hcl = (
            f"path \"kv/metadata/{slug}/*\" {{\n  capabilities = [\"list\", \"read\", \"delete\"]\n}}\n"
            f"path \"kv/data/{slug}/*\" {{\n  capabilities = [\"create\", \"update\", \"read\", \"delete\"]\n}}\n"
            f"path \"kv/delete/{slug}/*\" {{\n  capabilities = [\"update\"]\n}}\n"
            f"path \"kv/undelete/{slug}/*\" {{\n  capabilities = [\"update\"]\n}}\n"
            f"path \"kv/destroy/{slug}/*\" {{\n  capabilities = [\"update\"]\n}}\n"
        )
        if not dry_run:
            request("PUT", f"{base}/sys/policies/acl/{slug}", token, json={"policy": policy_hcl}, verify=verify)
        typer.echo(f"{pre}[WRITE] Vault policy {slug}")

    # AppRole AVP - Préserver les credentials existants (mode --avp uniquement)
    if not avp:
        typer.echo(f"[INFO] Mode ESO : AppRole {slug} et kv/argocd/avp/{slug} non gérés")
    else:
        if get_or_none("GET", f"{base}/auth/approle/role/{slug}", token, verify=verify) is not None:
            typer.echo(f"[EXISTS] AppRole {slug}")

            # Vérifier si les credentials AVP existent déjà
            if kv_exists(base, f"argocd/avp/{slug}", token, verify=verify):
                typer.echo(f"[EXISTS] AVP credentials kv/argocd/avp/{slug} (preserved)")
            else:
                # Seulement si pas d'AVP secrets, en créer de nouveaux
                if not dry_run:
                    role_id = request("GET", f"{base}/auth/approle/role/{slug}/role-id", token, verify=verify)["data"]["role_id"]
                    secret_id = request("POST", f"{base}/auth/approle/role/{slug}/secret-id", token, json={}, verify=verify)["data"]["secret_id"]
                    request("PUT", f"{base}/kv/data/argocd/avp/{slug}", token, json={"data": {"role_id": role_id, "secret_id": secret_id}}, verify=verify)
                typer.echo(f"{pre}[WRITE] AVP credentials kv/argocd/avp/{slug}")

        else:
            # Créer tout si rien n'existe
            if not dry_run:
                request("POST", f"{base}/auth/approle/role/{slug}", token, json={"token_policies": [slug]}, verify=verify)
            typer.echo(f"{pre}[WRITE] AppRole {slug}")
            if not dry_run:
                role_id = request("GET", f"{base}/auth/approle/role/{slug}/role-id", token, verify=verify)["data"]["role_id"]
                secret_id = request("POST", f"{base}/auth/approle/role/{slug}/secret-id", token, json={}, verify=verify)["data"]["secret_id"]
                request("PUT", f"{base}/kv/data/argocd/avp/{slug}", token, json={"data": {"role_id": role_id, "secret_id": secret_id}}, verify=verify)
            typer.echo(f"{pre}[WRITE] AVP credentials kv/argocd/avp/{slug}")

    # Dossiers shared/envs - Merger avec les environnements existants
    existing_paths = get_or_none("LIST", f"{base}/kv/metadata/{slug}", token, verify=verify)
    if existing_paths is not None:
        existing_envs = set(existing_paths.get("data", {}).get("keys", []))
        typer.echo(f"[INFO] Found existing environments: {sorted(existing_envs)}")
    else:
        existing_envs = set()
        typer.echo(f"[INFO] No existing environments found")

    all_envs = existing_envs | {"shared", *envs}
    for env in sorted(all_envs):
        if kv_exists(base, f"{slug}/{env}", token, verify=verify):
            typer.echo(f"[EXISTS] kv data {slug}/{env}")
        else:
            if not dry_run:
                request("PUT", f"{base}/kv/data/{slug}/{env}", token, json={"data": {}}, verify=verify)
            typer.echo(f"{pre}[WRITE] kv data {slug}/{env}")

    # Comptes userpass
    if devs:
        for dev in devs:
            existing = get_or_none("GET", f"{base}/auth/userpass/users/{dev}", token, verify=verify)
            if existing is not None:
                policies = set(existing.get("data", {}).get("policies", []))
                if slug not in policies:
                    policies.add(slug)
                    if not dry_run:
                        request("POST", f"{base}/auth/userpass/users/{dev}", token, json={"policies": ",".join(sorted(policies))}, verify=verify)
                    typer.echo(f"{pre}[UPDATE] userpass {dev} (+ policy {slug})")
                else:
                    typer.echo(f"[EXISTS] userpass {dev}")
            else:
                if dry_run:
                    typer.echo(f"{pre}[WRITE] userpass {dev} (policy {slug})")
                    continue
                pwd = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
                request("POST", f"{base}/auth/userpass/users/{dev}", token, json={"password": pwd, "policies": slug}, verify=verify)
                typer.echo(f"[WRITE] userpass {dev} (policy {slug})")
                collect("vault", dev, pwd, addr, note=f"policy {slug}", link=f"{addr.rstrip('/')}/ui/vault/secrets/kv/list/{slug}/")
