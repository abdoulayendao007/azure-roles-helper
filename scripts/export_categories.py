#!/usr/bin/env python3
"""Classe chaque rôle intégré par service et écrit data/categories.json.

Azure RBAC
  Catégories officielles de la page « Azure built-in roles » (Privileged, General, Compute,
  Networking, Storage…), lues dans le dépôt public MicrosoftDocs/azure-docs.
  Un rôle absent de cette page reçoit la catégorie des rôles documentés qui utilisent le même
  fournisseur de ressources (par exemple Microsoft.KeyVault). Sinon : Other.

Entra ID
  Règle de la page Microsoft « Roles across Microsoft services » : un rôle appartient au service
  dont ses permissions portent le préfixe (microsoft.office365.exchange, microsoft.intune,
  microsoft.teams…). Les rôles nommés explicitement par Microsoft (rôles globaux, rôles de
  sécurité Defender, facturation) sont classés directement.

À lancer après export_roles.py. Le fichier n'est réécrit que si le contenu a changé.
"""
import collections
import datetime
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
OUT = DATA / "categories.json"
AZURE_MD = "https://raw.githubusercontent.com/MicrosoftDocs/azure-docs/main/articles/role-based-access-control/built-in-roles.md"
SOURCES = {
    "azure": "https://learn.microsoft.com/azure/role-based-access-control/built-in-roles",
    "entra": "https://learn.microsoft.com/entra/identity/role-based-access-control/m365-workload-docs",
}
MIN_AZURE = 300  # garde-fou : en dessous, la page a probablement changé de structure

# Fournisseurs présents dans presque tous les rôles : ils ne disent rien du service.
AZURE_GENERIC = {
    "microsoft.authorization", "microsoft.resources", "microsoft.insights", "microsoft.support",
    "microsoft.resourcehealth", "microsoft.features", "microsoft.alertsmanagement", "microsoft.management",
}

# Entra : permissions communes à beaucoup de rôles (santé des services, tickets de support…)
ENTRA_COMMON = {
    "microsoft.azure.servicehealth", "microsoft.azure.supporttickets", "microsoft.office365.servicehealth",
    "microsoft.office365.supporttickets", "microsoft.office365.webportal", "microsoft.office365.messagecenter",
    "microsoft.office365.usagereports",
}
# Entra : espaces de noms d'Entra lui-même
ENTRA_OWN = {
    "microsoft.directory", "microsoft.agentregistry", "microsoft.networkaccess", "microsoft.permissionsmanagement",
    "microsoft.azure.customsecurityattributediagnosticsettings",
}
# Entra : préfixes par service, dans l'ordre de priorité (le premier qui correspond l'emporte)
ENTRA_SERVICES = [
    ("exchange", ["microsoft.office365.exchange"]),
    ("sharepoint", ["microsoft.office365.sharepoint", "microsoft.office365.sharepointadvancedmanagement",
                    "microsoft.office365.filestoragecontainers"]),
    ("teams", ["microsoft.teams", "microsoft.office365.skypeforbusiness"]),
    ("intune", ["microsoft.intune", "microsoft.cloudpc", "microsoft.windows.updatesdeployments"]),
    ("defender", ["microsoft.azure.advancedthreatprotection", "microsoft.windows.defenderadvancedthreatprotection"]),
    ("purview", ["microsoft.office365.compliancemanager", "microsoft.office365.protectioncenter",
                 "microsoft.office365.securitycompliancecenter", "microsoft.azure.informationprotection"]),
    ("fabric", ["microsoft.powerapps.powerbi"]),
    ("powerplatform", ["microsoft.powerapps", "microsoft.dynamics365", "microsoft.flow"]),
    ("viva", ["microsoft.office365.yammer", "microsoft.office365.knowledge", "microsoft.office365.insights",
              "microsoft.insights", "microsoft.viva", "microsoft.people", "microsoft.peopleadmin"]),
    ("copilot", ["microsoft.office365.copilot", "microsoft.office365.search"]),
    ("billing", ["microsoft.commerce"]),
]
# Entra : rôles que Microsoft classe par leur nom
ENTRA_NAMED = {
    "global administrator": "transversal",
    "global reader": "transversal",
    "service support administrator": "transversal",
    "security administrator": "defender",
    "security operator": "defender",
    "security reader": "defender",
    "attack payload author": "defender",
    "attack simulation administrator": "defender",
    "cloud app security administrator": "defender",
    "billing administrator": "billing",
    "reports reader": "entra",
    "exchange backup administrator": "exchange",
    "sharepoint backup administrator": "sharepoint",
    "user experience success manager": "other",
    "message center reader": "other",
    "message center privacy reader": "other",
    "kaizala administrator": "other",
}


def fetch(url):
    req = urllib.request.Request(url, headers={
        "User-Agent": "azure-roles-helper (https://github.com/abdoulayendao007/azure-roles-helper)",
    })
    with urllib.request.urlopen(req, timeout=90) as resp:
        return resp.read().decode("utf-8", errors="replace")


def load_roles(name):
    path = DATA / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))["roles"] if path.exists() else []


def azure_categories(roles):
    documented, cat = {}, None
    for line in fetch(AZURE_MD).splitlines():
        h = re.match(r"^## (.+)", line)
        if h:
            cat = h.group(1).strip()
            continue
        g = re.search(r"\|\s*([0-9a-f-]{36})\s*\|\s*$", line)
        if g and cat and cat != "Next steps":
            documented.setdefault(g.group(1).lower(), cat)
    if len(documented) < MIN_AZURE:
        raise RuntimeError(f"seulement {len(documented)} rôles trouvés, structure de page inattendue")

    def provider(r):
        c = collections.Counter(a.split("/")[0].lower() for a in r.get("actions", []) + r.get("dataActions", []))
        c = [(p, n) for p, n in c.most_common() if p.startswith("microsoft.") and p not in AZURE_GENERIC]
        return c[0][0] if c else None

    votes = collections.defaultdict(collections.Counter)
    for r in roles:
        c = documented.get(r["id"].lower())
        if c and c not in ("Privileged", "General"):
            p = provider(r)
            if p:
                votes[p][c] += 1
    by_provider = {p: v.most_common(1)[0][0] for p, v in votes.items()}

    out, stats = {}, collections.Counter()
    for r in roles:
        rid = r["id"].lower()
        if rid in documented:
            out[rid], how = documented[rid], "doc"
        else:
            out[rid] = by_provider.get(provider(r), "Other")
            how = "fournisseur" if out[rid] != "Other" else "autre"
        stats[how] += 1
    return out, stats


def entra_category(r):
    named = ENTRA_NAMED.get(r["name"].lower())
    if named:
        return named
    if r["name"].lower().startswith("purview "):
        return "purview"
    ns = {a.split("/")[0].lower() for a in r.get("actions", [])} - ENTRA_COMMON - ENTRA_OWN
    if not ns:
        return "entra"
    for key, prefixes in ENTRA_SERVICES:
        if any(n == p or n.startswith(p + ".") for n in ns for p in prefixes):
            return key
    return "other"


def main():
    old = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    result, lines = {}, ["## Classement par service"]

    azure = load_roles("azure-roles")
    if azure:
        try:
            cats, stats = azure_categories(azure)
            result["azure"] = dict(sorted(cats.items()))
            lines.append(f"- **azure** : {stats['doc']} classés par Microsoft, {stats['fournisseur']} par fournisseur, {stats['autre']} dans Other")
        except Exception as exc:
            print(f"::warning::Catégories Azure : {exc}")
            lines.append(f"- **azure** : échec ({exc}), données précédentes conservées")
            if old.get("azure"):
                result["azure"] = old["azure"]

    entra = load_roles("entra-roles")
    if entra:
        result["entra"] = dict(sorted((r["id"].lower(), entra_category(r)) for r in entra))
        c = collections.Counter(result["entra"].values())
        lines.append("- **entra** : " + ", ".join(f"{k} {n}" for k, n in c.most_common()))

    if result and any(result.get(k) != old.get(k) for k in ("azure", "entra")):
        OUT.write_text(json.dumps({
            "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "sources": SOURCES,
            **result,
        }, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        lines.append("- Fichier mis à jour")
    else:
        lines.append("- Aucun changement")
    text = "\n".join(lines)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(text + "\n")
    sys.exit(0 if result else 1)


if __name__ == "__main__":
    main()
