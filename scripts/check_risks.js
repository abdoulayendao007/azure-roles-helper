#!/usr/bin/env node
/* Vérifie les fiches du guide (tableau ROLES de index.html) par rapport aux données officielles de Microsoft.

   1. Les « ne peut pas » : chaque phrase est reliée à une preuve (CANNOT_PROOF). Le rôle ne doit accorder aucune
      des permissions listées, ou seulement des lectures pour "readonly". "doc" = non vérifiable, à relire à la main.

   2. Les niveaux de risque, par rapport au classement de Microsoft.

   Règles :
   - Entra ID : un rôle que Microsoft étiquette « privilégié » (isPrivileged) ne doit pas être noté Faible (1).
   - Azure RBAC : un rôle de la catégorie Microsoft « Privileged » doit être noté au moins Élevé (3).

   Affiche un avertissement dans GitHub Actions pour chaque écart. Ne bloque jamais le robot. */
const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..");
const read = f => JSON.parse(fs.readFileSync(path.join(root, "data", f), "utf8"));
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
const m = html.match(/const ROLES = (\[[\s\S]*?\n\]);/);
if (!m) { console.log("::warning::Vérification des risques : tableau ROLES introuvable dans index.html"); process.exit(0); }
const ROLES = Function(`"use strict"; return (${m[1]});`)();

const pm = html.match(/const ROLE_W = [\s\S]*?\nconst CANNOT_PROOF = \{[\s\S]*?\n\};/);
const CANNOT_PROOF = pm ? Function(`"use strict"; ${pm[0]}; return CANNOT_PROOF;`)() : null;

let entra = [], azure = [], cats = {};
try { entra = read("entra-roles.json").roles; } catch (e) {}
try { azure = read("azure-roles.json").roles; } catch (e) {}
try { cats = read("categories.json"); } catch (e) {}

const LABEL = ["", "Faible", "Moyen", "Élevé", "Critique"];
const issues = [];
for (const r of ROLES) {
  const list = r.type === "entra" ? entra : azure;
  const off = list.find(o => o.name.toLowerCase() === r.name.toLowerCase());
  if (!off) continue; // déjà signalé sur le site (« rôle renommé ou retiré »)
  if (r.type === "entra" && String(off.isPrivileged).toLowerCase() === "true" && r.risk < 2) {
    issues.push(`${r.name} : Microsoft le classe privilégié, mais le guide le note ${LABEL[r.risk]}`);
  }
  const cat = cats.azure && cats.azure[off.id.toLowerCase()];
  if (r.type === "azure" && cat === "Privileged" && r.risk < 3) {
    issues.push(`${r.name} : rôle de la catégorie Microsoft « Privileged », mais le guide le note ${LABEL[r.risk]}`);
  }
}

/* ---------- 1. Preuves des « ne peut pas » ---------- */
const rx = p => new RegExp("^" + p.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$", "i");
const allowed = (allow, deny, perm) => (allow || []).some(p => rx(p).test(perm)) && !(deny || []).some(p => rx(p).test(perm));
function azureGrants(off, perm) {
  return perm.startsWith("data:") ? allowed(off.dataActions, off.notDataActions, perm.slice(5)) : allowed(off.actions, off.notActions, perm);
}
/* Entra : « .../allProperties/allTasks », « .../allEntities/allTasks »… couvrent toute la ressource ou tout l'espace de noms */
function entraBase(a) {
  let segs = a.toLowerCase().split("/");
  while (segs.length > 1 && ["alltasks", "allproperties", "basic", "standard"].includes(segs[segs.length - 1])) segs.pop();
  if (segs[segs.length - 1] === "allentities") segs.pop();
  return segs.join("/");
}
function entraGrants(off, perm) {
  const p = perm.toLowerCase();
  return off.actions.some(a => {
    const al = a.toLowerCase();
    if (al === p) return true;
    if (!al.endsWith("alltasks")) return false;
    const base = entraBase(al);
    return p === base || p.startsWith(base + "/");
  });
}
const IGNORE_RO = /^(microsoft\.azure\.(servicehealth|supporttickets)|microsoft\.office365\.(servicehealth|supporttickets|webportal)|microsoft\.support)\b/i;
function readOnly(off) {
  const acts = [...(off.actions || []), ...(off.dataActions || [])].filter(a => !IGNORE_RO.test(a));
  /* lectures : .../read, .../restrictedRead, et les actions de service en lecture seule (serviceAction/get…) */
  return acts.filter(a => !/\/(read|restrictedRead)$/i.test(a) && !/\/serviceAction\/get/i.test(a));
}
const proofIssues = [], docClaims = [];
if (!CANNOT_PROOF) proofIssues.push("CANNOT_PROOF introuvable dans index.html");
for (const r of CANNOT_PROOF ? ROLES : []) {
  const proofs = CANNOT_PROOF[r.id];
  if (!proofs || proofs.length !== r.cannot.length) {
    proofIssues.push(`${r.name} : ${r.cannot.length} « ne peut pas » mais ${proofs ? proofs.length : 0} preuve(s), à compléter`);
    continue;
  }
  const off = (r.type === "entra" ? entra : azure).find(o => o.name.toLowerCase() === r.name.toLowerCase());
  if (!off) continue;
  r.cannot.forEach((claim, i) => {
    const pr = proofs[i];
    if (pr === "doc") { docClaims.push(`${r.name} : « ${claim} »`); return; }
    if (pr === "readonly") {
      const w = readOnly(off);
      if (w.length) proofIssues.push(`${r.name} : « ${claim} » semble faux, le rôle accorde ${w.slice(0, 3).join(", ")}${w.length > 3 ? "…" : ""}`);
      return;
    }
    const hit = pr.filter(p => r.type === "entra" ? entraGrants(off, p) : azureGrants(off, p));
    if (hit.length) proofIssues.push(`${r.name} : « ${claim} » est faux, le rôle accorde ${hit.join(", ")}`);
  });
}

/* ---------- Traductions françaises des permissions privilégiées ----------
   Signale une permission privilégiée sans traduction quand un rôle intégré l'utilise (elle s'afficherait en anglais). */
const trIssues = [];
const frm = html.match(/const PRIV_FR = (\{[\s\S]*?\n\});/);
const am = html.match(/const AUTH_METHOD_FR = (\{[\s\S]*?\n\});/);
const vm = html.match(/const AUTH_VERB_FR = (\{[^\n]*\});/);
let priv = {};
try { priv = read("entra-privileged-actions.json").actions || {}; } catch (e) {}
if (frm && am && vm) {
  const PRIV_FR = Function(`return (${frm[1]});`)(), AM = Function(`return (${am[1]});`)(), AV = Function(`return (${vm[1]});`)();
  const translated = perm => {
    if (PRIV_FR[perm]) return true;
    const m = perm.match(/^microsoft\.directory\/users\/authenticationMethods\.([A-Za-z0-9]+)\/(.+)$/);
    return !!(m && AV[m[2]] && AM[m[1]]);
  };
  const used = new Map();
  entra.forEach(r => r.actions.forEach(a => { if (a in priv && !translated(a)) used.set(a, [...(used.get(a) || []), r.name]); }));
  used.forEach((roles, a) => trIssues.push(`${a} (${roles.slice(0, 3).join(", ")}${roles.length > 3 ? "…" : ""}) : traduction française à ajouter dans PRIV_FR`));
}

const lines = ["## Fiches du guide : « ne peut pas »"];
if (proofIssues.length) proofIssues.forEach(i => { console.log(`::warning::${i}`); lines.push(`- ${i}`); });
else lines.push(`- Toutes les phrases vérifiables sont confirmées par les permissions officielles`);
lines.push(`- À relire à la main (non vérifiables par les permissions) : ${docClaims.length}`);
docClaims.forEach(d => lines.push(`  - ${d}`));
lines.push("", "## Traductions des permissions privilégiées");
if (trIssues.length) trIssues.forEach(i => { console.log(`::warning::${i}`); lines.push(`- ${i}`); });
else lines.push("- Toutes les permissions privilégiées utilisées par les rôles intégrés sont traduites");
lines.push("", "## Niveaux de risque du guide");
if (issues.length) {
  issues.forEach(i => { console.log(`::warning::${i}`); lines.push(`- ${i}`); });
} else {
  lines.push(`- ${ROLES.length} rôles vérifiés, cohérents avec le classement de Microsoft`);
}
const text = lines.join("\n");
console.log(text);
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, text + "\n");
