#!/usr/bin/env node
/* Vérifie les fiches du guide (tableau ROLES de index.html) par rapport aux données officielles de Microsoft.

   1. Les « ne peut pas » : chaque phrase est reliée à une preuve (CANNOT_PROOF). Le rôle ne doit accorder aucune
      des permissions listées, ou seulement des lectures pour "readonly". "doc" = non vérifiable, à relire à la main.

   2. Les niveaux de risque, par rapport au classement de Microsoft.

   Règles :
   - Entra ID : un rôle que Microsoft étiquette « privilégié » (isPrivileged) ne doit pas être noté Faible (1).
   - Azure RBAC : un rôle de la catégorie Microsoft « Privileged » doit être noté au moins Élevé (3).

   3. Les permissions sensibles Azure : signale un rôle qui a un joker en écriture sur une zone sensible
      sans qu'aucune permission de la liste NdaoTech (AZ_SENSITIVE) n'y soit repérée.

   4. Les fiches commentées : chaque permission sensible accordée par le rôle doit être mentionnée dans la fiche.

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

/* ---------- Noms de rôles cités dans le texte des fiches ----------
   Tout nom de rôle cité (descriptions, « peut », « ne peut pas », conseils, FR et EN) doit exister chez Microsoft,
   sous son nom anglais ou son nom français officiel. Signale aussi un nom officiel suivi d'un qualificatif
   (« rôle Propriétaire d'application », « the application Owner role ») : ce n'est alors pas un vrai rôle. */
const nameIssues = [];
const enm = html.match(/const ROLE_EN = (\{[\s\S]*?\n\});/);
const ROLE_EN = enm ? Function(`return (${enm[1]});`)() : {};
let frNames = {};
try { frNames = read("descriptions-fr.json"); } catch (e) {}
const official = new Set([...azure, ...entra].map(r => r.name.toLowerCase()));
const officialFr = new Set();
["azure", "entra"].forEach(k => Object.values(frNames[k] || {}).forEach(v => v && v.name && officialFr.add(v.name.toLowerCase().replace(/’/g, "'"))));
const ROLE_SUFFIX = "Administrator|Reader|Contributor|Owner|Operator|User|Officer|Developer|Author|Writer|Approver|Analyst|Manager|Login|Responder|Leader|Specialist|Inviter|Agent";
const enName = new RegExp(`\\b(?:[A-Z][A-Za-z0-9]*\\s){0,6}(?:${ROLE_SUFFIX})\\b`, "g");
function checkEnNames(text, where) {
  for (const m of text.matchAll(enName)) {
    const words = m[0].split(/\s+/);
    let ok = false;
    for (let i = 0; i < words.length && !ok; i++) ok = official.has(words.slice(i).join(" ").toLowerCase());
    if (!ok) nameIssues.push(`${where} : « ${m[0]} » n'est pas un nom de rôle Microsoft`);
  }
  for (const m of text.matchAll(/\bthe ([a-z]+) ([A-Z][A-Za-z ]*?) roles?\b/g)) {
    if (official.has(m[2].toLowerCase())) nameIssues.push(`${where} : « ${m[1]} ${m[2]} » ressemble à un rôle mais n'en est pas un`);
  }
}
function checkFrRole(text, where) {
  for (const m of text.matchAll(/\br[ôo]les? ([A-ZÀ-Ý][^,.;:()«»"]*)/g)) {
    const cand = m[1].replace(/’/g, "'").trim().toLowerCase();
    let best = "";
    [...official, ...officialFr].forEach(n => { if (cand.startsWith(n) && n.length > best.length) best = n; });
    if (!best) {
      if (!/^(azure|entra|microsoft|exchange)\b/.test(cand)) nameIssues.push(`${where} : « rôle ${m[1].trim()} » ne correspond à aucun rôle Microsoft`);
      continue;
    }
    if (/^\s*(d'|de |des |du )/.test(cand.slice(best.length))) nameIssues.push(`${where} : « rôle ${m[1].trim()} » n'est pas un rôle (nom officiel suivi d'un qualificatif)`);
  }
}
for (const r of ROLES) {
  const fr = [r.desc, r.tips, ...r.can, ...r.cannot];
  const e = ROLE_EN[r.id] || {};
  const en = [e.desc, e.tips, ...(e.can || []), ...(e.cannot || [])].filter(Boolean);
  fr.forEach(x => { checkEnNames(x, `${r.name} (FR)`); checkFrRole(x, `${r.name} (FR)`); });
  en.forEach(x => checkEnNames(x, `${r.name} (EN)`));
}

/* ---------- Permissions sensibles Azure : trous dans la liste NdaoTech ----------
   Un rôle qui a un joker (*) donnant l'écriture sur une zone sensible (clés, secrets, droits, VM, stockage...)
   devrait déclencher au moins une permission de AZ_SENSITIVE dans cette zone. Sinon, la fiche afficherait
   « aucune permission de la liste » alors que le rôle peut beaucoup : il faut compléter la liste. */
const sensIssues = [];
const zm = html.match(/const AZ_SENSITIVE = (\[[\s\S]*?\n\]);/);
const AZ_SENSITIVE = zm ? Function(`return (${zm[1]});`)() : null;
const SENS_AREAS = [
  { a: "Microsoft.KeyVault/vaults/keys/", data: true }, { a: "Microsoft.KeyVault/vaults/secrets/", data: true },
  { a: "Microsoft.KeyVault/vaults/certificates/", data: true }, { a: "Microsoft.KeyVault/", data: false },
  { a: "Microsoft.Authorization/", data: false }, { a: "Microsoft.Compute/virtualMachines/", data: false },
  { a: "Microsoft.Storage/storageAccounts/", data: false }, { a: "Microsoft.Network/networkSecurityGroups/", data: false },
  { a: "Microsoft.Web/sites/", data: false },
];
if (!AZ_SENSITIVE) sensIssues.push("AZ_SENSITIVE introuvable dans index.html");
else for (const off of azure) {
  const holes = SENS_AREAS.filter(z => {
    const [allow, deny] = z.data ? [off.dataActions, off.notDataActions] : [off.actions, off.notActions];
    const wild = (allow || []).some(p => p.includes("*") && rx(p).test(z.a + "zzsonde/write"));
    if (!wild || !allowed(allow, deny, z.a + "zzsonde/write")) return false;
    return !AZ_SENSITIVE.some(s => !!s.data === z.data && s.p.toLowerCase().startsWith(z.a.toLowerCase()) && allowed(allow, deny, s.p));
  });
  if (holes.length) sensIssues.push(`${off.name} : joker en écriture sur ${holes.map(z => z.a + "*").join(", ")} sans aucune permission sensible repérée dans cette zone, compléter AZ_SENSITIVE`);
}

/* ---------- Fiches commentées : chaque permission sensible accordée doit être mentionnée ----------
   Azure : chaque permission de AZ_SENSITIVE accordée par le rôle doit avoir un de ses mots-clés (kw)
   dans la description, les « peut » ou le conseil de la fiche (FR).
   Entra : chaque permission que Microsoft étiquette privilégiée et que le rôle accorde doit être évoquée,
   pour les familles connues ci-dessous (mots-clés FR). Évite qu'une fiche juste soit incomplète. */
const mentionIssues = [];
const ENTRA_FAMILIES = [
  [/bitlockerKeys/i, "BitLocker"], [/deviceLocalCredentials/i, "LAPS|mots? de passe (de l'administrateur )?locaux?"],
  [/users\/password/i, "mots? de passe"], [/authenticationMethods/i, "méthodes? d'authentification|MFA|authentification"],
  [/credentials\/update/i, "secret|certificat|identifiant"], [/oAuth2PermissionGrants/i, "consentement"],
  [/roleAssignments/i, "rôle"], [/domains\/federation/i, "fédération"],
];
const nrm = x => String(x).normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/’/g, "'").toLowerCase();
const has = (text, kw) => new RegExp(nrm(kw), "i").test(nrm(text));
const privCount = Object.keys(priv).length;
for (const r of ROLES) {
  const off = (r.type === "entra" ? entra : azure).find(o => o.name.toLowerCase() === r.name.toLowerCase());
  if (!off) continue;
  // Rôles qui accordent tout : la fiche doit le dire en clair, pas lister chaque permission (relu à la main)
  if (r.type === "azure" && (off.actions || []).includes("*")) continue;
  if (r.type === "entra" && privCount && Object.keys(priv).filter(a => entraGrants(off, a)).length > 0.8 * privCount) continue;
  const text = [r.desc, r.tips, ...r.can].join(" ");
  const missing = [];
  if (r.type === "azure" && AZ_SENSITIVE) {
    AZ_SENSITIVE.forEach(s => {
      if (!azureGrants(off, (s.data ? "data:" : "") + s.p)) return;
      if (!has(text, s.kw)) missing.push(`${s.p} (« ${s.fr} »)`);
    });
  } else if (r.type === "entra") {
    const seen = new Set();
    Object.keys(priv).forEach(a => {
      if (!entraGrants(off, a)) return;
      const fam = ENTRA_FAMILIES.find(([re]) => re.test(a));
      if (!fam || seen.has(fam[1])) return;
      if (!has(text, fam[1])) { seen.add(fam[1]); missing.push(`${a} (famille « ${fam[1]} »)`); }
    });
  }
  missing.forEach(m => mentionIssues.push(`${r.name} : accorde ${m} mais la fiche n'en parle pas`));
}

const lines = ["## Fiches du guide : « ne peut pas »"];
if (proofIssues.length) proofIssues.forEach(i => { console.log(`::warning::${i}`); lines.push(`- ${i}`); });
else lines.push(`- Toutes les phrases vérifiables sont confirmées par les permissions officielles`);
lines.push(`- À relire à la main (non vérifiables par les permissions) : ${docClaims.length}`);
docClaims.forEach(d => lines.push(`  - ${d}`));
lines.push("", "## Noms de rôles cités dans les fiches");
if (nameIssues.length) nameIssues.forEach(i => { console.log(`::warning::${i}`); lines.push(`- ${i}`); });
else lines.push("- Tous les noms de rôles cités existent chez Microsoft");
lines.push("", "## Traductions des permissions privilégiées");
if (trIssues.length) trIssues.forEach(i => { console.log(`::warning::${i}`); lines.push(`- ${i}`); });
else lines.push("- Toutes les permissions privilégiées utilisées par les rôles intégrés sont traduites");
lines.push("", "## Fiches commentées : permissions sensibles mentionnées");
if (mentionIssues.length) mentionIssues.forEach(i => { console.log(`::warning::${i}`); lines.push(`- ${i}`); });
else lines.push("- Chaque permission sensible accordée par un rôle commenté est mentionnée dans sa fiche");
lines.push("", "## Permissions sensibles Azure (liste NdaoTech)");
if (sensIssues.length) sensIssues.forEach(i => { console.log(`::warning::${i}`); lines.push(`- ${i}`); });
else lines.push(`- Aucun rôle Azure avec un joker en écriture sur une zone sensible sans permission sensible repérée`);
lines.push("", "## Niveaux de risque du guide");
if (issues.length) {
  issues.forEach(i => { console.log(`::warning::${i}`); lines.push(`- ${i}`); });
} else {
  lines.push(`- ${ROLES.length} rôles vérifiés, cohérents avec le classement de Microsoft`);
}
const text = lines.join("\n");
console.log(text);
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, text + "\n");
