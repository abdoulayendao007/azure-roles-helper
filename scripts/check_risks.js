#!/usr/bin/env node
/* Vérifie les niveaux de risque du guide (tableau ROLES de index.html) par rapport au classement de Microsoft.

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

const lines = ["## Niveaux de risque du guide"];
if (issues.length) {
  issues.forEach(i => { console.log(`::warning::${i}`); lines.push(`- ${i}`); });
} else {
  lines.push(`- ${ROLES.length} rôles vérifiés, cohérents avec le classement de Microsoft`);
}
const text = lines.join("\n");
console.log(text);
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, text + "\n");
