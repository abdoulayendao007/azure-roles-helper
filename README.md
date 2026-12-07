# NdaoTech Rôles

Quel rôle donner, sans donner trop ? Un assistant de moindre privilège pour Azure RBAC et Microsoft Entra ID, en français et en anglais, appuyé sur les recommandations de Microsoft.

**Site :** https://roles.ndaotech.com

![Recommandation Password Administrator dans l'assistant](docs/apercu.png)

## Ce que propose le site

- Un assistant qui part du besoin (« réinitialiser un mot de passe », « lire des clés BitLocker »…) et propose le rôle le plus restreint qui suffit, avec la source Microsoft
- Les 46 rôles les plus courants expliqués simplement : ce qu'ils permettent, ce qu'ils ne permettent pas, le niveau de risque
- Tous les rôles intégrés Azure RBAC et Entra ID, filtrables par service, avec une recherche « quels rôles accordent cette permission ? »
- Sur chaque fiche, les permissions sensibles du rôle, calculées à partir de ses permissions officielles
- Une comparaison de rôles côte à côte, et les étapes dans le portail ou la commande prête à copier

Les rôles sont mis à jour chaque semaine à partir des données officielles de Microsoft, et les fiches commentées sont vérifiées automatiquement contre ces données.

## Avertissement

Projet indépendant, non affilié à Microsoft. Les recommandations proviennent de la documentation Microsoft, mais vérifiez toujours un rôle dans la documentation officielle avant de l'attribuer en production.

## Licence

Code sous licence [MIT](LICENSE). Les données de rôles proviennent de Microsoft, et les polices du dossier `fonts/` sont sous licence SIL Open Font License.

## Auteur

Conçu et maintenu par **Abdoulaye Ndao**.
