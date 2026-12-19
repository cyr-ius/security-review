# Gate CI/CD

Sans agent ni client MCP, un job Jenkins, GitLab ou GitHub peut bloquer un déploiement tant que
des findings critiques restent ouverts. La commande `security-review-ci gate` le fait par l'API
REST du serveur Controller, avec un [jeton `ci`](../advanced/architecture/ci.md#jeton-ci-et-projets-visibles) : elle ne nécessite que
Python 3.14 sur l'agent de build (ni pilote de base, ni SQLModel, ni URL de base). La CLI du
serveur Controller (`security-review-controller`) n'a aucune commande de pipeline.

```bash
security-review-ci gate --project portal
# code de sortie : 0 = passe, 1 = bloqué, 2 = erreur (projet/rapport introuvable, hors du jeton,
# serveur Controller injoignable, jeton refusé)
# options : --report-id N pour ne juger qu'un rapport, --fail-on SEV pour ajouter un seuil
```

La gate applique la [politique de sécurité](policies.md) du projet (la sienne, sinon la politique
par défaut). `--fail-on` est facultatif : s'il est donné, il s'applique **en plus** de la politique
et ne peut que rendre la gate plus stricte, jamais plus souple. Sans politique et sans
`--fail-on`, le seuil est la sévérité des
[findings à corriger des projets sans politique](policies.md#findings-a-corriger), sinon `high` ;
une politique remplace ce seuil par défaut.

## Réponse de la gate

La réponse (`GET /api/v1/ci/gate`, `GET /api/v1/ide/gate`, outil `check_project_gate`) contient
`passed`, `fail_on` (null s'il n'est pas donné), `policy` (`{id, name}`, ou null sans politique)
et `violations` : une entrée par règle enfreinte, avec `rule` (`fail_on`, `max_open`, `max_age`,
`blocked_category`, `blocked_cwe` ou `blocked_rule`), `dimension` (`code`, `dependencies` ou
null), `severity`, `limit`, `value`, `count` et un `message` lisible. La commande affiche :

```text
RESULT: BLOCKED (3 finding(s), policy Production)
  - code: 2 open critical finding(s), limit 0
  - …
```

ou `RESULT: OK`. Le verdict de `scan-code` et de `scan-deps` suit la même politique.

Le client, son installation, le jeton `ci` et des exemples de pipeline pour GitHub Actions,
GitLab CI, Jenkins, Azure Pipelines, Bitbucket Pipelines et CircleCI : voir
[Client de pipeline (CI/CD)](../advanced/architecture/ci.md).

Un finding sort du blocage quand une personne le passe à `fixed`, `accepted`, `false_positive`
ou `acknowledged` (une observation `info` lue) dans l'[interface web](../usage/triage.md) : la
décision reste tracée en base avec son motif et son approbateur. Un agent peut seulement
proposer un statut (`propose_finding_status`), ce qui ne débloque pas la gate. Une acceptation
ou un faux positif expire : à partir de sa date d'expiration, le finding bloque de nouveau. Quatorze jours avant, la
gate prévient : `expiring_soon` compte les décisions au-dessus du seuil qui expirent dans les
`expiry_warning_days` (14) jours, et `security-review-ci gate` affiche un avertissement sur la
sortie d'erreur, sans changer son code de sortie. Une
décision est reprise sur le même problème signalé par un rapport ultérieur
([finding signalé de nouveau](../usage/triage.md#finding-signale-de-nouveau)) : la gate du rapport
suivant ne bloque pas sur un risque accepté, pas plus que le code de sortie de `scan-code` et
`scan-deps`, avec ou sans `--save`, jusqu'à l'expiration de la décision (voir le
[pipeline type](../advanced/architecture/ci.md#pipeline-type)).
