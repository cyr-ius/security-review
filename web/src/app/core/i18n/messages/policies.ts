import { defineMessages } from '../catalog';

/** Security policies page and the policy of a project. */
export const policies = defineMessages({
  en: {
    'policies.title': 'Security policies',
    'policies.help':
      'A policy sets the risk a project may carry before its security gate fails, for the code and for the dependencies. A project without a policy uses the default one.',
    'policies.createTitle': 'New policy',
    'policies.editTitle': 'Edit the policy “{policy}”',
    'policies.new': 'New policy',
    'policies.name': 'Name',
    'policies.description': 'Description',
    'policies.isDefault': 'Default policy',
    'policies.isDefaultHelp':
      'Applies to the projects without a policy of their own. Only one policy is the default.',
    'policies.default': 'Default',
    'policies.projects': 'Projects',
    'policies.updated': 'Updated',
    'policies.count': '{count} policies',
    'policies.empty': 'No policy yet: the gate uses its severity threshold.',
    'policies.loadError': 'Could not load the policies.',
    'policies.code': 'Code',
    'policies.dependencies': 'Dependencies',
    'policies.dimensionHelp':
      'Leave a field empty for no limit. 0 open findings tolerates none of that severity.',
    'policies.severity': 'Severity',
    'policies.maxOpen': 'Open findings tolerated',
    'policies.maxAge': 'Deadline to fix',
    'policies.codeHelp':
      'Every finding of the code, configuration and secrets: all categories but dependency.',
    'policies.dependenciesHelp': 'Vulnerable or unhealthy dependencies (category dependency).',
    'policies.maxOpenHelp': 'Beyond this number of open findings of the severity, the gate fails.',
    'policies.maxAgeHelp':
      'A finding open for longer, since it was first detected, fails the gate.',
    'policies.unitFindings': 'findings',
    'policies.unitDays': 'days',
    'policies.fixTitle': 'Findings to fix',
    'policies.fixHelp':
      'After a review of a project of this policy, the agent fixes in the code the confirmed findings of this severity or above. Any open finding of this severity or above also fails the security gate of its projects, whatever the limits above. Without a severity, the limits alone decide: the agent fixes what blocks the gate, and the critical or high findings its change brings. Replaces the setting of the projects without a policy.',
    'policies.fixColumn': 'Findings to fix',
    'policies.fixGate': '{severity} or above (any open one fails the gate)',
    'policies.codebaseReview': 'Full codebase review',
    'policies.codebaseReviewHelp':
      'Asks the MCP agent for a review of the whole repository when the latest one is older than this number of days. To change it for one project, override its policy. A reminder: the security gate does not depend on it. A project never reviewed in full is due as soon as the policy is saved.',
    'policies.codebaseReviewInterval': 'Days between two full codebase reviews',
    'policies.codebaseReviewNone': 'Not periodic',
    'policies.codebaseReviewEvery': 'Every {days} days',
    'policies.incompleteScans': 'Incomplete code scans',
    'policies.incompleteScansBlock': 'Fail the gate when the code scan is incomplete',
    'policies.incompleteScansHelp':
      'On a very large project, OpenGrep may give up rules for lack of memory or time: the scan succeeds, but findings may be missing. The gate then fails until a complete scan is saved. Off: the scan only warns.',
    'policies.incompleteScansBlocked': 'Fail the gate',
    'policies.incompleteScansAllowed': 'Warning only',
    'policies.fallbackTitle': 'Findings to fix without a policy',
    'policies.fallbackHelp':
      'Applies only to the projects judged by no security policy: each policy sets its own findings to fix. The fix_min_severity argument of a prompt takes precedence. The setting also fails the security gate of these projects from this severity (high when none is set).',
    'policies.fallbackUnused':
      'The default policy “{policy}” applies to every project: this setting is not used. Set the findings to fix in the policy.',
    'policies.noLimit': 'No limit',
    'policies.unblockedItem': '{dimension}: {severities}',
    'policies.unblocked': 'Never fails the gate: {items}',
    'policies.unblockedHelp':
      'These open findings never fail the security gate of this policy: {items}. A policy replaces the default threshold of the gate: limit them, or set the findings to fix to this severity.',
    'policies.blocked': 'Blocked findings',
    'policies.blockedHelp':
      'An open finding that matches one of these values always fails the gate. One value per line (100 at most).',
    'policies.blockedCategories': 'Categories',
    'policies.blockedCwes': 'CWEs (CWE-79)',
    'policies.blockedRuleIds': 'Rule identifiers',
    'policies.nameRequired': 'The name is required.',
    'policies.limitInvalid': 'A whole number: {range}.',
    'policies.listInvalid': 'At most 100 values of 60 characters.',
    'policies.editOf': 'Edit the policy {policy}',
    'policies.deleteOf': 'Delete the policy {policy}',
    'policies.confirmDelete':
      'Delete the policy “{policy}”? Its {count} projects fall back to the default policy.',
    'policies.confirmDeleteDefault':
      'Delete the default policy “{policy}”? The {count} projects it applies to will have no policy: their gate falls back to the severity threshold.',
    'policies.created': 'Policy “{policy}” created.',
    'policies.saved': 'Policy “{policy}” saved.',
    'policies.deleted': 'Policy “{policy}” deleted.',
    'policies.nameTaken': 'A policy with this name already exists.',
    'policies.failed': 'The change of the policy failed.',
    'policies.forbidden': 'Managing the policies requires the policies.manage permission.',
    'policies.projectSection': 'Security policy',
    'policies.projectDefault': 'Default policy “{policy}”',
    'policies.projectAssigned': 'Policy “{policy}”',
    'policies.projectNone': 'None: the gate fails from the high severity.',
    'policies.projectSelect': 'Policy of the project',
    'policies.projectUseDefault': 'Default policy',
    'policies.projectSaved': 'Policy of the project changed.',
    'policies.projectOverride': 'Override for this project',
    'policies.projectOverrideEdit': 'Edit the override',
    'policies.projectOverrideDrop': 'Back to the policy',
    'policies.projectOverridden': 'Overridden',
    'policies.projectOverrideNote':
      'Rules of “{policy}” overridden for this project alone: the policy itself and its other projects are unchanged.',
    'policies.projectOverrideDropped': 'The project is judged by the rules of its policy again.',
    'policies.overrideTitle': 'Override “{policy}” for {project}',
    'policies.overrideHelp':
      'These rules judge this project alone; the policy and its other projects keep theirs. Choosing another policy for the project drops the override.',
    'policies.overrideSaved': 'Policy overridden for the project.',
    'policies.projectLoadError': 'Could not load the policy of the project.',
    'policies.projectSummary':
      'Code: {code} · Dependencies: {dependencies}. Manage the policies on the Security policies page.',
  },
  fr: {
    'policies.title': 'Politiques de sécurité',
    'policies.help':
      'Une politique fixe le risque qu’un projet peut porter avant que sa gate de sécurité échoue, pour le code et pour les dépendances. Un projet sans politique utilise celle par défaut.',
    'policies.createTitle': 'Nouvelle politique',
    'policies.editTitle': 'Modifier la politique « {policy} »',
    'policies.new': 'Nouvelle politique',
    'policies.name': 'Nom',
    'policies.description': 'Description',
    'policies.isDefault': 'Politique par défaut',
    'policies.isDefaultHelp':
      'S’applique aux projets sans politique propre. Une seule politique est la politique par défaut.',
    'policies.default': 'Par défaut',
    'policies.projects': 'Projets',
    'policies.updated': 'Modifiée',
    'policies.count': '{count} politiques',
    'policies.empty': 'Aucune politique : la gate utilise son seuil de sévérité.',
    'policies.loadError': 'Impossible de charger les politiques.',
    'policies.code': 'Code',
    'policies.dependencies': 'Dépendances',
    'policies.dimensionHelp':
      'Laissez un champ vide pour ne pas limiter. 0 finding ouvert n’en tolère aucun de cette sévérité.',
    'policies.severity': 'Sévérité',
    'policies.maxOpen': 'Findings ouverts tolérés',
    'policies.maxAge': 'Délai de correction',
    'policies.codeHelp':
      'Tous les findings du code, de la configuration et des secrets : toutes les catégories sauf dependency.',
    'policies.dependenciesHelp': 'Dépendances vulnérables ou mal tenues (catégorie dependency).',
    'policies.maxOpenHelp':
      'Au-delà de ce nombre de findings ouverts de cette sévérité, la gate échoue.',
    'policies.maxAgeHelp':
      'Un finding ouvert depuis plus longtemps, depuis sa première détection, fait échouer la gate.',
    'policies.unitFindings': 'findings',
    'policies.unitDays': 'jours',
    'policies.fixTitle': 'Findings à corriger',
    'policies.fixHelp':
      'Après la revue d’un projet de cette politique, l’agent corrige dans le code les findings confirmés de cette sévérité ou plus. Tout finding ouvert de cette sévérité ou plus fait aussi échouer la gate de sécurité de ses projets, quelles que soient les limites ci-dessus. Sans sévérité, seules les limites décident : l’agent corrige ce qui bloque la gate et les findings critiques ou hauts apportés par sa modification. Remplace le réglage des projets sans politique.',
    'policies.fixColumn': 'Findings à corriger',
    'policies.fixGate': '{severity} ou plus (un seul ouvert bloque la gate)',
    'policies.codebaseReview': 'Revue complète du code',
    'policies.codebaseReviewHelp':
      'Demande à l’agent MCP une revue de tout le dépôt quand la dernière est plus ancienne que ce nombre de jours. Pour le changer sur un projet, surchargez sa politique. C’est un rappel : la gate de sécurité n’en dépend pas. Un projet jamais relu en entier est attendu dès l’enregistrement de la politique.',
    'policies.codebaseReviewInterval': 'Jours entre deux revues complètes du code',
    'policies.codebaseReviewNone': 'Non périodique',
    'policies.codebaseReviewEvery': 'Tous les {days} jours',
    'policies.incompleteScans': 'Scans de code incomplets',
    'policies.incompleteScansBlock': 'Faire échouer la gate quand le scan de code est incomplet',
    'policies.incompleteScansHelp':
      'Sur un très gros projet, OpenGrep peut abandonner des règles faute de mémoire ou de temps : le scan réussit, mais des findings peuvent manquer. La gate échoue alors jusqu’à l’enregistrement d’un scan complet. Désactivé : le scan avertit seulement.',
    'policies.incompleteScansBlocked': 'Font échouer la gate',
    'policies.incompleteScansAllowed': 'Avertissement seulement',
    'policies.fallbackTitle': 'Findings à corriger sans politique',
    'policies.fallbackHelp':
      'S’applique uniquement aux projets qu’aucune politique de sécurité ne juge : chaque politique fixe ses propres findings à corriger. L’argument fix_min_severity d’un prompt reste prioritaire. Le réglage fait aussi échouer la gate de sécurité de ces projets à partir de cette sévérité (haute s’il n’est pas renseigné).',
    'policies.fallbackUnused':
      'La politique par défaut « {policy} » s’applique à tous les projets : ce réglage n’est pas utilisé. Réglez les findings à corriger dans la politique.',
    'policies.noLimit': 'Sans limite',
    'policies.unblockedItem': '{dimension} : {severities}',
    'policies.unblocked': 'Ne fait jamais échouer la gate : {items}',
    'policies.unblockedHelp':
      'Ces findings ouverts ne font jamais échouer la gate de sécurité de cette politique : {items}. Une politique remplace le seuil par défaut de la gate : limitez-les, ou réglez les findings à corriger sur cette sévérité.',
    'policies.blocked': 'Findings bloquants',
    'policies.blockedHelp':
      'Un finding ouvert qui correspond à l’une de ces valeurs fait toujours échouer la gate. Une valeur par ligne (100 au plus).',
    'policies.blockedCategories': 'Catégories',
    'policies.blockedCwes': 'CWE (CWE-79)',
    'policies.blockedRuleIds': 'Identifiants de règle',
    'policies.nameRequired': 'Le nom est obligatoire.',
    'policies.limitInvalid': 'Un nombre entier : {range}.',
    'policies.listInvalid': '100 valeurs de 60 caractères au plus.',
    'policies.editOf': 'Modifier la politique {policy}',
    'policies.deleteOf': 'Supprimer la politique {policy}',
    'policies.confirmDelete':
      'Supprimer la politique « {policy} » ? Ses {count} projets reviennent à la politique par défaut.',
    'policies.confirmDeleteDefault':
      'Supprimer la politique par défaut « {policy} » ? Les {count} projets auxquels elle s’applique n’auront plus de politique : leur gate revient au seuil de sévérité.',
    'policies.created': 'Politique « {policy} » créée.',
    'policies.saved': 'Politique « {policy} » enregistrée.',
    'policies.deleted': 'Politique « {policy} » supprimée.',
    'policies.nameTaken': 'Une politique porte déjà ce nom.',
    'policies.failed': 'La modification de la politique a échoué.',
    'policies.forbidden': 'Gérer les politiques exige la permission policies.manage.',
    'policies.projectSection': 'Politique de sécurité',
    'policies.projectDefault': 'Politique par défaut « {policy} »',
    'policies.projectAssigned': 'Politique « {policy} »',
    'policies.projectNone': 'Aucune : la gate échoue à partir de la sévérité haute.',
    'policies.projectSelect': 'Politique du projet',
    'policies.projectUseDefault': 'Politique par défaut',
    'policies.projectSaved': 'Politique du projet modifiée.',
    'policies.projectOverride': 'Surcharger pour ce projet',
    'policies.projectOverrideEdit': 'Modifier la surcharge',
    'policies.projectOverrideDrop': 'Revenir à la politique',
    'policies.projectOverridden': 'Surchargée',
    'policies.projectOverrideNote':
      'Règles de « {policy} » surchargées pour ce projet seul : la politique et ses autres projets ne changent pas.',
    'policies.projectOverrideDropped':
      'Le projet est de nouveau jugé par les règles de sa politique.',
    'policies.overrideTitle': 'Surcharger « {policy} » pour {project}',
    'policies.overrideHelp':
      'Ces règles jugent ce projet seul ; la politique et ses autres projets gardent les leurs. Choisir une autre politique pour le projet supprime la surcharge.',
    'policies.overrideSaved': 'Politique surchargée pour le projet.',
    'policies.projectLoadError': 'Impossible de charger la politique du projet.',
    'policies.projectSummary':
      'Code : {code} · Dépendances : {dependencies}. Gérez les politiques sur la page Politiques de sécurité.',
  },
  es: {
    'policies.title': 'Políticas de seguridad',
    'policies.help':
      'Una política fija el riesgo que un proyecto puede asumir antes de que falle su gate de seguridad, para el código y para las dependencias. Un proyecto sin política usa la predeterminada.',
    'policies.createTitle': 'Nueva política',
    'policies.editTitle': 'Editar la política «{policy}»',
    'policies.new': 'Nueva política',
    'policies.name': 'Nombre',
    'policies.description': 'Descripción',
    'policies.isDefault': 'Política predeterminada',
    'policies.isDefaultHelp':
      'Se aplica a los proyectos sin política propia. Solo una política es la predeterminada.',
    'policies.default': 'Predeterminada',
    'policies.projects': 'Proyectos',
    'policies.updated': 'Modificada',
    'policies.count': '{count} políticas',
    'policies.empty': 'Ninguna política todavía: la gate usa su umbral de severidad.',
    'policies.loadError': 'No se pudieron cargar las políticas.',
    'policies.code': 'Código',
    'policies.dependencies': 'Dependencias',
    'policies.dimensionHelp':
      'Deje un campo vacío para no limitar. 0 hallazgos abiertos no tolera ninguno de esa severidad.',
    'policies.severity': 'Severidad',
    'policies.maxOpen': 'Hallazgos abiertos tolerados',
    'policies.maxAge': 'Plazo de corrección',
    'policies.codeHelp':
      'Todos los hallazgos del código, de la configuración y de los secretos: todas las categorías salvo dependency.',
    'policies.dependenciesHelp':
      'Dependencias vulnerables o mal mantenidas (categoría dependency).',
    'policies.maxOpenHelp':
      'Por encima de este número de hallazgos abiertos de esta severidad, la gate falla.',
    'policies.maxAgeHelp':
      'Un hallazgo abierto desde hace más tiempo, desde su primera detección, hace fallar la gate.',
    'policies.unitFindings': 'hallazgos',
    'policies.unitDays': 'días',
    'policies.fixTitle': 'Hallazgos que corregir',
    'policies.fixHelp':
      'Tras la revisión de un proyecto de esta política, el agente corrige en el código los hallazgos confirmados de esta severidad o superior. Cualquier hallazgo abierto de esta severidad o superior también hace fallar la gate de seguridad de sus proyectos, sean cuales sean los límites anteriores. Sin severidad, solo deciden los límites: el agente corrige lo que bloquea la gate y los hallazgos críticos o altos que aporta su cambio. Sustituye el ajuste de los proyectos sin política.',
    'policies.fixColumn': 'Hallazgos que corregir',
    'policies.fixGate': '{severity} o superior (uno solo abierto bloquea la gate)',
    'policies.codebaseReview': 'Revisión completa del código',
    'policies.codebaseReviewHelp':
      'Pide al agente MCP una revisión de todo el repositorio cuando la última es más antigua que este número de días. Para cambiarlo en un proyecto, sobrescriba su política. Es un recordatorio: la gate de seguridad no depende de ello. Un proyecto nunca revisado por completo queda pendiente en cuanto se guarda la política.',
    'policies.codebaseReviewInterval': 'Días entre dos revisiones completas del código',
    'policies.codebaseReviewNone': 'No periódica',
    'policies.codebaseReviewEvery': 'Cada {days} días',
    'policies.incompleteScans': 'Escaneos de código incompletos',
    'policies.incompleteScansBlock':
      'Hacer fallar la gate cuando el escaneo de código está incompleto',
    'policies.incompleteScansHelp':
      'En un proyecto muy grande, OpenGrep puede abandonar reglas por falta de memoria o de tiempo: el escaneo termina bien, pero pueden faltar hallazgos. La gate falla entonces hasta que se guarde un escaneo completo. Desactivado: el escaneo solo avisa.',
    'policies.incompleteScansBlocked': 'Hacen fallar la gate',
    'policies.incompleteScansAllowed': 'Solo aviso',
    'policies.fallbackTitle': 'Hallazgos que corregir sin política',
    'policies.fallbackHelp':
      'Solo se aplica a los proyectos que ninguna política de seguridad evalúa: cada política fija sus propios hallazgos que corregir. El argumento fix_min_severity de un prompt tiene prioridad. El ajuste también hace fallar la gate de seguridad de estos proyectos a partir de esta severidad (alta si no se define).',
    'policies.fallbackUnused':
      'La política predeterminada «{policy}» se aplica a todos los proyectos: este ajuste no se usa. Configure los hallazgos que corregir en la política.',
    'policies.noLimit': 'Sin límite',
    'policies.unblockedItem': '{dimension}: {severities}',
    'policies.unblocked': 'Nunca hace fallar la gate: {items}',
    'policies.unblockedHelp':
      'Estos hallazgos abiertos nunca hacen fallar la gate de seguridad de esta política: {items}. Una política sustituye el umbral por defecto de la gate: límitelos o ajuste los hallazgos que corregir a esta severidad.',
    'policies.blocked': 'Hallazgos bloqueantes',
    'policies.blockedHelp':
      'Un hallazgo abierto que coincide con uno de estos valores siempre hace fallar la gate. Un valor por línea (100 como máximo).',
    'policies.blockedCategories': 'Categorías',
    'policies.blockedCwes': 'CWE (CWE-79)',
    'policies.blockedRuleIds': 'Identificadores de regla',
    'policies.nameRequired': 'El nombre es obligatorio.',
    'policies.limitInvalid': 'Un número entero: {range}.',
    'policies.listInvalid': 'Como máximo 100 valores de 60 caracteres.',
    'policies.editOf': 'Editar la política {policy}',
    'policies.deleteOf': 'Eliminar la política {policy}',
    'policies.confirmDelete':
      '¿Eliminar la política «{policy}»? Sus {count} proyectos vuelven a la política predeterminada.',
    'policies.confirmDeleteDefault':
      '¿Eliminar la política predeterminada «{policy}»? Los {count} proyectos a los que se aplica se quedarán sin política: su gate vuelve al umbral de severidad.',
    'policies.created': 'Política «{policy}» creada.',
    'policies.saved': 'Política «{policy}» guardada.',
    'policies.deleted': 'Política «{policy}» eliminada.',
    'policies.nameTaken': 'Ya existe una política con este nombre.',
    'policies.failed': 'Falló el cambio de la política.',
    'policies.forbidden': 'Gestionar las políticas exige el permiso policies.manage.',
    'policies.projectSection': 'Política de seguridad',
    'policies.projectDefault': 'Política predeterminada «{policy}»',
    'policies.projectAssigned': 'Política «{policy}»',
    'policies.projectNone': 'Ninguna: la gate falla a partir de la severidad alta.',
    'policies.projectSelect': 'Política del proyecto',
    'policies.projectUseDefault': 'Política predeterminada',
    'policies.projectSaved': 'Política del proyecto modificada.',
    'policies.projectOverride': 'Sobrescribir para este proyecto',
    'policies.projectOverrideEdit': 'Modificar la sobrescritura',
    'policies.projectOverrideDrop': 'Volver a la política',
    'policies.projectOverridden': 'Sobrescrita',
    'policies.projectOverrideNote':
      'Reglas de «{policy}» sobrescritas solo para este proyecto: la política y sus demás proyectos no cambian.',
    'policies.projectOverrideDropped':
      'El proyecto vuelve a ser juzgado por las reglas de su política.',
    'policies.overrideTitle': 'Sobrescribir «{policy}» para {project}',
    'policies.overrideHelp':
      'Estas reglas juzgan solo este proyecto; la política y sus demás proyectos conservan las suyas. Elegir otra política para el proyecto elimina la sobrescritura.',
    'policies.overrideSaved': 'Política sobrescrita para el proyecto.',
    'policies.projectLoadError': 'No se pudo cargar la política del proyecto.',
    'policies.projectSummary':
      'Código: {code} · Dependencias: {dependencies}. Gestione las políticas en la página Políticas de seguridad.',
  },
});
