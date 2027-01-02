import { defineMessages } from '../catalog';

/** Vulnerabilities page: search of the advisory database and projects affected. */
export const vulnerabilities = defineMessages({
  en: {
    'vulnerabilities.subtitle':
      'Known vulnerabilities that affect your projects. Search a package or a CVE to query the whole database.',
    'vulnerabilities.subtitleSearch':
      'Results for “{text}” in the whole vulnerability database, with the projects affected.',
    'vulnerabilities.searchPlaceholder': 'Package, package@version, CVE or GHSA...',
    'vulnerabilities.count': '{count} advisory(ies)',
    'vulnerabilities.export': 'Export CSV',
    'vulnerabilities.exportTitle':
      'Download every result of the search and the filters, one row per affected component',
    'vulnerabilities.exportFailed': 'Could not export the vulnerabilities.',
    'vulnerabilities.exportTruncated':
      'The export is incomplete: too many results. Narrow the search or filter on the severity.',
    'vulnerabilities.loadError': 'Could not load the vulnerabilities.',
    'vulnerabilities.none': 'No known vulnerability affects the dependencies of your projects.',
    'vulnerabilities.notFound': 'No advisory matches.',
    'vulnerabilities.noDatabase':
      'The vulnerability database is empty: no vulnerability can be found. An administrator updates it on the OSV database page.',
    'vulnerabilities.stale':
      'The vulnerability database was last updated on {date}: recent vulnerabilities may be missing.',
    'vulnerabilities.unchecked':
      '{count} project(s) not checked ({checked} checked): they may be affected',
    'vulnerabilities.uncheckedHelp':
      'Their dependencies are unknown: no dependency scan saved by the pipeline client, or too many components to keep. Run “security-review-ci scan-deps --save” on them.',
    'vulnerabilities.exploitation': 'Exploitation',
    'vulnerabilities.exploited': 'Exploited',
    'vulnerabilities.exploitedSince': 'Known to be exploited: in the CISA KEV catalog since {date}',
    'vulnerabilities.epss': 'EPSS: probability of exploitation in the next 30 days',
    'vulnerabilities.advisory': 'Advisory',
    'vulnerabilities.packages': 'Packages',
    'vulnerabilities.views': 'Views of the vulnerabilities',
    'vulnerabilities.advisories': 'Advisories',
    'vulnerabilities.package': 'Package',
    'vulnerabilities.upgradeTo': 'Upgrade to',
    'vulnerabilities.subtitlePackages':
      'Vulnerable packages used by your projects, with the version to upgrade to.',
    'vulnerabilities.packageCount': '{count} vulnerable package(s)',
    'vulnerabilities.packageToggle': 'Projects and advisories of {name}',
    'vulnerabilities.packageNotFound': 'No vulnerable package used by your projects matches.',
    'vulnerabilities.unresolved': '{count} advisory(ies) without a fix remain',
    'vulnerabilities.onlyUsed': 'Only the packages used by your projects are searched here.',
    'vulnerabilities.searchDatabase': 'Search “{text}” in the whole vulnerability database',
    'vulnerabilities.published': 'Published',
    'vulnerabilities.projects': 'Projects',
    'vulnerabilities.severityAssumed': 'The advisory has no severity: medium is assumed.',
    'vulnerabilities.cvss': 'CVSS v3 score',
    'vulnerabilities.fixedIn': 'Fixed in {versions}',
    'vulnerabilities.noFix': 'No known fix',
    'vulnerabilities.more': '... and {count} more',
    'vulnerabilities.affected': '{count} affected',
    'vulnerabilities.toggle': 'Projects affected by {id}',
    'vulnerabilities.noneAffected': 'None known',
    'vulnerabilities.upgrade': 'Upgrade to {version}',
    'vulnerabilities.scan': 'Scan R{id} of {date}',
  },
  fr: {
    'vulnerabilities.subtitle':
      'Vulnérabilités connues qui touchent vos projets. Recherchez un paquet ou une CVE pour interroger toute la base.',
    'vulnerabilities.subtitleSearch':
      'Résultats pour « {text} » dans toute la base de vulnérabilités, avec les projets impactés.',
    'vulnerabilities.searchPlaceholder': 'Paquet, paquet@version, CVE ou GHSA...',
    'vulnerabilities.count': '{count} avis',
    'vulnerabilities.export': 'Exporter en CSV',
    'vulnerabilities.exportTitle':
      'Télécharger tous les résultats de la recherche et des filtres, une ligne par composant impacté',
    'vulnerabilities.exportFailed': 'Impossible d’exporter les vulnérabilités.',
    'vulnerabilities.exportTruncated':
      'L’export est incomplet : trop de résultats. Précisez la recherche ou filtrez sur la sévérité.',
    'vulnerabilities.loadError': 'Impossible de charger les vulnérabilités.',
    'vulnerabilities.none': 'Aucune vulnérabilité connue ne touche les dépendances de vos projets.',
    'vulnerabilities.notFound': 'Aucun avis ne correspond.',
    'vulnerabilities.noDatabase':
      'La base de vulnérabilités est vide : aucune vulnérabilité ne peut être trouvée. Un administrateur la met à jour sur la page Base OSV.',
    'vulnerabilities.stale':
      'La base de vulnérabilités date du {date} : des vulnérabilités récentes peuvent manquer.',
    'vulnerabilities.unchecked':
      '{count} projet(s) non vérifié(s) ({checked} vérifié(s)) : ils peuvent être impactés',
    'vulnerabilities.uncheckedHelp':
      'Leurs dépendances sont inconnues : aucun scan de dépendances enregistré par le client de pipeline, ou trop de composants à conserver. Lancez-y « security-review-ci scan-deps --save ».',
    'vulnerabilities.exploitation': 'Exploitation',
    'vulnerabilities.exploited': 'Exploitée',
    'vulnerabilities.exploitedSince':
      'Exploitation connue : au catalogue KEV de la CISA depuis le {date}',
    'vulnerabilities.epss': 'EPSS : probabilité d’exploitation dans les 30 prochains jours',
    'vulnerabilities.advisory': 'Avis',
    'vulnerabilities.packages': 'Paquets',
    'vulnerabilities.views': 'Vues des vulnérabilités',
    'vulnerabilities.advisories': 'Avis',
    'vulnerabilities.package': 'Paquet',
    'vulnerabilities.upgradeTo': 'Monter vers',
    'vulnerabilities.subtitlePackages':
      'Paquets vulnérables utilisés par vos projets, avec la version vers laquelle monter.',
    'vulnerabilities.packageCount': '{count} paquet(s) vulnérable(s)',
    'vulnerabilities.packageToggle': 'Projets et avis de {name}',
    'vulnerabilities.packageNotFound':
      'Aucun paquet vulnérable utilisé par vos projets ne correspond.',
    'vulnerabilities.unresolved': '{count} avis sans correctif restent ouverts',
    'vulnerabilities.onlyUsed':
      'La recherche porte ici sur les seuls paquets utilisés par vos projets.',
    'vulnerabilities.searchDatabase': 'Chercher « {text} » dans toute la base de vulnérabilités',
    'vulnerabilities.published': 'Publié le',
    'vulnerabilities.projects': 'Projets',
    'vulnerabilities.severityAssumed': "L'avis n'a pas de sévérité : moyenne par défaut.",
    'vulnerabilities.cvss': 'Score CVSS v3',
    'vulnerabilities.fixedIn': 'Corrigé en {versions}',
    'vulnerabilities.noFix': 'Aucun correctif connu',
    'vulnerabilities.more': '... et {count} de plus',
    'vulnerabilities.affected': '{count} impacté(s)',
    'vulnerabilities.toggle': 'Projets impactés par {id}',
    'vulnerabilities.noneAffected': 'Aucun connu',
    'vulnerabilities.upgrade': 'Passer en {version}',
    'vulnerabilities.scan': 'Scan R{id} du {date}',
  },
  es: {
    'vulnerabilities.subtitle':
      'Vulnerabilidades conocidas que afectan a sus proyectos. Busque un paquete o una CVE para consultar toda la base.',
    'vulnerabilities.subtitleSearch':
      'Resultados de «{text}» en toda la base de vulnerabilidades, con los proyectos afectados.',
    'vulnerabilities.searchPlaceholder': 'Paquete, paquete@versión, CVE o GHSA...',
    'vulnerabilities.count': '{count} aviso(s)',
    'vulnerabilities.export': 'Exportar en CSV',
    'vulnerabilities.exportTitle':
      'Descargar todos los resultados de la búsqueda y los filtros, una fila por componente afectado',
    'vulnerabilities.exportFailed': 'No se pudieron exportar las vulnerabilidades.',
    'vulnerabilities.exportTruncated':
      'La exportación está incompleta: demasiados resultados. Precise la búsqueda o filtre por severidad.',
    'vulnerabilities.loadError': 'No se pudieron cargar las vulnerabilidades.',
    'vulnerabilities.none':
      'Ninguna vulnerabilidad conocida afecta a las dependencias de sus proyectos.',
    'vulnerabilities.notFound': 'Ningún aviso coincide.',
    'vulnerabilities.noDatabase':
      'La base de vulnerabilidades está vacía: no se puede encontrar ninguna vulnerabilidad. Un administrador la actualiza en la página Base OSV.',
    'vulnerabilities.stale':
      'La base de vulnerabilidades es del {date}: pueden faltar vulnerabilidades recientes.',
    'vulnerabilities.unchecked':
      '{count} proyecto(s) sin comprobar ({checked} comprobado(s)): pueden estar afectados',
    'vulnerabilities.uncheckedHelp':
      'Sus dependencias son desconocidas: ningún análisis de dependencias guardado por el cliente de pipeline, o demasiados componentes para conservarlos. Ejecute en ellos «security-review-ci scan-deps --save».',
    'vulnerabilities.exploitation': 'Explotación',
    'vulnerabilities.exploited': 'Explotada',
    'vulnerabilities.exploitedSince':
      'Explotación conocida: en el catálogo KEV de la CISA desde el {date}',
    'vulnerabilities.epss': 'EPSS: probabilidad de explotación en los próximos 30 días',
    'vulnerabilities.advisory': 'Aviso',
    'vulnerabilities.packages': 'Paquetes',
    'vulnerabilities.views': 'Vistas de las vulnerabilidades',
    'vulnerabilities.advisories': 'Avisos',
    'vulnerabilities.package': 'Paquete',
    'vulnerabilities.upgradeTo': 'Actualizar a',
    'vulnerabilities.subtitlePackages':
      'Paquetes vulnerables usados por sus proyectos, con la versión a la que actualizar.',
    'vulnerabilities.packageCount': '{count} paquete(s) vulnerable(s)',
    'vulnerabilities.packageToggle': 'Proyectos y avisos de {name}',
    'vulnerabilities.packageNotFound':
      'Ningún paquete vulnerable usado por sus proyectos coincide.',
    'vulnerabilities.unresolved': 'Quedan {count} aviso(s) sin corrección',
    'vulnerabilities.onlyUsed': 'Aquí solo se buscan los paquetes usados por sus proyectos.',
    'vulnerabilities.searchDatabase': 'Buscar «{text}» en toda la base de vulnerabilidades',
    'vulnerabilities.published': 'Publicado el',
    'vulnerabilities.projects': 'Proyectos',
    'vulnerabilities.severityAssumed': 'El aviso no tiene severidad: media por defecto.',
    'vulnerabilities.cvss': 'Puntuación CVSS v3',
    'vulnerabilities.fixedIn': 'Corregido en {versions}',
    'vulnerabilities.noFix': 'Ninguna corrección conocida',
    'vulnerabilities.more': '... y {count} más',
    'vulnerabilities.affected': '{count} afectado(s)',
    'vulnerabilities.toggle': 'Proyectos afectados por {id}',
    'vulnerabilities.noneAffected': 'Ninguno conocido',
    'vulnerabilities.upgrade': 'Actualizar a {version}',
    'vulnerabilities.scan': 'Análisis R{id} del {date}',
  },
});
