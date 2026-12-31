import { defineMessages } from '../catalog';

/** Import of the delivered applications from Artifactory: links of the projects and versions. */
export const artifacts = defineMessages({
  en: {
    'artifacts.linksHelp':
      'Link each project to the applications it delivers. Its members who may save reports then import the version in production from the page of the project.',
    'artifacts.linksNone': 'No application is linked to a project yet.',
    'artifacts.switchedOff': 'Enable the connector to search the applications.',
    'artifacts.application': 'Application',
    'artifacts.lastImport': 'Last import',
    'artifacts.never': 'Never imported',
    'artifacts.search': 'Search an application',
    'artifacts.searchHelp':
      'Part of its path in Artifactory, 2 characters at least. Upper and lower case differ.',
    'artifacts.searchNone': 'No application found in the repositories of the connection.',
    'artifacts.choose': 'Choose an application',
    'artifacts.newProject': '+ New project…',
    'artifacts.newProjectName': 'Name of the new project',
    'artifacts.newProjectHelp':
      'The name of its Git repository, so that its next reviews reach the same project.',
    'artifacts.link': 'Link to the project',
    'artifacts.linked': 'Application linked to {project}.',
    'artifacts.unlink': 'Unlink {application} from {project}',
    'artifacts.unlinked': 'Application unlinked.',
    'artifacts.title': 'Delivered applications',
    'artifacts.help':
      'Choose the version in production of each application: its dependencies become the inventory of the project.',
    'artifacts.versionOf': 'Version in production of {application}',
    'artifacts.versionsNone': 'No version found.',
    'artifacts.versionsError': 'Could not read the versions: {detail}',
    'artifacts.chooseVersions': 'Choose the versions',
    'artifacts.import': 'Import',
    'artifacts.importing': 'Importing…',
    'artifacts.imported':
      'Report #{id} saved: {components} dependencies, {vulnerabilities} vulnerabilities.',
    'artifacts.openReport': 'Open the report',
    'artifacts.failed': 'Nothing was saved: {detail}',
    'artifacts.by': '{version}, on {date} by {user}',
  },
  fr: {
    'artifacts.linksHelp':
      'Associez chaque projet aux applications qu’il livre. Ses membres autorisés à enregistrer des rapports importent ensuite la version en production depuis la page du projet.',
    'artifacts.linksNone': 'Aucune application n’est encore associée à un projet.',
    'artifacts.switchedOff': 'Activez le connecteur pour rechercher les applications.',
    'artifacts.application': 'Application',
    'artifacts.lastImport': 'Dernier import',
    'artifacts.never': 'Jamais importée',
    'artifacts.search': 'Rechercher une application',
    'artifacts.searchHelp':
      'Une partie de son chemin dans Artifactory, 2 caractères au moins. Majuscules et minuscules comptent.',
    'artifacts.searchNone': 'Aucune application trouvée dans les dépôts de la connexion.',
    'artifacts.choose': 'Choisissez une application',
    'artifacts.newProject': '+ Nouveau projet…',
    'artifacts.newProjectName': 'Nom du nouveau projet',
    'artifacts.newProjectHelp':
      'Le nom de son dépôt Git, pour que ses prochaines revues rejoignent le même projet.',
    'artifacts.link': 'Associer au projet',
    'artifacts.linked': 'Application associée à {project}.',
    'artifacts.unlink': 'Dissocier {application} de {project}',
    'artifacts.unlinked': 'Application dissociée.',
    'artifacts.title': 'Applications livrées',
    'artifacts.help':
      'Choisissez la version en production de chaque application : ses dépendances deviennent l’inventaire du projet.',
    'artifacts.versionOf': 'Version en production de {application}',
    'artifacts.versionsNone': 'Aucune version trouvée.',
    'artifacts.versionsError': 'Impossible de lire les versions : {detail}',
    'artifacts.chooseVersions': 'Choisir les versions',
    'artifacts.import': 'Importer',
    'artifacts.importing': 'Import en cours…',
    'artifacts.imported':
      'Rapport #{id} enregistré : {components} dépendances, {vulnerabilities} vulnérabilités.',
    'artifacts.openReport': 'Ouvrir le rapport',
    'artifacts.failed': 'Rien n’a été enregistré : {detail}',
    'artifacts.by': '{version}, le {date} par {user}',
  },
  es: {
    'artifacts.linksHelp':
      'Asocie cada proyecto a las aplicaciones que entrega. Sus miembros autorizados a guardar informes importan después la versión en producción desde la página del proyecto.',
    'artifacts.linksNone': 'Ninguna aplicación está asociada a un proyecto todavía.',
    'artifacts.switchedOff': 'Active el conector para buscar las aplicaciones.',
    'artifacts.application': 'Aplicación',
    'artifacts.lastImport': 'Última importación',
    'artifacts.never': 'Nunca importada',
    'artifacts.search': 'Buscar una aplicación',
    'artifacts.searchHelp':
      'Parte de su ruta en Artifactory, 2 caracteres como mínimo. Distingue mayúsculas y minúsculas.',
    'artifacts.searchNone': 'Ninguna aplicación encontrada en los repositorios de la conexión.',
    'artifacts.choose': 'Elija una aplicación',
    'artifacts.newProject': '+ Nuevo proyecto…',
    'artifacts.newProjectName': 'Nombre del nuevo proyecto',
    'artifacts.newProjectHelp':
      'El nombre de su repositorio Git, para que sus próximas revisiones lleguen al mismo proyecto.',
    'artifacts.link': 'Asociar al proyecto',
    'artifacts.linked': 'Aplicación asociada a {project}.',
    'artifacts.unlink': 'Desasociar {application} de {project}',
    'artifacts.unlinked': 'Aplicación desasociada.',
    'artifacts.title': 'Aplicaciones entregadas',
    'artifacts.help':
      'Elija la versión en producción de cada aplicación: sus dependencias pasan a ser el inventario del proyecto.',
    'artifacts.versionOf': 'Versión en producción de {application}',
    'artifacts.versionsNone': 'Ninguna versión encontrada.',
    'artifacts.versionsError': 'No se pudieron leer las versiones: {detail}',
    'artifacts.chooseVersions': 'Elegir las versiones',
    'artifacts.import': 'Importar',
    'artifacts.importing': 'Importando…',
    'artifacts.imported':
      'Informe #{id} guardado: {components} dependencias, {vulnerabilities} vulnerabilidades.',
    'artifacts.openReport': 'Abrir el informe',
    'artifacts.failed': 'No se guardó nada: {detail}',
    'artifacts.by': '{version}, el {date} por {user}',
  },
});
