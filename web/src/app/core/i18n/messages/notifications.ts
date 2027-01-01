import { defineMessages } from '../catalog';

/** Bell of the top bar. */
export const notifications = defineMessages({
  en: {
    'notifications.title': 'Notifications',
    'notifications.open': 'Notifications: {count}',
    'notifications.none': 'Nothing needs your attention.',
    'notifications.urgent': 'Urgent:',
    'notifications.exploited': 'Actively exploited vulnerabilities in several projects: {count}',
    'notifications.exploitedIn': 'Actively exploited vulnerabilities in {project}: {count}',
    'notifications.newVulnerabilities': 'New critical vulnerabilities in several projects: {count}',
    'notifications.newVulnerabilitiesIn': 'New critical vulnerabilities in {project}: {count}',
    'notifications.markRead': 'Mark as read',
    'notifications.markReadHelp': 'Hide the new vulnerabilities, for you only',
    'notifications.securityUpdate': 'Version {version} fixes a vulnerability of this server',
    'notifications.newVersion': 'Version {version} is available',
    'notifications.advisoriesFailed': 'The OSV database update failed on {date}',
    'notifications.advisoriesPartial':
      'The OSV database update of {date} is incomplete: some ecosystems failed',
    'notifications.advisoriesStale': 'The OSV database has not been updated since {date}',
    'notifications.scanEnginesOffline': 'No scan engine online',
    'notifications.exportsFailed': 'Findings the connectors could not send: {count}',
    'notifications.notificationsFailed': 'Notifications the connectors could not send: {count}',
    'notifications.tokensExpiring': 'Tokens about to expire: {count} (the first on {date})',
    'notifications.projectRequests': 'Requested projects awaiting a decision: {count}',
    'notifications.ruleProposals': 'Proposed rules awaiting review: {count}',
    'notifications.artifactRequests': 'Requested Artifactory applications: {count}',
    'notifications.statusProposals': 'Findings with a proposed status: {count}',
    'notifications.acceptancesDue': 'Risk acceptances expired or about to expire: {count}',
  },
  fr: {
    'notifications.title': 'Notifications',
    'notifications.open': 'Notifications : {count}',
    'notifications.none': 'Rien ne demande votre attention.',
    'notifications.urgent': 'Urgent :',
    'notifications.exploited':
      'Vulnérabilités activement exploitées dans plusieurs projets : {count}',
    'notifications.exploitedIn': 'Vulnérabilités activement exploitées dans {project} : {count}',
    'notifications.newVulnerabilities':
      'Nouvelles vulnérabilités critiques dans plusieurs projets : {count}',
    'notifications.newVulnerabilitiesIn':
      'Nouvelles vulnérabilités critiques dans {project} : {count}',
    'notifications.markRead': 'Marquer comme lu',
    'notifications.markReadHelp': 'Masquer les nouvelles vulnérabilités, pour vous seulement',
    'notifications.securityUpdate': 'La version {version} corrige une vulnérabilité de ce serveur',
    'notifications.newVersion': 'La version {version} est disponible',
    'notifications.advisoriesFailed': 'La mise à jour de la base OSV a échoué le {date}',
    'notifications.advisoriesPartial':
      'La mise à jour de la base OSV du {date} est incomplète : des écosystèmes ont échoué',
    'notifications.advisoriesStale': "La base OSV n'a pas été mise à jour depuis le {date}",
    'notifications.scanEnginesOffline': 'Aucun moteur de scan en ligne',
    'notifications.exportsFailed': "Findings que les connecteurs n'ont pas pu envoyer : {count}",
    'notifications.notificationsFailed':
      "Notifications que les connecteurs n'ont pas pu envoyer : {count}",
    'notifications.tokensExpiring': 'Jetons bientôt expirés : {count} (le premier le {date})',
    'notifications.projectRequests': 'Projets demandés en attente de décision : {count}',
    'notifications.ruleProposals': 'Règles proposées à examiner : {count}',
    'notifications.artifactRequests': 'Applications Artifactory demandées : {count}',
    'notifications.statusProposals': 'Findings avec un statut proposé : {count}',
    'notifications.acceptancesDue': 'Acceptations de risque expirées ou à renouveler : {count}',
  },
  es: {
    'notifications.title': 'Notificaciones',
    'notifications.open': 'Notificaciones: {count}',
    'notifications.none': 'Nada requiere su atención.',
    'notifications.urgent': 'Urgente:',
    'notifications.exploited':
      'Vulnerabilidades explotadas activamente en varios proyectos: {count}',
    'notifications.exploitedIn': 'Vulnerabilidades explotadas activamente en {project}: {count}',
    'notifications.newVulnerabilities':
      'Nuevas vulnerabilidades críticas en varios proyectos: {count}',
    'notifications.newVulnerabilitiesIn': 'Nuevas vulnerabilidades críticas en {project}: {count}',
    'notifications.markRead': 'Marcar como leído',
    'notifications.markReadHelp': 'Ocultar las nuevas vulnerabilidades, solo para usted',
    'notifications.securityUpdate':
      'La versión {version} corrige una vulnerabilidad de este servidor',
    'notifications.newVersion': 'La versión {version} está disponible',
    'notifications.advisoriesFailed': 'La actualización de la base OSV falló el {date}',
    'notifications.advisoriesPartial':
      'La actualización de la base OSV del {date} está incompleta: fallaron algunos ecosistemas',
    'notifications.advisoriesStale': 'La base OSV no se actualiza desde el {date}',
    'notifications.scanEnginesOffline': 'Ningún motor de escaneo en línea',
    'notifications.exportsFailed': 'Hallazgos que los conectores no pudieron enviar: {count}',
    'notifications.notificationsFailed':
      'Notificaciones que los conectores no pudieron enviar: {count}',
    'notifications.tokensExpiring': 'Tokens a punto de caducar: {count} (el primero el {date})',
    'notifications.projectRequests': 'Proyectos solicitados pendientes de decisión: {count}',
    'notifications.ruleProposals': 'Reglas propuestas por revisar: {count}',
    'notifications.artifactRequests': 'Aplicaciones de Artifactory solicitadas: {count}',
    'notifications.statusProposals': 'Hallazgos con un estado propuesto: {count}',
    'notifications.acceptancesDue': 'Aceptaciones de riesgo caducadas o por renovar: {count}',
  },
});
