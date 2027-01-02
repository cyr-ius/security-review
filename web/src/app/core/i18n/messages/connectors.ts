import { defineMessages } from '../catalog';

/** Connectors: the external systems the findings are sent to, their switch, connection and destinations of the projects. */
export const connectors = defineMessages({
  en: {
    'connectors.title': 'Connectors',
    'connectors.subtitle':
      'Send findings and notifications to the tools of your teams, and import the applications they delivered.',
    'connectors.loadError': 'Could not load the connectors.',
    'connectors.locked':
      'SECREVIEW_CONNECTORS_ENABLED is false: the operator locked every connector off.',
    'connectors.interval':
      'A connector switched on sends the findings by hand from their card, and every {seconds} s for the projects given an automatic sending. Notifications are sent at the same pace.',
    'connectors.builtin': 'Built-in',
    'connectors.plugin': 'Third-party',
    'connectors.about.jira': 'Create a Jira issue for each finding, in the project of your choice.',
    'connectors.about.servicenow':
      'Open a ServiceNow incident for each finding, assigned to the group of your choice.',
    'connectors.about.github':
      'Open a GitHub issue for each finding, in the repository of your choice.',
    'connectors.about.gitlab':
      'Open a confidential GitLab issue for each finding, in the project of your choice.',
    'connectors.about.artifactory':
      'Import from Artifactory the dependencies of the applications already delivered, with Xray.',
    'connectors.about.azureDevops':
      'Create an Azure Boards work item for each finding, in the project of your choice.',
    'connectors.about.slack':
      'Send the notifications of the bell to a Slack or Mattermost channel.',
    'connectors.about.teams': 'Send the notifications of the bell to a Microsoft Teams channel.',
    'connectors.about.email':
      'Send the notifications of the bell by e-mail, through your SMTP server.',
    'connectors.about.webhook':
      'Send the notifications of the bell to your own tool, as a signed JSON document.',
    'connectors.notifyTargetsHelp':
      'Without a destination of its own, a project is announced with the others to the destination of the connection. With one, its new critical vulnerabilities go there instead.',
    'connectors.closed.ignore': 'Do nothing',
    'connectors.closed.propose': 'Propose the finding as fixed',
    'connectors.level.danger': 'Urgent',
    'connectors.level.warning': 'Warnings and above',
    'connectors.level.info': 'Everything',
    'connectors.lastFailure': 'Notification not sent: {message}',
    'connectors.testSent': 'Test message sent.',
    'connectors.testSend': 'Send a test message',
    'connectors.about.harbor':
      'Import from Harbor the dependencies of the images already delivered, from their SBOMs.',
    'connectors.about.plugin': 'Third-party connector allowed by SECREVIEW_CONNECTORS_PLUGINS.',
    'connectors.state.on': 'Active',
    'connectors.state.off': 'Inactive',
    'connectors.state.unconfigured': 'To configure',
    'connectors.state.locked': 'Locked',
    'connectors.projects': 'Projects: {count}',
    'connectors.switch': 'Enable {name}',
    'connectors.switchUnconfigured': 'Configure the connection first.',
    'connectors.switchedOn': '{name} is enabled.',
    'connectors.switchedOff': '{name} is disabled.',
    'connectors.settings': 'Settings of {name}',
    'connectors.enabled': 'Connector enabled',
    'connectors.addTitle': 'Add a connector',
    'connectors.addHelp':
      'Install the package of a third-party connector on the Controller server, then list its name in SECREVIEW_CONNECTORS_PLUGINS.',
    'connectors.allowed': 'Allowed:',
    'connectors.tab.connection': 'Connection',
    'connectors.tab.projects': 'Projects',
    'connectors.helpSecret': 'Leave *** to keep the stored secret.',
    'connectors.test': 'Test the connection',
    'connectors.testOk': 'Connection successful.',
    'connectors.testFailed': 'Connection failed: {message}',
    'connectors.saved': 'Connection saved.',
    'connectors.targetsHelp':
      'A project needs a destination to send its findings. With automatic sending, every new open finding at least that severe is sent by the Controller server; the findings of the reports saved before are only sent by hand.',
    'connectors.targetsNone': 'No project has a destination yet.',
    'connectors.project': 'Project',
    'connectors.auto': 'Automatic sending',
    'connectors.autoNone': 'By hand only',
    'connectors.autoFrom': '{severity} and above',
    'connectors.updatedBy': 'Changed by',
    'connectors.targetSaved': 'Destination saved.',
    'connectors.targetDeleted': 'Destination deleted.',
    'connectors.targetDelete': 'Delete the destination of {project}',
    'connectors.projectMissing': 'Choose a project.',
  },
  fr: {
    'connectors.title': 'Connecteurs',
    'connectors.subtitle':
      'Envoyez les findings et les notifications vers les outils de vos équipes, et importez les applications qu’elles ont livrées.',
    'connectors.loadError': 'Impossible de charger les connecteurs.',
    'connectors.locked':
      "SECREVIEW_CONNECTORS_ENABLED vaut false : l'opérateur a verrouillé tous les connecteurs.",
    'connectors.interval':
      'Un connecteur activé envoie les findings à la main depuis leur carte, et toutes les {seconds} s pour les projets en envoi automatique. Les notifications partent au même rythme.',
    'connectors.builtin': 'Intégré',
    'connectors.plugin': 'Tiers',
    'connectors.about.jira':
      'Crée un ticket Jira pour chaque finding, dans le projet de votre choix.',
    'connectors.about.servicenow':
      'Ouvre un incident ServiceNow pour chaque finding, assigné au groupe de votre choix.',
    'connectors.about.github':
      'Ouvre une issue GitHub pour chaque finding, dans le dépôt de votre choix.',
    'connectors.about.gitlab':
      'Ouvre un ticket GitLab confidentiel pour chaque finding, dans le projet de votre choix.',
    'connectors.about.artifactory':
      'Importe depuis Artifactory les dépendances des applications déjà livrées, avec Xray.',
    'connectors.about.azureDevops':
      'Crée un élément de travail Azure Boards pour chaque finding, dans le projet de votre choix.',
    'connectors.about.slack':
      'Envoie les notifications de la cloche vers un canal Slack ou Mattermost.',
    'connectors.about.teams':
      'Envoie les notifications de la cloche vers un canal Microsoft Teams.',
    'connectors.about.email':
      'Envoie les notifications de la cloche par e-mail, avec votre serveur SMTP.',
    'connectors.about.webhook':
      'Envoie les notifications de la cloche vers votre propre outil, en document JSON signé.',
    'connectors.notifyTargetsHelp':
      'Sans destination propre, un projet est annoncé avec les autres à la destination de la connexion. Avec une destination, ses nouvelles vulnérabilités critiques y vont à la place.',
    'connectors.closed.ignore': 'Ne rien faire',
    'connectors.closed.propose': 'Proposer le finding comme corrigé',
    'connectors.level.danger': 'Urgent',
    'connectors.level.warning': 'Avertissements et au-dessus',
    'connectors.level.info': 'Tout',
    'connectors.lastFailure': 'Notification non envoyée : {message}',
    'connectors.testSent': 'Message de test envoyé.',
    'connectors.testSend': 'Envoyer un message de test',
    'connectors.about.harbor':
      'Importe depuis Harbor les dépendances des images déjà livrées, à partir de leurs SBOM.',
    'connectors.about.plugin': 'Connecteur tiers autorisé par SECREVIEW_CONNECTORS_PLUGINS.',
    'connectors.state.on': 'Actif',
    'connectors.state.off': 'Inactif',
    'connectors.state.unconfigured': 'À configurer',
    'connectors.state.locked': 'Verrouillé',
    'connectors.projects': 'Projets : {count}',
    'connectors.switch': 'Activer {name}',
    'connectors.switchUnconfigured': "Configurez d'abord la connexion.",
    'connectors.switchedOn': '{name} est activé.',
    'connectors.switchedOff': '{name} est désactivé.',
    'connectors.settings': 'Paramètres de {name}',
    'connectors.enabled': 'Connecteur activé',
    'connectors.addTitle': 'Ajouter un connecteur',
    'connectors.addHelp':
      'Installez le paquet d’un connecteur tiers sur le serveur Controller, puis ajoutez son nom à SECREVIEW_CONNECTORS_PLUGINS.',
    'connectors.allowed': 'Autorisés :',
    'connectors.tab.connection': 'Connexion',
    'connectors.tab.projects': 'Projets',
    'connectors.helpSecret': 'Laissez *** pour garder le secret enregistré.',
    'connectors.test': 'Tester la connexion',
    'connectors.testOk': 'Connexion réussie.',
    'connectors.testFailed': 'Échec de la connexion : {message}',
    'connectors.saved': 'Connexion enregistrée.',
    'connectors.targetsHelp':
      "Un projet a besoin d'une destination pour envoyer ses findings. Avec l'envoi automatique, chaque nouveau finding ouvert au moins aussi sévère est envoyé par le serveur Controller ; les findings des rapports enregistrés avant ne sont envoyés qu'à la main.",
    'connectors.targetsNone': "Aucun projet n'a encore de destination.",
    'connectors.project': 'Projet',
    'connectors.auto': 'Envoi automatique',
    'connectors.autoNone': 'À la main uniquement',
    'connectors.autoFrom': '{severity} et au-dessus',
    'connectors.updatedBy': 'Modifié par',
    'connectors.targetSaved': 'Destination enregistrée.',
    'connectors.targetDeleted': 'Destination supprimée.',
    'connectors.targetDelete': 'Supprimer la destination de {project}',
    'connectors.projectMissing': 'Choisissez un projet.',
  },
  es: {
    'connectors.title': 'Conectores',
    'connectors.subtitle':
      'Envíe los hallazgos y las notificaciones a las herramientas de sus equipos e importe las aplicaciones que entregaron.',
    'connectors.loadError': 'No se pudieron cargar los conectores.',
    'connectors.locked':
      'SECREVIEW_CONNECTORS_ENABLED vale false: el operador bloqueó todos los conectores.',
    'connectors.interval':
      'Un conector activado envía los hallazgos a mano desde su tarjeta, y cada {seconds} s para los proyectos con envío automático. Las notificaciones se envían al mismo ritmo.',
    'connectors.builtin': 'Integrado',
    'connectors.plugin': 'De terceros',
    'connectors.about.jira':
      'Crea una incidencia de Jira por cada hallazgo, en el proyecto que elija.',
    'connectors.about.servicenow':
      'Abre un incidente de ServiceNow por cada hallazgo, asignado al grupo que elija.',
    'connectors.about.github':
      'Abre una issue de GitHub por cada hallazgo, en el repositorio que elija.',
    'connectors.about.gitlab':
      'Abre una incidencia confidencial de GitLab por cada hallazgo, en el proyecto que elija.',
    'connectors.about.artifactory':
      'Importa de Artifactory las dependencias de las aplicaciones ya entregadas, con Xray.',
    'connectors.about.azureDevops':
      'Crea un elemento de trabajo de Azure Boards por cada hallazgo, en el proyecto que elija.',
    'connectors.about.slack':
      'Envía las notificaciones de la campana a un canal de Slack o Mattermost.',
    'connectors.about.teams':
      'Envía las notificaciones de la campana a un canal de Microsoft Teams.',
    'connectors.about.email':
      'Envía las notificaciones de la campana por correo electrónico, con su servidor SMTP.',
    'connectors.about.webhook':
      'Envía las notificaciones de la campana a su propia herramienta, como documento JSON firmado.',
    'connectors.notifyTargetsHelp':
      'Sin destino propio, un proyecto se anuncia con los demás en el destino de la conexión. Con un destino propio, sus nuevas vulnerabilidades críticas van allí en su lugar.',
    'connectors.closed.ignore': 'No hacer nada',
    'connectors.closed.propose': 'Proponer el finding como corregido',
    'connectors.level.danger': 'Urgente',
    'connectors.level.warning': 'Advertencias y superior',
    'connectors.level.info': 'Todo',
    'connectors.lastFailure': 'Notificación no enviada: {message}',
    'connectors.testSent': 'Mensaje de prueba enviado.',
    'connectors.testSend': 'Enviar un mensaje de prueba',
    'connectors.about.harbor':
      'Importa de Harbor las dependencias de las imágenes ya entregadas, a partir de sus SBOM.',
    'connectors.about.plugin': 'Conector de terceros autorizado por SECREVIEW_CONNECTORS_PLUGINS.',
    'connectors.state.on': 'Activo',
    'connectors.state.off': 'Inactivo',
    'connectors.state.unconfigured': 'Por configurar',
    'connectors.state.locked': 'Bloqueado',
    'connectors.projects': 'Proyectos: {count}',
    'connectors.switch': 'Activar {name}',
    'connectors.switchUnconfigured': 'Configure primero la conexión.',
    'connectors.switchedOn': '{name} está activado.',
    'connectors.switchedOff': '{name} está desactivado.',
    'connectors.settings': 'Ajustes de {name}',
    'connectors.enabled': 'Conector activado',
    'connectors.addTitle': 'Añadir un conector',
    'connectors.addHelp':
      'Instale el paquete de un conector de terceros en el servidor Controller y añada su nombre a SECREVIEW_CONNECTORS_PLUGINS.',
    'connectors.allowed': 'Autorizados:',
    'connectors.tab.connection': 'Conexión',
    'connectors.tab.projects': 'Proyectos',
    'connectors.helpSecret': 'Deje *** para conservar el secreto guardado.',
    'connectors.test': 'Probar la conexión',
    'connectors.testOk': 'Conexión correcta.',
    'connectors.testFailed': 'Fallo de la conexión: {message}',
    'connectors.saved': 'Conexión guardada.',
    'connectors.targetsHelp':
      'Un proyecto necesita un destino para enviar sus hallazgos. Con el envío automático, cada nuevo hallazgo abierto al menos así de grave lo envía el servidor Controller; los hallazgos de los informes guardados antes solo se envían a mano.',
    'connectors.targetsNone': 'Ningún proyecto tiene destino todavía.',
    'connectors.project': 'Proyecto',
    'connectors.auto': 'Envío automático',
    'connectors.autoNone': 'Solo a mano',
    'connectors.autoFrom': '{severity} y superior',
    'connectors.updatedBy': 'Modificado por',
    'connectors.targetSaved': 'Destino guardado.',
    'connectors.targetDeleted': 'Destino eliminado.',
    'connectors.targetDelete': 'Eliminar el destino de {project}',
    'connectors.projectMissing': 'Elija un proyecto.',
  },
});
