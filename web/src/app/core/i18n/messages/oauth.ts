import { defineMessages } from '../catalog';

/** OAuth login of the MCP clients: consent screen and approved clients of My account. */
export const oauth = defineMessages({
  en: {
    'oauth.titleIde': 'Connect an editor',
    'oauth.leadIde':
      '{client} asks to connect your editor (IDE) to Security Review on your behalf: it will read the open findings and the gate of the projects you may read and scan files without saving anything. It does not reach the MCP server and changes no finding status.',
    'oauth.scopeMcp': 'MCP agent',
    'oauth.scopeIde': 'Editor (IDE)',
    'oauth.title': 'Connect an MCP client',
    'oauth.lead':
      '{client} asks to use the Security Review MCP server on your behalf: it will reach the projects you may read and save reports on those you may write to, without changing any finding status.',
    'oauth.unnamed': 'An MCP client',
    'oauth.signedInAs': 'Signed in as {user}',
    'oauth.redirect': 'After your answer, the browser goes back to {host}.',
    'oauth.warning':
      'Only approve a client you started yourself just now (Claude Code, VS Code...). The name is chosen by the client.',
    'oauth.approve': 'Approve',
    'oauth.deny': 'Deny',
    'oauth.loading': 'Loading the request...',
    'oauth.expired':
      'This request is unknown or has expired: start the connection again from the MCP client.',
    'oauth.forbidden':
      'Connecting an MCP client is disabled on this server: ask an administrator for an MCP token.',
    'oauth.failed': 'The decision could not be saved. Try again.',
    'oauth.redirecting': 'Back to the MCP client...',
    'oauth.grantsTitle': 'Connected MCP clients',
    'oauth.grantsHelp':
      'MCP clients you approved with the OAuth login. They reach the projects you may read; revoke one to cut its access at once.',
    'oauth.client': 'Client',
    'oauth.lastUsed': 'Last used',
    'oauth.neverUsed': 'Never',
    'oauth.noGrantsMine':
      'No client approved yet. Configure your MCP client without a token: it opens the browser so that you approve it here.',
    'oauth.confirmRevoke': 'Revoke the access of {client}?',
    'oauth.revoke': 'Revoke',
    'oauth.revokeClient': 'Revoke {client}',
    'oauth.revoked': 'Access of {client} revoked.',
    'oauth.revokeFailed': 'The access could not be revoked.',
    'oauth.loadError': 'Could not load the connected MCP clients.',
    'oauth.loginTitle': 'OAuth login',
    'oauth.pageSubtitle':
      'Turns on the OAuth login of the MCP server, so that the user does not have to create an access token in their personal space.',
    'oauth.mcpUrl': 'MCP endpoint',
    'oauth.enabled': 'Enable OAuth login',
    'oauth.mcpUrlHelp':
      'Enter the public address of your MCP server (e.g. https://mcp.example.com/mcp).',
    'oauth.off':
      'The OAuth login is off: the MCP clients without a token are sent to the enrollment server.',
    'oauth.loginSuspended':
      'The OAuth login is enabled but suspended: enter the public address of the MCP server to turn it on.',
    'oauth.confirmOff':
      'Turn the OAuth login off? The approved applications are suspended at once and work again when it is turned back on. To cut them for good, use Revoke all.',
    'oauth.turnedOn': 'OAuth login enabled.',
    'oauth.turnedOff': 'OAuth login disabled: the approved applications are suspended.',
    'oauth.suspended':
      'Suspended: these accesses are refused while the OAuth login is off, and work again when it is turned back on.',
    'oauth.revokeAll': 'Revoke all',
    'oauth.confirmRevokeAll':
      'Revoke the access of every approved application? Each one will have to be approved again.',
    'oauth.allRevoked': '{count} access(es) revoked.',
    'oauth.urlSaved': 'MCP endpoint saved.',
    'oauth.urlMissing': 'Enter the address of the MCP endpoint (http or https).',
    'oauth.redirects': 'Accepted redirects',
    'oauth.loopback': 'loopback interface',
    'oauth.lifetimes': 'Token lifetimes',
    'oauth.lifetimesValue': 'access {minutes} min · refresh {days} days',
    'oauth.clientsCount': 'Registered applications',
    'oauth.clientsTitle': 'Applications',
    'oauth.clientsHelp':
      'Agents and editors (Claude Code, VS Code...) that registered with the server, each with the users who gave it access.',
    'oauth.search': 'Search an application or a user',
    'oauth.count': '{count} application(s)',
    'oauth.applicationUsers': 'Application / user',
    'oauth.usersOf': 'Users of {client}',
    'oauth.revokeGrantLabel': 'Revoke the access of {client} for {user}',
    'oauth.unapproved': 'Not approved',
    'oauth.noClients': 'No registered application.',
    'oauth.deleteClientLabel': 'Delete {client}',
    'oauth.confirmRevokeGrant': 'Revoke the access of {client} for {user}?',
    'oauth.confirmDeleteClient': 'Delete {client} and revoke all its accesses?',
    'oauth.clientDeleted': '{client} deleted.',
    'oauth.adminLoadError': 'Could not load the MCP clients of the OAuth login.',
  },
  fr: {
    'oauth.titleIde': 'Connecter un éditeur',
    'oauth.leadIde':
      "{client} demande à connecter votre éditeur (IDE) à Security Review en votre nom : il lira les findings ouverts et le gate des projets que vous pouvez lire et analysera des fichiers sans rien enregistrer. Il n'atteint pas le serveur MCP et ne change le statut d'aucun finding.",
    'oauth.scopeMcp': 'Agent MCP',
    'oauth.scopeIde': 'Éditeur (IDE)',
    'oauth.title': 'Connecter un client MCP',
    'oauth.lead':
      '{client} demande à utiliser le serveur MCP Security Review en votre nom : il accédera aux projets que vous pouvez lire et enregistrera des rapports sur ceux où vous pouvez écrire, sans changer le statut d’aucun finding.',
    'oauth.unnamed': 'Un client MCP',
    'oauth.signedInAs': 'Connecté en tant que {user}',
    'oauth.redirect': 'Après votre réponse, le navigateur revient vers {host}.',
    'oauth.warning':
      'N’autorisez qu’un client que vous venez de lancer vous-même (Claude Code, VS Code...). Le nom est choisi par le client.',
    'oauth.approve': 'Autoriser',
    'oauth.deny': 'Refuser',
    'oauth.loading': 'Chargement de la demande...',
    'oauth.expired':
      'Cette demande est inconnue ou a expiré : relancez la connexion depuis le client MCP.',
    'oauth.forbidden':
      'La connexion d’un client MCP est désactivée sur ce serveur : demandez un jeton MCP à un administrateur.',
    'oauth.failed': 'La décision n’a pas pu être enregistrée. Réessayez.',
    'oauth.redirecting': 'Retour vers le client MCP...',
    'oauth.grantsTitle': 'Clients MCP connectés',
    'oauth.grantsHelp':
      'Les clients MCP que vous avez autorisés par la connexion OAuth. Ils accèdent aux projets que vous pouvez lire ; révoquez-en un pour couper son accès immédiatement.',
    'oauth.client': 'Client',
    'oauth.lastUsed': 'Dernière utilisation',
    'oauth.neverUsed': 'Jamais',
    'oauth.noGrantsMine':
      'Aucun client autorisé pour l’instant. Configurez votre client MCP sans jeton : il ouvre le navigateur pour que vous l’autorisiez ici.',
    'oauth.confirmRevoke': 'Révoquer l’accès de {client} ?',
    'oauth.revoke': 'Révoquer',
    'oauth.revokeClient': 'Révoquer {client}',
    'oauth.revoked': 'Accès de {client} révoqué.',
    'oauth.revokeFailed': 'L’accès n’a pas pu être révoqué.',
    'oauth.loadError': 'Impossible de charger les clients MCP connectés.',
    'oauth.loginTitle': 'Connexion OAuth',
    'oauth.pageSubtitle':
      'Active l’authentification OAuth du serveur MCP. Évite à l’utilisateur de se créer un jeton d’accès dans son espace personnel.',
    'oauth.mcpUrl': 'Point d’accès MCP',
    'oauth.enabled': 'Activer la connexion OAuth',
    'oauth.mcpUrlHelp':
      'Saisissez l’adresse publique de votre serveur MCP (ex. https://mcp.example.com/mcp).',
    'oauth.off':
      'La connexion OAuth est désactivée : les clients MCP sans jeton sont orientés vers le serveur d’enrôlement.',
    'oauth.loginSuspended':
      'La connexion OAuth est activée mais suspendue : saisissez l’adresse publique du serveur MCP pour la mettre en service.',
    'oauth.confirmOff':
      'Désactiver la connexion OAuth ? Les applications autorisées sont suspendues immédiatement et fonctionnent de nouveau à sa réactivation. Pour les couper définitivement, utilisez Tout révoquer.',
    'oauth.turnedOn': 'Connexion OAuth activée.',
    'oauth.turnedOff': 'Connexion OAuth désactivée : les applications autorisées sont suspendues.',
    'oauth.suspended':
      'Suspendus : ces accès sont refusés tant que la connexion OAuth est désactivée, et fonctionnent de nouveau à sa réactivation.',
    'oauth.revokeAll': 'Tout révoquer',
    'oauth.confirmRevokeAll':
      'Révoquer l’accès de toutes les applications autorisées ? Chacune devra être autorisée de nouveau.',
    'oauth.allRevoked': '{count} accès révoqué(s).',
    'oauth.urlSaved': 'Point d’accès MCP enregistré.',
    'oauth.urlMissing': 'Saisissez l’adresse du point d’accès MCP (http ou https).',
    'oauth.redirects': 'Redirections acceptées',
    'oauth.loopback': 'interface loopback',
    'oauth.lifetimes': 'Durée des jetons',
    'oauth.lifetimesValue': 'accès {minutes} min · rafraîchissement {days} jours',
    'oauth.clientsCount': 'Applications enregistrées',
    'oauth.clientsTitle': 'Applications',
    'oauth.clientsHelp':
      'Agents et éditeurs (Claude Code, VS Code...) qui se sont déclarés auprès du serveur, chacun avec les utilisateurs qui lui ont donné accès.',
    'oauth.search': 'Rechercher une application ou un utilisateur',
    'oauth.count': '{count} application(s)',
    'oauth.applicationUsers': 'Application / utilisateur',
    'oauth.usersOf': 'Utilisateurs de {client}',
    'oauth.revokeGrantLabel': 'Révoquer l’accès de {client} pour {user}',
    'oauth.unapproved': 'Non autorisé',
    'oauth.noClients': 'Aucune application enregistrée.',
    'oauth.deleteClientLabel': 'Supprimer {client}',
    'oauth.confirmRevokeGrant': 'Révoquer l’accès de {client} pour {user} ?',
    'oauth.confirmDeleteClient': 'Supprimer {client} et révoquer tous ses accès ?',
    'oauth.clientDeleted': '{client} supprimé.',
    'oauth.adminLoadError': 'Impossible de charger les clients MCP de la connexion OAuth.',
  },
  es: {
    'oauth.titleIde': 'Conectar un editor',
    'oauth.leadIde':
      '{client} solicita conectar su editor (IDE) a Security Review en su nombre: leerá los findings abiertos y el gate de los proyectos que puede leer y analizará archivos sin guardar nada. No accede al servidor MCP y no cambia el estado de ningún finding.',
    'oauth.scopeMcp': 'Agente MCP',
    'oauth.scopeIde': 'Editor (IDE)',
    'oauth.title': 'Conectar un cliente MCP',
    'oauth.lead':
      '{client} solicita usar el servidor MCP Security Review en su nombre: accederá a los proyectos que usted puede leer y guardará informes en aquellos donde puede escribir, sin cambiar el estado de ningún hallazgo.',
    'oauth.unnamed': 'Un cliente MCP',
    'oauth.signedInAs': 'Conectado como {user}',
    'oauth.redirect': 'Tras su respuesta, el navegador vuelve a {host}.',
    'oauth.warning':
      'Autorice solo un cliente que usted mismo acaba de iniciar (Claude Code, VS Code...). El nombre lo elige el cliente.',
    'oauth.approve': 'Autorizar',
    'oauth.deny': 'Rechazar',
    'oauth.loading': 'Cargando la solicitud...',
    'oauth.expired':
      'Esta solicitud es desconocida o ha caducado: vuelva a iniciar la conexión desde el cliente MCP.',
    'oauth.forbidden':
      'La conexión de un cliente MCP está desactivada en este servidor: pida un token MCP a un administrador.',
    'oauth.failed': 'No se pudo guardar la decisión. Inténtelo de nuevo.',
    'oauth.redirecting': 'Volviendo al cliente MCP...',
    'oauth.grantsTitle': 'Clientes MCP conectados',
    'oauth.grantsHelp':
      'Los clientes MCP que autorizó con el inicio de sesión OAuth. Acceden a los proyectos que usted puede leer; revoque uno para cortar su acceso de inmediato.',
    'oauth.client': 'Cliente',
    'oauth.lastUsed': 'Último uso',
    'oauth.neverUsed': 'Nunca',
    'oauth.noGrantsMine':
      'Ningún cliente autorizado todavía. Configure su cliente MCP sin token: abre el navegador para que lo autorice aquí.',
    'oauth.confirmRevoke': '¿Revocar el acceso de {client}?',
    'oauth.revoke': 'Revocar',
    'oauth.revokeClient': 'Revocar {client}',
    'oauth.revoked': 'Acceso de {client} revocado.',
    'oauth.revokeFailed': 'No se pudo revocar el acceso.',
    'oauth.loadError': 'No se pudieron cargar los clientes MCP conectados.',
    'oauth.loginTitle': 'Inicio de sesión OAuth',
    'oauth.pageSubtitle':
      'Activa la autenticación OAuth del servidor MCP. Evita que el usuario tenga que crear un token de acceso en su espacio personal.',
    'oauth.mcpUrl': 'Punto de acceso MCP',
    'oauth.enabled': 'Activar el inicio de sesión OAuth',
    'oauth.mcpUrlHelp':
      'Introduzca la dirección pública de su servidor MCP (p. ej. https://mcp.example.com/mcp).',
    'oauth.off':
      'El inicio de sesión OAuth está desactivado: los clientes MCP sin token se envían al servidor de inscripción.',
    'oauth.loginSuspended':
      'El inicio de sesión OAuth está activado pero suspendido: introduzca la dirección pública del servidor MCP para ponerlo en servicio.',
    'oauth.confirmOff':
      '¿Desactivar el inicio de sesión OAuth? Las aplicaciones autorizadas quedan suspendidas de inmediato y vuelven a funcionar al reactivarlo. Para cortarlas definitivamente, use Revocar todo.',
    'oauth.turnedOn': 'Inicio de sesión OAuth activado.',
    'oauth.turnedOff':
      'Inicio de sesión OAuth desactivado: las aplicaciones autorizadas quedan suspendidas.',
    'oauth.suspended':
      'Suspendidos: estos accesos se rechazan mientras el inicio de sesión OAuth está desactivado, y vuelven a funcionar al reactivarlo.',
    'oauth.revokeAll': 'Revocar todo',
    'oauth.confirmRevokeAll':
      '¿Revocar el acceso de todas las aplicaciones autorizadas? Cada una deberá autorizarse de nuevo.',
    'oauth.allRevoked': '{count} acceso(s) revocado(s).',
    'oauth.urlSaved': 'Punto de acceso MCP guardado.',
    'oauth.urlMissing': 'Introduzca la dirección del punto de acceso MCP (http o https).',
    'oauth.redirects': 'Redirecciones aceptadas',
    'oauth.loopback': 'interfaz loopback',
    'oauth.lifetimes': 'Duración de los tokens',
    'oauth.lifetimesValue': 'acceso {minutes} min · actualización {days} días',
    'oauth.clientsCount': 'Aplicaciones registradas',
    'oauth.clientsTitle': 'Aplicaciones',
    'oauth.clientsHelp':
      'Agentes y editores (Claude Code, VS Code...) que se han registrado en el servidor, cada uno con los usuarios que le han dado acceso.',
    'oauth.search': 'Buscar una aplicación o un usuario',
    'oauth.count': '{count} aplicación(es)',
    'oauth.applicationUsers': 'Aplicación / usuario',
    'oauth.usersOf': 'Usuarios de {client}',
    'oauth.revokeGrantLabel': 'Revocar el acceso de {client} para {user}',
    'oauth.unapproved': 'No autorizado',
    'oauth.noClients': 'Ninguna aplicación registrada.',
    'oauth.deleteClientLabel': 'Eliminar {client}',
    'oauth.confirmRevokeGrant': '¿Revocar el acceso de {client} para {user}?',
    'oauth.confirmDeleteClient': '¿Eliminar {client} y revocar todos sus accesos?',
    'oauth.clientDeleted': '{client} eliminado.',
    'oauth.adminLoadError': 'No se pudieron cargar los clientes MCP del inicio de sesión OAuth.',
  },
});
