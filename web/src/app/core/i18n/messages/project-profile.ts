import { defineMessages } from '../catalog';

/** Identity card of a project and its WAF recommendations. */
export const projectProfile = defineMessages({
  en: {
    'profile.title': 'Identity card',
    'profile.help':
      'What the application is and how it is reached. The agent fills it during its reviews; confirm or correct it. An agent never changes a confirmed value.',
    'profile.exposed': 'Exposed on the Internet',
    'profile.toConfirm': 'To confirm',
    'profile.unknown': 'Unknown',
    'profile.none': 'None',
    'profile.notSet': 'Not specified',
    'profile.reference': 'Internal reference',
    'profile.referenceHelp':
      'Identifier of the application in the software inventory of your company, for example APP-01234. The agent never gets it.',
    'profile.invalidReference':
      'Invalid internal reference: 64 characters at most, letters, digits and . _ / : # - without spaces, starting with a letter or a digit.',
    'profile.description': 'Description',
    'profile.descriptionHelp':
      'What the application does and for whom, in one or two sentences (500 characters at most). An agent may suggest it, but never gets it.',
    'profile.kinds': 'Kind of application',
    'profile.kind.api': 'API',
    'profile.kind.web_app': 'Web application',
    'profile.kind.library': 'Library',
    'profile.kind.cli': 'Command line',
    'profile.kind.worker': 'Background worker',
    'profile.kind.mobile': 'Mobile application',
    'profile.kind.infrastructure': 'Infrastructure',
    'profile.exposure': 'Exposure',
    'profile.exposure.internet': 'Internet',
    'profile.exposure.partner': 'Partners or VPN',
    'profile.exposure.internal': 'Internal network',
    'profile.exposure.not_deployed': 'Not deployed',
    'profile.urls': 'URLs or domain names',
    'profile.urlsHelp': 'One per line. They are never contacted.',
    'profile.authentication': 'Authentication',
    'profile.authentication.session': 'Session',
    'profile.authentication.oidc': 'OIDC / SSO',
    'profile.authentication.api_key': 'API key or token',
    'profile.authentication.mtls': 'Mutual TLS',
    'profile.sensitiveData': 'Sensitive data',
    'profile.data.personal': 'Personal',
    'profile.data.payment': 'Payment',
    'profile.data.health': 'Health',
    'profile.criticality': 'Business criticality',
    'profile.criticalityHelp':
      'What a compromise or an outage of the application would cost your company. It serves to estimate the risk; the agent never gets it.',
    'profile.criticality.low': 'Low',
    'profile.criticality.moderate': 'Moderate',
    'profile.criticality.high': 'High',
    'profile.criticality.critical': 'Critical',
    'profile.protections': 'Upstream protections',
    'profile.protection.waf': 'WAF',
    'profile.protection.cdn': 'CDN',
    'profile.protection.api_gateway': 'API gateway',
    'profile.reported': 'reported by the agent, to confirm',
    'profile.differs': 'The agent reports: {value}',
    'profile.confirm': 'Confirm the card',
    'profile.saved': 'Identity card confirmed.',
    'profile.saveFailed': 'Could not save the identity card.',
    'profile.invalidUrl':
      'Invalid URL: give http(s)://host/path or a domain name, without credentials or parameters (20 at most).',
    'profile.loadError': 'Could not load the identity card.',
    'profile.waf': 'WAF recommendations',
    'profile.wafAdvised':
      'This application is exposed on the Internet and no WAF is declared: we strongly recommend that you set one up.',
    'profile.wafHelp':
      'A WAF is a second line of defense: it fixes no finding and changes neither its status nor the gate.',
    'profile.wafLoadError': 'Could not load the WAF recommendations.',
    'profile.paranoia':
      'OWASP Core Rule Set: start at paranoia level 1; level to reach once tuned: {level}.',
    'profile.crsFamilies': 'Rule families that filter attacks on the open findings:',
    'profile.crsFindings': 'open findings: {count}',
    'profile.unfiltered':
      'Open findings that no WAF rule filters: {count}. Only a fix in the code protects from them.',
    'profile.crs.921': 'HTTP protocol attacks',
    'profile.crs.930': 'Path traversal and local file inclusion',
    'profile.crs.931': 'Remote file inclusion',
    'profile.crs.932': 'Command injection',
    'profile.crs.933': 'PHP injection',
    'profile.crs.934': 'Code injection (Node.js, generic)',
    'profile.crs.941': 'Cross-site scripting (XSS)',
    'profile.crs.942': 'SQL injection',
    'profile.crs.943': 'Session fixation',
    'profile.crs.944': 'Java attacks',
    'profile.crs.950': 'Data leakage in the responses',
    'profile.measure.add_waf':
      'Put a WAF with the OWASP Core Rule Set in front of the application.',
    'profile.measure.check_waf':
      'Check that the declared WAF blocks, inspects the request bodies and has only narrow exclusions.',
    'profile.measure.detect_then_block':
      'Run it in detection only for a short tuning period, then switch to blocking.',
    'profile.measure.origin_lockdown':
      'Accept only the traffic of the WAF or CDN on the origin server.',
    'profile.measure.api_schema':
      'Allow only the routes, methods and parameters of the OpenAPI description.',
    'profile.measure.rate_limit_login':
      'Limit the rate of sign-in, password reset and tokens, by account and by address.',
    'profile.measure.rate_limit_routes':
      'Limit the rate by client on the costly routes (search, export, upload).',
    'profile.measure.restrict_admin':
      'Block the administration, debug, metrics and API documentation routes from the Internet.',
    'profile.measure.body_limits':
      'Bound the size of the requests, the number of parameters and the duration of the connections.',
    'profile.measure.mask_logs':
      'Mask the sensitive data in the logs of the WAF and limit their retention.',
  },
  fr: {
    'profile.title': 'Carte d’identité',
    'profile.help':
      'Ce qu’est l’application et comment on y accède. L’agent la remplit pendant ses revues ; confirmez-la ou corrigez-la. Un agent ne modifie jamais une valeur confirmée.',
    'profile.exposed': 'Exposé sur Internet',
    'profile.toConfirm': 'À confirmer',
    'profile.unknown': 'Inconnu',
    'profile.none': 'Aucune',
    'profile.notSet': 'Non renseigné',
    'profile.reference': 'Référence interne',
    'profile.referenceHelp':
      'Identifiant de l’application dans le référentiel logiciel de votre entreprise, par exemple APP-01234. L’agent ne la reçoit jamais.',
    'profile.invalidReference':
      'Référence interne invalide : 64 caractères au plus, lettres non accentuées, chiffres et . _ / : # - sans espace, en commençant par une lettre ou un chiffre.',
    'profile.description': 'Description',
    'profile.descriptionHelp':
      'Ce que fait l’application et pour qui, en une ou deux phrases (500 caractères au plus). Un agent peut la proposer, mais ne la reçoit jamais.',
    'profile.kinds': 'Type d’application',
    'profile.kind.api': 'API',
    'profile.kind.web_app': 'Application web',
    'profile.kind.library': 'Bibliothèque',
    'profile.kind.cli': 'Ligne de commande',
    'profile.kind.worker': 'Traitement en arrière-plan',
    'profile.kind.mobile': 'Application mobile',
    'profile.kind.infrastructure': 'Infrastructure',
    'profile.exposure': 'Exposition',
    'profile.exposure.internet': 'Internet',
    'profile.exposure.partner': 'Partenaires ou VPN',
    'profile.exposure.internal': 'Réseau interne',
    'profile.exposure.not_deployed': 'Non déployé',
    'profile.urls': 'URL ou noms de domaine',
    'profile.urlsHelp': 'Une par ligne. Elles ne sont jamais contactées.',
    'profile.authentication': 'Authentification',
    'profile.authentication.session': 'Session',
    'profile.authentication.oidc': 'OIDC / SSO',
    'profile.authentication.api_key': 'Clé d’API ou jeton',
    'profile.authentication.mtls': 'TLS mutuel',
    'profile.sensitiveData': 'Données sensibles',
    'profile.data.personal': 'Personnelles',
    'profile.data.payment': 'Paiement',
    'profile.data.health': 'Santé',
    'profile.criticality': 'Criticité métier',
    'profile.criticalityHelp':
      'Ce que coûterait à votre entreprise la compromission ou l’arrêt de l’application. Elle sert à estimer le risque ; l’agent ne la reçoit jamais.',
    'profile.criticality.low': 'Faible',
    'profile.criticality.moderate': 'Modérée',
    'profile.criticality.high': 'Élevée',
    'profile.criticality.critical': 'Critique',
    'profile.protections': 'Protections en amont',
    'profile.protection.waf': 'WAF',
    'profile.protection.cdn': 'CDN',
    'profile.protection.api_gateway': 'Passerelle d’API',
    'profile.reported': 'signalé par l’agent, à confirmer',
    'profile.differs': 'L’agent signale : {value}',
    'profile.confirm': 'Confirmer la carte',
    'profile.saved': 'Carte d’identité confirmée.',
    'profile.saveFailed': 'Impossible d’enregistrer la carte d’identité.',
    'profile.invalidUrl':
      'URL invalide : indiquez http(s)://hôte/chemin ou un nom de domaine, sans identifiants ni paramètres (20 au plus).',
    'profile.loadError': 'Impossible de charger la carte d’identité.',
    'profile.waf': 'Recommandations WAF',
    'profile.wafAdvised':
      'Cette application est exposée sur Internet et aucun WAF n’est déclaré : nous vous recommandons fortement d’en mettre un en œuvre.',
    'profile.wafHelp':
      'Un WAF est une seconde ligne de défense : il ne corrige aucun finding et ne change ni son statut ni le gate.',
    'profile.wafLoadError': 'Impossible de charger les recommandations WAF.',
    'profile.paranoia':
      'OWASP Core Rule Set : commencez au niveau de paranoïa 1 ; niveau à atteindre une fois réglé : {level}.',
    'profile.crsFamilies':
      'Familles de règles qui filtrent les attaques sur les findings ouverts :',
    'profile.crsFindings': 'findings ouverts : {count}',
    'profile.unfiltered':
      'Findings ouverts qu’aucune règle de WAF ne filtre : {count}. Seule une correction du code en protège.',
    'profile.crs.921': 'Attaques du protocole HTTP',
    'profile.crs.930': 'Traversée de répertoires et inclusion de fichiers locaux',
    'profile.crs.931': 'Inclusion de fichiers distants',
    'profile.crs.932': 'Injection de commandes',
    'profile.crs.933': 'Injection PHP',
    'profile.crs.934': 'Injection de code (Node.js, générique)',
    'profile.crs.941': 'Cross-site scripting (XSS)',
    'profile.crs.942': 'Injection SQL',
    'profile.crs.943': 'Fixation de session',
    'profile.crs.944': 'Attaques Java',
    'profile.crs.950': 'Fuite de données dans les réponses',
    'profile.measure.add_waf': 'Placez un WAF avec l’OWASP Core Rule Set devant l’application.',
    'profile.measure.check_waf':
      'Vérifiez que le WAF déclaré bloque, inspecte le corps des requêtes et n’a que des exclusions ciblées.',
    'profile.measure.detect_then_block':
      'Faites-le tourner en détection seule le temps d’un court réglage, puis passez en blocage.',
    'profile.measure.origin_lockdown':
      'N’acceptez sur le serveur d’origine que le trafic du WAF ou du CDN.',
    'profile.measure.api_schema':
      'N’autorisez que les routes, méthodes et paramètres de la description OpenAPI.',
    'profile.measure.rate_limit_login':
      'Limitez le débit de la connexion, de la réinitialisation du mot de passe et des jetons, par compte et par adresse.',
    'profile.measure.rate_limit_routes':
      'Limitez le débit par client sur les routes coûteuses (recherche, export, envoi de fichiers).',
    'profile.measure.restrict_admin':
      'Bloquez depuis Internet les routes d’administration, de débogage, de métriques et de documentation de l’API.',
    'profile.measure.body_limits':
      'Bornez la taille des requêtes, le nombre de paramètres et la durée des connexions.',
    'profile.measure.mask_logs':
      'Masquez les données sensibles dans les journaux du WAF et limitez leur conservation.',
  },
  es: {
    'profile.title': 'Ficha de identidad',
    'profile.help':
      'Qué es la aplicación y cómo se accede a ella. El agente la rellena durante sus revisiones; confírmela o corríjala. Un agente nunca cambia un valor confirmado.',
    'profile.exposed': 'Expuesto en Internet',
    'profile.toConfirm': 'Por confirmar',
    'profile.unknown': 'Desconocido',
    'profile.none': 'Ninguna',
    'profile.notSet': 'Sin especificar',
    'profile.reference': 'Referencia interna',
    'profile.referenceHelp':
      'Identificador de la aplicación en el inventario de software de su empresa, por ejemplo APP-01234. El agente nunca la recibe.',
    'profile.invalidReference':
      'Referencia interna no válida: 64 caracteres como máximo, letras sin acento, cifras y . _ / : # - sin espacios, empezando por una letra o una cifra.',
    'profile.description': 'Descripción',
    'profile.descriptionHelp':
      'Qué hace la aplicación y para quién, en una o dos frases (500 caracteres como máximo). Un agente puede proponerla, pero nunca la recibe.',
    'profile.kinds': 'Tipo de aplicación',
    'profile.kind.api': 'API',
    'profile.kind.web_app': 'Aplicación web',
    'profile.kind.library': 'Biblioteca',
    'profile.kind.cli': 'Línea de comandos',
    'profile.kind.worker': 'Proceso en segundo plano',
    'profile.kind.mobile': 'Aplicación móvil',
    'profile.kind.infrastructure': 'Infraestructura',
    'profile.exposure': 'Exposición',
    'profile.exposure.internet': 'Internet',
    'profile.exposure.partner': 'Socios o VPN',
    'profile.exposure.internal': 'Red interna',
    'profile.exposure.not_deployed': 'No desplegado',
    'profile.urls': 'URL o nombres de dominio',
    'profile.urlsHelp': 'Una por línea. Nunca se contactan.',
    'profile.authentication': 'Autenticación',
    'profile.authentication.session': 'Sesión',
    'profile.authentication.oidc': 'OIDC / SSO',
    'profile.authentication.api_key': 'Clave de API o token',
    'profile.authentication.mtls': 'TLS mutuo',
    'profile.sensitiveData': 'Datos sensibles',
    'profile.data.personal': 'Personales',
    'profile.data.payment': 'Pago',
    'profile.data.health': 'Salud',
    'profile.criticality': 'Criticidad para el negocio',
    'profile.criticalityHelp':
      'Lo que costaría a su empresa que la aplicación se viera comprometida o dejara de funcionar. Sirve para estimar el riesgo; el agente nunca la recibe.',
    'profile.criticality.low': 'Baja',
    'profile.criticality.moderate': 'Moderada',
    'profile.criticality.high': 'Alta',
    'profile.criticality.critical': 'Crítica',
    'profile.protections': 'Protecciones previas',
    'profile.protection.waf': 'WAF',
    'profile.protection.cdn': 'CDN',
    'profile.protection.api_gateway': 'Pasarela de API',
    'profile.reported': 'indicado por el agente, por confirmar',
    'profile.differs': 'El agente indica: {value}',
    'profile.confirm': 'Confirmar la ficha',
    'profile.saved': 'Ficha de identidad confirmada.',
    'profile.saveFailed': 'No se pudo guardar la ficha de identidad.',
    'profile.invalidUrl':
      'URL no válida: indique http(s)://host/ruta o un nombre de dominio, sin credenciales ni parámetros (20 como máximo).',
    'profile.loadError': 'No se pudo cargar la ficha de identidad.',
    'profile.waf': 'Recomendaciones de WAF',
    'profile.wafAdvised':
      'Esta aplicación está expuesta en Internet y no se ha declarado ningún WAF: le recomendamos encarecidamente que implante uno.',
    'profile.wafHelp':
      'Un WAF es una segunda línea de defensa: no corrige ningún hallazgo ni cambia su estado ni el gate.',
    'profile.wafLoadError': 'No se pudieron cargar las recomendaciones de WAF.',
    'profile.paranoia':
      'OWASP Core Rule Set: empiece en el nivel de paranoia 1; nivel que alcanzar una vez ajustado: {level}.',
    'profile.crsFamilies': 'Familias de reglas que filtran los ataques a los hallazgos abiertos:',
    'profile.crsFindings': 'hallazgos abiertos: {count}',
    'profile.unfiltered':
      'Hallazgos abiertos que ninguna regla de WAF filtra: {count}. Solo una corrección del código protege de ellos.',
    'profile.crs.921': 'Ataques al protocolo HTTP',
    'profile.crs.930': 'Salto de directorio e inclusión de archivos locales',
    'profile.crs.931': 'Inclusión de archivos remotos',
    'profile.crs.932': 'Inyección de comandos',
    'profile.crs.933': 'Inyección PHP',
    'profile.crs.934': 'Inyección de código (Node.js, genérica)',
    'profile.crs.941': 'Cross-site scripting (XSS)',
    'profile.crs.942': 'Inyección SQL',
    'profile.crs.943': 'Fijación de sesión',
    'profile.crs.944': 'Ataques Java',
    'profile.crs.950': 'Fuga de datos en las respuestas',
    'profile.measure.add_waf':
      'Coloque un WAF con el OWASP Core Rule Set delante de la aplicación.',
    'profile.measure.check_waf':
      'Compruebe que el WAF declarado bloquea, inspecciona el cuerpo de las peticiones y solo tiene exclusiones precisas.',
    'profile.measure.detect_then_block':
      'Ejecútelo solo en detección durante un breve ajuste y pase después a bloqueo.',
    'profile.measure.origin_lockdown':
      'Acepte en el servidor de origen solo el tráfico del WAF o del CDN.',
    'profile.measure.api_schema':
      'Permita solo las rutas, métodos y parámetros de la descripción OpenAPI.',
    'profile.measure.rate_limit_login':
      'Limite la frecuencia del inicio de sesión, del restablecimiento de contraseña y de los tokens, por cuenta y por dirección.',
    'profile.measure.rate_limit_routes':
      'Limite la frecuencia por cliente en las rutas costosas (búsqueda, exportación, subida de archivos).',
    'profile.measure.restrict_admin':
      'Bloquee desde Internet las rutas de administración, depuración, métricas y documentación de la API.',
    'profile.measure.body_limits':
      'Limite el tamaño de las peticiones, el número de parámetros y la duración de las conexiones.',
    'profile.measure.mask_logs':
      'Oculte los datos sensibles en los registros del WAF y limite su conservación.',
  },
});
