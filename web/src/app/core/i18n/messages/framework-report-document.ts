import { defineMessages } from '../catalog';

/**
 * Text of the PDF report on the security frameworks. Left out of index.ts on purpose: only the
 * module that writes the report imports it, so that it does not weigh on the first page load.
 */
export const frameworkReportDocument = defineMessages({
  en: {
    'auditReport.title': 'Security review report',
    'auditReport.subtitle': 'State of the application against security frameworks',
    'auditReport.confidential': 'Confidential',
    'auditReport.page': 'Page {page} of {pages}',
    'auditReport.project': 'Project',
    'auditReport.date': 'Date of the report',
    'auditReport.branch': 'Branch',
    'auditReport.branchUnknown': 'Unknown: every branch counts',
    'auditReport.commit': 'Commit of the latest full review',
    'auditReport.commitUnknown': 'Not recorded',
    'auditReport.lastReview': 'Latest full review',
    'auditReport.lastScan': 'Latest dependency scan',
    'auditReport.never': 'None',
    'auditReport.preparedBy': 'Prepared by',
    'auditReport.preparedFor': 'Prepared for',
    'auditReport.tool': 'Tool',
    'auditReport.application': 'Application',
    'auditReport.colInformation': 'Information',
    'auditReport.colValue': 'Value',
    'auditReport.colOrigin': 'Origin',
    'auditReport.byPerson': 'Confirmed by a person',
    'auditReport.byAgent': 'Reported by the AI agent, not confirmed',
    'auditReport.urlsLeftOut': 'Known, left out of this report',
    'auditReport.summary': 'Summary',
    'auditReport.openBySeverity': 'Open findings by severity',
    'auditReport.byFramework': 'Requirements by state',
    'auditReport.framework': 'Framework',
    'auditReport.keyPoints': 'Key points',
    'auditReport.pointNoOpen': 'No open finding on the reviewed branch.',
    'auditReport.pointOpen':
      'Open findings: {total}, of which {critical} critical and {high} high.',
    'auditReport.pointAccepted': 'Accepted risks in force: {count}.',
    'auditReport.pointUnchecked':
      '{framework}: {count} requirement(s) not checked or only partly checked by the latest full review.',
    'auditReport.pointNoReview':
      'No full review of the code on this branch: no requirement on the code can be shown as checked.',
    'auditReport.pointNoScan':
      'No dependency scan: the known vulnerabilities of the components are unknown.',
    'auditReport.scope': 'Scope and method',
    'auditReport.scopeText':
      'The report describes the reviewed branch at the date of the report. It rests on three sources: the full review of the code assisted by AI, with its checklists; the static analysis of the code; the comparison of the dependencies with a database of known vulnerabilities. A person decides to close a finding or to accept a risk.',
    'auditReport.classification': 'Classification of the findings',
    'auditReport.classOwasp':
      'OWASP Top 10:2025: each finding is classified by its CWE, with the mapping published by the OWASP completed for a few CWEs. A vulnerable dependency counts in A03.',
    'auditReport.classCra':
      'CRA: essential requirements of Annex I, Part I, point (2) of Regulation (EU) 2024/2847. The regulation maps no CWE: the mapping is an interpretation of the tool. A finding may count in several requirements, and every open finding counts in the requirement (a).',
    'auditReport.states': 'Meaning of the states',
    'auditReport.state.findings': 'At least one open finding breaks the requirement.',
    'auditReport.state.reviewed':
      'No open finding, and the latest full review judged every check linked to the requirement.',
    'auditReport.state.partial': 'No open finding, but some of the linked checks were not done.',
    'auditReport.state.not_assessed': 'No open finding, but nothing checked the requirement.',
    'auditReport.state.manual': 'A review of the code cannot judge the requirement.',
    'auditReport.limits': 'Limits',
    'auditReport.limit1':
      'This report is not a certificate nor a declaration of conformity: a requirement without any open finding is not necessarily met.',
    'auditReport.limit2':
      'It does not cover Part II of Annex I of the CRA (handling of the vulnerabilities), the risk assessment nor the technical documentation of the product.',
    'auditReport.limit3':
      'It does not replace a penetration test nor the review of the environment where the application runs.',
    'auditReport.limitNoFindings':
      'The list of the findings is not attached: the findings are only counted.',
    'auditReport.results': 'Results: {framework}',
    'auditReport.colId': 'Ref.',
    'auditReport.colOpen': 'Open (worst)',
    'auditReport.colAccepted': 'Accepted',
    'auditReport.unclassified': 'Open findings that match no category of this framework: {count}.',
    'auditReport.annexFindings': 'Annex: open findings',
    'auditReport.annexAccepted': 'Annex: accepted risks',
    'auditReport.annexChecks': 'Annex: checks of the latest full review',
    'auditReport.colFinding': 'Finding',
    'auditReport.colSeverity': 'Severity',
    'auditReport.colSeen': 'First seen',
    'auditReport.colUntil': 'Until',
    'auditReport.noEnd': 'No end',
    'auditReport.dependency': 'Dependency',
    'auditReport.noFinding': 'No open finding.',
    'auditReport.noAccepted': 'No accepted risk.',
    'auditReport.truncated':
      'List limited to the {count} worst findings, open ones first; the counts of the report cover all of them.',
    'auditReport.checksText':
      'Checklist items of the latest full review, with the result declared by the reviewer. Their titles are those of the checklists of the tool.',
    'auditReport.noChecks': 'No full review of the code on this branch.',
    'auditReport.colCheck': 'Check',
    'auditReport.colDomain': 'Domain',
    'auditReport.colResult': 'Result',
    'auditReport.outcome.ok': 'Nothing found',
    'auditReport.outcome.issue': 'Finding raised',
    'auditReport.outcome.not_applicable': 'Not applicable',
    'auditReport.outcome.not_verifiable': 'Not verifiable',
    'auditReport.outcome.not_covered': 'Not covered',
  },
  fr: {
    'auditReport.title': 'Rapport de revue de sécurité',
    'auditReport.subtitle': 'État de l’application face aux référentiels de sécurité',
    'auditReport.confidential': 'Confidentiel',
    'auditReport.page': 'Page {page} sur {pages}',
    'auditReport.project': 'Projet',
    'auditReport.date': 'Date du rapport',
    'auditReport.branch': 'Branche',
    'auditReport.branchUnknown': 'Inconnue : toutes les branches comptent',
    'auditReport.commit': 'Commit de la dernière revue complète',
    'auditReport.commitUnknown': 'Non enregistré',
    'auditReport.lastReview': 'Dernière revue complète',
    'auditReport.lastScan': 'Dernier scan des dépendances',
    'auditReport.never': 'Aucun',
    'auditReport.preparedBy': 'Établi par',
    'auditReport.preparedFor': 'Destinataire',
    'auditReport.tool': 'Outil',
    'auditReport.application': 'Application',
    'auditReport.colInformation': 'Information',
    'auditReport.colValue': 'Valeur',
    'auditReport.colOrigin': 'Origine',
    'auditReport.byPerson': 'Confirmé par une personne',
    'auditReport.byAgent': 'Signalé par l’agent IA, non confirmé',
    'auditReport.urlsLeftOut': 'Connues, omises de ce rapport',
    'auditReport.summary': 'Synthèse',
    'auditReport.openBySeverity': 'Findings ouverts par sévérité',
    'auditReport.byFramework': 'Exigences par état',
    'auditReport.framework': 'Référentiel',
    'auditReport.keyPoints': 'Points clés',
    'auditReport.pointNoOpen': 'Aucun finding ouvert sur la branche examinée.',
    'auditReport.pointOpen':
      'Findings ouverts : {total}, dont {critical} de sévérité critique et {high} de sévérité haute.',
    'auditReport.pointAccepted': 'Risques acceptés en vigueur : {count}.',
    'auditReport.pointUnchecked':
      '{framework} : {count} exigence(s) non contrôlée(s) ou contrôlée(s) en partie par la dernière revue complète.',
    'auditReport.pointNoReview':
      'Aucune revue complète du code sur cette branche : aucune exigence sur le code ne peut être présentée comme contrôlée.',
    'auditReport.pointNoScan':
      'Aucun scan des dépendances : les vulnérabilités connues des composants ne sont pas évaluées.',
    'auditReport.scope': 'Périmètre et méthode',
    'auditReport.scopeText':
      'Le rapport décrit la branche examinée à la date du rapport. Il s’appuie sur trois sources : la revue complète du code assistée par l’IA, avec ses checklists ; l’analyse statique du code ; la comparaison des dépendances avec une base de vulnérabilités connues. La clôture d’un finding et l’acceptation d’un risque sont décidées par une personne.',
    'auditReport.classification': 'Classement des findings',
    'auditReport.classOwasp':
      'OWASP Top 10:2025 : chaque finding est classé selon sa CWE, avec la correspondance publiée par l’OWASP, complétée pour quelques CWE. Une dépendance vulnérable compte dans A03.',
    'auditReport.classCra':
      'CRA : exigences essentielles de l’annexe I, partie I, point 2, du règlement (UE) 2024/2847. Le règlement ne rattache aucune CWE : la correspondance est une interprétation de l’outil. Un finding peut compter dans plusieurs exigences, et tout finding ouvert compte dans l’exigence a).',
    'auditReport.states': 'Signification des états',
    'auditReport.state.findings': 'Au moins un finding ouvert enfreint l’exigence.',
    'auditReport.state.reviewed':
      'Aucun finding ouvert, et la dernière revue complète a jugé tous les contrôles liés à l’exigence.',
    'auditReport.state.partial':
      'Aucun finding ouvert, mais une partie des contrôles liés n’a pas été faite.',
    'auditReport.state.not_assessed': 'Aucun finding ouvert, mais rien n’a contrôlé l’exigence.',
    'auditReport.state.manual': 'Une revue de code ne peut pas juger l’exigence.',
    'auditReport.limits': 'Limites',
    'auditReport.limit1':
      'Ce rapport n’est ni un certificat ni une déclaration de conformité : une exigence sans finding ouvert n’est pas forcément respectée.',
    'auditReport.limit2':
      'Il ne couvre ni la partie II de l’annexe I du CRA (gestion des vulnérabilités), ni l’analyse de risques, ni la documentation technique du produit.',
    'auditReport.limit3':
      'Il ne remplace ni un test d’intrusion ni l’examen de l’environnement où l’application s’exécute.',
    'auditReport.limitNoFindings':
      'La liste des findings n’est pas jointe : les findings sont seulement comptés.',
    'auditReport.results': 'Résultats : {framework}',
    'auditReport.colId': 'Réf.',
    'auditReport.colOpen': 'Ouverts (pire)',
    'auditReport.colAccepted': 'Acceptés',
    'auditReport.unclassified':
      'Findings ouverts ne correspondant à aucune catégorie de ce référentiel : {count}.',
    'auditReport.annexFindings': 'Annexe : findings ouverts',
    'auditReport.annexAccepted': 'Annexe : risques acceptés',
    'auditReport.annexChecks': 'Annexe : contrôles de la dernière revue complète',
    'auditReport.colFinding': 'Finding',
    'auditReport.colSeverity': 'Sévérité',
    'auditReport.colSeen': 'Vu le',
    'auditReport.colUntil': 'Jusqu’au',
    'auditReport.noEnd': 'Sans échéance',
    'auditReport.dependency': 'Dépendance',
    'auditReport.noFinding': 'Aucun finding ouvert.',
    'auditReport.noAccepted': 'Aucun risque accepté.',
    'auditReport.truncated':
      'Liste limitée aux {count} findings les plus graves, ouverts d’abord ; les décomptes du rapport les couvrent tous.',
    'auditReport.checksText':
      'Points de checklist de la dernière revue complète, avec le résultat déclaré par le relecteur. Leurs titres sont ceux des checklists de l’outil, en anglais par défaut.',
    'auditReport.noChecks': 'Aucune revue complète du code sur cette branche.',
    'auditReport.colCheck': 'Contrôle',
    'auditReport.colDomain': 'Domaine',
    'auditReport.colResult': 'Résultat',
    'auditReport.outcome.ok': 'Rien trouvé',
    'auditReport.outcome.issue': 'Finding signalé',
    'auditReport.outcome.not_applicable': 'Sans objet',
    'auditReport.outcome.not_verifiable': 'Non vérifiable',
    'auditReport.outcome.not_covered': 'Non couvert',
  },
  es: {
    'auditReport.title': 'Informe de revisión de seguridad',
    'auditReport.subtitle': 'Estado de la aplicación frente a los marcos de seguridad',
    'auditReport.confidential': 'Confidencial',
    'auditReport.page': 'Página {page} de {pages}',
    'auditReport.project': 'Proyecto',
    'auditReport.date': 'Fecha del informe',
    'auditReport.branch': 'Rama',
    'auditReport.branchUnknown': 'Desconocida: todas las ramas cuentan',
    'auditReport.commit': 'Commit de la última revisión completa',
    'auditReport.commitUnknown': 'No registrado',
    'auditReport.lastReview': 'Última revisión completa',
    'auditReport.lastScan': 'Último análisis de dependencias',
    'auditReport.never': 'Ninguno',
    'auditReport.preparedBy': 'Elaborado por',
    'auditReport.preparedFor': 'Destinatario',
    'auditReport.tool': 'Herramienta',
    'auditReport.application': 'Aplicación',
    'auditReport.colInformation': 'Información',
    'auditReport.colValue': 'Valor',
    'auditReport.colOrigin': 'Origen',
    'auditReport.byPerson': 'Confirmado por una persona',
    'auditReport.byAgent': 'Indicado por el agente de IA, sin confirmar',
    'auditReport.urlsLeftOut': 'Conocidas, omitidas de este informe',
    'auditReport.summary': 'Resumen',
    'auditReport.openBySeverity': 'Hallazgos abiertos por severidad',
    'auditReport.byFramework': 'Requisitos por estado',
    'auditReport.framework': 'Marco',
    'auditReport.keyPoints': 'Puntos clave',
    'auditReport.pointNoOpen': 'Ningún hallazgo abierto en la rama examinada.',
    'auditReport.pointOpen':
      'Hallazgos abiertos: {total}, de ellos {critical} de severidad crítica y {high} de severidad alta.',
    'auditReport.pointAccepted': 'Riesgos aceptados en vigor: {count}.',
    'auditReport.pointUnchecked':
      '{framework}: {count} requisito(s) no controlado(s) o controlado(s) en parte por la última revisión completa.',
    'auditReport.pointNoReview':
      'Ninguna revisión completa del código en esta rama: ningún requisito sobre el código puede presentarse como controlado.',
    'auditReport.pointNoScan':
      'Ningún análisis de dependencias: no se han evaluado las vulnerabilidades conocidas de los componentes.',
    'auditReport.scope': 'Alcance y método',
    'auditReport.scopeText':
      'El informe describe la rama examinada en la fecha del informe. Se basa en tres fuentes: la revisión completa del código asistida por IA, con sus checklists; el análisis estático del código; la comparación de las dependencias con una base de vulnerabilidades conocidas. Una persona decide el cierre de un hallazgo y la aceptación de un riesgo.',
    'auditReport.classification': 'Clasificación de los hallazgos',
    'auditReport.classOwasp':
      'OWASP Top 10:2025: cada hallazgo se clasifica según su CWE, con la correspondencia publicada por OWASP, completada para algunas CWE. Una dependencia vulnerable cuenta en A03.',
    'auditReport.classCra':
      'CRA: requisitos esenciales del anexo I, parte I, punto 2, del Reglamento (UE) 2024/2847. El reglamento no asigna ninguna CWE: la correspondencia es una interpretación de la herramienta. Un hallazgo puede contar en varios requisitos, y todo hallazgo abierto cuenta en el requisito a).',
    'auditReport.states': 'Significado de los estados',
    'auditReport.state.findings': 'Al menos un hallazgo abierto incumple el requisito.',
    'auditReport.state.reviewed':
      'Ningún hallazgo abierto, y la última revisión completa juzgó todos los controles vinculados al requisito.',
    'auditReport.state.partial':
      'Ningún hallazgo abierto, pero una parte de los controles vinculados no se realizó.',
    'auditReport.state.not_assessed': 'Ningún hallazgo abierto, pero nada controló el requisito.',
    'auditReport.state.manual': 'Una revisión del código no puede juzgar el requisito.',
    'auditReport.limits': 'Límites',
    'auditReport.limit1':
      'Este informe no es un certificado ni una declaración de conformidad: un requisito sin hallazgos abiertos no se cumple necesariamente.',
    'auditReport.limit2':
      'No cubre la parte II del anexo I del CRA (gestión de las vulnerabilidades), ni el análisis de riesgos, ni la documentación técnica del producto.',
    'auditReport.limit3':
      'No sustituye una prueba de intrusión ni el examen del entorno donde se ejecuta la aplicación.',
    'auditReport.limitNoFindings':
      'La lista de los hallazgos no se adjunta: los hallazgos solo se cuentan.',
    'auditReport.results': 'Resultados: {framework}',
    'auditReport.colId': 'Ref.',
    'auditReport.colOpen': 'Abiertos (peor)',
    'auditReport.colAccepted': 'Aceptados',
    'auditReport.unclassified':
      'Hallazgos abiertos que no corresponden a ninguna categoría de este marco: {count}.',
    'auditReport.annexFindings': 'Anexo: hallazgos abiertos',
    'auditReport.annexAccepted': 'Anexo: riesgos aceptados',
    'auditReport.annexChecks': 'Anexo: controles de la última revisión completa',
    'auditReport.colFinding': 'Hallazgo',
    'auditReport.colSeverity': 'Severidad',
    'auditReport.colSeen': 'Visto el',
    'auditReport.colUntil': 'Hasta el',
    'auditReport.noEnd': 'Sin fecha límite',
    'auditReport.dependency': 'Dependencia',
    'auditReport.noFinding': 'Ningún hallazgo abierto.',
    'auditReport.noAccepted': 'Ningún riesgo aceptado.',
    'auditReport.truncated':
      'Lista limitada a los {count} hallazgos más graves, primero los abiertos; los recuentos del informe los incluyen todos.',
    'auditReport.checksText':
      'Puntos de checklist de la última revisión completa, con el resultado declarado por el revisor. Sus títulos son los de las checklists de la herramienta, en inglés por defecto.',
    'auditReport.noChecks': 'Ninguna revisión completa del código en esta rama.',
    'auditReport.colCheck': 'Control',
    'auditReport.colDomain': 'Dominio',
    'auditReport.colResult': 'Resultado',
    'auditReport.outcome.ok': 'Nada encontrado',
    'auditReport.outcome.issue': 'Hallazgo señalado',
    'auditReport.outcome.not_applicable': 'No aplicable',
    'auditReport.outcome.not_verifiable': 'No verificable',
    'auditReport.outcome.not_covered': 'No cubierto',
  },
});

/** Key of a text of the PDF report. */
export type ReportKey = keyof typeof frameworkReportDocument.en;
