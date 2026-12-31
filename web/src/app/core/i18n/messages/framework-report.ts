import { defineMessages } from '../catalog';

/** Form of the PDF report on the security frameworks. */
export const frameworkReport = defineMessages({
  en: {
    'auditReport.pdf': 'PDF report',
    'auditReport.formHelp':
      'A dated report for an external auditor: summary, estimated risk, identity card of the application, results by framework, method and checks done.',
    'auditReport.recipient': 'Recipient (optional)',
    'auditReport.author': 'Prepared by (optional)',
    'auditReport.withFindings':
      'Attach the list of the findings, of the vulnerable components and of the accepted risks',
    'auditReport.withFindingsHelp':
      'Title, severity, CWE, dates, and the name, version, CVE and CVSS score of the vulnerable components; never the code nor its location. Read the titles before sending: the file cannot be withdrawn.',
    'auditReport.withUrls': 'Show the URLs of the application',
    'auditReport.withUrlsHelp':
      'From the identity card. Without it, the report only says that they are left out.',
    'auditReport.download': 'Download',
    'auditReport.failed': 'Could not create the report.',
  },
  fr: {
    'auditReport.pdf': 'Rapport PDF',
    'auditReport.formHelp':
      'Un rapport daté pour un auditeur externe : synthèse, risque estimé, carte d’identité de l’application, résultats par référentiel, méthode et contrôles effectués.',
    'auditReport.recipient': 'Destinataire (facultatif)',
    'auditReport.author': 'Établi par (facultatif)',
    'auditReport.withFindings':
      'Joindre la liste des findings, des composants vulnérables et des risques acceptés',
    'auditReport.withFindingsHelp':
      'Titre, sévérité, CWE, dates, et nom, version, CVE et score CVSS des composants vulnérables ; jamais le code ni son emplacement. Relisez les titres avant l’envoi : le fichier ne peut pas être retiré.',
    'auditReport.withUrls': 'Afficher les URL de l’application',
    'auditReport.withUrlsHelp':
      'Issues de la carte d’identité. Sans cette case, le rapport indique seulement qu’elles sont omises.',
    'auditReport.download': 'Télécharger',
    'auditReport.failed': 'Impossible de créer le rapport.',
  },
  es: {
    'auditReport.pdf': 'Informe PDF',
    'auditReport.formHelp':
      'Un informe fechado para un auditor externo: resumen, riesgo estimado, ficha de identidad de la aplicación, resultados por marco, método y controles realizados.',
    'auditReport.recipient': 'Destinatario (opcional)',
    'auditReport.author': 'Elaborado por (opcional)',
    'auditReport.withFindings':
      'Adjuntar la lista de los hallazgos, de los componentes vulnerables y de los riesgos aceptados',
    'auditReport.withFindingsHelp':
      'Título, severidad, CWE, fechas, y nombre, versión, CVE y puntuación CVSS de los componentes vulnerables; nunca el código ni su ubicación. Revise los títulos antes del envío: el archivo no se puede retirar.',
    'auditReport.withUrls': 'Mostrar las URL de la aplicación',
    'auditReport.withUrlsHelp':
      'Proceden de la ficha de identidad. Sin esta casilla, el informe solo indica que se omiten.',
    'auditReport.download': 'Descargar',
    'auditReport.failed': 'No se pudo crear el informe.',
  },
});
