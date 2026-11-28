import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { SignedXml } from 'xml-crypto';
import { source } from './local-partner.mjs';

const cache = new Map();
const ns = 'urn:oasis:names:tc:SAML:2.0';
const esc = value => String(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;');

function certificate(name) {
  if (cache.has(name)) return cache.get(name);
  const dir = mkdtempSync(join(tmpdir(), 'race-saml-'));
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '7',
      '-subj', `/CN=local-${name}.invalid`, '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')],
    { stdio: 'ignore' });
    const material = { privateKey: readFileSync(join(dir, 'key.pem')), publicCert: readFileSync(join(dir, 'cert.pem'), 'utf8') };
    cache.set(name, material);
    return material;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export function issueResponse({ connection = 's-x', site = 'registration', requestId = '_local-invite',
  subject = '01', now = new Date() } = {}) {
  const definition = source.tables.metadatas.find(({ id }) => id === connection);
  const receiver = source.tables.sites.find(({ id }) => id === site);
  if (!definition || !receiver) throw new Error('未知联邦连接或站点');
  const { privateKey, publicCert } = certificate(definition.certificateRef);
  const issue = now.toISOString();
  const end = new Date(now.getTime() + 120000).toISOString();
  const issuer = esc(definition.entityId);
  const acs = esc(receiver.acs);
  const responseId = '_' + randomUUID();
  const assertionId = '_' + randomUUID();
  const xml = `<samlp:Response xmlns:samlp="${ns}:protocol" xmlns:saml="${ns}:assertion" ID="${responseId}" Version="2.0" IssueInstant="${issue}" Destination="${acs}" InResponseTo="${esc(requestId)}">
<saml:Issuer>${issuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="${ns}:status:Success"/></samlp:Status>
<saml:Assertion ID="${assertionId}" Version="2.0" IssueInstant="${issue}"><saml:Issuer>${issuer}</saml:Issuer><saml:Subject><saml:NameID>${esc(subject)}</saml:NameID><saml:SubjectConfirmation Method="${ns}:cm:bearer"><saml:SubjectConfirmationData InResponseTo="${esc(requestId)}" Recipient="${acs}" NotOnOrAfter="${end}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${issue}" NotOnOrAfter="${end}"><saml:AudienceRestriction><saml:Audience>${esc(receiver.entityId)}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${issue}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion></samlp:Response>`;
  const signer = new SignedXml({ privateKey, publicCert,
    canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
    signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256' });
  signer.addReference({ xpath: "/*[local-name(.)='Response']",
    digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
    transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'] });
  signer.computeSignature(xml, { location: { reference: "/*[local-name(.)='Response']/*[local-name(.)='Issuer']", action: 'after' } });
  const x509 = publicCert.replace(/-----[^-]+-----|\s+/g, '');
  const metadata = `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${issuer}"><md:IDPSSODescriptor protocolSupportEnumeration="${ns}:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>${x509}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="${ns}:bindings:HTTP-Redirect" Location="http://localhost:4310/sso/${esc(connection)}"/></md:IDPSSODescriptor></md:EntityDescriptor>`;
  return { requestId, publicCert, metadata, xml: signer.getSignedXml() };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const sample = issueResponse({ connection: process.argv[2] ?? 's-x', site: process.argv[3] ?? 'registration',
    requestId: process.argv[4] ?? '_local-invite', subject: process.argv[5] ?? '01' });
  console.log(JSON.stringify(sample, null, 2));
}
