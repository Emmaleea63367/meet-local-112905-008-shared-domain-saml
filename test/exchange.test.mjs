import assert from 'node:assert/strict';
import { once } from 'node:events';
import { verify } from 'node:crypto';
import test from 'node:test';
import { createPartner, source } from '../tools/local-partner.mjs';

const tables = source.tables;
test('联调资料编号和来源可读', async () => {
  const server = createPartner();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const base = 'http://127.0.0.1:' + server.address().port;
    const index = await (await fetch(base)).json();
    assert.equal(index.name, source.title);
    for (const key of source.entryTables) {
      const response = await fetch(base + '/data/' + key);
      assert.equal(response.status, 200);
      const body = await response.json();
      assert.deepEqual(body.rows, tables[key]);
      assert(body.rows.length > 0);
      assert.equal(new Set(body.rows.map(r => r.id)).size, body.rows.length);
    }
    assert.equal((await fetch(base + '/data/missing')).status, 404);
  } finally {
    server.close();
  }
});

test('资料关系 shared-domain', () => { assert(tables.delegations.filter(r => r.domain === "community.invalid").length > 1); assert(tables.metadatas.some(r => r.connectionState === "candidate")); });

test('资料关系 asymmetry', () => { assert(tables.memberships.some(r => r.connection === "s-x" && r.actions.includes("register"))); assert(tables.memberships.some(r => r.connection === "s-y" && r.subject === "01" && !r.actions.includes("register"))); });

import { DOMParser } from '@xmldom/xmldom';
import { SignedXml } from 'xml-crypto';
import { issueResponse } from '../tools/generated-saml.mjs';
test('合成中心的 XML 签名、请求标识和目标地址可联调', () => {
  const sample = issueResponse({ connection: 's-y2', requestId: '_new-connection', subject: '09' });
  const dom = new DOMParser().parseFromString(sample.xml, 'text/xml');
  const verifier = new SignedXml({ publicCert: sample.publicCert, getCertFromKeyInfo: () => null });
  verifier.loadSignature(dom.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature')[0]);
  assert(verifier.checkSignature(sample.xml));
  assert.match(verifier.getSignedReferences()[0], /InResponseTo="_new-connection"/);
  assert.match(verifier.getSignedReferences()[0], /http:\/\/localhost:4311\/saml\/acs/);
  assert.match(sample.metadata, /urn:idp:west-v2/);
});
