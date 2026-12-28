import { test } from 'node:test';
import assert from 'node:assert/strict';
import { exportJWK, exportPKCS8, generateKeyPair, SignJWT } from 'jose';
import worker from './index.js';

const input = { domain: 'example.org', selector: 'key1' };
const env = { REQUESTS: { limit: async () => ({ success: true }) } };
function send(path, value = input, config = env, headers = {}) {
  const body = JSON.stringify(value);
  return worker.fetch(new Request('https://worker.example' + path, {
    method: 'POST', body, headers: {
      'Content-Length': String(Buffer.byteLength(body)), 'Content-Type': 'application/json', ...headers,
    },
  }), config);
}

test('prepare accepts only a public domain and selector and has no outbound calls', async t => {
  const outbound = t.mock.method(globalThis, 'fetch', async () => assert.fail('unexpected request'));
  const result = await (await send('/prepare')).json();
  assert.equal(result.status, 'prepared');
  assert.deepEqual(result.inputs, input);
  assert.equal(new URL(result.issue).searchParams.get('selector'), 'key1');
  for (const domain of ['https://example.org', 'example.org/path', 'x.local', 'sdpp.net', 'a.sdpp.net',
    '127.0.0.1', 'example.org:443', 'host.internal', 'example.org.', 'a..org', 12])
    assert.equal((await send('/prepare', { ...input, domain })).status, 400);
  assert.equal((await send('/prepare', { ...input, selector: 'a/b' })).status, 400);
  assert.equal((await send('/prepare', { ...input, key: 'not accepted' })).status, 400);
  assert.equal((await send('/prepare', { ...input, domain: 'a'.repeat(550) })).status, 413);
  assert.equal((await send('/dispatch')).status, 503);
  assert.equal((await send('/prepare', input, env, { Origin: 'https://other.example' })).status, 403);
  assert.equal((await send('/prepare', input, { REQUESTS: { limit: () => ({ success: false }) } })).status, 429);
  assert.equal(outbound.mock.callCount(), 0);
});

test('only an authenticated operator can queue the fixed workflow; GitHub errors are not successes', async t => {
  const access = await generateKeyPair('RS256');
  const app = await generateKeyPair('RS256', { extractable: true });
  const config = { ...env, ACCESS_ISSUER: 'https://pilot.cloudflareaccess.com', ACCESS_AUDIENCE: 'pilot',
    OPERATOR_EMAIL: 'operator@example.org', APP_ID: '123', INSTALLATION_ID: '456',
    APP_PRIVATE_KEY: await exportPKCS8(app.privateKey) };
  const jwk = await exportJWK(access.publicKey);
  let dispatched = 0;
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (String(url) === config.ACCESS_ISSUER + '/cdn-cgi/access/certs')
      return Response.json({ keys: [{ ...jwk, kid: 'access', alg: 'RS256' }] });
    assert.equal(options.redirect, 'error');
    if (String(url) === 'https://api.github.com/app/installations/456/access_tokens') {
      assert.deepEqual(JSON.parse(options.body), { repositories: ['sdpp-witness'], permissions: { actions: 'write' } });
      return Response.json({ token: 'temporary' }, { status: 201 });
    }
    assert.equal(String(url), 'https://api.github.com/repos/jlavista/sdpp-witness/actions/workflows/direct-witness.yml/dispatches');
    assert.deepEqual(JSON.parse(options.body), { ref: 'main', inputs: input });
    return new Response(null, { status: ++dispatched === 1 ? 204 : 403 });
  });
  assert.equal((await send('/dispatch', input, config)).status, 403);
  for (const [email, expected] of [['other@example.org', 403], [config.OPERATOR_EMAIL, 202], [config.OPERATOR_EMAIL, 502]]) {
    const token = await new SignJWT({ email }).setSubject('operator').setAudience('pilot').setIssuer(config.ACCESS_ISSUER)
      .setProtectedHeader({ alg: 'RS256', kid: 'access' }).setExpirationTime('2m').sign(access.privateKey);
    const response = await send('/dispatch', input, config, { 'Cf-Access-Jwt-Assertion': token });
    assert.equal(response.status, expected);
    assert(!JSON.stringify(await response.json()).includes('temporary'));
  }
  assert.equal(dispatched, 2);
});
