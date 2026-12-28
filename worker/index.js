import { createRemoteJWKSet, errors, importPKCS8, jwtVerify, SignJWT } from 'jose';

const repo = 'jlavista/sdpp-witness';
const workflow = 'direct-witness.yml';
const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const reply = (status, body) => Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } });

function valid(domain, selector) {
  if (typeof domain !== 'string' || typeof selector !== 'string' ||
      `${selector}._sdpp.${domain}`.length > 253 || !label.test(selector) ||
      /(?:^|\.)(?:localhost|local|internal|home\.arpa|sdpp\.net)$/.test(domain)) return false;
  const labels = domain.split('.');
  if (labels.length < 2 || !labels.every(s => label.test(s) && (s.slice(2, 4) !== '--' || s.startsWith('xn--'))) ||
      /^(?:[0-9]+|0x[0-9a-f]*)$/.test(labels.at(-1))) return false;
  try {
    return new URL(`https://${domain}`).hostname === domain;
  } catch (e) {
    if (e instanceof TypeError) return false;
    throw e;
  }
}

function configured(env) {
  return /^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(env.ACCESS_ISSUER) &&
    !!env.ACCESS_AUDIENCE && !!env.OPERATOR_EMAIL && /^[1-9]\d*$/.test(env.APP_ID) &&
    /^[1-9]\d*$/.test(env.INSTALLATION_ID) && !!env.APP_PRIVATE_KEY;
}

async function operator(request, env) {
  const jwt = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!jwt) return false;
  const keys = createRemoteJWKSet(new URL('/cdn-cgi/access/certs', env.ACCESS_ISSUER));
  try {
    const { payload } = await jwtVerify(jwt, keys, {
      issuer: env.ACCESS_ISSUER, audience: env.ACCESS_AUDIENCE, algorithms: ['RS256'],
      requiredClaims: ['exp', 'email', 'sub'],
    });
    return payload.email === env.OPERATOR_EMAIL;
  } catch (e) {
    if (e instanceof errors.JOSEError) return false;
    throw e;
  }
}

async function github(path, token, body) {
  return fetch(`https://api.github.com/${path}`, {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json', 'User-Agent': 'sdpp-witness-request' },
    body: JSON.stringify(body),
  });
}

async function dispatch(env, inputs) {
  const key = await importPKCS8(env.APP_PRIVATE_KEY, 'RS256');
  const jwt = await new SignJWT().setProtectedHeader({ alg: 'RS256' }).setIssuer(env.APP_ID)
    .setIssuedAt(Math.floor(Date.now() / 1000) - 30).setExpirationTime('5m').sign(key);
  const installation = await github(`app/installations/${env.INSTALLATION_ID}/access_tokens`, jwt,
    { repositories: ['sdpp-witness'], permissions: { actions: 'write' } });
  if (installation.status !== 201) return false;
  const { token } = await installation.json();
  if (!token) return false;
  const result = await github(`repos/${repo}/actions/workflows/${workflow}/dispatches`, token,
    { ref: 'main', inputs });
  return result.status === 204 || result.status === 200;
}

export default {
  async fetch(request, env) {
    const { origin, pathname, search } = new URL(request.url);
    if (pathname === '/' && request.method === 'GET' && !search) {
      return reply(200, { service: 'SDPP witness requests', instructions: `https://github.com/${repo}#readme`,
        prepare: 'POST /prepare with JSON {"domain":"verysimpleprovenance.org","selector":"key1"}',
        dispatch: configured(env) ? 'operator only' : 'not configured; use submit.py' });
    }
    if (!['/prepare', '/dispatch'].includes(pathname)) return reply(404, { error: 'Not found' });
    if (request.method !== 'POST') return reply(405, { error: 'POST required' });
    if (search || (request.headers.has('Origin') && request.headers.get('Origin') !== origin))
      return reply(403, { error: 'Unexpected origin or query' });
    const type = request.headers.get('Content-Type')?.split(';')[0].trim();
    if (type !== 'application/json') return reply(415, { error: 'JSON required' });
    const length = request.headers.get('Content-Length');
    if (!length || !/^\d{1,3}$/.test(length) || Number(length) > 512)
      return reply(413, { error: 'Send a fixed-length request of at most 512 bytes' });
    const { success } = await env.REQUESTS.limit({ key: request.headers.get('CF-Connecting-IP') || 'unknown' });
    if (!success) return reply(429, { error: 'Too many requests' });
    let body;
    try {
      body = await request.json();
    } catch (e) {
      if (e instanceof SyntaxError) return reply(400, { error: 'Invalid JSON' });
      throw e;
    }
    if (!body || Object.keys(body).length !== 2 || !valid(body.domain, body.selector))
      return reply(400, { error: 'Supply only a public lowercase domain and DNS selector' });
    const inputs = { domain: body.domain, selector: body.selector };
    if (pathname === '/prepare') {
      const query = new URLSearchParams({ template: 'request.yml', ...inputs });
      return reply(200, { status: 'prepared', repo, workflow, ref: 'main', inputs,
        issue: `https://github.com/${repo}/issues/new?${query}` });
    }
    if (!configured(env)) return reply(503, { error: 'Direct dispatch not configured; use submit.py' });
    try {
      if (!await operator(request, env)) return reply(403, { error: 'Operator authorization required' });
      if (await dispatch(env, inputs)) return reply(202, { status: 'queued', workflow });
    } catch (e) {
      if (!(e instanceof Error)) throw e;
      return reply(502, { error: 'Dispatch not confirmed; check GitHub before retrying' });
    }
    return reply(502, { error: 'GitHub did not accept the dispatch' });
  },
};
