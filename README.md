# SDPP witness pilot

This pilot publishes **a signed copy of the publisher's SDPP JSON**, not a receipt
envelope. Removing the embedded `sdpp.net` / `witness1` signature restores the
exact HTTPS response body. The signature binds those bytes, the source URL (`u`)
and signing time (`t`). Request details, observation time and resolver diagnostics
are separate, unsigned workflow data. The witness is not a new trust anchor.

## Request an observation

[Request a witness](https://github.com/jlavista/sdpp-witness/issues/new?template=request.yml)
for a signing key or revocation on a domain **without DNSSEC**. A GitHub account is required.
Issues and receipts are public. Enter the domain, DNS selector and expected full `ph` from key
generation (88 standard Base64 characters including `==`, without `ph=`). Never submit a
document, private key or password.

Publish `v=SDPP1; a=ALGORITHM; ph=DIGEST` in DNS at `SELECTOR._sdpp.DOMAIN`.
Serve the generated `https://DOMAIN/.well-known/sdpp/HASH-STEM.json` unchanged:
HTTP 200, `application/json`, no redirect, 4096 bytes maximum including exactly
one final LF. The ASCII JSON object has `v`, `d`, `s`, `a`, `p`, `ph` in that order,
then integer `na` if DNS has `; na=SECONDS`. No extra whitespace, escapes or
properties. `p` is the raw public key and `ph` its full SHA-512 digest, both in
standard padded Base64. The stem groups the first 20 lowercase Base32 symbols
of the decoded digest into blocks of four separated by hyphens.

For revocation, publish an empty DNS `ph=` and the corresponding JSON tombstone
with empty `ph` and **no** `p` or `na` at the same URL. Supply the previously
approved **original full digest** in the request. Maintainers must check it against
the previous publication or allocation record, not derive it from the filename.
Never reuse a selector. There is no legacy file fallback.
An open issue, an approval or a Git commit alone is **not** a signed observation.

### Maintainers: domain and locator

The locator is the DNS selector, such as `key1`, not a URL or a filename. With Python 3.12,
the dependencies below and a signed-in GitHub CLI, run:

```text
python -m pip install -r requirements.txt
python submit.py verysimpleprovenance.org key1
```

[The request Worker](https://sdpp-witness-request.ialavista.workers.dev/) validates the
two public fields. `submit.py` checks the returned subject and fixed workflow and uses
local `gh` to start [Witness a public key](https://github.com/jlavista/sdpp-witness/actions/workflows/direct-witness.yml)
on `main`. The Worker never receives your GitHub login. Only maintainers or admins
may start or re-run this path. The workflow obtains active `ph` from the three
agreeing DNS answers. To pin the key, use the workflow form and set `expected_ph`.
This is mandatory for revocation; the two-field Worker route cannot witness it.
Wait for a verified link in the run summary before relying on it.

## What the witness does

1. Opening or editing a labeled request validates all three fields without contacting the publisher.
   An edit invalidates approval. A maintainer reviews the domain, selector, full digest and URL and
   applies `witness-approved` to the open issue. The signing environment is not used for intake.
2. The approved workflow checks the current issue and the reviewer's repository role. The pinned
   [SDPP reference library](https://github.com/jlavista/SDPP/tree/00a362d1db437b2b1c3d1226dc17f711c4e84802/python)
   requires a proven unsigned delegation and three matching resolver answers. A reserve resolver
   can replace a transport failure, not a disagreement. The service constructs the HTTPS URL
   itself, pins the connection to checked public addresses and checks the domain, selector,
   algorithm, supported key length, full digest and cutoff. A different valid record at
   that URL is a conflict: the workflow stops without signing or following it. Malformed,
   unavailable, expired or unsupported data cannot produce a signed copy. Even a
   revocation must agree across all three resolvers.
3. After rechecking approval, the signing step requires the dedicated encrypted key for
   `witness1._sdpp.sdpp.net` and verifies its DNSSEC authorization locally. It rechecks DNS
   and signs the exact fetched JSON with its source URL within 300 seconds of capture,
   then obtains a trusted RFC 3161 timestamp within 600 seconds of `t`. No requester
   supplies arbitrary bytes, destinations or keys. No private key is passed to the website fetch.
4. Before publication, the workflow verifies the signature, witness DNSSEC, timestamp and
   publisher DNS again. It compares the restored bytes with the original capture,
   commits the numbered file, deploys `public/` to Pages,
   checks the live bytes and verifies the embedded signature again. Only then does it
   reply with a link and close the issue. If it fails, review the run before reapplying approval.
   A retry after a successful commit checks the original file instead of replacing it.

## Verify an observation

Compare the [original JSON](https://verysimpleprovenance.org/.well-known/sdpp/mn6j-2mdp-rfey-e2bb-l737.json)
and the [signed copy](https://jlavista.github.io/sdpp-witness/records/verysimpleprovenance.org/key1/run-52451296949.json)
from [run 52451296949](https://github.com/jlavista/sdpp-witness/actions/runs/52451296949).

```text
python receipt.py verify verysimpleprovenance.org key1 run-52451296949 public/records/verysimpleprovenance.org/key1/run-52451296949.json
```

Download `records/DOMAIN/SELECTOR/run-RUN_ID.json` or `records/DOMAIN/SELECTOR/issue-N.json`
from the [Pages site](https://jlavista.github.io/sdpp-witness/). Keep the original bytes.
Use the [SDPP file verifier](https://sdpp.net/verify-file.html) for a general signature
check. For this pilot's stricter profile use the CLI below, replacing placeholders:

```text
python receipt.py verify DOMAIN SELECTOR issue-N FILE.json --expected-ph ORIGINAL_PH
python receipt.py verify DOMAIN SELECTOR run-RUN_ID FILE.json --witness-only
```

For issues, pinned dispatches and all revocations use `--expected-ph` from the approval.
Never copy the digest from the signed file as an independent expectation. The
reference and `--worker` describe the request context; neither is signed.
`--witness-only` checks exactly one embedded JSON signature, the restored record,
the exact signed source, the designated witness's current DNSSEC authorization
and the trusted timestamp relative to signed `t`. It does not consult the publisher.
By default, the CLI then reports the publisher's current DNS separately and fails
if it cannot confirm a match. A matching revocation is reported as revoked, not active.

A timestamp dates the signed statement, **not** the network activity itself.
An observation is not continuous publication, proof of a document's signing time
or a DNSSEC upgrade for the publisher. Never let one override a newer conflict
or revocation. Do not count a witness you operate yourself as independent. This
pilot never automatically counts toward independent archive verification.

### Historical files

The [v1 JSON example](public/examples/observation.json) is unsigned synthetic data.
[Receipt 1 for verysimpleprovenance.org](public/records/verysimpleprovenance.org/key1/1.json)
and its original signature, the `latest.json` alias and the
[earlier two-file receipt](public/records/verysimpleprovenance.org/key1/run-52316365442.json)
are historical only. They are not copies of the current JSON target and cannot
be used as evidence for that URL. Preserve them without modification.

## Operator setup

Publish the pinned SDPP commit before enabling new requests. Preserve existing signed pairs
as historical evidence. Only copies that bind the approved identity, exact URL and
canonical JSON satisfy the current observation checks.

Use a public repository with Issues enabled. Create `witness-request` and `witness-approved`
labels. Select GitHub Actions as the Pages source. Limit both `github-pages` and
`witness-signing` environments to branch `main`. Protect changes to code and workflows;
only trusted maintainers should be able to approve or change what runs with secrets.

For a **first installation only**, generate a dedicated witness key locally in
a private, non-synced directory outside this repository, using a fresh passphrase
and the updated SDPP CLI. Do not replace an existing selector's key:

```text
sdpp keygen --domain sdpp.net --selector witness1
```

Publish the printed DNS value, **not** the website JSON, as a DNS TXT record at
`witness1._sdpp.sdpp.net`. Confirm DNSSEC authorization and keep an encrypted backup. In
[the witness-signing environment](https://github.com/jlavista/sdpp-witness/settings/environments)
set `SDPP_WITNESS_PEM` to the complete encrypted, labeled PEM and `SDPP_WITNESS_PASSPHRASE`
to its passphrase. Never use the site's release key, a DNSSEC zone key or an unencrypted key.
Until configured, approvals cannot produce signed receipts.

This is a low-volume, reviewed publication process, not an anonymous network relay. Approve
one issue at a time. If a request changes while queued, remove and reapply approval after
reviewing the current issue. Manual dispatch of `witness.yml` only redeploys existing content;
`direct-witness.yml` is the separate authorized signing path.
Run `python -m unittest -v` for the offline tests. They use disposable keys, not production secrets.

### Optional server-side dispatch

From `worker/`, use `npm ci`, `npm run build` and `npm run deploy`. This is a **separate**
Worker from the read-only `sdpp-witness` archive relay. `POST /prepare` accepts JSON
`{"domain":"example.org","selector":"key1"}` and returns a dispatch plan and an issue link.
Preparing a request does not start a job.

`POST /dispatch` accepts the same body but returns 503 until separately provisioned:

1. Protect `/dispatch` with Cloudflare Access for the authorized operator. Set
   `ACCESS_ISSUER` (`https://TEAM.cloudflareaccess.com`), `ACCESS_AUDIENCE` (application AUD)
   and `OPERATOR_EMAIL` as Worker secrets. The Worker verifies the signed Access token.
2. Install a dedicated GitHub App on **only** `jlavista/sdpp-witness`, with Actions write
   and no contents write. Actions write covers all workflows in the repo. Configure
   `APP_ID`, `INSTALLATION_ID` and `APP_PRIVATE_KEY` (PKCS#8 PEM) with `wrangler secret put`.
   Never upload GitHub CLI credentials or the SDPP signing key to Cloudflare.
3. After reviewing the installation, set the repository Actions variable
   `WITNESS_APP_BOT_ID` to that App's numeric GitHub bot account ID, not its App ID.
   The workflow rejects other bots and bot re-runs. Remove the variable to disable bot approval.

HTTP 202 means GitHub accepted a job, not that a receipt exists. Check the run summary.
If a submission times out, check the runs before submitting again.
