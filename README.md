# SDPP witness pilot

This pilot observes a domain's public key and its matching DNS and HTTPS records.
The output is **one JSON file** containing both exact public files and an embedded,
timestamped SDPP signature by `sdpp.net` (selector `witness1`).
It covers a point in time. The witness is not a new trust anchor.

## Request an observation

[Request a witness](https://github.com/jlavista/sdpp-witness/issues/new?template=request.yml)
for an active signing key on a domain **without DNSSEC**. A GitHub account is required.
Issues and receipts are public. Enter the domain, DNS selector and expected full `ph` from key
generation (88 standard Base64 characters including `==`, without `ph=`). Never submit a
document, private key or password.

Publish `v=SDPP1; a=ALGORITHM; ph=DIGEST` in DNS at `SELECTOR._sdpp.DOMAIN`. Serve
`v=SDPP1; d=DOMAIN; s=SELECTOR; a=ALGORITHM; ph=DIGEST` at
`https://DOMAIN/.well-known/sdpp/HASH-STEM.txt` first. Include any `; na=SECONDS`
cutoff in both. The stem is the first 20 lowercase Base32 symbols of the decoded
SHA-512 digest, in groups of four separated by hyphens. Use HTTP 200 and
`text/plain`, with no redirect and at most one final LF. Also publish the labeled public
key at the same path ending in `.pub`. That file is optional for SDPP in general but
required by this service because it archives the actual key.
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
may start or re-run this path. The workflow obtains `ph` from DNS (`ph_source: dns`).
For a specific expected key, use the workflow form and set `expected_ph` as well
(`ph_source: operator`). Wait for a verified link in the run summary before relying on it.

## What the witness does

1. Opening or editing a labeled request validates all three fields without contacting the publisher.
   An edit invalidates approval. A maintainer reviews the domain, selector, full digest and URL and
   applies `witness-approved` to the open issue. The signing environment is not used for intake.
2. The approved workflow checks the current issue and the reviewer's repository role. The pinned
   [SDPP reference library](https://github.com/jlavista/SDPP/tree/6b9748c58401b34a573edacaa407c76c6c352566/python)
   requires a proven unsigned delegation and three matching resolver answers. A reserve resolver
   can replace a transport failure, not a disagreement. The service constructs the HTTPS URL
   itself from the approved `ph`, pins the connection to checked public addresses and validates
   the labeled file against the domain, selector, full digest, DNS algorithm and retirement cutoff.
   It fetches the `.pub` file without redirects, validates its labels, algorithm and full
   SHA-512 fingerprint, and refuses revoked, expired, unsupported or ambiguous records.
3. After rechecking approval, the signing step requires the dedicated encrypted key for
   `witness1._sdpp.sdpp.net` and verifies its DNSSEC authorization locally. It signs a specific
   `sdpp-key-observation-v2` JSON receipt and obtains an RFC 3161 timestamp. Neither the submitter
   nor the publisher supplies the bytes to sign. No private key is passed to the website fetch.
4. Before publication, the workflow verifies the signature, witness DNSSEC, timestamp and
   publisher DNS again. It commits the numbered file, deploys `public/` to Pages,
   checks the live bytes and verifies the embedded signature again. Only then does it
   reply with a link and close the issue. If it fails, review the run before reapplying approval.
   A retry after a successful commit checks the original file instead of replacing it.

## Verify an observation

Download `records/DOMAIN/SELECTOR/run-RUN_ID.json` or `records/DOMAIN/SELECTOR/issue-N.json`
from the [Pages site](https://jlavista.github.io/sdpp-witness/). Keep the original bytes.
Use the [SDPP file verifier](https://sdpp.net/verify-file.html) and check for `sdpp.net`
and `witness1`. To check the [published example](https://jlavista.github.io/sdpp-witness/records/verysimpleprovenance.org/key1/run-52316365442.json)
against both the signature and the publisher's current DNS, run:

```text
python receipt.py verify verysimpleprovenance.org key1 run-52316365442 public/records/verysimpleprovenance.org/key1/run-52316365442.json
```

For an issue or a fingerprint-pinned dispatch, add `--expected-ph EXPECTED_PH` from
the approval. For a direct GitHub App dispatch, add `--worker`. Never use a digest
copied from the receipt as an independent expectation. `record_base64` and
`public_key_base64` encode the exact `.txt` and `.pub` response bytes, including any
final LF. The final `$sdpp` property carries the signature. No sidecar is needed.
Request a new observation after a record change. Never reuse a selector.

### Historical files

The [v1 JSON example](public/examples/observation.json) is an unsigned, synthetic
`example.org` fixture. It shows the required `ph`, `record`, `https_record` and fingerprint-based
URL. It passes the format and identity checks, but is **not** a signed observation.
[Receipt 1 for verysimpleprovenance.org](public/records/verysimpleprovenance.org/key1/1.json)
and its original signature are historical only. A `latest.json` alias pointing to that
receipt is also historical. Do not use it as input to the current verifier.

For fingerprint-bound v1 pairs only, keep the `.sdpp` file beside the original JSON.
With Git and Python 3.12 installed, run from this repository (replace `EXPECTED_PH` and the
example issue number). The expected digest must come from the original approved request.

```text
python -m pip install -r requirements.txt
python witness.py verify verysimpleprovenance.org key1 EXPECTED_PH 12 12.json
```

The witness verifier checks the exact subject, request, witness identity, signature,
DNSSEC, timestamp and the publisher's **current** resolver agreement without contacting the
publisher again. The observation is signed by the witness operator, not GitHub
or the resolvers. A timestamp dates the signed statement, not the network activity itself.
An observation is not continuous publication, proof of a document's signing time or a DNSSEC
upgrade for the publisher. Never let one override a newer conflict or revocation. Do not
count a witness you operate yourself as independent. This pilot does not change the SDPP wire
format or automatically count toward existing archive verification.

## Operator setup

Publish the pinned SDPP commit before enabling new requests. Preserve existing signed pairs
as historical evidence. Only receipts that bind the approved fingerprint, exact URL and
labeled record satisfy the observation checks.

Use a public repository with Issues enabled. Create `witness-request` and `witness-approved`
labels. Select GitHub Actions as the Pages source. Limit both `github-pages` and
`witness-signing` environments to branch `main`. Protect changes to code and workflows;
only trusted maintainers should be able to approve or change what runs with secrets.

Generate a **new** witness key locally in a private, non-synced directory outside this
repository, using a fresh passphrase and the updated SDPP CLI:

```text
sdpp keygen --domain sdpp.net --selector witness1
```

Publish the printed DNS value, **not** the labeled website file, as a DNS TXT record at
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
