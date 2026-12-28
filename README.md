# SDPP witness pilot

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
`text/plain`, with no redirect and at most one final LF. No `.pub` file is needed.
An open issue, an approval or a Git commit alone is **not** a signed observation.

## What the witness does

1. Opening or editing a labeled request validates all three fields without contacting the publisher.
   An edit invalidates approval. A maintainer reviews the domain, selector, full digest and URL and
   applies `witness-approved` to the open issue. The signing environment is not used for intake.
2. The approved workflow checks the current issue and the reviewer's repository role. The pinned
   [SDPP reference library](https://github.com/jlavista/SDPP/tree/c6fca57b23572ff43596a01c5d6a3c20016b6c25/python)
   requires a proven unsigned delegation and three matching resolver answers. A reserve resolver
   can replace a transport failure, not a disagreement. The service constructs the HTTPS URL
   itself from the approved `ph`, pins the connection to checked public addresses and validates
   the labeled file against the domain, selector, full digest, DNS algorithm and retirement cutoff.
   It refuses revoked, expired, unsupported or ambiguous records.
3. After rechecking approval, the signing step requires the dedicated encrypted key for
   `witness1._sdpp.sdpp.net` and verifies its DNSSEC authorization locally. It signs a specific
   `sdpp-key-observation-v1` JSON receipt and obtains an RFC 3161 timestamp. Neither the submitter
   nor the publisher supplies the bytes to sign. No private key is passed to the website fetch.
4. Before publication, the workflow verifies the signature, witness DNSSEC, timestamp and
   publisher DNS again. It commits the numbered receipt and detached signature together, deploys
   `public/` to Pages, checks both public responses against the committed bytes and only then
   replies with links and closes the issue. If it fails, review the run before reapplying approval.
   A retry after a successful commit checks the original pair instead of replacing it.

## Verify an observation

The public URLs under the [Pages site](https://jlavista.github.io/sdpp-witness/) are
`records/DOMAIN/SELECTOR/ISSUE.json` and `records/DOMAIN/SELECTOR/ISSUE.json.sdpp`.
`latest.json` and `latest.json.sdpp` are convenience copies, not a guarantee of freshness.
Request a new observation in a new issue after a record change. Never reuse a selector.

The [current JSON example](public/examples/observation.json) is an unsigned, synthetic
`example.org` fixture. It shows the required `ph`, `record`, `https_record` and fingerprint-based
URL. It passes the format and identity checks, but is **not** a signed observation.
[Receipt 1 for verysimpleprovenance.org](public/records/verysimpleprovenance.org/key1/1.json)
and its original signature are historical only. A `latest.json` alias pointing to that
receipt is also historical. Do not use it as input to the current verifier.

Download a numbered pair from the issue and keep the `.sdpp` file beside the original JSON.
With Git and Python 3.12 installed, run from this repository (replace `EXPECTED_PH` and the
example issue number). The expected digest must come from the original approved request.

```text
python -m pip install -r requirements.txt
python witness.py verify verysimpleprovenance.org key1 EXPECTED_PH 12 12.json
```

This checks the exact subject, issue, designated witness identity, signature, DNSSEC, timestamp
and the publisher's **current** resolver agreement, without contacting the publisher again.
The receipt records the full `ph`, exact HTTPS URL, DNS `record`, labeled `https_record`, three resolver names, issue number
and observation time in UTC Unix seconds. It is signed by the witness operator, not GitHub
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
reviewing the current issue. Manual dispatch only redeploys existing content; it cannot sign.
Run `python -m unittest -v` for the offline tests. They use disposable keys, not production secrets.
