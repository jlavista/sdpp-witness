# SDPP witness pilot

[Request a witness](https://github.com/jlavista/sdpp-witness/issues/new?template=request.yml)
for an active signing key on a domain **without DNSSEC**. A GitHub account is required.
Issues and receipts are public. Enter only the domain and selector, never a document, private key or password.

Publish the SDPP DNS record and serve the identical line at
`https://DOMAIN/.well-known/sdpp/SELECTOR.txt` first. Use HTTP 200 and
`text/plain`, with no redirect and at most one final LF. No `.pub` file is needed.
An open issue, an approval or a Git commit alone is **not** a signed observation.

## What the witness does

1. Opening or editing a labeled request validates the two fields without contacting the publisher.
   An edit invalidates approval. A maintainer reviews the exact domain, selector and URL and
   applies `witness-approved` to the open issue. The signing environment is not used for intake.
2. The approved workflow checks the current issue and the reviewer's repository role. The pinned
   [SDPP reference library](https://github.com/jlavista/SDPP/tree/aba64fcabf53eee7a19447d91e3aa27f5b387473/python)
   requires a proven unsigned delegation and three matching resolver answers. A reserve resolver
   can replace a transport failure, not a disagreement. The service constructs the HTTPS URL
   itself, pins the connection to checked public addresses and compares the complete line,
   including any retirement cutoff. It refuses revoked, expired, unsupported or ambiguous records.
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

Download a numbered pair from the issue and keep the `.sdpp` file beside the original JSON.
With Git and Python 3.12 installed, run from this repository (replace the example issue number):

```text
python -m pip install -r requirements.txt
python witness.py verify verysimpleprovenance.org key1 12 12.json
```

This checks the exact subject, issue, designated witness identity, signature, DNSSEC, timestamp
and the publisher's **current** resolver agreement, without contacting the publisher again.
The receipt records the exact HTTPS URL, observed TXT line, three resolver names, issue number
and observation time in UTC Unix seconds. It is signed by the witness operator, not GitHub
or the resolvers. A timestamp dates the signed statement, not the network activity itself.
An observation is not continuous publication, proof of a document's signing time or a DNSSEC
upgrade for the publisher. Never let one override a newer conflict or revocation. Do not
count a witness you operate yourself as independent. This pilot does not change the SDPP wire
format or automatically count toward existing archive verification.

## Operator setup

Use a public repository with Issues enabled. Create `witness-request` and `witness-approved`
labels. Select GitHub Actions as the Pages source. Limit both `github-pages` and
`witness-signing` environments to branch `main`. Protect changes to code and workflows;
only trusted maintainers should be able to approve or change what runs with secrets.

Generate a **new** witness key locally in a private, non-synced directory outside this
repository, using a fresh passphrase and SDPP Preview 6 or later:

```text
sdpp keygen --domain sdpp.net --selector witness1
sdpp check-domain sdpp.net witness1
```

Between those commands, publish the single line from `witness1.txt` as a DNS TXT record at
`witness1._sdpp.sdpp.net`. Require `Ready (DNSSEC)`. Keep an encrypted backup. In
[the witness-signing environment](https://github.com/jlavista/sdpp-witness/settings/environments)
set `SDPP_WITNESS_PEM` to the complete encrypted, labeled PEM and `SDPP_WITNESS_PASSPHRASE`
to its passphrase. Never use the site's release key, a DNSSEC zone key or an unencrypted key.
Until configured, approvals cannot produce signed receipts.

This is a low-volume, reviewed publication process, not an anonymous network relay. Approve
one issue at a time. If a request changes while queued, remove and reapply approval after
reviewing the current issue. Manual dispatch only redeploys existing content; it cannot sign.
Run `python -m unittest -v` for the offline tests. They use disposable keys, not production secrets.
