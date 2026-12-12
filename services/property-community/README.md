# Property publishing and discussion

The community service runs separately from the signing API. It reads existing sessions through pinned read-only endpoints. It cannot issue sessions, create offerings or change balances, documents, contractual terms, inventory or checkout. Do not mount it in the signing process.

## Start in an isolated environment

Use Python 3.11 or 3.12 with time zone data and WebP support. From this directory, install requirements-test.txt in a dedicated virtual environment for the offline suite and run `python -m pytest -q -p no:cacheprovider`. Tests use synthetic data and isolated journals. The parent API's test shards use a separate environment.

For runtime, install requirements.txt in a dedicated environment. Generate the initial catalog with `python catalog.py /path/to/reviewed-listing.json` and review stdout before saving it to the configured catalog. Supply additional reviewed listing files as separate arguments. Reconcile any existing published timeline before initial selection. Keep milestone IDs stable. Startup inserts missing IDs and preserves existing corrections. Never include credentials or draft data in the seed catalog.

| Setting | Value |
| --- | --- |
| COMMUNITY_CATALOG | Absolute path to the reviewed JSON catalog of existing listings |
| COMMUNITY_DB | Distinct absolute path on private durable storage for the SQLite journal |
| COMMUNITY_ALIAS_MODE | Defaults to key-file. Use journal only for a fresh private database with one worker |
| COMMUNITY_ALIAS_KEY_FILE | Key-file mode only. Distinct absolute path to a protected key file of at least 32 bytes supplied by the approved Key Vault loader |
| COMMUNITY_GENERATION | Active Mainnet generation digest, checked against each authenticated session |
| COMMUNITY_SESSION_MODE | Defaults to https. Use loopback on the same machine as the two approved session services |
| COMMUNITY_DESK_SESSION_URL | HTTPS mode only. For the valuation Desk use the exact VALUATION_ADMIN_URL in identity.py |
| COMMUNITY_ASSETS_ROOT | Optional absolute path to the published assets/properties directory for checking static photo references |

On the shared coordinator use journal and loopback modes with one worker. Omit both the alias key file and Desk URL settings. The local read adapter uses only the two fixed session paths in identity.py. Keep the browser under /genesis-admin/mainnet/desk-community/ behind the existing access controls. Forward its suffix to /desk-community/ on the private listener. Strip the edge credentials and cookies there. The service validates each administrator request with the existing Desk token.

A fresh journal generates random internal identifiers. A salted, memory-hard lookup maps each authenticated subject to its identifier. Treat backups as private identity data. A person with a database copy can test known wallet identifiers against the lookup. Per-property display aliases survive restarts. Action tokens expire on restart and refresh with the viewer session. Changing modes on an existing journal is rejected.

Run `python -m uvicorn runtime:application --factory --host 127.0.0.1 --port 8109 --no-access-log` on a private listener with an available port. Give the service access only to its files and the required session endpoints. In key-file mode use one stable alias key per journal and generation. A change of key requires a migration to preserve authors, ratings and creator access. Keep the database, WAL and protected recovery material together in the approved backup process. The journal contains user content, photos and moderation history. Omit credentials, request bodies and identity responses from logs.

## Same-origin routing

Preserve the original Host, Origin, fetch metadata and exact URL path. Serve only on the configured HTTPS origin. Forward the vault cookie solely on customer routes and the Desk authorization header solely on Desk routes. Never cache private responses. Allow a 10 MiB JSON body on the Desk projects route. Disable buffering on event streams and allow idle time beyond the 15-second heartbeat. Apply edge connection and request limits.

| Route | Purpose |
| --- | --- |
| /desk-community/projects | Authenticated catalog and creator-bound draft or publication |
| /desk-community/media/{slug}/{digest}.webp | Private creator preview |
| /desk-community/{slug} | Milestones, team replies and moderation |
| /property-community/pages/{slug} | Published editorial profile |
| /property-community/media/{slug}/{digest}.webp | Public immutable photos once published |
| /property-community/{slug} | Public timeline, discussion and aggregate rating |
| /property-community/{slug}/events | Revision stream for the open page |
| /protocol-api/mainnet/customer/community/{slug} | Vault profile and actions |
| /protocol-api/public/project-progress/{slug} | Optional legacy reader for opted-in properties only |

Serve /properties/{slug} from the website. Leave all other API routes on their existing handlers. Verify the active cookie path covers the member endpoint. Check authorization, revoked sessions, hidden drafts, cross-property isolation, image limits and live edits through the gateway before selection.

## Publication

The first save binds the URL to the creating administrator. A draft and its media stay private until publication. A new draft of a published page leaves its last public profile intact. Milestones on a published page appear immediately, independently of draft profile edits. Previously published photos are public immutable resources. Use only cleared material. The API rejects stale revisions. Reviewed catalog pages use their existing listing source for the profile and the Desk for updates.

Readers can ask questions about a specific milestone or the property, submit feedback, reply, report and change or remove their own rating. Public aliases are scoped to the property. They do not certify ownership. The creator can reply as the team. Confirmed administrators can hide and restore posts. Establish moderation coverage and retention before inviting users. This version loads a whole discussion and checks a revision per stream. Measure room sizes before expanding traffic.

To roll back, restore the previous site, Desk and gateway routing. Preserve the journal, audit log, media and protected key reference. No ledger migration is involved.

## Properties tab

For a reviewed listing approved for text editing, generate its catalog with `python catalog.py --editable /path/to/reviewed-listing.json`. Only opt in approved files. The unedited listing stays in the customer build. The Desk reads the initial text from the catalog until an administrator publishes changes.

The authenticated Desk can submit `editDetails` with the current revision and a details object containing status, summary, fact values and scope descriptions. Labels and section titles must match the reviewed listing in order. A successful edit appends a revision in the existing journal and refreshes the public listing. It leaves milestones, media, offering data and page ownership unchanged. The existing creator rules continue to apply to new properties. Publishing updates uses the separate timeline action.

## Optional Vault profile

The customer dashboard uses POST /protocol-api/mainnet/customer/community/account/profile for both read and save. Forward that exact nested path only to this service. Preserve Origin, fetch metadata, X-Community-Session and the existing Vault cookie. Keep request and response bodies, cookies and action headers out of logs, recordings and caches. Apply edge rate limits. The existing per-property viewer returns only the alias, rating, action token and optional discussion name.

Profiles are disabled by default. The profile endpoint returns 503 without COMMUNITY_PROFILE_KEY_FILE. Other discussion features retain their alias behavior. Before enabling, mount an independent, stable 32-byte binary key from the approved Key Vault loader at a distinct absolute path readable only by the service account. Never reuse the alias key, store key bytes in the journal or generate a replacement on restart. Test recovery of the private journal, WAL and corresponding key version together. A wrong key aborts startup. Key rotation requires a separately reviewed re-encryption and account lookup migration.

The service adds profile_binding and vault_profiles when enabled. It derives a private lookup from the validated generation, launcher, auth type and owner. The expectedVault field is only a consistency check. Owner changes do not transfer the previous owner's contact details. AES-GCM protects the contact record and discussion label separately. The read response contains a version-bound token required for save. Public labels require affirmative confirmation when set or changed. Only a matching saved label can accompany a new member post, and its property alias remains visible. A prior public post keeps the byline it had when posted. Profile updates never rewrite existing comments.

Email and text choices are independent requests for project updates and replies. They default off. A change resets the corresponding verification state. The client unchecks that channel when the destination is edited. A stored request is not evidence of control of a destination or permission to send. There is no delivery or verification provider in this service. Require separate approval, destination verification, rechecking current preferences, suppression and unsubscribe handling before connecting any sender. The existing per-device timeline markers are independent.

Verify cookie routing, no-store responses, key access and recovery, a change of owner, conflicting saves and opt-out in an isolated environment before enabling the tab. Review privacy disclosures and the retention schedule, including backups. Roll back by restoring the prior web and community builds and route mapping. Preserve the private journal, backups and key reference. Do not drop tables or change the ledger.
