# Property publishing and discussion

The community service runs separately from the signing API. It reads existing sessions through pinned HTTPS endpoints. It cannot issue sessions, create offerings or change balances, documents, contractual terms, inventory or checkout. Do not mount it in the signing process.

## Start in an isolated environment

Use Python 3.12 with time zone data and WebP support. From this directory, install requirements-test.txt in a dedicated virtual environment for the offline suite and run `python -m pytest -q -p no:cacheprovider`. Tests use synthetic data and isolated journals. The parent API's test shards use a separate environment.

For runtime, install requirements.txt in a dedicated environment. Generate the initial catalog with `python catalog.py /path/to/reviewed-listing.json` and review stdout before saving it to the configured catalog. Supply additional reviewed listing files as separate arguments. Reconcile any existing published timeline before initial selection. Keep milestone IDs stable. Startup inserts missing IDs and preserves existing corrections. Never include credentials or draft data in the seed catalog.

| Setting | Value |
| --- | --- |
| COMMUNITY_CATALOG | Absolute path to the reviewed JSON catalog of existing listings |
| COMMUNITY_DB | Distinct absolute path on private durable storage for the SQLite journal |
| COMMUNITY_ALIAS_KEY_FILE | Distinct absolute path to a protected key file of at least 32 bytes supplied by the approved Key Vault loader |
| COMMUNITY_GENERATION | Active Mainnet generation digest, checked against each authenticated session |
| COMMUNITY_DESK_SESSION_URL | For the valuation Desk use the exact VALUATION_ADMIN_URL in identity.py |
| COMMUNITY_ASSETS_ROOT | Optional absolute path to the published assets/properties directory for checking static photo references |

Run `python -m uvicorn runtime:application --factory --host 127.0.0.1 --port 8109 --no-access-log` on a private listener with an available port. Give the service access only to its files and the required session endpoints. Use one stable alias key per journal and generation. A change of key requires a migration to preserve authors, ratings and creator access. Keep the database, WAL and protected recovery material together in the approved backup process. The journal contains user content, photos and moderation history. Omit credentials, request bodies and identity responses from logs.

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
