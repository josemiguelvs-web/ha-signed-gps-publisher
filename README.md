# Signed GPS Publisher

Home Assistant OS app that retrieves signed updates for the GPS routes
integration from a repository configured by its administrator. This repository
does not contain the GPS integration, credentials or instance configuration.

## Behaviour and scope

The app starts manually and defaults to simulation (`apply: false`). It has no
inbound port, needs no Home Assistant token and never restarts Home Assistant.
Use a repository-scoped GitHub token with read-only Contents access. The Home
Assistant configuration mount is not a filesystem sandbox: install only
reviewed app versions and trust only your own release signing key.

- Older signed bundles contain only `__init__.py` and `manifest.json`.
- GPS 0.4.0 bundles must contain exactly those two files and the two versioned
  assets `knaus-phone-wizard-v040.js` and `knaus-gps-routes-v040.js`. All four are
  base64-encoded values in the signed JSON `files` object, alongside the
  existing `repo`, `sha` and `version` fields. The companion signature format
  stays unchanged. New versions at or above 0.4.0 require an explicit allowlist
  update. No extra paths are accepted, even in a validly signed bundle.
- In simulation, a missing `www` is allowed but never created. Existing web
  assets are reused only if they match the signed bytes. A symlink, other
  non-regular file or content conflict stops the update.
- When explicitly enabled, application prepares the assets and keeps a private
  backup of the existing integration before replacing it. The installer does
  not touch the GPS archive, previous web assets, dashboard configuration or
  Lovelace resource registry. It deletes only web assets it just created when
  application fails in-process. If interrupted by power loss, any already
  staged versioned assets are unreferenced and a later run can reuse them.
- To activate the version, restart Home Assistant manually. Publishing a GPS
  dashboard that uses the new card is a separate step, after the assets are
  present and the backend is loaded. Register or verify just the map module
  `/local/knaus-gps-routes-v040.js`; it imports the wizard module itself. Leave
  the previous resource registered until verifying the new dashboard.
- Return the app to simulation after the agreed operation. Never include a
  credential, signing private key or location record in tickets or releases.

Isolated tests: `python -m unittest discover -s tests -v`.
