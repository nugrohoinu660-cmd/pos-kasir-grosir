# One-time member activation API

This Cloudflare Worker keeps invite tokens and activation-code hashes on the server. An invite can be claimed once; the resulting session is bound to the browser's persistent device ID. Re-issuing an invite invalidates the previous invite and any previous session for that member.

## Deploy

1. Create a Cloudflare account and install Wrangler (`npm install -g wrangler`), then run `wrangler login`.
2. From this directory, create the D1 database: `wrangler d1 create pos-kasir-access`.
3. Put the returned database ID into `wrangler.toml`.
4. Create the tables: `wrangler d1 execute pos-kasir-access --remote --file=schema.sql`.
5. Set a strong owner password with `wrangler secret put OWNER_PASSWORD`.
6. Set a separate random signing secret with `wrangler secret put OWNER_API_KEY`.
7. Deploy: `wrangler deploy`.
8. The app asks for the Worker URL and owner password on the first invite. The password is exchanged for a short-lived signed session; the signing secret never goes to the browser.

Run the API tests with `npm test` from this directory.

After deploying the Worker, publish the updated static app to GitHub Pages. Old browser-only invite links are not one-time and must not be used. The browser-only Owner PIN still only hides the UI; server operations require the separate Worker owner password. A copied invite URL cannot activate twice; the first successful activation binds the session to that browser's persistent device ID. Clearing browser storage or changing devices requires the Owner to issue a fresh invite.

Important: if the recipient forwards both the invite URL and its separate activation code before activating it, the first person to redeem them will win. Preventing that requires verifying the intended member's phone number with an OTP or manually approving the first activation. A browser device ID is not hardware attestation and can be copied by a technically capable user.
