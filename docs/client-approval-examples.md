# Approval page examples

These screenshots show the opgate approval page in a browser's dark theme. Every name, path, account and ID in them is invented. To learn what each part does, read [The approval page](../README.md#the-approval-page) in the README and [how-it-works.md](how-it-works.md).

The page follows the browser's light or dark setting. To make new screenshots from the current page code, run the screenshot server and open it in a browser:

```bash
cd broker
OPGATE_SCREENSHOTS=127.0.0.1:8765 go test -count=1 -timeout 0 -run TestServeScreenshots ./internal/web
```

It serves the real page with the made-up data in [`broker/internal/web/screenshots_test.go`](../broker/internal/web/screenshots_test.go) for 15 minutes, or for `OPGATE_SCREENSHOTS_FOR`. Passkey approval doesn't work against it. Add `OPGATE_SCREENSHOTS_GITHUB=1` to include the GitHub data used in [GitHub](#github).

## Pending requests

The daily arm is on, and four requests wait on this host. Each is ticked, so one passkey approval covers all of them. The bar at the bottom stays on screen while you scroll.

![The opgate page on a desktop browser. A tab for this host shows 4 pending requests and a tab for Dev Mac shows 1. Status shows the daily arm on until 09:09 AM with a Lock button, and Lock all below it. Under Pending, a git tag signature request lists tag v2.4.0, the commit it points to, the tagger and the first line of the message, with the repository URL as its reason. Below it a Cloudflare scope request from /home/alex/projects/site starts. The bar at the bottom reads "4 items to approve · includes sensitive", with Deny selected (4) and Approve (4).](images/approval-examples/pending.png)

The whole Pending section:

- A **git tag signature** shows what will be signed, read from the tag itself. It is approved once and never stays unlocked.
- A **Cloudflare scope** names the minter, the account and each permission group with its resources. **ALL WORKERS** and **ACCOUNT-LEVEL WRITE** mark broad grants. **Daily** mints the token under the daily arm.
- Two **1Password refs** from one project show the vault, item and field names, the ID ref the project asked for, and the agent's reason.

![The Pending section. A sensitive git tag signature request for git-sign, tag v2.4.0. A sensitive Cloudflare scope request from /home/alex/projects/site for minter "Cloudflare: Example Co (main)": Workers Routes Write on zone example.com, and Workers Scripts Write on the account marked ALL WORKERS and ACCOUNT-LEVEL WRITE, with the reason "deploy the marketing site worker" and a Daily chip. Two ref requests from /home/alex/projects/webshop: Agents-Projects / staging-db / password, reason "run the staging database migration", and Agents-Projects / smtp-relay / credential, reason "send the order-confirmation test emails from staging".](images/approval-examples/pending-section.png)

## What the passkey signs

Opening the bar lists exactly what the passkey approval will sign, grouped by kind. opgate builds this summary on the server.

![The expanded approval bar. Under "Sensitive: Approve", the Cloudflare scope for /home/alex/projects/site in Daily mode with its two permission groups. Under "Sensitive: Allow once", the git-sign operation with its tag, object, tagger and message. Under "Approve", the /home/alex/projects/webshop ref Agents-Projects / staging-db / password. Below: "1 ticked on other tabs", Deny selected (4) and Approve (4).](images/approval-examples/summary-bar.png)

## A remote machine

Each remote machine has its own tab, with its own pending requests and open access window. A remote project is labelled with the machine it came from.

![The Dev Mac tab. Status says open access is locked. One pending request from /Users/alex/code/webshop, labelled "from Dev Mac (remote)", for Agents-Projects / smtp-relay / credential with the reason "local test run of the mailer". The Unlock section below offers open access for agents on Dev Mac, up to 12 hours. The bar reads "1 item to approve" and "4 ticked on other tabs".](images/approval-examples/remote-tab.png)

## Unlocks

Each unlock is unticked until you choose it. The highlighted chip is its default duration; **Custom** takes any duration up to the maximum.

![The Unlock section. Daily arm, up to 24h, with 10h selected. Open access, up to 12h, with scope chips Shared, Project and Both (Both selected) and 2h selected. Under Sensitive items: Ansible vault password (op-ref, up to 12h, 2h selected), Backup SSH key (ssh-group, up to 12h, 2h selected) and Deploy SSH key (ssh-group, up to 4h, 1h selected). Under Presets: Ops, which unlocks the deploy and backup SSH keys, 1h selected.](images/approval-examples/unlock.png)

## Approved refs

Each approved ref shows its project, account, names and ID ref, when it was approved, and whether opgate would serve it now.

![The Approved refs section. /home/alex/projects/infra has Agents-Shared / monitoring-api / credential, and /home/alex/projects/webshop has Agents-Projects / payment-sandbox / credential, both in account example-org. Each shows its approval date, "Served now · Daily arm until 09:09" and a Revoke button.](images/approval-examples/approved.png)

## GitHub

These screenshots come from the screenshot server with `OPGATE_SCREENSHOTS_GITHUB=1`. The minter is a GitHub App installed on the organization example-co.

### A project scope request

A project asks for the repositories and permissions in the `github` entry of its `.agents/vault.json`. After you approve it, opgate mints a token for that scope whenever the daily arm is on.

![A sensitive pending request from /home/alex/projects/site. Minter "GitHub: Example Co (example)", account example-co. It asks for contents: write and pull_requests: write on repository marketing-site, with the reason "push the landing page changes and open a pull request". The footer reads "GitHub token scope".](images/approval-examples/gh-scope-request.png)

### A per-change request

A per-change token is for one piece of work outside the project scope. It ends when its window does. Permissions that opgate grants only per change, such as `workflows: write`, carry a PER-CHANGE mark. The chips set the window, up to what the agent asked for.

![A sensitive pending request from /home/alex/projects/webshop. Minter "GitHub: Example Co (example)", account example-co, window 2h. It asks for contents: write and workflows: write, marked PER-CHANGE, on repository webshop, with the reason "push a change to the release workflow". The footer reads "GitHub change token", and the window chips are 1h and 2h, with 2h selected.](images/approval-examples/gh-change-request.png)

### Live tokens in Status

Status lists each live GitHub token with its project, minter and end time. Lock revokes the token at GitHub.

![The Status section. Daily arm until 12:57 PM with a Lock button. Under GitHub, /home/alex/projects/webshop · GitHub: Example Co · until 12:57 PM, with a Lock button. Below: "Lock revokes a project token at GitHub. The project gets a new one after the next daily arm." and Lock all.](images/approval-examples/gh-status.png)

### Approved scopes and minters

Approved GitHub scopes lists each project's approved scope, with a Revoke button. GitHub minters shows each app installation: whether opgate verified it, the account, the repository selection and the app's permissions. A minter line turns red when its installation is suspended or its last mint failed, and the card then says why.

![The Approved GitHub scopes section, opened, with a count of 1. /home/alex/projects/webshop, minter "GitHub: Example Co (example)", account example-co, with contents: write, pull_requests: write and repository webshop, and a Revoke button.](images/approval-examples/gh-approved.png)

![The GitHub minters section. "GitHub: Example Co · verified". Account example-co (Organization) · Repositories: selected. Permissions: actions: read, checks: read, contents: write, issues: write, metadata: read, pull_requests: write, statuses: read, workflows: write.](images/approval-examples/gh-minter.png)

## On a phone

At phone width the page stacks into one column, and the approval bar stays at the bottom of the screen.

![The page at phone width. A "Deny all 2 from /home/alex/projects/webshop" button, then the git tag signature request and the start of the Cloudflare scope request, one under the other. The bar at the bottom reads "4 items to approve · includes sensitive", with Deny selected (4) and Approve (4).](images/approval-examples/phone.png)
