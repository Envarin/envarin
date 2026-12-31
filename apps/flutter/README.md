# Envarin desktop and web workspace

**Use synthetic data only.** Both modes are experimental.

## Notifications

Open the bell in the connected workspace. The badge counts unread reminders for the selected relationship and device. An active workspace checks every 30 seconds when free. Refresh manually to check now. The inbox shows current work, so a resolved task or a revoked share disappears on refresh. Use the existing history and audit screens for past decisions.

- Owners can open supplier proposals, pending votes, publication tasks, expiring access, supplier deployment reports and earlier workload releases. An export alone never counts as deployment.
- Reviewers can open assigned changes. Recipients can investigate a new shared revision. Suppliers can check proposal outcomes and open their exports to confirm a deployment.
- Recent runtime reports prompt local verification. A reminder alone cannot establish drift. Open the report on the device with the publication receipt.
- Opening a reminder marks it read. Review the details on the destination screen before taking action. Mark it unread to put it back in the unread list. Snooze for one or 24 hours when the deadline permits, or use **Snoozed → Move to inbox** to bring it back early.

Open **Preferences** to mute topics or change the access reminder window from seven days to one, 14 or 30 days. Preferences do not affect permissions, approval requirements or expiry. Email and webhook delivery start off and require separate operator-provisioned routes. Confirm the route identifier with your operator before enabling either channel. Delivery covers current unread items as well as future ones. Muting a topic also stops its external reminders. Runtime checks stay in the app. A database restore resets preferences and read state and requires fresh opt-in.

## Connected workspace

Start in the sibling server checkout with JDK 21, Docker Compose, Python 3.12, Rust, Flutter and Xcode installed. Install the Rust WebAssembly target once from the client checkout with `rustup target add wasm32-unknown-unknown --toolchain 1.95.0`.

```sh
cd envarin-server
./mvnw -q verify
python3 examples/lab/flutter_workspace.py --client ../envarin --macos
```

The launcher builds the clients using a temporary environment file. It serves the web build on loopback and prints the URL, macOS app path and disposable account credentials in your private terminal. Omit `--macos` for web only. Keep the terminal open. Press Return to stop the services and discard the lab database. Device files you saved remain on disk. A subsequent launch starts a new realm and database.

1. Choose **Continue with Keycloak** and sign in as `lab-owner`. On the welcome screen choose **Create organization**. If you have other relationships, choose **New organization**. Set distinct device and relationship passwords and save the encrypted device file. Reopen that file when prompted to finish registration.
2. Follow the [first project guide](#first-project-guide) or choose **Create manually**. Check the target before adding an entry. Base variables are inherited, while base secrets require explicit inheritance through the CLI. Editing in an environment writes an override. Deleting removes the entry across the set.
3. Select **Relationships** to lock the device and switch identities. To reactivate a registered device, select the relationship and use the device password and saved file. Choose **Enroll** only for first registration. For a CLI member vault select `devices.json` and `device-LABEL.vault` together. Include `root.vault` and the relationship password for enrollment.
4. **Members** lets owners invite a Keycloak subject or suspend a member. The recipient can accept from **Relationships**. A membership alone does not grant an owner’s project keys. **Devices** lists enrolled devices and permits revocation. Revocation does not erase existing copies.
5. The local session ends on expiry, explicit exit or reload. The Keycloak browser session can remain active. Sign in again and reselect your device. Each selected relationship is tied to one access token.

The connected UI manages owner-held sets. It signs encrypted changes locally, detects stale revisions and can submit changes that require approval. Use the CLI for additional device creation. A fresh device does not automatically acquire another device’s encrypted sets. Back up the encrypted file and both passwords separately before relying on an identity. Choose continuous coverage or prepare a snapshot kit while the original device is available.

### First project guide

Use the connected desktop or web app with the matching V27 server build. The guide starts after Keycloak authentication. A new customer needs a sign-in account. If an organization already invited you, use **Join** under **Relationships**. A personal identity is for direct invitations. Neither path creates an owner project.

1. Store the encrypted device file and passwords separately. The device password unlocks the file for everyday use. Enrollment also needs the relationship password. Registration follows the saved-file check. If interrupted after registration, refresh **Relationships**, select the existing organization and enroll only if the device has never been enrolled.
2. Open **Projects** as an owner with no previous projects. Enter a project name such as **Payments** and a set title such as **API**. Project and environment labels are routing metadata. The title stays inside the encrypted revision.
3. Choose 1–12 environments. Test and Production are preselected. Use **Add** for custom labels. Base configuration is included separately. Choose which environment to open first. Removing the current choice requires a new selection.
4. Choose **Review setup**, check the owner and target, then **Create project**. Back lets you edit. Leaving before creation discards the draft and keeps your registered organization and device. An active incoming share still takes you to Investigate on sign-in. Use **Projects** to return to setup.
5. The client reopens revision 1 in the chosen environment. Add an entry or preview an import. Prepare recovery before sharing. Creating a project grants no recipient access, exports nothing and starts no deployment.

If a connection drops during creation, refresh **Projects** before retrying. The server commits the complete project or rolls back. A second guided creation is refused even if the first project is archived. Use **New project** for additional projects.

### Owner dashboard

Open **Owner dashboard** in an owner relationship. Returning owners land here unless the relationship has incoming shares. **Projects** remains available for setup. The dashboard covers active projects on the selected owner device. A partial coverage warning identifies projects with sets or environments held on other devices. The client verifies the encrypted heads locally to display set titles.

Select a project, environment or task count to narrow the queue. Use **Refresh** after decisions, deployments or new checks. The snapshot time is UTC. Deadline and observation freshness change locally while you leave the page open.

| Queue | What to check |
| --- | --- |
| Supplier proposals | Review one proposed replacement. Outdated or inactive submissions link to the set for inspection. Proposals already in review appear in the approval workflow. |
| Pending approvals | Each outstanding environment rule shows its recorded votes and any internal minimum. After all thresholds are reached, look under **Needs attention** for **Awaiting publication**. The normal publication checks still apply. |
| Outdated deployments | Compare the last supplier-reported revision or a non-withdrawn workload release with the approved head. An older revision may have identical effective inputs. New downloads cannot supersede a deployment report. |
| Expiring access | Check active recipient access, including the earlier membership cutoff, workload access, CI authorizations and Agent jobs. The default horizon is seven days. Choose one, seven, fourteen or thirty days. |
| Configuration drift | Inspect a current release with a verified mismatch on at least one reporting instance. A job exit, download or supplier report cannot establish drift. |

**Deployment evidence** lists recorded deliveries, including earlier revisions, verified drift and unknown results. Only the latest signed environment observation per instance counts. A mismatch wins a timestamp tie. Checks older than five minutes or more than five seconds ahead are stale. A matching result only covers reporting instances. Environments without recorded delivery activity have no evidence rows.

The dashboard reuses publication receipts verified or issued in this session. After signing in again, choose **Inspect checks**, supply the independently saved receipt and return to the dashboard. The server can withhold reports. A zero drift count alone cannot show that every service was checked.

### Continuous customer recovery

Use matching V27 builds and synthetic data. The project still needs its online database and the owner's active Keycloak relationship. Use the customer-controlled card for continuous recovery. A snapshot kit works only on an unprotected project at its recorded revision.

1. Enroll at least one other person in the customer organization. On each custodian's selected relationship, find the current device under **Devices** and transmit its full fingerprint independently to the owner. Verify the person's identity and organization separately. A supplier relationship or another device belonging to the owner cannot serve as a custodian.
2. As owner, create the environments and at least one set. In **Configuration → Continuous recovery → Set up coverage**, paste the verified fingerprints and choose a threshold for each environment. For example, testing may require one of two people and production two of three. A set contains all environments. **Every environment must reach quorum** for the project to move. The same person can serve on multiple rosters and counts once per roster. Use one device per person across the project.
3. Choose a replacement password, enter the current relationship password and provide the current vault including its encrypted relationship key. Save and reopen the customer card before activation. It contains the encrypted relationship key and a separately encrypted receiver key. Keep it offline with independent copies. Store the two passwords separately. Keep the owner device fingerprint available to the custodians over an independent channel.
4. Owner edits and new sets refresh coverage automatically from Flutter and the CLI. Flutter also refreshes coverage when saving distribution policy. A successful publication invalidates any in-flight request. It also makes the previous exercise historical. You do not need to redistribute the card after those changes. The server refuses updates without matching coverage. Retain the previous deployment if an update fails.
5. Under **Continuous recovery**, request an exercise. Confirm the request ID, purpose and owner fingerprint independently with the custodians. Each custodian opens **Devices → Custodian requests**, selects the request, checks the details and enters the verified owner fingerprint. Reopen the owner panel to refresh counts. Complete within 15 minutes. A new request replaces the previous one.
6. Select **Run exercise** and provide the card and both passwords. The engine reconstructs the standby in memory, checks signatures, opens every covered head and distribution policy and returns a signed receipt. It exports no vault, changes no access and enrolls no device. The owner panel shows whether the latest exercise covers today's revisions. Exercise after policy changes. Use **Schedule** to request a drill every 1–365 days. Start now is optional. Saving resets the interval. A missed window retries daily. Enter 0 to disable future requests. A schedule never replaces a live request or completes a drill on its own.
7. For device loss, sign in, open the shield beside the owner relationship and choose **Continuous recovery**. Use the card to start a fresh live request. After approvals, reopen the same flow, unlock the card, save and reopen the replacement vault, and confirm the transfer. Reauthorize recipients and integrations, rotate exposed credentials and set up coverage again with a fresh card before writing. Retain the new vault even if interrupted.

To change custodians or add an environment, use **Request policy change** and obtain the existing quorums. Then select **Configure replacement** or **Add environment**. Review all rules and save a new card. This approval authorizes the owner to choose the next policy. Verify the replacement immediately. Removing a device remains possible during an incident. An unavailable listed custodian pauses publication until the roster is replaced. Losing quorum can prevent recovery and policy changes permanently. Maintain spare independent custodians.

**Scope and limits.** This experiment supports up to eight environments and five distinct custodian devices per project. The issuer and Keycloak subject identify a person. Separate accounts for one human require operational checks. A single device must hold all heads and environments. Coverage is bounded by the 375 KiB recovery package and 512 KiB combined request limits. Treat exercise participation and the recovery workstation as sensitive. Exercises use real encrypted material. An authorized client with sufficient contributions and the unlocked customer card is inside the trust boundary. The owner remains responsible for protecting the login, offline card and passwords. The service keeps the latest receipt. The project audit stream keeps commitments to coverage and recovery activity.

#### Verify exercise evidence

Run the [independent witness](../../protocol/audit-v1.md) on a separate customer device. After completing a drill, open the project audit view and use **Check witness** with a fresh archive and separately confirmed pin. Reopen **Continuous recovery**. A current exercise is marked independently witnessed only when its proof matches the committed event and the verified checkpoint includes that event. A later publication needs its own exercise. Reattach the archive after switching sessions. Retain external checkpoints separately. A witness observes the service's reported history. It cannot verify the contents of encrypted configuration.

#### Use the CLI

Select the enrolled device that holds the sets. After Flutter setup, ordinary owner publications such as `set-new`, `entry` and `rekey` use the same Rust engine and encrypted snapshot as Flutter. Governed changes carry proposed coverage until publication. Use `recovery-schedule PROJECT DAYS [now]` as owner. Custodians can run `recovery-pending` and then `recovery-approve PROJECT NONCE exercise|restore|replace OWNER_PIN`. Verify the purpose, nonce and full owner fingerprint independently first. A restore allows device replacement. A policy replacement allows changing every threshold and custodian. Keep initial setup, card handling and final recovery on the owner client.

### Snapshot recovery and supplier replacement

Use matching client and server builds. This Community experiment is for synthetic configurations. The online project, its revision history and the owner's active Keycloak relationship must survive. Database restoration is a separate step. No supplier, original device file or original device password is needed at recovery time.

1. In **Configuration → Recovery kit**, create a kit for the whole project. One device must hold every set and environment. Choose one part or a threshold such as two of three. Choose a replacement password, enter the current relationship password and select the current vault including the relationship key. Save the encrypted archive and each part separately. Distribute the parts to independent custodians offline. Keep the two passwords separate from the kit. Browsers may put all downloads in one folder.
2. Use **Check an existing kit**. Open the saved archive and select exactly the required number of distinct parts. This checks the archive against the active project. Separately rehearse recovery on disposable projects to check the passwords. **Recreate and check the kit after every revision, set, environment or distribution policy change.** A new kit at the same revision does not invalidate an older one. Retire superseded copies securely.
3. After loss, sign in and use the shield beside the owner under **Relationships → Recover project**. Open the archive and parts, supply both passwords, save the replacement vault and reopen it. The client enrolls the replacement for verification. A canceled or stale preview may leave an enrolled device. Review **Devices**, keep the vault for retries and revoke abandoned devices.
4. Check the project and impact before confirming. The transfer moves all heads together and resets environment provisioning. Earlier revisions remain encrypted to the previous device. History shows their metadata. The previous device is retired automatically when it holds no other projects. If it holds others, recover those too. A lost device can be revoked before recovery with a current kit.
5. Review the previously active recipients. Each new invitation has a fresh duration. Verify each device code independently, approve, provision, receive and explicitly share only the required sets and rights. Review per-invitation overrides, reappoint reviewers and reauthorize automation, releases, schema clients and witnesses as needed. Check readiness, rotate exposed credentials and prepare a new kit.

**Changing a provider without device loss.** In **Sharing**, select **Replace supplier** on an outgoing organization invitation. Confirm both organization IDs, the target environment, the new subject and duration. Replacement retires all pending and active invitations, set grants and reviewer mandates for that organization in this environment. It creates one unverified invitation. Direct relationships and other environments stay intact. Repeat for each affected environment. Inspect separately granted machine identities and personal access. Replacement does not block future invitations or rotate provider credentials.

**Limits.** The offline threshold counts distinct files. Custodian separation is an operational responsibility. It applies to the whole project. Anyone with sufficient parts, archive and replacement password can decrypt that snapshot offline, even after expiry or revocation. Keep these materials under customer control. The kit contains a password-protected relationship key as well. This experiment does not recover lost login credentials, enforce separate environment quorums or protect against compromise of the relationship key. The encrypted archive has a 490 KiB limit. Existing exports, copies and old credentials require separate handling.

### Import, compare and export a service

Use matching builds and server schema V27. For a first rehearsal use two environments in one set and the same recipient relationship and device for both.

1. In **Configuration**, select the destination set and scope. Choose **Import file**. Literal .env accepts UTF-8 assignments, comments on their own lines, quoted multiline values and empty strings. Use Docker mode for literal quotes, spaces or interpolation syntax. No shell is executed. Resolve duplicates before importing. The input limit is 48 KiB and 256 entries. The resulting document and each sealed view must also fit their packet budgets.
2. Check the names and empty markers locally. New entries start as secrets. Select **Variable** only for ordinary data. Existing entries keep their classification and require an explicit checkbox to replace. Referenced inputs are skipped. Unlisted entries stay in place. Review the affected sets and submit one change through the usual approval policy. A Base change can affect several environments.
3. Invite the same recipient in each environment. Choose an acceptance window (default 24 hours) and access duration (default 30 days from acceptance). Both memberships must stay active. To change the term, revoke and issue a new invitation. The server keeps earlier deadlines for legacy invitations.
4. Open **Recipient access → Shared sets → Open set**. Search permitted keys or select **Compare environments**. Both shares must be current, complete, on the same revision and independently verified. An unknown result can mean a missing key, a hidden key or insufficient rights. Empty strings are explicit. A source change alone is distinguished from a value change.
5. For masked secret comparison grant **Compare secrets without reading values** on both sides. This includes name visibility and requires owner delivery. On a legacy set publish a revision with the updated owner client first. The owner seals a fresh random comparison key into each revision. Only the owner computes HMAC-SHA-256 tags scoped to project, set, revision, recipient membership, device and name. The tags travel inside encrypted views. Rust returns comparison results without the tags. A follow-up delivery can also report a change since the preceding delivery. Names alone grant neither capability. Full readers on both sides can compare locally. A mixed full-read and comparison-only pair returns unknown.
6. For a local plaintext file use **Export file** on an environment. A recipient needs both read permissions and export in a single current, complete grant. Choose shell, python-dotenv, Docker, kubectl, Ansible or JSON. Desktop creates a new file with owner-only permissions and refuses overwrite. Web reports a download request and cannot confirm the browser saved it. The receipt contains metadata only. File handoff gives no evidence of what is running.

### Investigate a reported difference

Unlock the relationship that has access. **Investigate** opens automatically for active incoming invitations. Search the owner, project or environment, open an environment and verify the owner device code independently. When several sets are readable, the client opens their current projections locally to show their encrypted titles. Pinned historical versions, pending grants and write-only proposals remain under **Recipient access**.

Search a key and choose **Compare environments**. The comparison carries over the search and shows differences first. Clear the search to see counts for all visible rows. Changes in source or type count as differences. Unknown entries have their own filter. Refresh rechecks the invitation and current revision. Times in delivery activity are UTC.

- **Approved** is the published revision of the set, including immediate updates. A draft or pending proposal has no effect here. This label does not certify a particular number of approvers.
- **Exported** shows the last reported file handoff for that set and environment across all exporters. An earlier revision can still have identical effective values. No report leaves manual exports and supplier edits unaccounted for.
- **Deployed** identifies the latest supplier-reported revision when present. An earlier revision is flagged. Without a supplier report the deployed revision stays unknown here. A release, job exit or encrypted report arriving does not establish a running revision. On the owner device open **Deployments**, verify the release against the original receipt and inspect signed environment checks by instance. Results age out after five minutes. With a file-only supplier ask them to confirm the revision and reconcile any direct changes.

Owners can explicitly share activity with **Read variables** and **See export, release and report activity** on each environment. Existing shares keep their permissions. This may reveal the latest activity before an invitation began. The permission excludes export authority, device identities and check results. Activity is server-reported metadata and can be incomplete. Upgrade the server and participating clients and Agents before using the new grant right.

#### Trace a value change

In **Investigate**, open a shared set, search for the key and select its **Value history** clock icon. The latest change shows publication time in UTC, publisher, any approving reviewers for that environment and the last reported export of that exact set revision and environment. For example, if the timeout changed in revision 6 and a credential changed in revision 7, an export of 7 alone leaves 6 without a reported export. **Show unchanged** includes those intervening revisions. A change of source with an identical effective value counts as unchanged. The starting point marks the first observation in the window. The actual value may be older.

To enable this, the owner selects **Read variables**, **See export, release and report activity** and **See value change history and authorizer names** when sharing. This discloses current display names for publishers and approving reviewers on the set. Secret history requires comparison or secret read permission. Name-only secrets have no history icon. The dialog omits all old values. An approval belongs to the revision. The publisher and approving reviewers can differ from a supplier who proposed the change.

The window starts with the new share. It covers up to 32 consecutive shared revisions for each currently visible entry, including the starting point. Manual reissue, a missing delivery, a review gap, a replacement device or a new entry identity starts a fresh window. Historical pins and incomplete grants cannot open history. Refresh to see later exports. The server provides timestamps, display names, recorded approvals and export receipts. Use the owner audit workflow for independent review of these operational records.

### Share an environment with a deployment partner

Use separate browser profiles for the three disposable accounts to keep Keycloak sessions separate. Refresh **Recipient access** after the other person takes a step. Invitations are visible inside Envarin. No email is sent.

1. As `lab-member`, copy **Your subject ID** from **Relationships**. As `lab-partner`, create a separate organization and invite that subject under **Members**. Accept as `lab-member`, register a device and open **Recipient access**. Give the owner your subject and organization IDs. For direct access instead, create a **New personal identity** and give the owner your subject ID. Each relationship has its own device file.
2. As `lab-owner`, open the project in **Configuration** and select an environment other than Base. Choose **Invite recipient**. Enter the member’s subject and organization IDs, or choose **Use a direct personal relationship** for the personal identity. The first invitation initializes the environment using the current owner device.
3. As the member, select the intended relationship and **Accept invitation** on the device that should receive the grant. Compare project, environment, invitation, subject, organization and device IDs with the owner over an independent authenticated channel. Exchange and retain the complete 44-character device code there. Stop if anything differs.
4. As the owner, open **Recipient access**, choose **Verify device** and enter that code. Review **Approve device** and **Provision device** separately. As the member, choose **Receive access** and enter the original code. After locking or switching relationships, use the code from the independent exchange again.
5. As the owner, choose **Manage shares → Share set** and select permissions explicitly. Try **See secret names** first. As the member, select **Shared sets → Open set**. Only permitted entries are shown. Change permissions to allow secret reads and reopen the set to try a timed reveal. The CLI also supports proposal and export permissions.
6. Change a timeout as the owner. Refresh the member’s view and check the new value. Rotate an already shared password, then introduce another secret. By default the existing password follows publication and the new entry stays hidden. Open **Manage shares → Review entries** as the owner to inspect the withheld names, reselect rights and explicitly release the current set within those rights.
7. **Stop sharing** revokes one set, while **Revoke invitation** ends access to every set under that invitation. Neither can erase previously obtained data.

### Supplier workflow

Open **Supplier** under the intended relationship and select an active environment. Choose a set when several are shared. The screen lists grants for proposals or exports. **Investigate** handles read-only access. The owner must grant each permission explicitly.

1. Choose **Propose variable change** or **Propose secret change**. Pick a visible local entry or enter the owner-provided entry ID. Write-only access does not reveal the original name or value. Keep the proposal ID to track the decision.
2. **Refresh status** shows the latest 100 proposals for the invitation, filtered to your selected set. Check the original revision, approval count for this environment and internal minimum where required. Votes alone cannot publish a change. Check for **Published** and its exact revision. If another revision has since been published, the download always uses the current approved revision.
3. **Download approved** requires both read permissions and **Export configuration**. Verify the owner code, choose the format and confirm plaintext export. Keep the file private. The browser reports the download request and cannot tell whether you saved the file. A missing receipt leaves the download unconfirmed.
4. After deploying the file, match its revision, format and export time under **Deployment reports**. Select **Confirm deployment** and review the environment and receipt before signing. This requires **Confirm deployment of an exported revision** in the grant used for that export. Only the latest 20 receipts on this device for the current grant and revision are listed. Each can be confirmed once. If access or the revision changes, check the new revision before exporting and deploying again.
5. The owner and recipients with activity access can see the reported revision. Value history includes the last supplier report for each exact revision. The time records when the supplier confirmed the deployment. Check signed runtime evidence separately in **Deployments**.

### Propose a supplier change

Use the matching server and connected Flutter builds. The proposal replaces one existing local entry in one environment. The owner can reject it without opening it. A supplier cannot use this flow to add entries, change their classification, edit the base or modify an imported reference.

1. **Owner** — In **Recipient access → Manage shares**, enable **Propose variable changes** or **Propose secret changes**. Read permissions are independent. Write permission covers all local entries of that kind in the set and environment. For a single permitted secret, use a dedicated set. An entry ID identifies the target and carries no authorization.
2. **Owner** — For a write-only supplier, use **Configuration → Entry ID for a supplier** on the local entry. Send the set and entry IDs privately. No secret name or value is needed.
3. **Supplier** — Under the intended relationship, open **Recipient access → Shared sets**. Choose **Propose secret by ID** or **Propose variable by ID**. With read access you can also open a set and choose **Propose replacement** beside a visible local entry. Confirm the device code when prompted. Check the environment and revision, enter the new value and choose **Send proposal**. **Sent proposals → Refresh status** reports the outcome.
4. **Owner** — In **Changes**, select the target set. **Supplier proposals** covers all its environments. Verify the supplier, device and environment. **Review proposal** shows the old and new ordinary values or a masked secret change, the resulting override and the affected sets. A schema violation blocks publication. Choose **Reject** or **Approve proposal**. Enter a commit message if required, omitting names and values.
5. **Reviewer** — When independent approvals are required, review the signed summary in **Review inbox**. The proposer and publishing owner cannot count towards the threshold. Only assigned reviewers receive the review note. The owner publishes the approved change in **Changes**. An open review must be resolved or cancelled before its source proposal can be acted on separately. Cancellation or a declined review returns a still-current proposal to owner consideration.
6. **After publication** — The publishing client automatically refreshes eligible following grants for each changed set. Pinned shares remain pinned. Agent-managed grants use their existing delegation. Withheld entries still require review. If a delivery fails, use **Recipient access → Manage shares → Retry delivery** for a single missed revision or issue a fresh share. Check the published revision before retrying. Deployment is separate.

The connected lab uses synthetic data to exercise rejection, stale grants, a write-only replacement, owner review, supplier exclusion from voting, independent approval, publication, automatic delivery and pin preservation.

### Identities and contact details

Use **Devices → Name this device** to set a label. **Recipient access → Copy contact details** copies the selected name, relationship and routing IDs. For a first invitation choose **Invite recipient → Use contact details or IDs**. An existing contact can be found by name, organization, alias or ID. Search is limited to the owner’s members and contacts with accepted, unexpired invitations. Select **Organization alias** on an outgoing invitation to give that organization a private label for this owner relationship.

Labels are unverified display metadata visible to the service. They are never used as authorization keys. Verify the full identifiers, device fingerprints and independent code even when a name looks familiar. The set title is inside the encrypted view and appears after opening a readable set.

### Review and publish governed changes

Use matching client and server builds. This workflow is available in the connected web and desktop apps. Use the current V27 schema. Use synthetic data and separate browser profiles for owner and reviewer.

1. As owner, open a project, choose **Changes**, select a set and choose a policy environment. The pending list and history cover the set across all environments. The environment selector controls which publication rules and reviewers you manage.
2. Expand **Publication rules** and choose **Add reviewer**. Select a provisioned recipient and confirm the independent device code. Review authority alone does not grant configuration access. The recipient will see commit messages. Keep keys, values and sensitive operational details out of them.
3. Edit the environment rule or add a stricter set rule. Choose immediate publication, a required commit message or independent approvals. For approval, set the total and the minimum from the owner organization. A direct personal relationship does not count as internal. Each person can vote once per environment. The applying owner and the author of an underlying proposal cannot vote. Make sure enough distinct eligible people are enrolled before requiring approval. **Changing a policy or reviewer assignment takes effect immediately and invalidates pending changes for the project and owner device.**
4. In **Configuration**, change a test timeout and include a message. The same rules apply to Agent enrollment and revocation. A message-only rule publishes the valid edit immediately. A pending edit leaves active revisions, shares and deployments unchanged.
5. On the reviewer's original device, select the intended relationship and open **Review inbox**. Refresh after submission. Confirm the original device code if prompted. Inspect the signed message, scope, revision numbers and thresholds. **Verification details** includes full IDs, the batch digest and your receipt. Reviewers see opaque set IDs when titles are unavailable. This workflow does not provide a value diff. Choose **Approve** or **Reject** and confirm the signature. Rejection closes the whole batch.
6. On the submitting owner device, refresh **Changes** and open the pending item. Each affected environment must satisfy both approval counts. Choose **Publish** and confirm to apply the entire batch. The server verifies the votes and rechecks the current heads, policy and reviewer assignments. Eligible owner-delivered shares refresh after publication. Check **Recipient access** for failed delivery or withheld entries and **Agents** for delegated work.
7. Use **Cancel change** to withdraw a pending request. A rejected, cancelled or stale request needs a new submission and fresh approvals. The owner sees the latest 100 governed submissions affecting the selected set. Immediate edits are outside this history.

See the [change control protocol](../../protocol/change-control.md) for signing, authorization and trust limits.

### Compare revisions and roll back a set

Use **History** on the connected owner device. Open a project and select the set to inspect. Deploy matching client and server builds. Use the current V27 schema.

1. Choose a revision and environment on each side under **Compare configurations**. Compare two environments at the same revision, two versions of one environment or any combination in this set. **Swap sides** reverses the direction. Turn off **Differences only** to show matching entries.
2. The local Rust engine compares effective entries by name and returns change labels and origin information. Both configuration and secret values remain hidden in this view. A rename appears as removal and addition. **Source changed** means the value matches but the origin, entry identity or reference revision changed. Set-wide flags cover changes to entries, links, defaults, schemas, Agent assignments and the title, even when the selected environments look identical.
3. **Revision history** includes immediate edits and published changes. **Compare to active** uses the environment on the right. **Verified** means the owner device checked the revision packet and its chain back from the active revision. Older selections fetch intermediate packets on first use. The server supplies timestamps. A valid chain alone cannot detect replay of an entire older history. **Change details** opens a linked published note where available.
4. Choose **Preview rollback** on an earlier revision. It covers the whole set, across all environments, regardless of the comparison selectors. Review each affected set and expand the environment groups. Base changes also apply to environments that inherit those entries. Current schemas, Agent bindings and reference defaults remain in effect. Live references resolve against current sources. The resulting effective values can differ from the historical snapshot.
5. Check that restoring earlier credentials is safe. A previously valid secret may have been retired at its provider. Rollback does not restore provider state, revoked grants or deployments. Current sharing rules can deliver older credentials to active recipients. Include the source revision in the message for reviewers, without including configuration names or values.
6. Confirm the impact and choose **Submit rollback**. Immediate and message-only policies can publish at once. Approval policies create a request in **Changes** while the existing revision stays active. After publication check **Recipient access** and **Agents**. If the set or a dependency changes in the meantime, refresh and prepare a new preview.

### Share settings across services

Use **References** on the connected owner device. Start with two sets under the same project and select the consuming set and a named environment. Base config is resolved at the source. Each environment has its own graph.

1. Choose **Add reference**. Select **Whole set** to include all effective variables, optionally with a prefix. Check each secret you intend to share. A new secret stays excluded until you select it explicitly. Use **Single entry** to add one variable or secret under an optional alias. Every subsequent hop needs its own secret selection.
2. Keep **Environment default**, choose **Live** to follow changes, or choose **Pinned** to select a specific source revision. The initial default is pinned. Changing the environment default can affect inherited references across the entire project. Switching an individual reference back to the default resolves it against the current source.
3. Review the impact before submitting. Look at the names and origins of affected entries and the new revision for each set. Values stay hidden. Current approval and sharing policies apply. Check who can read the receiving set before including a secret. Removing a reference cannot recall a copy already delivered.
4. Select a graph node to inspect its sources. Solid arrows indicate live references and dashed arrows indicate pins. **All sets** includes unrelated services. An imported revision can be older than the source even on a live link when the selected inputs have not changed. The graph shows possible paths. The preview shows the actual revision changes.
5. Under **Sources**, expand a link to override or exclude an input or resume inheritance. Use the mode button to change the update mode or move a pin. Remove a link to discard its imported entries and their overrides. A required downstream selection can block removal. Update that consumer first.
6. In **Configuration**, edit a shared variable. If other sets advance, review the impact and submit the changes together. Follow pending requests under **Changes**. Refresh and review again if another edit made the preview stale. Publish deployments separately.

See [reference resolution](../../protocol/references-v1.md) for permissions, history, size limits and consistency checks.

### Check schemas and deployment readiness

In the connected owner workspace, choose **Schemas** and a named environment. **Recheck** fetches the published snapshot. Select another revision for a read-only check against its original inputs and rules. The result describes that snapshot only. It does not publish a release or check a running service.

1. Choose **Import schema**. Load a local YAML or JSON file or enter a definition. This can be the output of the [Quarkus generator](../../integrations/quarkus/README.md). Check its origin yourself. The editor displays the file locally, including any ordinary defaults. Keep credentials out of schemas.
2. In **Project**, add constraints for this set across environments. In **Environment**, tighten them for the selected environment only. Choose **Adjust rule** to edit bounds, lengths and flags, then **Apply to draft**. Use the layer definition for new rules and enum lists. The first declaration needs a type. Use the same application identifier in all layers.
3. **Preview readiness** evaluates the proposed replacement or removal locally. For repository and project changes, check the status of each environment and use **Inspect environment** for details. The current revision stays unchanged until submission and publication. A wider range cannot relax a tighter inherited bound. Conflicting rules prevent saving.
4. **Failed only** filters to failed rules. Each row shows the effective type, constraints, origin and contributing layers. The failure identifies the responsible layer. Missing optional inputs are counted separately. Actual configuration values and default contents stay out of readiness results. **No schema** means an otherwise deployable snapshot has no applicable rules.
5. Without **Strict validation**, incomplete work can be saved but cannot deploy. Fix the data in **Configuration** and return to **Schemas**. Enable strict validation in the environment once the checks pass. This also blocks invalid updates from live sources. A secret classification mismatch blocks saves in either mode.
6. Review the selected scope and submit the change. Use a message without entry names or values if required. Follow pending submissions in **Changes**. To remove a layer, use its trash button, inspect the remaining requirements and confirm removal. If the preview becomes stale, refresh and check again.

See [typed schemas](../../protocol/schemas-v1.md) for accepted types, limits and default handling.

### Deploy a release and check runtime observations

Open **Deployments** as the project owner. Choose the environment and set. The page shows the current schema decision and the release history for that scope. A workload is a service account with a separate key vault. Use synthetic data with matching builds of the CLI, Flutter client and Quarkus service.

1. On the workload host, generate a workload vault and run `scripts/workload.sh key DIR LABEL PUBLIC_FILE`. Transfer only the public file to the owner. Confirm the full pin, Keycloak client ID, subject UUID and target with the operator through an independent authenticated channel. The service account needs the consume scope.
2. Select **Enroll workload**. Give the target a name and import the public key. Keep the generated target UUID for a new target or supply the existing one for replacement. Enrollment records a local profile. It does not create a Keycloak account or provision hardware trust. **Save profile** writes an encrypted file for this owner device, project, set and environment. Use **Open profile** to restore it after signing in again.
3. Review the readiness decision. Choose **Publish release**, verify the target and confirm. Every effective entry, including secrets, goes to this workload. Required Agent reports and server trust policy still apply. New publication supersedes the prior release for this target. The lab lifetime is 24 hours.
4. Save the release UUID and receipt outside the app. **Copy ID and receipt** copies only those identifiers. The app forgets them when the device locks. Provide both to the workload over a trusted channel separate from the bundle. Keep the original receipt to verify observations later.
5. Choose **Export encrypted bundle** at publication or from **Verify release** on a current release. The file is the signed packet encrypted to the workload. It differs from the reusable owner profile. Append `--bundle FILE` to the workload CLI's `fetch`, `check` or `run` arguments after the instance ID and before any program arguments. The CLI still checks online authorization. Ordinary online retrieval also works without the file.
6. In **Release history**, select **Verify release**. Supply the original receipt if prompted. Check the target, instance, mode and timestamp. A matching environment covers the checker's managed inputs only. A successful process exit does not establish a match. Missing observations are unavailable. Inactive releases and observations older than five minutes are stale. Reopen to check for new observations.
7. **Withdraw** stops further retrieval and reporting. Changing the set revision also makes previous releases inactive. Neither action removes already delivered data. Protect exported files even after withdrawal.

[Delivery protocol and trust limits](../../protocol/deployment-v1.md) cover the signed receipt, runtime evidence and limitations.

### Sharing policy

Choose a concrete environment under **Configuration → Sharing policy**. Use **Apply to** to edit the environment, selected set or individual entry. For a recipient override, use **Recipient access → Manage shares → Sharing policy** beside the set. Each field inherits independently. Entry rules take priority over recipient rules for that set and invitation, then set rules, then the environment. These rules cannot add rights or bypass publication approval.

| Change visible to the recipient | Default |
| --- | --- |
| Existing or newly added variable | Automatic |
| Update to an already shared secret | Automatic |
| Newly visible secret, including a newly inherited secret | Review |

**Review** withholds the affected entries without blocking other reads. Export is blocked while any entries are withheld. A rename is held for review. Pending items stay withheld across later edits. Explicitly sharing the revision approves **all** current entries covered by the newly selected rights. Use **Pin this revision** for a fixed snapshot. Once superseded it supports reads only.

An owner can opt into [unattended redistribution](../../protocol/agent-v1.md#unattended-grant-redistribution) for an individual share. First enroll a dedicated [redistribution Agent](#manage-customer-operated-agents). In **Manage shares**, select the intended Agent by client and binding ID when sharing. Pinning disables delegation. Selecting no Agent uses owner delivery. After a policy change or a new secret review, select the binding again to resume Agent delivery.

Publishing from the updated CLI or connected workspace triggers delivery on the owner device after publication. A failed delivery leaves that grant stale. Use **Retry delivery** after one missed revision or explicitly review and refresh a longer gap. Pre-upgrade grants remain manual until explicitly replaced. Use the matching server with migrations through V27. See the [distribution protocol](../../protocol/configuration-v1.md#managed-distribution).

### Manage customer-operated Agents

Use the connected desktop or web app with the project owner's relationship and device. Open a project, choose **Agents**, then select a set and a specific environment. Base configuration has no Agents.

1. Have the operator [provision a dedicated Keycloak service account and generate a public contact](../../protocol/agent-v1.md#build-and-enroll) on the customer host. Keep private keys, passwords and client secrets there.
2. Choose **Enroll Agent**, select a capability and review the data it exposes. Enter the client ID and service account subject, choose the public file and supply the pin verified independently with the operator. CI authorization also requires a distinct CI identity. For rotation, select the matching local policy file. The app checks its scope and binds its digest without running provider commands.
3. Submit the change with any required message. Enrollment and revocation follow the set's approval policy. For a pending change, finish [review and publication](#review-and-publish-governed-changes) and refresh **Agents**. Each binding lasts 30 days from preparation.
4. Open **Setup details**. Give the operator the public assignment and independently confirm the owner pin and current revision digest. The operator [initializes trust](../../protocol/agent-v1.md#initialize-local-trust-once) and starts the matching Agent in watch mode. Enrollment alone does not start a process.
5. For redistribution, use **Delegate access** to select a provisioned recipient, verify their device and confirm the rights for this set. Only explicitly delegated shares renew. Pinned snapshots cannot be delegated. Use **Recipient access** for secret review, policy renewal and individual withdrawal.
6. Monitor the last signed check-in, expiry and mode-specific results. The active page checks every 30 seconds. **Overdue** means the last verified check-in is older than two minutes. A new revision waits for its own check-in. Validation, queued deliveries and rotation progress are independent of connectivity.
7. **Revoke** removes the specific binding on publication and prevents further work. Review existing shares separately. Stop the process and disable a retired service account on the customer side. Previously disclosed data cannot be recalled.

### Set up workload identities

In the connected owner workspace, open **Workload identities** and choose a set and environment. The desktop and web apps prepare operator files locally. Export them before locking or switching accounts. These files contain sensitive infrastructure metadata in plaintext. Keep them private and outside the checkout. Never import a realm export, token, credential or device key here.

1. **Vault leases** — Create or open a database lease profile. Save the exact file for the workload host. Bind its digest through the normal change policy and publish the approved revision. Remove effective static database credentials first. A replacement needs the same review as any other configuration change. To end issuance, remove the binding and withdraw the old release. Check existing sessions and leases with the operator.
2. **Kubernetes** — Map a dedicated Keycloak service client to an exact cluster issuer, namespace and service account. Review the pod fragment before merging it into the workload. It projects a Keycloak token. For a second projection, open the matching enrolled workload profile and the bound Vault profile using `/run/envarin/identity/vault.jwt`. Choose **Include Vault** only for a service account authorized for the displayed role.
3. **GitHub Actions** — Map a dedicated schema client to an exact branch or protected environment. Use **CI authorization** to check the Agent assignment. **Runner setup** exports a private runner profile and a job fragment for [the action](../../integrations/github-actions/README.md). Independently verify the owner pin, action commit, trusted runner, event, subject and revision. Install the profile outside the checkout. OIDC replaces the client secret. The signing device still requires a protected profile or its separate unlock password.
4. **Export plan** includes both identity types. Apply the reviewed plan using the server checkout's offline `federation/clients.py` process. Local client matches only indicate a known ID. Editing or deleting a draft leaves the live realm, Vault policies and grants untouched.

For leased releases use [the supervised launch procedure](../../protocol/workload-identity.md). Keep the release receipt independently. Open the signed release evidence to check the workload's last reported renewal and cleanup. An absent report leaves the outcome unknown. The owner UI never polls Vault or receives runtime tokens, lease IDs or database credentials.

#### Protect a device and automate startup

Open **Workload identities → Device protection** for the selected set and environment. Choose **Prepare device** or reopen the original operator JSON. Keep a separate client, label and private directory for each deployment, CI runner, Agent or witness. Drafts are cleared on lock. The editor supports TPM 2.0, PKCS#11, AWS KMS, Azure Key Vault and Google Cloud KMS. It validates local settings against the connected issuer and API. A mapping or local enrollment does not establish live hardware trust.

1. Review the [provider prerequisites and startup procedure](../../integrations/protection/README.md#provision-from-flutter). Use **Provisioning files** to inspect and save the exact profile and pinned shell script. These files contain routing and executable paths. Protect them against modification. Only the trusted host runs the helper.
2. Install both files through your deployment process. Require successful provisioning before starting the workload. On first startup the host creates a new device. Subsequent startups reopen it. The operator must stop and investigate any failure.
3. For a deployment, use **Enroll public key** with `device.public`, the verified Keycloak service account UUID and the independently confirmed device pin. The profile SHA-256 identifies the operator file only. Save the encrypted workload profile under **Deployments**. Review and publish separately. Use the existing Agent, CI or audit workflow for other purposes.
4. Open **Kubernetes** with the corresponding service account mapping. The pod fragment includes the profile path and digest. Supply the mounts, startup job and provider access. For cloud profiles using `/run/envarin/identity/provider.jwt`, confirm the provider's separate audience to include a third projection. Leaving the field blank means you manage that projection yourself. Never reuse the Keycloak or Vault token for a provider.
5. For **GitHub Actions**, prepare a Schema CI device with the same client and issuer as the mapping. **Runner setup** uses the device directory, label, profile path and digest. Install the protected files on a dedicated runner. The generated job uses a GitHub OIDC assertion and omits the Envarin device password. Arrange separate provider authentication on the runner.

Editing a draft changes the profile bytes. Preserve the original and provision replacements in new directories. Forgetting a draft has no effect on a running host or its grants.

#### Require remote attestation

Open **Workload identities → Remote attestation** in the connected owner workspace. Select an environment and set. The set establishes owner access and supplies the deployment profiles and release list. **The first policy immediately restricts all services of its purpose across the environment. Witness policies restrict the entire project.** Inventory shows policies administered in the selected environment. Check other environments for existing witness policies before enrolling one.

1. For a deployment, open the encrypted workload profile or enroll and independently verify `device.public`. Choose **Set policy** for that target. For an Agent, Schema CI client or audit witness, select the purpose and enter its dedicated service account and verified device pin. Use the witness device pin, separate from the audit checkpoint pin.
2. Enter the independently approved TPM key and expected composite from a known-good reference image. Follow [the measurement format](../../protocol/workload-trust.md#enroll-a-deployment). Configure a 15–120 second ticket lifetime and optional silence limit. The limit starts at enrollment. Allow enough time for initial rollout. Zero disables silence monitoring only.
3. Review the scope, keys, measurements and service identity. Signing immediately applies the policy. Save the confirmed ID. **Signed baseline** exports the owner authorization with its two signatures and public contact. For an independent verifier, install that file after checking the ID and owner fingerprint out of band. **Quote settings** prepares the workload environment and, for CI, a fragment to merge into the private runner profile. The operator must install the trusted helper and configure the TPM and any verifier relay.
4. Monitor last proof, deadline and reason. Flutter refreshes the active tab every 30 seconds while the workspace is foregrounded and idle. The server enforces the policy while Flutter is closed. Signatures cover the baseline. The server reports health and state changes. Check the independently witnessed audit trail before acting on an incident.

**Recovery.** Isolate the affected host and rotate exposed credentials. Withdraw affected releases and check other sets. Provision a separate device directory and a fresh TPM key. Choose **Recover device** for a suspension or **Replace device** for planned replacement. Verify both new keys independently. Flutter retains the original target, checks the latest state ID and confirms the signed replacement with the server. A new measurement alone cannot restore access to a suspended key pair.

Save the new encrypted workload profile. Publish a new release for each affected set and verify the replacement's first successful proof and runtime report. Reissue Agent or CI assignments separately and restore witness checkpoints from trusted history. If submission was interrupted, refresh the inventory and compare the device pin and state before retrying. Keep the existing vault isolated until recovery is complete. A replacement cannot recall secrets already delivered.

#### Manage customer verifiers and monitor trust

Use the matching V27 server and API grants. Open **Workload identities → Trust monitor** on the owner device. Choose the environment that administers the policy. **Needs attention** includes targets awaiting a proof, past their deadline, suspended or reporting a denial. It also includes independent verifiers with missing, stale or expiring certificate data.

1. Complete [customer enrollment](../../integrations/protection/VERIFICATION.md) locally. Use **Remote attestation** to pin the verifier signing key and approved static PCRs 0–15. Changing this signer uses the same replacement workflow as changing the device. Confirm both new device keys and the new verifier fingerprint.
2. Select **Configure verifier** on a confirmed, active policy. Verify the baseline ID and owner contact pin through an independent channel. Enter distinct SHA-256 fingerprints of the two TLS leaf certificates, the listener address and the verifier name from its certificate. Review the paths and peer pins. The app produces public profiles for an ordinary baseline. Use the [controlled update procedure](../../integrations/protection/ROLLOUT.md) for staged baselines.
3. Save `server.json` and `signed.json` on the verifier and `relay.json` on the workload. Keep the signer, TLS keys, certificate bundles, TPM record and firmware log on the appropriate hosts. Follow [listener setup](../../integrations/protection/ROLLOUT.md#listener), run the local preflight and configure the workload relay under **Quote settings**. Exporting files leaves the running service unchanged.
4. Trigger a protected operation. Check **Pins and policy** against the approved inventory. The active view refreshes every 30 seconds. A new signed snapshot arrives on successful monitored verification. There is no background probe from Flutter. Older relays may provide an independent verdict without certificate information.
5. The monitor flags TLS or endorsement certificates within 14 days of expiration, manufacturer revocation lists within 24 hours of their next update, and snapshots at least 24 hours old. These display thresholds leave access policy unchanged. Arrange renewal on the hosts and update the peer pins after TLS rotation. Investigate denials in the customer logs before trusting an earlier snapshot.

**Verification history** shows up to 24 recent server events per target across replacements. The device verifies the latest signed snapshot locally. Server activity can be incomplete. Use the independently witnessed audit trail for durable policy decisions.

### Monitor and manage secret rotation

Use matching web or desktop, server and Agent builds with schema V27. On the owner device open **Secret rotation** and choose a set and environment. Agent reports refresh every 30 seconds. Stored credentials require an explicit status check.

#### Secrets stored in Envarin

Use this workflow for an explicit secret value in the chosen environment. The provider must already manage that credential and support two active generations. Use synthetic data for this proof of concept.

1. Prepare the [owner policy and trusted adapter commands](../../protocol/secret-rotation.md#policy-and-scheduling). Expand **Policy setup and entry IDs** to find the project, set, environment and local secret IDs. Include the source set and every live consumer, with a pinned workload and the full instance inventory for each target.
2. Select **Pair rotation host**. Start the [local adapter host](../../protocol/secret-rotation.md#pair-the-flutter-owner-device) on the same computer, using the command in the dialog. Enter its private code. Only pair with a trusted Flutter build and a policy you reviewed. The host can access every credential listed in the policy.
3. Choose **Inspect credential** to check the provider value against the encrypted revision. Review the timing and deployment targets. **Start rotation** can begin before the renewal window. Confirm the scope to prepare a replacement and submit a coordinated edit. The previous credential remains active.
4. If approvals are required, reviewers vote in **Review inbox**. Use **Open changes** to see the signed change. Return to the source set and choose **Refresh status** to get the latest counts. **Publish and deploy** rechecks eligibility and publishes the approved revisions. Resolve a rejection with the operator before resuming.
5. Check every affected deployment. Each rollout hook receives only the release coordinates. For manual delivery, expand **Binding and release receipts**. Run the signed environment check on every instance. **Refresh status** reads available evidence. **Check deployments** resumes incomplete deliveries and checks readiness.
6. Only after all instances match, select **Retire previous**. Confirming repeats the checks and requests retirement. **Verify revocation** checks an uncertain outcome. A verified result requires the previous credential revoked and the replacement active. A failed or interrupted session can resume with the same owner device, policy and binding. Inspect the journal before retrying.
7. Select **Disconnect host** and stop the process on the customer computer. A pairing expires after 15 minutes. Start a fresh process for another session. Signing out clears pairing state in the app.

#### Provider-managed handles

1. For a provider-managed credential, follow the [rotation setup](../../protocol/agent-rotation.md#authorize-a-single-entry) in a dedicated set. Save the environment-specific handle as a secret. Expand **Policy setup and entry IDs** to locate the IDs for the operator manifest. Select **Enroll Agent**, check the policy timing and complete publication. **Operator setup** shows the assignment details.
2. Run the customer Agent in `watch` mode. By default it reports status and follows the approved policy on its own. Set `ENVARIN_ROTATION_CONTROL=1` on that process to accept signed owner requests. Credentials and adapter tokens stay on the customer side.
3. Compare the renewal window, effective expiry, last provider inspection and assignment expiry in UTC. A recent signed report can describe an older provider observation. Check the phase and failures separately. **Check provider** requests a fresh comparison against the journal and deployments.
4. **Schedule early rotation** sets a single earlier UTC start. **Cancel early rotation** removes only that start. **Rotate now** starts or accelerates a cycle. Both early and emergency starts require the approved emergency flag. Deployment adoption and retirement checks still apply.
5. For a failed cycle, check the provider first. **Recover cycle** requests immediate recovery of the same candidate. Confirm the scope, sign and compare the returned request ID with the signed Agent response. If the request times out, refresh and check the journal before retrying. Resolve a provider conflict with the operator and check again.

### Recertify environment access

Use **Access reviews** with the project owner relationship and the device registered for that environment. **Review inbox** remains the queue for proposed configuration changes. This workflow requires matching client and server builds.

1. Select the environment. **Permissions** lists upcoming, due, overdue, suspended and unscheduled identities. Filter by status or category and search by name, target, device, relationship or binding ID. The active page checks for updates every 30 seconds while idle. Times are UTC.
2. In **Schedules**, configure individuals, external organizations and service accounts separately. The form initially suggests advisory reviews every 90, 30 and 14 days respectively, with zero grace. No schedule is enabled until signed. Advisory records reminders. Mandatory escalates after grace while access continues. Enforced blocks access after grace and the scheduler retires grants. Changing a schedule preserves the previous start date, so shortening it can make existing access immediately overdue.
3. Open **Review**. Check the full identity and environment IDs, expand the bindings and compare rights, expiry, revision and cryptographic commitments. Display names are hints. Supply the UUID of a private decision record for each signed action. The device checks the exact snapshot digest and signs the decision with Ed25519 and ML-DSA-65. A conflict requires another review of the current inventory.
4. **Recertify** starts another interval without changing rights or grant expiry. **Suspend** retires affected grants, clears wrapped invitation seeds and prevents reuse of retired key envelopes in the environment. A supplier decision affects every recipient using that supplier relationship. Direct access remains separate. Suspending an Agent can also revoke dependent CI access.
5. **Process due reviews** runs the existing scheduler across the selected environment, including identities hidden by filters. **Decision history** shows the newest 50 events first, with older pages available. Match event numbers with **Audit & compliance**. The summary comes from the service. Independent witnessing covers the event commitment.
6. **Reinstate** permits fresh enrollment. Replace retired invitations, grants and workload authorizations as needed. Suspension cannot erase downloaded material or rotate a credential at its source.

See the [access review protocol](../../protocol/access-reviews.md) for precise deadlines, scope and limitations.

### Review the project audit trail

1. Select the owner relationship and project, then open **Audit & compliance**. The device reads the project stream in pages and checks the links, revision order and signed retention decisions locally. **Chain verified** means the stream agrees with the reported root. Only a separate witness can confirm an independently observed prefix.
2. Search **History** by action, event number, UTC date, identifier or commitment. Filter by action and environment. Expand an event to inspect its evidence. **Retention** shows replayed minimum periods and active legal hold counts. Expired events retain commitments and a decision reference.
3. Use **Witnesses** to compare the project ID, device pin, root and reader assignments with your records. Enroll the witness using the [Agent and owner CLI](../../protocol/audit-v1.md). Refresh after a scan, select **Check witness**, open the Agent's JSONL archive and enter the key pin confirmed separately with the witness operator. A checkpoint older than five minutes remains historical evidence and displays as stale. Events after that checkpoint remain unwitnessed.
4. **Download evidence** signs the full reviewed stream, including events hidden by filters. Protect this readable file as sensitive metadata. Use **Verify package** with the signing device to compare a saved snapshot with the current project. Supply the original witness pin if the file includes a witness receipt. An auditor can also [verify a package offline](../../protocol/audit-v1.md#verify-an-owner-evidence-package) using public pins.

The connected prototype remembers the last checked head and one witness receipt per project until the device locks. Recheck a retained archive after signing in again. The retention authority must match the selected owner device. A changing cursor, missing page or conflicting checkpoint blocks review. Refresh after concurrent changes and investigate persistent discrepancies against an independent copy.

### Existing test installation

From the client repository, copy `apps/flutter/.env.example` to `apps/flutter/.env` and edit the three public URLs. The build script accepts an alternative absolute file path in `ENVARIN_UI_ENV`. Values are compiled into the app and changing them requires rebuilding. Never include a password, token, private key or client secret.

| Setting | Meaning |
| --- | --- |
| `ENVARIN_ISSUER` | Exact Keycloak realm URL without a trailing slash |
| `ENVARIN_API_URL` | Quarkus origin without a path or trailing slash |
| `ENVARIN_WEB_ORIGIN` | Exact browser origin without a trailing slash. Serve from its root |

Use HTTPS except for the IPv4 loopback lab. The server requires the matching `ENVARIN_ISSUER` and a trusted `ENVARIN_UI_ORIGIN` equal to the browser origin for cross-origin requests. Register the two public clients described in the server README.

```sh
./scripts/ui.sh macos
./scripts/ui.sh web
```

The web files are in `apps/flutter/build/connected-web`. Serve that directory only. The desktop app is in `apps/flutter/build/macos/Build/Products/Release/Envarin Lab.app`. A build without URL definitions opens the offline demo. Partial settings and failed sign-ins leave the connected workspace closed.

### Trust boundaries

Both clients use the authorization code flow with [S256 PKCE](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1). The browser keeps a temporary state and verifier in tab session storage during redirect. Access tokens stay in memory. The native app uses the system browser and a temporary IPv4 loopback listener. The Rust engine verifies the signed vault directory, checks the relationship pin and signs the server’s challenge. It verifies and decrypts configuration packets locally. The API sees routing identifiers, administration metadata, revision information and ciphertext.

The portable file contains separately encrypted device and relationship keys and a signed public directory. The web origin supplies executable code and must be trusted with unlocked material. Passwords and displayed values can pass through Dart memory. Never open production vaults in this proof of concept.

## Offline demo

The macOS and browser apps open the same temporary Orbit Labs workspace. A refresh, quit or end-session action discards changes. Separate windows have independent sessions.

### Try a configuration change

1. Open **Core API** and use the **Production** selector to switch to **Staging**. Add a variable or a test secret. Use ⌘K or Ctrl+K to search by key.
2. Open **Compare** and choose **Production**. The Rust engine compares values without returning secret plaintext to the comparison view.
3. Switch from Maya Chen to Alex Reed using the identity menu. The developer can edit variables outside production and compare entries. Only the owner can reveal, copy or edit secrets and export a configuration.
4. Switch back to the owner. Reveal a test secret for 15 seconds or hide it early with Escape. **Export** copies the selected environment to the clipboard. Secrets are excluded by default. The shared CLI formatter supports dotenv, Docker, shell, JSON, Ansible and Kubernetes Pod output.
5. Check **Activity** for session events without entry names or values. Open **Encryption lab** for the separate synthetic grant experiment.

### Scope of the demo

The local Rust store encrypts names and values separately in memory with AES-256-GCM. The session holds both ciphertext and its keys. Native clients load the Rust bridge and the browser loads its WebAssembly build. There is no persistent vault, server synchronization or Keycloak login in this workspace. The identity selector simulates permissions and the activity list is a local preview. Anyone who controls the running client controls the session.

Names, displayed values, edit inputs and plaintext exports can pass through Dart memory. Closing the workspace does not guarantee their erasure from memory, screenshots or clipboard history. Never paste real credentials into this demo.

## Build and test

Follow the [workspace build instructions](../../README.md#try-the-flutter-workspace) from the repository root. Serve the browser build over HTTP on loopback. Opening the HTML file directly will not load the Rust module.

With the Rust and Flutter toolchains and Chrome installed, run the native and Chrome checks from the repository root.

```sh
python3 scripts/test_workspace.py
cd apps/flutter
flutter analyze --no-pub
```

The runner rebuilds both bridges and serves the WebAssembly module and test fonts on a temporary loopback port. The tests cover role and environment boundaries, masked comparisons, export formats, editing, reveal timeout and widths from 320 to 1440 logical pixels.

## Visual assets

[Inter](https://github.com/google/fonts/tree/main/ofl/inter) and [IBM Plex Mono](https://github.com/google/fonts/tree/main/ofl/ibmplexmono) are bundled under the licenses in `assets/fonts`. [Lucide Icons Flutter](https://pub.dev/packages/lucide_icons_flutter) supplies interface icons. The Envarin mark and environment graphic are drawn in `lib/style.dart`. See `tool/render_icons.dart` for the app icon generator.
