# Release Notes

## Tenants with no on-premises Active Directory (2026-12-03)

ADProfiler can now assess a Microsoft Entra ID tenant that has no
on-premises Active Directory. Only the Entra ID collector and `adaudit.py`
run; every check that needs AD data is reported NOT ASSESSED, never as a
pass. No schema change, and nothing changes for AD or hybrid environments.

### Components

| Component | Version |
|---|---|
| `entra_graph_collector.py` | 1.0.9 |
| `adaudit.py` | 1.0.13+standalone |
| Plugins 5022, 8005, 10042, 10043, 10097 | 1.1, 1.1, 1.3, 1.3, 1.1 |
| PostgreSQL schema | v51 (unchanged) |

Other components are unchanged. No new Graph permission: the tenant's
organization record is read under `Directory.Read.All`, already required.

### Changes

- **`entra_graph_collector.py --entra-only`.** Used instead of
  `--domain-fqdn` / `--client-id`, with the same command every run:
  - The first run creates the client record for the tenant itself, named
    after the tenant and keyed by its initial `*.onmicrosoft.com` domain.
    Later runs find it. No AD domain can have that name, so an AD
    collection never merges into it.
  - Every run is recorded as an Entra-only collection run (a `sync_run`
    row with no domain controller, marked
    `capability_probe_result.entra_only`): `running` while it collects,
    then `succeeded`, or `failed` with the reason.
  - It refuses a client that already has AD collections.
- **`adaudit.py`.** An Entra-only run is evaluated like any other, except:
  - every check whose query reads AD tables or views is NOT ASSESSED and
    not run (293 checks at present); its open findings stay open;
  - the AD inventories (users, computers, groups, subnets) are left out
    of the workbook;
  - the console and the workbook's Summary tab say the run was Entra-only;
  - `--skip-entra` is refused, since nothing would be left to run.
  
  An Entra-only run is evaluated only for a client with no successful AD
  collection, so it never stands in for a hybrid client's AD run. The list
  of AD tables is read from the database (every `ad_intel` table or view
  that is not Entra and not `NEUTRAL_RELATIONS`), so a new AD table is
  covered without a code change.
- **Plugins that read AD only for detail** now declare
  `runs_without_ad` and still run on an Entra-only run:
  - 10042 and 10043 (stale accounts): the AD last-logon detail is empty;
  - 10097 (krbtgt synchronized to Entra ID): matched by its Entra name;
  - 8005 (Entra accounts not linked to AD): lists every user of the tenant;
  - 5022 (AD FS updates): a domain federated to AD FS still raises the
    advisory; its summary now says no farm was found in the collected AD.
- **Tests.** `tests/test_entra_only.py` (6 tests) runs the Entra-only path
  against PostgreSQL 17: client and run creation, a full `adaudit.py` run
  with every AD check NOT ASSESSED and no plugin errors, the `--skip-entra`
  refusal, an AD collection preferred over an Entra-only one, and the AD
  table pattern.

### Coverage

On an Entra-only run, 108 checks run (the Entra ID checks, Entra change
detection, and four of the five plugins above) plus the unlinked-account
inventory (8005). A cloud-only tenant already skips the on-premises parts of the
Entra checks that have them (for example on-premises Password Protection,
plugin 10083) from the tenant's `onPremisesSyncEnabled` setting.

### Upgrading

Replace `entra_graph_collector.py`, `adaudit.py` and the five plugin
files. Existing AD and hybrid clients are unaffected. For a cloud-only
tenant, see "Tenants with no on-premises Active Directory" in
`docs/SETUP.md`, section 7.

## E-mail addresses and AD links (2026-11-24)

Every e-mail address an account carries, on both sides, and more Entra ID
accounts linked to their AD account. Needs schema v51 and one full rescan.

### Components

| Component | Version |
|---|---|
| `adprofiler.py` | 1.0.11 |
| `entra_graph_collector.py` | 1.0.8 |
| `adaudit.py` | 1.0.12+standalone |
| PostgreSQL schema | v51 (`migrations/schema_migration_v51.sql`) |

Other components are unchanged. No new Graph or AD permission:
`User.Read.All` covers the new Entra fields, and the two AD attributes are
readable by any domain user.

### Changes

- **Entra addresses.** `entra_graph_collector.py` now also reads
  `otherMails` (alternate addresses; for a guest, the address it was
  invited with), `imAddresses` (Teams / SIP), `identities` (sign-in
  identities: a guest's or external user's sign-in address) and
  `onPremisesUserPrincipalName`. Before, only `mail` and `proxyAddresses`
  were read.
- **AD addresses.** `adprofiler.py` now also reads `otherMailbox` and
  `targetAddress` (the routing address, e.g. `...mail.onmicrosoft.com` in
  Exchange hybrid). The UPN now counts as an address on both sides.
- **Exact links.** As before, an Entra account is linked to its AD account
  when its on-premises SID matches. New: when the SID matches nothing, the
  sync anchor (`onPremisesImmutableId`, normally the AD objectGUID) is
  tried. `entra_user.on_prem_match_method` records which (`sid` or
  `immutable_id`). The collector also stores where a synced account came
  from (`onPremisesDomainName`, `onPremisesSamAccountName`), so an account
  synced from a domain that was not collected can be identified.
- **Likely links.** An Entra account with no exact link that shares an
  e-mail address with an AD user is listed as a likely match (view
  `v_entra_ad_address_match`). This is typically a separate cloud-only
  admin account whose alternate address is the person's work address. A
  shared address is not proof of the same person, so likely matches are
  never stored as links and no plugin treats them as one.
- **New views:** `v_ad_user_address` and `v_entra_user_address` list every
  address of every account, one row per address and source; non-email
  values (X500, X400, SIP proxy entries, guest `#EXT#` UPNs) are excluded.
- **User inventory (8001 v1.3).** It lists every address from both sides:
  - `email_address_sources` repeats each address with where it came from
    (for example `AD otherMailbox`, `Entra otherMails`, `Entra sign-in
    identity`);
  - `linked_entra_accounts` names the linked Entra account and how it was
    linked;
  - `likely_entra_accounts` names unlinked Entra accounts that share an
    address with the user.
- **New inventory: 8005, Entra Accounts Not Linked to AD.** Every Entra
  account without an exact AD link: why (cloud-only, guest, or synced from
  a domain not collected, with that domain\account), all its addresses with
  their sources, and the AD users it shares an address with.
- **Run summary.** The collector reports how many users were linked by the
  sync anchor and how many unlinked users have a likely match.
- **Schema checks.** The collector now refuses to run against a schema older
  than v51, with the fix, before reading Graph. `adaudit.py` needs v51.

### Coverage

406 active plugins (401 finding checks, 5 inventory reports) plus 5 retired
stubs.

### Upgrading

1. Replace the scripts and `plugins/`, and add `migrations/schema_migration_v51.sql`.
2. Run `schema_setup.py`, preferably with `--backup-dir`. It applies v51
   and says a full rescan is needed.
3. Run `adprofiler.py` once with `--full-rescan`. Otherwise the new AD
   columns stay empty for users that do not change.
4. Run `entra_graph_collector.py`, then `adaudit.py`.

## Plugin update (2026-11-20, second part): research, tools and Microsoft changes

From a review of security research, attack and audit tool releases,
Microsoft's Entra announcements and threat intelligence, and government
guidance published between 21 October and 20 November 2026 (sources:
SpecterOps, Huntress, Proofpoint, Semperis, Microsoft Threat Intelligence,
Microsoft support articles and Message Center notices, PingCastle, and
independent Entra researchers). Each check reads data the collectors
already store. No script, collection or schema change.

### New plugins

| Plugin | Checks |
|---|---|
| 1053 Password Age Reset Without a Password Change (pwdLastSet Refreshed) | The directory's replication metadata shows `pwdLastSet` written more than a day after the password itself (`unicodePwd`): the password age was reset (for example by ticking and unticking "must change password at next logon") without a new password, which fools expiry and password-age checks. High for an enabled privileged account, low for other enabled accounts. From PingCastle 4.1.2.0. |
| 2047 Computer dNSHostName Does Not Match Its sAMAccountName | A computer's `dNSHostName` does not start with its own name: the attribute was edited, the Certifried technique for getting a certificate in another machine's name. Medium when the host name is another computer's name, low otherwise. Complements 2036. From PingCastle 4.1.2.0. |
| 2048 iSCSI Target Server Host -- Confirm CHAP Authentication (Disk Theft) | A computer registered an `iSCSITarget` service principal name. Without CHAP, anyone who guesses an allowed initiator name can mount and read its virtual disks; SpecterOps (4 November) pulled a domain controller's NTDS.dit this way. High for a DC, Tier 0 or Hyper-V host. CHAP is set on the host, so it asks for confirmation. |
| 9046 Group Policy Turns Off the 2026 Authentication Hardening | A linked GPO sets an opt-out value: `LdapSPNVerificationLevel` = 0 (KB5134907), `ClientAllowUnsignedNtlm` = 1 (KB5135557), `BlockNtlmv1SSO` = 0 (KB5066470) or AD FS `RemediateDkmAcl` = 0 (KB5121391, exploited CVE-2026-56155). High for the AD FS opt-out or the LDAP opt-out on DCs. Needs SYSVOL. |
| 9047 Domain Controllers Accept Certificates Whose Revocation Cannot Be Checked | The DCs' Group Policy sets the KDC's `UseCachedCRLOnlyAndIgnoreRevocationUnknownErrors`: revoked logon certificates can keep working (Semperis "zombie certificates", October 2026). Needs SYSVOL. |
| 10124 Vendor Application Known to Have Been Abused Across Tenants (ConnectWise / SkyKick) | A service principal of the seven ConnectWise Cloud Backup / Cloud Management (formerly SkyKick) applications, or of the vendor's tenant, is present. Their identities were used against more than a thousand tenants in October 2026. Critical while enabled. AppIds verified against SpecterOps and Huntress. |
| 10125 Application Sign-Ins Not Covered by Conditional Access (Workload Identities) | This tenant's applications hold client secrets or certificates and no enabled Conditional Access policy targets service principals; stolen application secrets were used at scale in October-November 2026. Medium with Workload ID Premium, low without. |
| 10126 Federated Credential Trusts a Repository by Name (Repository Recycling) | A GitHub Actions or GitLab federated credential matches the repository by name instead of its numeric ID, so a re-created repository could sign in as the application. High when the application is privileged. |
| 10127 Third-Party Agent Blueprint Can Create Agent Identities (BluePhishing) | Another organisation's service principal holds `AgentIdentity.CreateAsManager` and can create agent identities that inherit its permissions (Proofpoint, 9 November). Granted automatically to blueprints until 4 November 2026. |
| 10128 Microsoft Developer Tools Usable by Every User (AuthCodeFix / ConsentFix Phishing) | Azure CLI, Azure PowerShell or Visual Studio Code do not require user assignment; AuthCodeFix phishing steals sign-in codes through them. Low: a hardening recommendation. |

### Changed plugins

- **10075 v1.1 (dynamic group rules):** Microsoft retired the `memberOf`
  operator on 3 November 2026; groups using it no longer update. Now high
  when the group is used by Conditional Access or a privileged application,
  medium otherwise (was low).
- **10030 v1.2 (weak authentication methods):** SMS and voice findings carry
  the retirement of Microsoft-provided SMS and voice delivery (1 February
  2027; password reset in phases from that date).
- **5023 v1.1 (DC November update):** also names the October fix for the
  LDAP signing bypass CVE-2026-70229, which has a public exploit since 23
  October.

### Coverage

405 active plugins (401 finding checks, 4 inventory reports) plus 5 retired
stubs.

### Upgrading

Replace `plugins/`. No migration, no collection change; schema v50 as
before. 2048 asks for CHAP to be confirmed and stands until waived.

## Plugin update (2026-11-20): November 2026 security advisories

From a review of the Active Directory and Entra ID advisories published
between 21 October and 20 November 2026 (November 2026 Patch Tuesday and
the out-of-band Entra advisories), against the data the collectors already
store. No script, collection or schema change.

### New plugins

| Plugin | Checks |
|---|---|
| 10123 Application Holds a Microsoft Graph Role-Removal Permission (CVE-2026-114162) | A service principal holds `RoleAssignmentSchedule.Remove.Directory` or `RoleEligibilitySchedule.Remove.Directory` on Microsoft Graph. CVE-2026-114162 (CVSS 9.1) lets such an application assign privileged roles, up to Global Administrator. Critical for an enabled application permission; high when the service principal is disabled or holds it only as a delegated grant. Microsoft first-party applications are excluded. |
| 7010 Forest Trust Exposed to Cross-Forest Kerberos Elevation of Privilege (CVE-2026-122164) | An outbound or two-way forest trust lets the partner forest authenticate here; CVE-2026-122164 lets an attacker who controls the trusted forest raise an identity with access here to SYSTEM. High without Selective Authentication, medium with it. Counts the foreign principals present. Patch level is not visible, so it asks for the update to be confirmed. |
| 4040 Object Name Contains PowerShell Command-Injection Characters (CVE-2026-123387) | An object's RDN, sAMAccountName or userPrincipalName carries a PowerShell payload shape (`$(`, a quote followed by `;`, `\|` or `&`, a separator followed by a command; high) or a backtick or line break (medium). CVE-2026-123387: a delegated user renames an object and a generated remediation script later runs the name as an administrator. Ordinary punctuation (O'Brien, R&D) is not reported. |
| 9045 Outgoing NTLM Is Not Restricted by Group Policy (NTLM Hash Leak and Relay) | No linked GPO sets "Restrict NTLM: Outgoing NTLM traffic to remote servers" to audit or deny (medium), or it is only audited, or denied only in GPOs linked to OUs (low). The path of the Outlook NTLM hash leak CVE-2026-124194 (exploited in the wild) and NTLM spoofing CVE-2026-121680. Needs SYSVOL. |
| 5023 Confirm the November 2026 Security Update on Domain Controllers | Lists the domain controllers to confirm for the November 2026 update: unauthenticated LDAP remote code execution (CVE-2026-119958, 9.8), Kerberos relay to SYSTEM (CVE-2026-85844, 9.8), AD DS remote code execution (CVE-2026-118146). Names DCs on an operating system that no longer receives updates. Stands until waived, like 5022 for AD FS. |

Not turned into checks: the other November AD DS, Kerberos, AD CS, LSASS
and DNS fixes are patch-only (5023 covers the domain controllers); the DNS
remote code execution CVE-2026-81384 needs a DNS server plug-in, which is
not stored in AD (3013 covers DnsAdmins); the Entra Private Network
Connector fix CVE-2026-109460 needs connector versions, which are not
collected; CVE-2026-109469 and CVE-2026-109490 were fixed by Microsoft in
the service.

### Upgrading

Replace `plugins/`. No migration, no collection change; schema v50 as
before. 5023 and 7010 stand until waived (`exception_waiver`) once the
update is confirmed.

## Standalone edition (2026-11-06)

The `standalone` branch: the scripts are run by hand, interactively, and the
results are the console report and an Excel workbook. Nothing is sent
anywhere.

### Components

| Component | Version |
|---|---|
| `adprofiler.py` (Active Directory collector) | 1.0.10 |
| `sysvol_collector.py` (used by `adprofiler.py --sysvol`) | 1.2 |
| `entra_graph_collector.py` (Entra ID collector) | 1.0.7 |
| `adaudit.py` (plugin runner and report writer) | 1.0.11+standalone |
| `schema_setup.py` (creates or upgrades the schema) | 1.3 |
| `run_lock.py` (one run at a time) | 1.1 |
| `secret_input.py` (passwords from a prompt, an option or the environment) | 1.1+standalone |
| PostgreSQL schema (`schema_init.sql`) | v50 |

### Changes since the 2026-11-01 plugin update

- **The Excel workbook is always written.** `adaudit.py` no longer sends
  results anywhere: the push and all its options, and `--no-excel`, are
  removed, and so is exit status 5. Evaluation runs are recorded with
  `push_status` 'skipped'; the schema's other push columns are unused.
- **Passwords** come from a hidden prompt by default. The command-line
  option, the environment variable and the `_FILE` variant (a file holding
  the password on its first line) also work (`SETUP.md`, section 7).
- **Stopping cleanly:** Ctrl-C or SIGTERM rolls the run back or marks it
  aborted, and the script exits 130.
- **Logs and reports:** `--log-dir` puts each script's log file in a chosen
  directory; `adaudit.py --report-dir` says where the workbook goes.
- **A failed Entra collection need not hold up the AD results:**
  `adaudit.py --skip-entra` makes the Entra checks NOT ASSESSED instead of
  evaluating older Entra data as current. Their open findings stay open.
- **The database integrity check works** (schema v50):
  `check_scd2_integrity()` covers all 36 history tables; it failed for
  every caller before, and reported false ACL duplicates.
- **`schema_setup.py`** creates or upgrades the schema without `psql`.
  `schema_init.sql` is the v50 baseline; later changes are migrations in
  `migrations/`, applied in order. With `--backup-dir` it saves the database
  with `pg_dump` before migrating it (`SETUP.md`, section 5).
- **`PERMISSIONS.md`** is the setup guide for the client's administrators:
  the AD service account, the Entra ID App Registration and network access.
- **Documentation** is in `docs/`.
- **Tests** (`tests/`): every plugin loads, and the schema chain is tested
  against PostgreSQL 17. CI runs them on every push and pull request.
- `tzdata` is no longer a requirement.

### Upgrading

Replace the scripts and `docs/`, and run `schema_setup.py` (it applies v50
to an older database, or says to create a new one when the database is older
than the v50 baseline allows).

## Plugin update (2026-11-01): security bulletin review

From a review of the January-October 2026 Microsoft security updates and
other published research on Active Directory and Entra ID, against the
plugin set. Each new check reads data the collectors already store. No
script or schema change.

### New plugins

| Plugin | Checks |
|---|---|
| 6015 Enterprise CA Exposed to CertiGhost (CVE-2026-54121) Preconditions | An Enterprise CA publishes a client-authentication template whose subject is built from the requester's DNS name (such as Machine) that Domain Computers or another broad group can enroll in. High when an ordinary user can also come by a computer account (MachineAccountQuota, or computers owned outside Tier 0). The CA's patch level and EditFlags are not visible, so it asks for them to be confirmed. |
| 5022 AD FS Is Deployed -- Confirm the July and October 2026 AD FS Updates | An AD FS farm (DKM container and keys) is in the domain, or Entra ID federates domains to an AD FS endpoint hosted elsewhere. July 2026 fixed an exploited elevation of privilege (CVE-2026-56155); October 2026 fixed two Critical spoofing flaws (CVE-2026-108131, CVE-2026-96222). Names the AD FS servers through the farm's gMSA. |
| 9043 RC4 or DES Re-Enabled for Kerberos on Domain Controllers by Group Policy | The DCs' Group Policy sets the KDC's `DefaultDomainSupportedEncTypes` with RC4 or DES (undoes the CVE-2026-20833 hardening for every account), or "Configure encryption types allowed for Kerberos" allows DES or RC4 on the DC. Needs SYSVOL. |
| 9044 Domain Controllers Allow Vulnerable Netlogon Secure Channels (ZeroLogon Exception) | The DCs' Group Policy sets `VulnerableChannelAllowList`, re-opening ZeroLogon (CVE-2020-1472) for the accounts it allows; critical when that includes domain controllers. Needs SYSVOL. |
| 10122 External MFA Provider Backed by an Untrusted Application (TrustSink) | An enabled external authentication method is backed by an application registered in the tenant itself, by an application with no service principal, or by a third-party application without a verified publisher -- the pattern of the TrustSink technique (Varonis, September 2026), where a rogue provider collects users' passwords at sign-in. |

### Changed plugins

- **1024 v1.7, 2018 v1.4 (RC4 accounts):** since the CVE-2026-20833
  enforcement (April 2026; rollback removed July 2026) domain controllers
  issue AES-only service tickets for accounts whose
  `msDS-SupportedEncryptionTypes` is not set. Those accounts are no longer
  reported unless Group Policy puts RC4 back into the KDC default (as 9043
  reads it). This removes most of their findings -- on a typical domain,
  2018 reported every NAS, Linux host and cluster object. Accounts set
  explicitly without AES are still reported; 1024 rates them high (the
  remaining RC4 exposure). Both now run without SYSVOL (the Group Policy
  check is then skipped).
- **1045 v1.1 (no AES keys):** text brought up to the July 2026
  enforcement; for a service account the summary says whether its service
  tickets now fail or still work only because RC4 is explicitly allowed.
- **11026 v1.2 (tenant policy changed):** an external authentication method
  added enabled, or switched to enabled, is now high. Before, a newly added
  method was treated as a newly collected field and not reported at all.
- **4009 v1.6 (MachineAccountQuota):** the Microsoft Entra Kerberos server
  object no longer makes "Add workstations to domain" read as not configured
  (medium) in tenants that use Entra Kerberos; CertiGhost added to the
  explanation and references.

### Coverage

390 active plugins (386 finding checks, 4 inventory reports) plus 5 retired
stubs.

### Upgrading

Replace `plugins/`. No migration, no collection change; schema v49 as
before. Findings of 1024 and 2018 for accounts without
`msDS-SupportedEncryptionTypes` close as remediated at the next adaudit run
(unless Group Policy re-enables RC4 in the KDC default).

## Release 1.0.x updates (2026-10-30)

Fixes and hardening made after release 1.0, from running it against a live
domain and tenant and from a full code review. Three schema migrations (v47,
v48, v49); no plugin added or removed.

### Components

| Component | Version |
|---|---|
| `adprofiler.py` (Active Directory collector) | 1.0.6 |
| `sysvol_collector.py` (used by `adprofiler.py --sysvol`) | 1.2 |
| `entra_graph_collector.py` (Entra ID collector) | 1.0.4 |
| `adaudit.py` (plugin runner and report writer) | 1.0.5 |
| `run_lock.py` (one run at a time; new) | 1.1 |
| PostgreSQL schema (`schema_init.sql`) | v49 |

### Changes

adprofiler.py 1.0.6 (2026-10-31): the domain controller's host name is read
correctly. ldap3 returns dnsHostName as a plain string once the AD schema is
loaded, and its first character was taken, so the log said "Domain
controller D" and sync_run.dc_dns_hostname held "D". The deleted-object
watermark, which compares the DC's invocationId, was not affected. No
schema change.

Code review fixes, low severity (2026-10-30, adprofiler.py 1.0.5,
entra_graph_collector.py 1.0.4, adaudit.py 1.0.5, run_lock.py 1.1, schema
v49):

- **Partitions no longer depend on the session time zone.** Monthly
  partitions are made on UTC month boundaries; runs from sessions in
  different time zones could make overlapping partitions (the run aborted)
  or leave a gap. The migration also rebuilds empty future partitions so an
  existing gap or overlap is removed.
- **The run lock survives an idle network path.** Its connection, idle for
  the whole run, now uses TCP keepalives and is exempt from
  `idle_session_timeout`; a dropped connection released the lock silently.
- **LDAPS certificates can be verified:** new optional `--ca-cert FILE`
  (with `--ssl`) checks the domain controller's certificate and name.
  Without it the certificate is still not checked, and the log now says so.
- **Collector details:** an ACE that changed between explicit and inherited
  is versioned; the gMSA "unresolved" count in the log is right; log files
  are UTF-8; PIM-eligible synced admins are matched to their AD accounts;
  a repeated Graph page no longer breaks the Entra run; the partial-run
  report lists every source; a non-GUID `--client-id` gives a clear error.
- **Change detection:** a group is no longer a member of itself through a
  nesting cycle; 11003 no longer reports a membership that only changed its
  primary-group flag; 11027 uses the real time of the previous Entra
  collection; a delegated grant whose resource could not be looked up no
  longer churns the history; a changed STIG or tool reference is recorded;
  a reopened finding is dated from when it reopened.
- **Plugin accuracy:** 9035 reads the KDC armoring level
  (`CbacAndArmorLevel`); 9020 and 9040 ignore the disabled half of a GPO;
  5020 accepts SYSVOL paths through the NetBIOS or a DC name; 1001 and 1002
  leave out the disabled built-in Guest and DefaultAccount; 2024, 2027,
  2028, 10042-10044 and 10110 measure age from the collection, not from
  when adaudit.py runs; 10076 no longer lists secret-lifetime gaps when
  secrets are blocked; 10021 checks the device filter's mode.

Code review fixes, medium severity (2026-10-30, adprofiler.py 1.0.4,
sysvol_collector.py 1.2, entra_graph_collector.py 1.0.3, adaudit.py 1.0.4,
schema v48):

- **Group Policy deletions take effect.** A Registry.pol "delete this
  value" entry was stored under its own key, so a value a higher-precedence
  GPO deleted still looked set to the Group Policy checks (9010-9038). It
  now overrides the value it deletes, and the Hardened UNC Paths (9029) and
  ASR rules (9037) lists honour a GPO that replaces the whole list.
- **Group Policy OU matching treats `_` and `%` in OU names literally**
  (schema view `v_gpo_dc_application`, plugin 9039). They acted as
  wildcards, so GPOs could be applied to the wrong DCs.
- **A failed optional read no longer looks like everything was removed.**
  When the OUs, GPOs, sites, KDS keys, AD FS, DNS zones or certificate
  services objects could not be read, adprofiler.py closed all their ACL,
  GPO link and SYSVOL records, and the next good run reported them all as
  newly granted. They are now kept unchanged for that run; if the GPOs
  could not be read, SYSVOL is not read either (the Group Policy checks are
  NOT ASSESSED for that run).
- **Descriptions are stored as text** for users, computers and groups,
  instead of as `{"..."}` array literals. The first adprofiler.py 1.0.4 run
  rescans every object once to rewrite them (automatic).
- **Members who can add themselves to Domain Admins count as privileged**
  (schema view `v_privileged_principal`): write access to the member
  attribute of Tier 0 groups or AdminSDHolder, reset-password on
  AdminSDHolder, and inheritable domain-root ACEs aimed at OUs.
- **Entra licences in their grace period count as licensed**
  (`v_entra_tenant_capability`); 10121 reported "no P1/P2" and 10025, 10037
  and 10038 were suppressed.
- **Entra change detection** (11020, 11027, 11029): a group that becomes
  sensitive no longer reports all its existing members and owners as
  added; a privileged role that was removed and later granted again is
  reported; groups sensitive through an app role stay sensitive when that
  app's assignments can't be read.
- **Group Policy change detection** (11021): the first settings added to a
  GPO that was empty when SYSVOL was first read are reported.
- **Fewer false findings:** 6007 ignores inherit-only ACEs (false critical
  ESC5 on CA hosts); 5009 ignores read-only Enterprise Key Admins ACEs;
  1025 treats Key Admins and Enterprise Key Admins as protected groups and
  honours dwAdminSDExMask; 2006 and 2007 leave out the Seamless SSO account
  AZUREADSSOACC$ (10008 covers it); 10058 no longer reports an active and an
  eligible assignment twice.
- **Fewer missed findings:** 10004 treats "MFA or terms of use" as optional
  MFA; 10053 and 10058 match custom-role actions written for
  `.myOrganization`; 2024, 2025, 2027 and 2028 match "Windows Server(R)
  2008" hosts.
- **adaudit.py counts the open findings of NOT ASSESSED plugins.** They are
  kept open, but were left out of `--fail-on`, the console report
  and the compliance sheets; they are now listed there, marked as kept from
  the last assessment.

Code review fixes, high severity (2026-10-30, adprofiler.py 1.0.3, adaudit.py
1.0.3, schema v47):

- **Domains with more than 1,000 deleted objects** could not be collected:
  the deleted-objects capability check used an unpaged search, which a domain
  controller refuses past its MaxPageSize, so every run failed (with advice
  to grant a right the account already had). The check now pages.
- **Deletions are found whichever domain controller is queried.** The
  deleted-object watermark (an update sequence number) is local to one DC,
  but was reused against whatever DC the next run reached, e.g. with
  `--dc-host` set to the domain name: deletions were missed and the deleted
  accounts stayed in the findings for good. Each run now records its DC's
  identity (schema v47); a run against another DC, or a restored one,
  checks every deleted object. Per-DC USN counters no longer make every
  object look modified after a DC change. An object changed and deleted
  within the same run no longer rolls the whole run back.
- **LDAP referrals are no longer followed.** ldap3 followed them by default
  and re-sent the bind password, unencrypted, to the referred host.
- **Grants to Everyone, Authenticated Users and other broad principals are
  reported** by the ACL and certificate-services checks (5001-5005, 5008,
  5010, 6006-6008). When the domain had no object for such a principal, its
  ACEs were dropped, so DCSync, AdminSDHolder, domain-root and ESC4/ESC5
  grants to Everyone produced no finding.
- **5021 no longer reports routine delegations as critical attack paths.**
  Inherit-only ACEs are applied to the descendants they reach instead of
  the object that carries them, and a lone replication right is no longer
  called DCSync.
- **Conditional Access coverage needs an unconditional policy** (10014,
  10021, 10022, 10024, 10026). A policy narrowed by client app types,
  locations, platforms, risk levels, a device filter or authentication
  flows no longer counts; the standard "Block legacy authentication" policy
  had been taken as MFA coverage for admin portals and excluded users.

Earlier 1.0.x changes:

- **Group Policy checks need SYSVOL from the run being evaluated**
  (adaudit.py 1.0.1, adprofiler.py 1.0.1, plugin 4009 v1.5). The Group
  Policy settings checks are NOT ASSESSED unless that collection run read
  SYSVOL (`adprofiler.py --sysvol`). Before, a run without `--sysvol`, or
  whose SMB read failed, was checked against the Group Policy data of the
  last `--sysvol` run as if it were current. adprofiler.py says when a run
  does not collect Group Policy settings. Plugin 4009 (MachineAccountQuota)
  now reports from LDAP alone without SYSVOL instead of NOT ASSESSED.
- **One run at a time** (adprofiler.py 1.0.2, entra_graph_collector.py
  1.0.1, adaudit.py 1.0.2, new `run_lock.py`). The three scripts share a
  PostgreSQL advisory lock taken right after the PostgreSQL settings are
  read. A script started while another run holds it logs who holds it and
  how to clear the lock, and exits with status **75** without doing
  anything. PostgreSQL releases the lock whenever the holding process
  exits, crashes or is killed. Before, overlapping collections could leave
  duplicate current versions of objects.
- **A throttled optional Entra source no longer aborts the collection**
  (entra_graph_collector.py 1.0.2). An optional source that Microsoft keeps
  throttling (HTTP 429), or that keeps failing with a temporary server or
  network error, is recorded as not read and its checks are NOT ASSESSED,
  as for a missing licence. The required reads (users, directory roles,
  security posture, applications, Graph permission grants) still abort.
- `.gitignore` keeps compiled files, collected output (`*.log`, `*.xlsx`),
  the virtual environment and credentials out of the repository.

### Exit status

Every script exits non-zero when it did not complete. adprofiler.py and entra_graph_collector.py: 0 success, 1
failed, 75 not started (another run holds the run lock), 130 interrupted.
adaudit.py: 0 complete, 1 fatal error, 3 complete but a plugin errored, 4
findings at or above `--fail-on`, 75 not started, 130 interrupted.

### Upgrading from 1.0 or an earlier 1.0.x

Replace the scripts and `plugins/`, **add `run_lock.py`** next to them (all
three scripts import it and fail to start without it), and **apply the
schema migrations the database does not have yet, in order**:
`schema_migration_v47.sql`, `schema_migration_v48.sql`, then
`schema_migration_v49.sql` (`psql -v ON_ERROR_STOP=1 -f
schema_migration_v47.sql`, and the same for the others). adprofiler.py 1.0.5
and adaudit.py 1.0.5 refuse to run against an older schema. No
`--full-rescan` is needed:

- the first adprofiler.py 1.0.3+ run checks every deleted object once;
- the first adprofiler.py 1.0.4 run rescans every object once by itself
  (descriptions), so it takes as long as a first collection;
- the first entra_graph_collector.py 1.0.3 run stores a new version of each
  sensitive-group member's change history (not reported by any plugin).

## Release 1.0 (2026-10-22)

The first release of ad-security-profiler, made from the development line
(since merged into `release`) at the point where Entra ID
coverage waves 1 and 2 were merged and verified against a live tenant.

### Components

| Component | Version |
|---|---|
| `adprofiler.py` (Active Directory collector) | 1.0.0 |
| `sysvol_collector.py` (used by `adprofiler.py --sysvol`) | 1.1 |
| `entra_graph_collector.py` (Entra ID collector) | 1.0.0 |
| `adaudit.py` (plugin runner and report writer) | 1.0.0 |
| PostgreSQL schema (`schema_init.sql`) | v46 |

The version numbers change from adprofiler.py 0.9.1, entra_graph_collector.py
0.9.1 and adaudit.py 0.10.6. Behavior does not change: the release adds no
collection, no plugin change and no schema change.

### Coverage

385 active plugins -- 381 finding checks and 4 inventory reports -- plus 5
retired stubs:

| Category | Plugins |
|---|---|
| Hybrid Identity (Entra ID) | 101 |
| User Accounts | 48 |
| Computer Accounts | 46 |
| Domain | 38 |
| Groups | 31 |
| Change Detection | 31 |
| Organizational Units | 24 |
| ACLs | 19 |
| Certificate Services | 14 |
| Trusts | 9 |
| Inventory | 4 |

Plugins that need an optional Entra data source (66 of them) are reported as
NOT ASSESSED when the source could not be read, for example when the tenant
has no Entra ID P1/P2 licence or a Graph permission was not granted. The
reason is stored per source in `entra_collection_status`.

### Requirements

- Python 3 with the packages in `requirements.txt`, in a virtual environment.
- PostgreSQL 17.
- A read-only AD bind account, and an Entra ID app registration with the
  Graph application permissions listed in `SETUP.md`.

### Installing

Follow `SETUP.md`. A new database is created from `schema_init.sql` alone.

### Upgrading to 1.0

- **From schema v46** (adprofiler.py 0.9.1 / entra_graph_collector.py 0.9.x /
  adaudit.py 0.10.6): replace the scripts and `plugins/`. No migration and no
  `--full-rescan` are needed.
- **From an older schema:** apply each `schema_migration_vNN.sql` after the
  database's current version, in order, up to v46 (adprofiler.py names the
  files it needs). Then run `adprofiler.py` once with `--full-rescan`, as
  `SETUP.md` (Troubleshooting) describes.

Never run `schema_init.sql` against a database that already holds data.

### Known limitations

- `adaudit.py` needs at least one successful `adprofiler.py` run for the
  client. An Entra-only tenant (no Active Directory) is not supported.
- Security descriptors are read for targeted objects only (domain root,
  AdminSDHolder, OUs, well-known and PKI containers, certificate templates,
  CAs, DNS zones, domain controllers and protected objects), not for every
  directory object.
- Group Policy settings are read only with `adprofiler.py --sysvol`.
- Secrets are never collected: no passwords, LAPS or gMSA passwords, KDS
  root keys or AD FS DKM key.
