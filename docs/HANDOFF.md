# AD Security Profiler — Project Handoff

As of 2026-12-01.

## Summary

The AD Security Profiler is a Python toolset that audits Active Directory and Microsoft Entra ID. It collects both into a PostgreSQL 17 database and evaluates them with 406 plugins (401 findings, 5 inventories). As of 1 December 2026 all three active lines are green in CI, on schema v51.

- **What it does:**
  - reads AD over LDAP, plus Group Policy files from SYSVOL;
  - reads Entra ID over Microsoft Graph;
  - keeps history of every change in the `ad_intel` schema;
  - reports PASS/WARN/FAIL findings mapped to NIST, CIS, PCI DSS, ISO 27001, SOC 2, HIPAA, CISA SCuBA, DISA STIG, MITRE ATT&CK and CVE advisories.
- **Two editions:**
  - **Standalone:** run by hand; produces a console report and an Excel workbook.
  - **Development:** also runs unattended under a daemon in a container and pushes results to the FortifyData platform.
- **Ownership:**
  - The repository `prisoner881/ad-security-profiler` holds `release`, `development` and `standalone`.
  - FortifyData's Keith (DevOps) and Ashad (development) took over platform development in `fortifydata/collector-ad-profiler`, a copy of `development`.
  - `standalone` stays in the original repository for interactive use.
- **Branch state at handoff:**
  - `standalone` is at `c72505e`.
  - `development` is at `c3f0319`, where pull request #55 merged on 24 November.
  - `release` is at `f8deddb`, the 1 November snapshot, and is behind both.
- **Not yet done:** none of the November work has been run against a live domain or tenant.

## Repositories and branches

There are two repositories. Platform work now happens on FortifyData's copy of `development`. FortifyData's copy does not yet have the 24 November merge (pull request #55).

| Repository / branch | Head | Date | What it is |
| --- | --- | --- | --- |
| `prisoner881/ad-security-profiler` `standalone` | `c72505e` | 2026-11-24 | Interactive edition, Excel only: no daemon, platform push or Docker. Created from `development` at `140a398`. |
| `prisoner881/ad-security-profiler` `development` | `c3f0319` | 2026-11-24 | Full edition: daemon, platform push, container image, CI. Includes the November plugins and schema v51. |
| `prisoner881/ad-security-profiler` `release` | `f8deddb` | 2026-11-01 | Older snapshot at schema v49: no `schema_setup.py`, no `migrations/`, collector 1.0.4. |
| `fortifydata/collector-ad-profiler` `development` | `a595fd5` | 2026-11-11 | The original repository's `development` at `140a398`, plus 16 commits from Keith (manager mode, image renamed to `fortifydata/collector-ad-profiler`, CI). |
| `fortifydata/collector-ad-profiler` `release` | `d6a272f` | 2026-11-10 | The original repository's `release` (`f8deddb`) plus one CI pull request. |

- **Freshness of the FortifyData rows:** they reflect the last fetch of a local clone and may be behind.
- **To bring FortifyData current:** merge the original repository's `development` (from `140a398` to `c3f0319`) into FortifyData's `development`.
- **How changes reached the original repository:** through pull requests from the session branch `claude/ad-security-profiler-analysis-8itlch`, merged by the owner. `standalone` was pushed to directly, with the owner's approval.

## Architecture

![Two collectors fill one PostgreSQL database; adaudit turns it into findings](HANDOFF-architecture.png)

Each collection runs top to bottom: AD and SYSVOL through `adprofiler.py`, Entra through the Graph collector, all into one database that `adaudit.py` evaluates. On `development` the daemon drives the same steps on the platform's schedule and pushes the results.

## Components and versions

The schema and `adprofiler.py` are identical on `standalone` and `development`. `standalone` is ahead with Entra-only support (`entra_graph_collector.py` 1.0.9, `adaudit.py` 1.0.13+standalone, 3 December) is not on `development` yet. `development` adds three files: the daemon, the platform client and the push module.

| File | Role | `standalone` | `development` |
| --- | --- | --- | --- |
| `adprofiler.py` | AD collector (LDAP); SCD2 history into PostgreSQL | 1.0.11 | 1.0.11 |
| `sysvol_collector.py` | Group Policy and NETLOGON content over SMB (`adprofiler.py --sysvol`) | 1.2 | 1.2 |
| `entra_graph_collector.py` | Entra ID collector (Microsoft Graph, application permissions); `--entra-only` for tenants with no AD | 1.0.9 | 1.0.8 |
| `adaudit.py` | Runs the plugins; console report and Excel workbook | 1.0.13+standalone | 1.0.12 |
| `schema_setup.py` | Creates or upgrades the schema; pre-migration `pg_dump` backup | 1.3 | 1.3 |
| `run_lock.py` | One run at a time across all scripts | 1.1 | 1.1 |
| `secret_input.py` | Passwords from a prompt, an option, an environment variable or a `_FILE` | 1.1+standalone | 1.1 |
| `collector_daemon.py` | Unattended scheduler, health reporting, manual-run hooks | none | 1.2.0 |
| `platform_client.py` | FortifyData platform activation and health API | none | 2.0 |
| `adaudit_push.py` | Pushes findings and inventories to the platform ingest API | none | contract 1.0 |
| PostgreSQL schema | `schema_init.sql` (v50 baseline) + `migrations/` | v51 | v51 |
| Container image | `fortifydata/collector-ad` (amd64 + arm64) | none | 1.2.0 |

- **Image name:** FortifyData renamed the image `fortifydata/collector-ad-profiler` in their repository, starting at 1.3.0.
- **Requirements:** PostgreSQL 17 or later and Python 3 (CI uses 3.13). Packages are in `requirements.txt`: ldap3, psycopg2-binary, requests, impacket, cryptography and openpyxl.

## Database schema and migrations

The schema is the `ad_intel` schema in PostgreSQL 17: about 80 tables, at version v51. It is a frozen v50 baseline (`schema_init.sql`, never edited) plus one file per later version in `migrations/`. `schema_setup.py` applies that chain to a new or existing database.

- **History:** AD objects are kept as SCD2 history, each row with a `valid_from` and `valid_to` and partitioned by month.
  - `directory_object_version.attributes_full` holds every collected attribute, including the parsed `msDS-ReplAttributeMetaData`.
  - `check_scd2_integrity()` verifies the history.
- **Main table groups:**
  - AD objects: `directory_object` and the `ad_*` typed tables.
  - Edges: `acl_edge`, `group_member_edge`, `spn_edge`, `delegation_edge`, `gpo_link_edge`, `gpo_setting_edge`, and others.
  - Entra snapshots: `entra_*`, refreshed each collection. `entra_tenant_setting` is a generic name/JSON store for tenant-wide policies.
  - Evaluation results: `control_*` (evaluation runs and finding history) and `exception_waiver`.
- **Views plugins rely on:** `v_privileged_principal` (Tier 0), `v_effective_group_membership`, `v_gpo_dc_application`, `v_dc_effective_gpo_setting`, `v_entra_tenant_capability`. v51 added `v_ad_user_address`, `v_entra_user_address` and `v_entra_ad_address_match`.
- **v51 (`migrations/schema_migration_v51.sql`):**
  - adds Entra columns `other_mails`, `im_addresses`, `identities`, the on-premises UPN, immutable ID, sAMAccountName and domain, and `on_prem_match_method`;
  - adds AD columns `other_mailbox` and `target_address`;
  - adds the three address views;
  - asks for one `adprofiler.py --full-rescan` afterwards.
- **Version gates:** each script refuses an older schema and names the fix (run `schema_setup.py`).
  - `adprofiler.py` `EXPECTED_SCHEMA_VERSION` = 51, an exact match.
  - `adaudit.py` `REQUIRED_SCHEMA_VERSION` = 51, a minimum.
  - `entra_graph_collector.py` `REQUIRED_SCHEMA_VERSION` = 51, a minimum.
- **Upgrading a database:**
  1. Run `schema_setup.py --backup-dir DIR`, which runs `pg_dump` first.
  2. Run `adprofiler.py --full-rescan` once.
  3. Run `entra_graph_collector.py`, then `adaudit.py`.

  Under the daemon, steps 1 and 2 happen automatically.
- **Older databases:** a database older than v50 cannot be upgraded; create a new, empty one.

## Plugins

There are 406 active plugins: 401 finding checks and 5 inventory reports, plus 5 retired stubs. A plugin is one Python file in `plugins/` holding a `PLUGIN` dict and one SQL query. Adding a file adds the check; `adaudit.py` validates every plugin at load.

| ID range | Area | Active |
| --- | --- | --- |
| 1000s | User accounts | 49 |
| 2000s | Computer accounts | 48 |
| 3000s | Groups | 31 |
| 4000s | Domain configuration and object hygiene | 39 |
| 5000s | ACLs, domain-root rights, AD FS / DC advisories | 23 |
| 6000s | AD Certificate Services | 15 |
| 7000s | Trusts | 10 |
| 8000s | Inventories (users, computers, groups, subnets, unlinked Entra accounts) | 5 |
| 9000s | Group Policy and domain controller settings (needs SYSVOL) | 47 |
| 10000s | Entra ID and hybrid identity | 108 |
| 11000s | Change detection between runs | 31 |

- **Finding row shape:** `status`, `object_guid`, STIG/tool columns, `fd_severity` (info to critical), `summary`, `detail` (JSON).
  - Findings persist and are tracked as new, changed or remediated across runs.
  - A finding can be waived through `exception_waiver`.
- **Inventory plugins** (`plugin_type: inventory`) only list data, one workbook tab each. They have no severity and no history.
- **Not assessed:**
  - `requires_sources` names the Entra data sources a plugin needs; if one wasn't collected, the plugin shows NOT ASSESSED.
  - Plugins reading SYSVOL tables are skipped when SYSVOL wasn't read in that run.
  - On an Entra-only run (`standalone` only, below), every plugin whose query names an AD table or view is skipped and NOT ASSESSED. The AD tables are every `ad_intel` relation that isn't `entra_*` / `v_entra_*` or in `NEUTRAL_RELATIONS` (`adaudit.py`), read from the database. `runs_without_ad: True` exempts a plugin that reads AD only for detail: 5022, 8005, 10042, 10043 and 10097 set it. About 108 plugins run; 293 checks and the four AD inventories are set aside.
- **Framework tags:** NIST 800-53, SOC 2 and ISO 27001 (401 plugins each), NIST CSF (394), CIS v8 (387), MITRE ATT&CK (359), PCI DSS (348), HIPAA (262), DISA STIG (45), CVE advisories (38), CISA SCuBA (33). `docs/COMPLIANCE_TAGS.md` defines the tag sets.
- **Standing advisory pattern:** where patch level or host configuration isn't visible, the plugin reports until someone waives it. The plugins using it are 5022 (AD FS), 5023 (DC November update), 6014 (NDES), 7010 (forest trusts) and 2048 (iSCSI CHAP).
- **Shared SQL:** Entra privilege definitions (Tier 0 roles, privileged Graph permissions) are copied verbatim into each plugin that needs them. The copies are 10058–10078 and 10126, with 10064 as the reference.

## Running it

A collection is always the same three steps against one database: AD, then Entra ID, then evaluation. `standalone` runs them by hand; `development` runs them under the daemon. `docs/SETUP.md` has the full guide for a fresh Ubuntu host.

1. **Schema** (once, and after each update): `python3 schema_setup.py --pg-host <host> --pg-user <user> --backup-dir <dir>`.
2. **AD:** `python3 adprofiler.py --dc-host <dc-fqdn> --username <bind-upn> --ssl --sysvol --pg-host <host> --pg-user <user> --pg-dbname <db>`.
   - Add `--ca-cert <ca.pem>` to verify the DC's certificate.
   - Add `--full-rescan` once after a migration that asks for it, as v51 does.
3. **Entra ID:** `python3 entra_graph_collector.py --tenant-id <tenant> --app-id <app-id> --domain-fqdn <ad-domain> --pg-host <host> --pg-user <user> --pg-dbname <db>`.
   - **No on-premises AD** (`standalone` only): skip step 2 and run step 3 with `--entra-only` instead of `--domain-fqdn`. The collector creates the client from the tenant (named after it, keyed by its initial `*.onmicrosoft.com` domain) and records each collection as an Entra-only `sync_run` (`capability_probe_result.entra_only`, watermark 0, no DC). `adaudit.py` evaluates that run with every AD check NOT ASSESSED. An Entra-only run is never picked for a client that has an AD collection.
4. **Evaluate:** `python3 adaudit.py --pg-host <host> --pg-user <user> --pg-dbname <db> --report-dir <dir>`.
   - This writes `adaudit-findings_<timestamp>.xlsx`.
   - `--skip-entra` marks the Entra plugins NOT ASSESSED when step 3 failed.
   - `--plugin-id`, `--category` and `--framework` narrow the run.

- **Secrets:** passwords come from a hidden prompt, an option (warned as visible), an environment variable (`AD_BIND_PASSWORD`, `ENTRA_APP_SECRET`, `PGPASSWORD`) or its `_FILE` variant. They are never logged.
- **Concurrency and exit codes:** `run_lock.py` allows one run at a time across all scripts and exits 75 if one is already running. Ctrl-C or SIGTERM exits 130.
- **Permissions** (client-facing guide: `docs/PERMISSIONS.md`):
  - **AD account:** a plain Domain Users member, plus read on CN=Deleted Objects (granted with `dsacls`) and read on Fine-Grained Password Policies.
  - **Entra:** an App Registration with read-only application permissions. `User.Read.All` covers all the new address fields; some sources need P1, P2 or Workload ID licences.
  - **Opt-in:** `--include-pta-agents` needs a write-capable permission; only use it when that's accepted.
- **Network:** LDAPS 636 to a DC; SMB 445 for `--sysvol`; HTTPS to `login.microsoftonline.com` and `graph.microsoft.com`.
- **`development` only:** `collector_daemon.py` runs on a schedule and reports health to the FortifyData platform (`platform_client.py`, activation key with environment prod, eu or test).
  - Before each collection it runs `schema_setup.py`, and it adds `--full-rescan` when a migration asks for one.
  - It pushes findings and four inventory types with `adaudit_push.py`.
  - `docs/DAEMON.md` and `docs/CONTAINER.md` describe it, with docker compose and PostgreSQL 17.
  - FortifyData later replaced the start-up with "manager mode" in their own repository.
- **Lab tip:** when the lab domain controller reboots (Patch Tuesday), the Linux VM running the scripts can lose DNS and report "invalid server address". Fix it with `resolvectl flush-caches` and a restart of `systemd-resolved`.

## Testing and CI

CI passes on both branches. The biggest gap is that no automated test checks AD plugin results against data; on `standalone`, `tests/test_entra_only.py` runs every Entra check against a small cloud-only tenant.

| Branch | Tests | Workflow | What runs |
| --- | --- | --- | --- |
| `standalone` | 16 | `.github/workflows/tests.yml` | Every plugin loads and validates. The schema chain is tested against PostgreSQL 17: fresh install, upgrades, refusals, backups, and "upgraded equals fresh". Entra-only mode end to end: client and run creation, a full `adaudit.py` run with every AD check NOT ASSESSED, `--skip-entra` refused, AD collections preferred, and the AD table pattern. |
| `development` | 42 | `.github/workflows/collector-image.yml` | The same tests, plus activation keys, health configuration, schedule and component versions. It then builds the amd64 + arm64 image. |

- **Run locally:** `python -m unittest discover -s tests -t .`. The schema tests need these environment variables, or they skip:
  - `ADPROFILER_TEST_PGHOST`, `ADPROFILER_TEST_PGPORT`, `ADPROFILER_TEST_PGUSER` and `ADPROFILER_TEST_PGPASSWORD`;
  - `ADPROFILER_TEST_PGBIN`, pointing at the PostgreSQL 17 client tools.
- **How the November plugins were checked:**
  - by hand, against PostgreSQL 17 with test data built for each plugin, covering expected hits and expected non-hits;
  - with an end-to-end `adaudit.py` run that writes the workbook;
  - with a check that all 406 queries run without errors on an upgraded v51 database.

  None of that test data is in the repository.
- **Recommended next step:** add a database-backed regression suite so a broken plugin query fails CI instead of failing on a client's data. CI already starts PostgreSQL 17.
- **Not yet done:** no live run against a real domain or tenant since the November changes. Expect tuning of 1053, 2047, 9045 and 10125.

## History

The project went from an uploaded set of scripts (August 2026) to release 1.0 (22 October). It then gained the daemon and container work (5 November) and the standalone edition (6 November). In late November it added 15 new plugins and full e-mail address coverage. `docs/RELEASE_NOTES.md` on each branch has the detail.

| Date | Where | Change |
| --- | --- | --- |
| 2026-12-03 | `standalone` | Tenants with no on-premises AD: `entra_graph_collector.py --entra-only` (1.0.9), `adaudit.py` 1.0.13+standalone, plugins 5022, 8005, 10042, 10043 and 10097 run without AD. No schema change. |
| 2026-11-24 | `development` (pull request #55, `c3f0319`) | Ported the three November commits below from `standalone`. |
| 2026-11-24 | `standalone` (`c72505e`) | Every e-mail address and more AD links (schema v51): collector 1.0.8, adprofiler 1.0.11, plugin 8001 v1.3, new inventory 8005. |
| 2026-11-20 | `standalone` (`7a91ff9`) | 10 plugins from research, tool releases and Microsoft changes (1053, 2047, 2048, 9046, 9047, 10124–10128); 10075, 10030 and 5023 updated. |
| 2026-11-20 | `standalone` (`69e5965`) | 5 plugins from the November 2026 advisories (10123, 7010, 4040, 9045, 5023). |
| 2026-11-13 | `standalone` (`a4ffd1f`) | Removed daemon-only secret helpers. |
| 2026-11-10 to 11-11 | FortifyData repository | Keith: manager mode, image renamed `fortifydata/collector-ad-profiler`, CI. |
| 2026-11-06 | `standalone` (`97ebbc6`) | Standalone edition: interactive, Excel-only; push, daemon and Docker removed. |
| 2026-11-05 | `development` (pull requests #44–#54) | Daemon readiness, activation key, `collector_daemon.py` and `platform_client.py`, container, schema v50 baseline + `migrations/` + `schema_setup.py`, docs moved to `docs/`, platform API, multi-architecture image pipeline and tests. |
| 2026-11-01 | `release` (pull request #43, `f8deddb`) | Plugins from the 2026 security bulletin review (6015, 5022, 9043, 9044, 10122). |
| 2026-10-30 | `release` (pull requests #39–#42) | Release 1.0.x fixes; schema v47–v49. |
| 2026-10-22 | `release` | Release 1.0: 385 active plugins. |
| 2026-08-04 | `release` | First upload of the scripts. |

Other deliverables made along the way, outside the repository:

- a client brief (Word and PDF) in FortifyData's template style;
- an open-questions document for Ashad and Keith, already answered;
- a handover note on the new plugins (Markdown), sent to Keith and Ashad on 20 November.

## Conventions

Most conventions are written down in `docs/MAINTAINERS.md`. The ones that most often trip up a change are below.

- **Schema migrations:**
  - One file per version, `migrations/schema_migration_vNN.sql`, with no gaps.
  - Wrapped in `BEGIN;` … `COMMIT;` and ending with its own `INSERT INTO ad_intel.schema_migration_history … ON CONFLICT (version_number) DO NOTHING;`.
  - Schema-qualified names, no psql meta-commands, and self-contained: it may assume only the previous version.
  - Add `-- adprofiler: full-rescan` to the header when existing objects must be re-read.
  - Never edit a released migration.
  - In the same change, raise `EXPECTED_SCHEMA_VERSION` (`adprofiler.py`), `REQUIRED_SCHEMA_VERSION` (`adaudit.py`, and `entra_graph_collector.py` when it writes new columns), and teach `validate_schema()` any new column.
- **Versions:**
  - Each script carries its own `VERSION`, with its changelog in its docstring (`adprofiler.py`'s is in `docs/changelog.txt`).
  - Each change gets a section in `docs/RELEASE_NOTES.md`: components, changes, coverage, upgrading.
  - A version that differs on `standalone` is suffixed `+standalone`.
- **Plugins:**
  - Required `PLUGIN` keys are checked at load. `revision_date` is `YYYY-MM-DD`; `references` is a list of `{title, url}`.
  - Use an existing category and the framework tag sets in `docs/COMPLIANCE_TAGS.md`.
  - Queries use `%(client_id)s` / `%(run_id)s`; a literal `%` is written `%%`.
  - Docstrings that contain registry paths are raw strings (`r"""`).
  - A tenant-wide finding's identity is `md5('<id>:' || client_id)::uuid`.
  - An Entra plugin that also reads AD tables is NOT ASSESSED on an Entra-only run unless it sets `runs_without_ad: True`; set it only when AD data just adds detail.
- **Docs:**
  - Everything is in `docs/`; documents refer to each other by file name.
  - `docs/PERMISSIONS.md` is client-facing: no script or configuration details.
  - No personal contact details in the repository.
- **Git:**
  - Changes reach `development` through pull requests from the session branch `claude/ad-security-profiler-analysis-8itlch`, merged by the owner.
  - Commits end with the agreed attribution trailer; no AI model identifiers in code or commit messages.
  - Pushes go through the Claude GitHub App. No personal access tokens are stored or used.

## Open items and decisions

Two items need FortifyData before their next release: confirming the push contract, and bringing their repository up to v51. Everything else is improvement work or a decision for the repository owner.

| Item | Who | Next step |
| --- | --- | --- |
| Platform accepts the new USER inventory fields (`email_address_sources`, `linked_entra_accounts`, `likely_entra_accounts`; `email_addresses` now includes UPNs) | Ashad | Confirm the API accepts them, or have `adaudit_push.py` drop them. Plugin 8005 is not pushed. |
| FortifyData's `development` lacks the 24 November work | Keith, Ashad | Merge the original repository's `development` (`140a398` to `c3f0319`); reconcile with manager mode's schema-at-start-up. |
| No live run since the November changes | Repository owner | Run against the lab domain and tenant with `--sysvol` and a `--full-rescan`; tune 1053, 2047, 9045, 10125, 10128 and 2048. |
| Entra-only support is on `standalone` only | Repository owner | Port to `development` by pull request when wanted (no schema change; `adaudit.py` there also needs the push path checked for an Entra-only run, and the daemon needs a way to run without AD). |
| `release` is behind (1 November, schema v49) | Repository owner | Decide whether to bring it up from `development` or retire it. |
| `development` release-note sections sit outside "Development branch (not yet released)" | Repository owner | Optional small pull request to move them in as dated subsections. |
| No automated test runs plugin queries | Any developer | Add a database-backed regression suite to CI. |
| More Entra settings, collector change only, no schema change | Any developer | Collect `allowedToCreateAgentIdentityBlueprints`, `servicePrincipalLockConfiguration` and flexible federated credential expressions (closes 10126's gap). |
| Plugin 1047 (privileged account with a mailbox) reads AD mail and proxyAddresses only | Any developer | Optionally use the v51 address views. |
| 10124's list of abused vendor applications | Any developer | Add application IDs as incidents publish them. MSP Process published names only. |
| Monthly advisory review | Repository owner | Repeat the November review after each Patch Tuesday; can run as a scheduled task. |

- **Decided, not done:** collecting self-service password reset e-mail addresses. It needs `UserAuthenticationMethod.Read.All` and one Graph call per user; the owner declined it.
- **Not feasible as things stand:**
  - SACL auditing settings: these need a privilege a read-only account shouldn't hold.
  - AD CS CA registry (ESC11 and ESC16, the CA's DisableExtensionList): this is host-side.
  - Entra entitlement management (access packages) and Private Network connector versions: these need new collection and schema.
- **Behaviour to expect:**
  - 5023, 7010 and 2048 keep reporting until someone confirms and waives them.
  - 10128 and 10125 fire in most tenants.
  - Address-based "likely" links are leads, not proof of the same person.
  - A tenant with an Entra-only client that later collects AD gets a second, hybrid client; the Entra-only client's history stays separate. `adaudit.py` still evaluates only the most recently collected client.
- **Cosmetic:** the commit message of `a91bd50` on `development` says `adaudit.py 1.0.12+standalone`. The code and release notes correctly say 1.0.12.

## Where to find things

Everything durable is in the repository's `docs/` folder. The deliverables made outside the repository are kept by the repository owner.

| Document | Branches | Use it for |
| --- | --- | --- |
| `docs/HANDOFF.md` | both | This handoff: state, architecture, conventions, open items |
| `docs/SETUP.md` | both | Install on Ubuntu, schema setup, the run sequence, secrets, troubleshooting |
| `docs/PERMISSIONS.md` | both | Client-facing setup of the AD account and the Entra App Registration |
| `docs/RELEASE_NOTES.md` | both | What changed in each update, component versions, upgrade steps |
| `docs/changelog.txt` | both | `adprofiler.py`'s detailed version history |
| `docs/COMPLIANCE_TAGS.md` | both | Framework tag sets plugins must use |
| `docs/MAINTAINERS.md` | both | Conventions for schema, versions, docs, releases |
| `docs/DAEMON.md` | `development` | Daemon behaviour, schedule, health, recovery |
| `docs/CONTAINER.md` | `development` | Image, docker compose, PostgreSQL 17 sidecar |
| Script docstrings | both | Each script's own changelog and design notes; plugin docstrings explain each check, its sources and its severity rules |

- **Earlier deliverables outside the repository:**
  - `FortifyData_AD_Entra_Security_Profiler_Brief.docx` and `.pdf`: the client brief, in FortifyData's template style.
  - `PROJECT_BRIEF.md`: an earlier technical handover.
  - `collector-open-questions.md`: questions for Ashad and Keith, now answered.
  - `new-plugins-handover-2026-11-20.md`: the note on the 15 plugins.
- **Pull requests:** [prisoner881/ad-security-profiler#55](https://github.com/prisoner881/ad-security-profiler/pull/55) (24 November port to `development`) and #36–#54 before it.
