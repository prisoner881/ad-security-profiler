"""A tenant with no on-premises Active Directory: entra_graph_collector.py
--entra-only creates the client and an Entra-only collection run, and
adaudit.py evaluates it with every check that needs AD data NOT ASSESSED.

Needs a PostgreSQL 17 server (ADPROFILER_TEST_PG* variables, as for
test_schema_setup.py); skipped without one."""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOST = os.environ.get("ADPROFILER_TEST_PGHOST")
PORT = int(os.environ.get("ADPROFILER_TEST_PGPORT") or 5432)
USER = os.environ.get("ADPROFILER_TEST_PGUSER") or "postgres"
PASSWORD = os.environ.get("ADPROFILER_TEST_PGPASSWORD") or ""

if HOST:
    import psycopg2
    import openpyxl

    import adaudit
    import entra_graph_collector as collector

TENANT_ID = "11111111-2222-3333-4444-555555555555"
ORGANIZATION = {"value": [{
    "id": TENANT_ID, "displayName": "Contoso Cloud",
    "verifiedDomains": [{"name": "contoso.com", "isInitial": False},
                        {"name": "Contoso.onmicrosoft.com", "isInitial": True}],
}]}


class FakeGraph:
    """Answers the one Graph read --entra-only adds (/organization)."""
    def get(self, url, what, forbidden_message=None):
        assert url.startswith(collector.GRAPH_ORGANIZATION_URL), url
        return ORGANIZATION


@unittest.skipUnless(HOST, "ADPROFILER_TEST_PGHOST is not set (no test PostgreSQL server)")
class EntraOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = f"adprofiler_entra_only_{os.getpid()}"
        cls.admin(f"DROP DATABASE IF EXISTS {cls.db} WITH (FORCE)")
        cls.admin(f"CREATE DATABASE {cls.db}")
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        env["PGPASSWORD"] = PASSWORD
        result = subprocess.run(
            [sys.executable, str(ROOT / "schema_setup.py"), "--pg-host", HOST, "--pg-port",
             str(PORT), "--pg-user", USER, "--pg-dbname", cls.db, "--schema-dir", str(ROOT)],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600)
        if result.returncode != 0:
            raise RuntimeError(result.stdout + result.stderr)
        cls.tmp = Path(tempfile.mkdtemp(prefix="entra-only-test-"))

    @classmethod
    def tearDownClass(cls):
        cls.admin(f"DROP DATABASE IF EXISTS {cls.db} WITH (FORCE)")
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @staticmethod
    def admin(sql):
        conn = psycopg2.connect(host=HOST, port=PORT, user=USER, password=PASSWORD,
                                dbname="postgres")
        conn.autocommit = True
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
        finally:
            conn.close()

    def connect(self):
        conn = psycopg2.connect(host=HOST, port=PORT, user=USER, password=PASSWORD,
                                dbname=self.db, options="-c search_path=ad_intel,public")
        self.addCleanup(conn.close)
        return conn

    def query(self, sql, params=None):
        conn = self.connect()
        with conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall() if cur.description else None
        conn.commit()
        return rows

    def run_adaudit(self, *extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        env["PGPASSWORD"] = PASSWORD
        return subprocess.run(
            [sys.executable, str(ROOT / "adaudit.py"), "--pg-host", HOST, "--pg-port", str(PORT),
             "--pg-user", USER, "--pg-dbname", self.db, "--report-dir", str(self.tmp), *extra],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600,
            cwd=ROOT)

    def collect(self):
        """What entra_graph_collector.py --entra-only does around the Graph
        reads: client and run, a little Entra data, then the run succeeds."""
        conn = self.connect()
        client_id, tenant, initial, name, created = collector.resolve_entra_only_client(
            conn, FakeGraph())
        run_id = collector.start_entra_only_run(conn, client_id, tenant, initial)
        with conn.cursor() as cur:
            cur.execute("DELETE FROM entra_user WHERE client_id = %s;", (client_id,))
            cur.execute("DELETE FROM entra_security_posture WHERE client_id = %s;", (client_id,))
            cur.execute("DELETE FROM entra_collection_status WHERE client_id = %s;", (client_id,))
            cur.execute("DELETE FROM entra_tenant_setting WHERE client_id = %s;", (client_id,))
            # A cloud-only tenant: no directory synchronization.
            cur.execute("INSERT INTO entra_tenant_setting (client_id, setting_name, content, "
                        "collected_at) VALUES (%s, 'organization', %s, now());",
                        (client_id, '{"displayName": "Contoso Cloud", '
                                    '"onPremisesSyncEnabled": null}'))
            cur.execute("INSERT INTO entra_security_posture (client_id, collected_at, "
                        "security_defaults_enabled) VALUES (%s, now(), false);", (client_id,))
            for upn, synced in (("alice@contoso.com", False), ("krbtgt_1234@contoso.com", True)):
                cur.execute("""
                    INSERT INTO entra_user (client_id, entra_object_id, user_principal_name,
                                            display_name, account_enabled, user_type,
                                            on_premises_sync_enabled, mail, collected_at,
                                            created_at)
                    VALUES (%s, %s, %s, %s, true, 'Member', %s, %s, now(),
                            now() - interval '400 days');
                """, (client_id, str(uuid.uuid4()), upn, upn.split("@")[0], synced, upn))
            for source in sorted(adaudit.ENTRA_DATA_SOURCES):
                cur.execute("INSERT INTO entra_collection_status (client_id, source, status, "
                            "collected_at) VALUES (%s, %s, 'ok', now());", (client_id, source))
        conn.commit()
        collector.finish_entra_only_run(conn, run_id, True, objects_seen=2)
        return client_id, run_id, created

    # --- tests ---------------------------------------------------------------

    def test_1_collector_creates_one_client_and_entra_only_runs(self):
        client_id, run_id, created = self.collect()
        self.assertTrue(created)
        client_id2, run_id2, created2 = self.collect()
        self.assertFalse(created2)
        self.assertEqual(client_id, client_id2)
        self.assertEqual(self.query("SELECT client_name, domain_fqdn FROM client"),
                         [("Contoso Cloud", "contoso.onmicrosoft.com")])
        rows = self.query("""
            SELECT status, high_watermark_usn, dc_queried,
                   capability_probe_result ->> 'entra_only', collector_version
              FROM sync_run WHERE run_id IN (%s, %s) ORDER BY run_id""", (run_id, run_id2))
        for status, usn, dc, flag, version in rows:
            self.assertEqual((status, usn, dc, flag), ("succeeded", 0,
                                                       collector.ENTRA_ONLY_DC_QUERIED, "true"))
            self.assertNotRegex(version, r"^[0-9]+([.][0-9]+)*$")

    def test_2_failed_run_is_recorded(self):
        conn = self.connect()
        client_id, tenant, initial, _, _ = collector.resolve_entra_only_client(conn, FakeGraph())
        run_id = collector.start_entra_only_run(conn, client_id, tenant, initial)
        collector.finish_entra_only_run(conn, run_id, False, failure_reason="Graph said no")
        self.assertEqual(self.query("SELECT status, failure_reason FROM sync_run WHERE run_id = %s",
                                    (run_id,)), [("failed", "Graph said no")])

    def test_3_adaudit_evaluates_the_entra_only_run(self):
        client_id, run_id, _ = self.collect()
        result = self.run_adaudit()
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, out[-4000:])
        self.assertIn("Entra-only collection", out)

        conn = self.connect()
        with contextlib.redirect_stdout(io.StringIO()):
            plugins, failures, _ = adaudit.discover_plugins(ROOT / "plugins")
        pattern = adaudit.ad_relation_pattern(conn)
        ad_ids = {p["plugin_id"] for p in plugins
                  if p["plugin_type"] == "finding" and adaudit.needs_ad(p, pattern)}
        self.assertGreater(len(ad_ids), 250)

        (evidence_run_id, sync_run_id), = self.query(
            "SELECT evidence_run_id, sync_run_id FROM control_evidence_run "
            "ORDER BY evidence_run_id DESC LIMIT 1")
        self.assertEqual(sync_run_id, run_id)
        roster = dict(self.query("SELECT plugin_id, rollup FROM control_evidence_run_plugin "
                                 "WHERE evidence_run_id = %s", (evidence_run_id,)))
        self.assertEqual({roster[i] for i in ad_ids}, {"not_assessed"})
        # Entra checks ran: no Conditional Access and no Security Defaults
        # fails, and the synchronized krbtgt account is found by its name
        # (10097 runs without AD).
        self.assertIn(roster[10097], ("fail", "warn"))
        # Cloud-only tenant: on-premises Password Protection is not reported.
        self.assertNotIn("on-premises password protection", out)
        self.assertNotIn("error", set(roster.values()))
        self.assertNotIn("not_assessed", {roster[p["plugin_id"]] for p in plugins
                                          if p["plugin_type"] == "finding"
                                          and p["plugin_id"] not in ad_ids
                                          and not p.get("requires_sources")
                                          and adaudit.is_entra_plugin(p)})

        workbook = sorted(self.tmp.glob("adaudit-findings_*.xlsx"))[-1]
        wb = openpyxl.load_workbook(workbook, read_only=True)
        names = wb.sheetnames
        self.assertNotIn("User Inventory", names)
        self.assertTrue(any("Not Linked" in n for n in names), names)
        summary = [r[0] for r in wb["Summary"].iter_rows(values_only=True) if r and r[0]]
        self.assertTrue(any(str(v).startswith("Entra-only collection") for v in summary))

    def test_4_skip_entra_is_refused(self):
        self.collect()
        result = self.run_adaudit("--skip-entra")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("--skip-entra", result.stdout)

    def test_5_ad_collection_wins_and_entra_only_mode_refuses_it(self):
        client_id, run_id, _ = self.collect()
        (ad_run,), = self.query("""
            INSERT INTO sync_run (client_id, dc_queried, naming_context, run_type, status,
                                  started_at, completed_at, high_watermark_usn, collector_version)
            VALUES (%s, 'dc01.contoso.local', 'DC=contoso,DC=local', 'baseline', 'succeeded',
                    now() - interval '2 days', now() - interval '2 days', 1000, '1.0.11')
            RETURNING run_id""", (client_id,))
        try:
            conn = self.connect()
            # The older AD run, not the newer Entra-only one.
            row = adaudit.get_latest_client_and_run(conn)
            self.assertEqual((row[1], row[4]), (ad_run, False))
            with self.assertRaises(collector.CollectorAbort):
                collector.resolve_entra_only_client(conn, FakeGraph())
        finally:
            self.query("DELETE FROM sync_run WHERE run_id = %s", (ad_run,))

    def test_6_ad_pattern(self):
        pattern = adaudit.ad_relation_pattern(self.connect())
        for name in ("ad_user", "directory_object", "ad_schema_object", "v_privileged_principal",
                     "gpo_setting_edge"):
            self.assertRegex(f"FROM {name} x", pattern)
        for name in ("entra_user", "v_entra_user_address", "client", "sync_run",
                     "control_evidence_run", "ad_user_count_alias"):
            self.assertNotRegex(f"FROM {name} x", pattern)


if __name__ == "__main__":
    unittest.main()
