"""Read-only Weekly Vulnerability Summary pages."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock
from uuid import UUID

from bs4 import BeautifulSoup
from flask import Flask, render_template, url_for
from pymisp import MISPEvent, PyMISP
from requests.exceptions import ConnectionError

import config
from tests import test_config_form
from tests.test_wvs_snapshot import _sample
from tests.test_wvs_store import TAG, _data
from webapp import collection_cache, create_app, misp_session, misp_store, utils
from webapp.weekly_vulnerability_summary import bp, rendering, snapshot, store

PREFIX = "/products/weekly-vulnerability-summary"
EVENT_UUID = "0c1d6a8e-61b4-4f0b-9a55-1f4f1d2f0a01"


def _event(event_uuid=EVENT_UUID, **fields):
    obj = store._object(_data(**fields))
    summary = store._read_object(obj)
    event = MISPEvent()
    event.uuid = event_uuid
    event.info = store._info(summary)
    event.add_object(obj)
    for tag in [TAG, *store._tags(summary)]:
        event.add_tag({"name": tag, "local": True})
    event.add_event_report(summary.wvs_id, rendering.render_markdown(summary), distribution=0)
    return event


class WVSBlueprint(unittest.TestCase):
    def test_manual_registration_and_template_root(self):
        app = Flask(__name__)
        app.register_blueprint(bp)

        self.assertIs(app.blueprints["weekly_vulnerability_summary"], bp)
        self.assertEqual(bp.url_prefix, PREFIX)
        self.assertEqual(
            [Path(path) for path in bp.jinja_loader.searchpath],
            [Path(bp.root_path) / "templates"],
        )


class WVSSettingsPersistence(unittest.TestCase):
    def setUp(self):
        self.fixture = test_config_form.ConfigSave()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()

    def assert_saved_tag(self, data, expected):
        response = self.fixture.client.post("/config", data=data)
        self.assertEqual(response.status_code, 302)
        with self.fixture.client.session_transaction() as session:
            flashes = session.pop("_flashes", [])
        self.assertTrue(any(level == "success" and message.startswith("Configuration saved")
                            for level, message in flashes), flashes)
        self.assertEqual(self.fixture.saved()["TAG_WVS"], expected)

    def assert_partial_save_persists_tag(self, expected):
        response = self.fixture.client.post("/config/save-smtp", json={"sender_name": "Test sender"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"ok": True})
        saved = self.fixture.saved()
        self.assertEqual(saved["SMTP_SENDER_NAME"], "Test sender")
        self.assertEqual(saved["TAG_WVS"], expected)

    def test_default_tag_survives_an_ordinary_save(self):
        with mock.patch.object(config, "TAG_WVS", TAG):
            self.assert_saved_tag({}, TAG)

    def test_custom_tag_survives_a_partial_settings_save(self):
        custom = 'zsazsa:ctiproduct="local-weekly-summary"'
        with mock.patch.object(config, "TAG_WVS", custom):
            self.assert_partial_save_persists_tag(custom)

    def test_legacy_config_saves_default_when_tag_is_missing_or_blank(self):
        for installed in (None, "", " \t "):
            with self.subTest(installed=installed), mock.patch.dict(vars(config)):
                if installed is None:
                    del config.TAG_WVS
                else:
                    config.TAG_WVS = installed
                for data in ({}, {"TAG_WVS": ""}):
                    with self.subTest(data=data):
                        self.assert_saved_tag(data, TAG)
                self.assert_partial_save_persists_tag(TAG)

    def test_custom_tag_survives_omitted_and_blank_form_fields(self):
        custom = 'zsazsa:ctiproduct="local-weekly-summary"'
        with mock.patch.object(config, "TAG_WVS", custom):
            for data in ({}, {"TAG_WVS": "  "}):
                with self.subTest(data=data):
                    self.assert_saved_tag(data, custom)

    def test_nonblank_submitted_tag_uses_native_form_handling(self):
        custom = 'zsazsa:ctiproduct="local-weekly-summary"'
        self.assert_saved_tag({"TAG_WVS": f" {custom} "}, custom)


class WVSPages(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.misp = mock.create_autospec(PyMISP, instance=True)
        self.misp.search.side_effect = AssertionError("Unexpected MISP search")
        self.misp.get_event.side_effect = AssertionError("Unexpected MISP event read")
        for patch in (
            mock.patch.object(config, "TAG_WVS", TAG, create=True),
            mock.patch.object(config, "DB_FILE", str(root / "test.db")),
            mock.patch.object(config, "LOG_FILE", str(root / "test.log")),
            mock.patch.object(config, "MISP_SESSION_COOKIE_NAME", "MISP-test", create=True),
            mock.patch.object(config, "MISP_SESSION_REDIRECT_TO_LOGIN", False),
            mock.patch("webapp._setup_file_logging"),
            mock.patch.object(collection_cache, "start_worker"),
            mock.patch.object(misp_session, "get_misp_user", return_value=None),
            mock.patch.object(misp_store, "_misp", return_value=self.misp),
        ):
            self.enterContext(patch)
        self.app = create_app()
        self.app.testing = True
        self.client = self.app.test_client()

    def test_registry_urls_resolve_to_factory_endpoints(self):
        label = "Weekly vulnerability summary"
        self.assertEqual(utils.product_type_from_tags([TAG]), label)
        with self.app.test_request_context():
            list_url = utils.product_list_url(label)
            detail_url = utils.product_detail_url(label, EVENT_UUID)
        self.assertEqual(list_url, f"{PREFIX}/")
        self.assertEqual(detail_url, f"{PREFIX}/{EVENT_UUID}")
        rules = self.app.url_map.bind("localhost")
        self.assertEqual(rules.match(list_url), ("weekly_vulnerability_summary.review", {}))
        self.assertEqual(rules.match(detail_url), ("weekly_vulnerability_summary.detail", {"id": EVENT_UUID}))

    def test_legacy_config_fills_missing_tag_without_adding_product_type(self):
        installed = ["Vulnerability advisory", "Local product"]
        with mock.patch.object(config, "PRODUCT_TYPES", installed):
            del config.TAG_WVS
            utils.fill_product_tag_defaults()
            self.assertEqual(config.TAG_WVS, TAG)
            page = self.list_page([])
            self.assertIn("No weekly vulnerability summaries found.", page.get_text())
            self.assertIs(config.PRODUCT_TYPES, installed)
            self.assertEqual(installed, ["Vulnerability advisory", "Local product"])

    def test_legacy_config_preserves_nonblank_tag_override(self):
        custom_tag = 'zsazsa:ctiproduct="local-weekly-summary"'
        self.misp.search.side_effect = None
        self.misp.search.return_value = []
        with mock.patch.object(config, "TAG_WVS", custom_tag):
            utils.fill_product_tag_defaults()
            self.assertEqual(config.TAG_WVS, custom_tag)
            self.assertEqual(utils.product_type_from_tags([custom_tag]), "Weekly vulnerability summary")
            self.assertEqual(self.client.get(f"{PREFIX}/").status_code, 200)
        self.misp.search.assert_called_once_with(
            tags=[custom_tag], page=1, limit=misp_store._SEARCH_PAGE_SIZE, pythonify=True,
        )

    def test_shared_product_icon(self):
        macro = self.app.jinja_env.get_template("_macros.html").module.product_icon
        icon = BeautifulSoup(macro("Weekly vulnerability summary"), "html.parser").find("i")
        self.assertIn("fa-calendar-week", icon["class"])

    def list_page(self, events, status=200, query=None):
        self.misp.search.reset_mock()
        self.misp.search.side_effect = None
        self.misp.search.return_value = events
        response = self.client.get(f"{PREFIX}/", query_string=query)
        self.assertEqual(response.status_code, status)
        self.misp.search.assert_called_once_with(
            tags=[TAG], page=1, limit=misp_store._SEARCH_PAGE_SIZE, pythonify=True,
        )
        return BeautifulSoup(response.data, "html.parser")

    def test_list_renders_stored_fields_as_text(self):
        page = self.list_page([_event(title="<script>synthetic title</script>", review_state="pending-review")])
        row = page.select_one(".product-table tbody tr:not(.lane-head)")
        for field in ("WVS-001", "<script>synthetic title</script>", "SOC", "2026-12-07 – 2026-12-13",
                      "TLP:AMBER+STRICT", "pending review"):
            self.assertIn(field, row.get_text(" ", strip=True))
        self.assertIsNone(row.find("script"))
        self.assertIsNone(row.find("form"))
        self.assertEqual(row.find("a", string="WVS-001")["href"], f"{PREFIX}/{EVENT_UUID}")

    def test_list_filters_search_case_insensitive_id_and_title_substrings(self):
        events = [
            _event("00000000-0000-4000-8000-000000000012", wvs_id="WVS-012", title="Gateway advisories"),
            _event("00000000-0000-4000-8000-000000000011", wvs_id="WVS-011", title="Network changes"),
        ]
        by_id = self.list_page(events, query={"q": "  wvs-012  "})
        self.assertEqual([a.get_text(strip=True) for a in by_id.select(".product-table tbody tr:not(.lane-head) th a")],
                         ["WVS-012"])
        by_title = self.list_page(events, query={"q": "  GATEWAY  "})
        self.assertEqual([a.get_text(strip=True) for a in by_title.select(".product-table tbody tr:not(.lane-head) th a")],
                         ["WVS-012"])

    def test_list_query_is_escaped_and_unmatched_filters_are_empty(self):
        page = self.list_page([_event(title="Safe title")], query={"q": '<script>alert("x")</script>'})
        self.assertIn("No weekly vulnerability summaries match these filters.", page.get_text())
        self.assertEqual(page.select_one('input[name="q"]')["value"], '<script>alert("x")</script>')
        self.assertFalse(any('alert("x")' in script.get_text() for script in page.find_all("script")))
        self.assertNotIn('<script>alert("x")</script>', str(page))

    def test_list_filter_controls_and_clear_link_use_native_values(self):
        page = self.list_page([_event()], query={"state": "draft", "tlp": "AMBER+STRICT", "audience": "SOC"})
        self.assertIsNotNone(page.select_one('input[name="q"]'))
        for name, value in (("state", "draft"), ("tlp", "AMBER+STRICT"), ("audience", "SOC")):
            self.assertIsNotNone(page.select_one(f'select[name="{name}"] option[selected][value="{value}"]'))
        clear = page.select_one(f'form.list-filters a[href="{PREFIX}/"]')
        self.assertIsNotNone(clear)

    def test_list_state_tlp_and_audience_filters_combine_exactly(self):
        events = [
            _event("00000000-0000-4000-8000-000000000014", wvs_id="WVS-014", title="Matching strict SOC",
                   review_state="draft", tlp="amber+strict", audience="SOC, Threat Hunting"),
            _event("00000000-0000-4000-8000-000000000013", wvs_id="WVS-013", title="Wrong state",
                   review_state="pending-review", tlp="amber+strict", audience="SOC, Threat Hunting"),
            _event("00000000-0000-4000-8000-000000000012", wvs_id="WVS-012", title="Wrong TLP",
                   review_state="draft", tlp="red", audience="SOC"),
            _event("00000000-0000-4000-8000-000000000011", wvs_id="WVS-011", title="Wrong audience",
                   review_state="draft", tlp="amber+strict", audience="Threat Hunting"),
        ]
        page = self.list_page(events, query={"state": "draft", "tlp": "AMBER+STRICT", "audience": "SOC"})
        self.assertEqual([a.get_text(strip=True) for a in page.select(".product-table tbody tr:not(.lane-head) th a")],
                         ["WVS-014"])
        empty = self.list_page(events, query={"state": "approved", "tlp": "AMBER+STRICT", "audience": "SOC"})
        self.assertIn("No weekly vulnerability summaries match these filters.", empty.get_text())

    def test_list_uses_ordered_review_lanes_counts_and_rejected_closed_state(self):
        events = [
            _event("00000000-0000-4000-8000-000000000014", wvs_id="WVS-014", review_state="rejected"),
            _event("00000000-0000-4000-8000-000000000013", wvs_id="WVS-013", review_state="approved",
                   approved_by="reviewer@example.org"),
            _event("00000000-0000-4000-8000-000000000012", wvs_id="WVS-012", review_state="draft"),
            _event("00000000-0000-4000-8000-000000000011", wvs_id="WVS-011", review_state="pending-review"),
        ]
        page = self.list_page(events)
        lanes = page.select(".product-table tbody[data-lane]")
        self.assertEqual([lane["data-lane"] for lane in lanes],
                         ["pending-review", "draft", "approved", "rejected"])
        self.assertEqual([len(lane.select(":scope > tr:not(.lane-head)")) for lane in lanes], [1, 1, 1, 1])
        self.assertEqual([lane.select_one(".lane-count").get_text(strip=True).split()[0] for lane in lanes],
                         ["1", "1", "1", "1"])
        self.assertIn("lane-closed", lanes[-1].get("class", []))
        self.assertEqual(lanes[-1].select_one(".lane-toggle")["aria-expanded"], "false")
        self.assertEqual([link.get_text(strip=True) for link in page.select(".product-table tbody tr:not(.lane-head) th a")],
                         ["WVS-011", "WVS-012", "WVS-013", "WVS-014"])
        rejected = self.list_page(events, query={"state": "rejected"})
        rejected_lane = rejected.select_one('tbody[data-lane="rejected"]')
        self.assertNotIn("lane-closed", rejected_lane.get("class", []))
        self.assertEqual(rejected_lane.select_one(".lane-toggle")["aria-expanded"], "true")
        self.assertEqual(len(rejected.select('tbody[data-lane="rejected"] tr:not(.lane-head)')), 1)

    def test_list_links_and_stale_indicator_are_preserved(self):
        page = self.list_page([_event(wvs_id="WVS-021", title="Stale assessment", assessment_stale=True)])
        row = page.select_one(".product-table tbody tr:not(.lane-head)")
        self.assertEqual(row.select_one("th a")["href"], f"{PREFIX}/{EVENT_UUID}")
        self.assertIsNotNone(row.select_one('.badge.bg-warning'))

    def assert_wvs_menu_link(self, page, nav, *, active):
        link = page.select_one(f'{nav} a[href="{PREFIX}/"]')
        self.assertIsNotNone(link)
        self.assertEqual(link.get_text(strip=True), "Weekly vulnerability summaries")
        self.assertIn("fa-calendar-week", link.i["class"])
        self.assertEqual("active" in link.get("class", []), active)
        item = link.parent
        self.assertEqual(item.name, "li")
        self.assertEqual(item.parent.name, "ul")
        previous = item.find_previous_sibling("li")
        self.assertEqual(previous.a.get_text(strip=True), "Vuln advisories")
        return link

    def assert_products_navigation(self, page, *, wvs_active, products_active):
        top_link = self.assert_wvs_menu_link(page, "#topnav", active=wvs_active)
        self.assert_wvs_menu_link(page, "#sidebar", active=wvs_active)
        toggle = top_link.find_parent("ul").find_previous_sibling("a")
        self.assertEqual(toggle.get_text(strip=True), "Products")
        self.assertEqual("active" in toggle["class"], products_active)

    def test_wvs_list_activates_both_products_menus(self):
        self.assert_products_navigation(self.list_page([]), wvs_active=True, products_active=True)

    def test_non_wvs_navigation_does_not_activate_wvs_links(self):
        for endpoint, is_product in (("dashboard.index", False), ("vea.review", True)):
            with self.subTest(endpoint=endpoint):
                with self.app.test_request_context():
                    path = url_for(endpoint)
                with self.app.test_request_context(path):
                    page = BeautifulSoup(render_template("base.html"), "html.parser")
                self.assert_products_navigation(page, wvs_active=False, products_active=is_product)

    def test_successful_empty_list(self):
        page = self.list_page([])
        self.assertIn("No weekly vulnerability summaries found.", page.get_text())
        self.assertIsNone(page.find(role="alert"))

    def test_failed_search_is_not_an_empty_list(self):
        with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
            page = self.list_page({"errors": ["sensitive upstream message"]}, status=503)
        self.assertIn("unavailable", page.find(role="alert").get_text())
        self.assertNotIn("sensitive upstream message", str(page))
        self.assertNotIn("No weekly vulnerability summaries found", page.get_text())

    def test_absent_tag_before_registration_is_not_an_empty_list(self):
        with mock.patch.object(config, "TAG_WVS", None):
            response = self.client.get(f"{PREFIX}/")
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"Weekly vulnerability summaries are unavailable", response.data)
        self.assertNotIn(b"No weekly vulnerability summaries found", response.data)
        self.misp.search.assert_not_called()

    def detail_page(self, event, status=200):
        self.misp.get_event.side_effect = None
        self.misp.get_event.return_value = event
        response = self.client.get(f"{PREFIX}/{EVENT_UUID}")
        self.assertEqual(response.status_code, status)
        self.misp.get_event.assert_called_once_with(EVENT_UUID, pythonify=True)
        self.misp.search.assert_not_called()
        return BeautifulSoup(response.data, "html.parser")

    def test_detail_shows_stored_snapshot_and_status_without_source_reads(self):
        assessment = '<img src=x onerror="alert(1)">'
        page = self.detail_page(_event(executive_assessment=assessment, assessment_stale=True, ai_drafted=True))

        back = page.select_one(f'#topbar .topbar-right a[href="{PREFIX}/"]')
        self.assertEqual(back.get_text(strip=True), "Back to list")
        self.assert_products_navigation(page, wvs_active=True, products_active=True)
        for field in ("WVS-001", "2026-12-07 – 2026-12-13", "TLP:AMBER+STRICT", "SOC", "draft",
                      "Review copy", "out of date", "AI-assisted draft", "2026-12-14T00:01:00Z"):
            self.assertIn(field, page.get_text(" ", strip=True))
        sections = page.select("section.content-card")
        self.assertIn(assessment, sections[0].get_text())
        self.assertIsNone(sections[0].find("img"))
        row = sections[1].select_one("tbody tr")
        for field in ("VEA-00042", "Gateway advisory", "CVE-2026-12345"):
            self.assertIn(field, row.get_text(" ", strip=True))
        self.assertFalse(any(section.find("form") for section in sections))

    def test_detail_renders_genuinely_empty_snapshot(self):
        data = dict(_sample(), advisories=[], vulnerabilities=[], statistics=snapshot.statistics([], []),
                    inventory={"status": "disabled", "matched_cve_count": None, "matches": []})
        page = self.detail_page(_event(snapshot=data))
        self.assertIn("No Vulnerability Advisories eligible for inclusion", page.get_text())
        self.assertEqual([kpi.get_text(strip=True) for kpi in page.select(".record-kpi b")], ["0"] * 4)
        self.assertIsNone(page.select_one(".product-table"))

    def test_detail_rejects_non_event_ids_without_a_misp_read(self):
        for identifier in ("WVS-001", "42"):
            with self.subTest(identifier=identifier):
                self.assertEqual(self.client.get(f"{PREFIX}/{identifier}").status_code, 404)
        self.misp.get_event.assert_not_called()

    def test_missing_event_does_not_render_empty_snapshot(self):
        page = self.detail_page(None, status=404)
        self.assertIn("not found or unavailable", page.find(role="alert").get_text())
        self.assertNotIn("No Vulnerability Advisories eligible", page.get_text())

    def test_detail_rejects_mismatched_event_uuid(self):
        event = _event(title="Do not expose unrelated event title")
        event.uuid = str(UUID(int=2, version=4))
        with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
            page = self.detail_page(event, status=503)
        self.assertNotIn(event.info, page.get_text())
        self.assertNotIn("Do not expose unrelated event title", page.get_text())

    def test_detail_sanitizes_transport_failure(self):
        self.misp.get_event.side_effect = ConnectionError("sensitive upstream message")
        with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
            response = self.client.get(f"{PREFIX}/{EVENT_UUID}")
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"This weekly vulnerability summary is unavailable", response.data)
        self.assertNotIn(b"sensitive upstream message", response.data)
        self.assertNotIn(b"No Vulnerability Advisories eligible", response.data)
