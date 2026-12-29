"""Weekly Vulnerability Summary pages and review-action contracts."""

import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from bs4 import BeautifulSoup
from flask import Flask, render_template, url_for
from pymisp import MISPEvent, PyMISP
from requests.exceptions import ConnectionError
from werkzeug.datastructures import MultiDict

import config
from tests import test_config_form
from tests.test_wvs_snapshot import _sample
from tests.test_wvs_store import TAG, _data
from webapp import collection_cache, create_app, misp_session, misp_store, utils
from webapp.weekly_vulnerability_summary import bp, rendering, snapshot, store

PREFIX = "/products/weekly-vulnerability-summary"
EVENT_UUID = "0c1d6a8e-61b4-4f0b-9a55-1f4f1d2f0a01"
REVIEW_WRITES = (
    "submit", "return_for_refinement", "reject", "reopen",
    "approve_draft", "approve_reviewed",
)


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

    def detail_page(self, event, status=200, query=None):
        self.misp.get_event.reset_mock()
        self.misp.get_event.side_effect = None
        self.misp.get_event.return_value = event
        response = self.client.get(f"{PREFIX}/{EVENT_UUID}", query_string=query)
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

    def test_detail_final_review_is_read_only_for_every_state(self):
        cases = (
            ("draft", {}),
            ("pending-review", {}),
            ("approved", {"approved_by": "reviewer@example.org"}),
            ("rejected", {"rejection_reason": "Insufficient evidence"}),
        )
        for state, extra in cases:
            with self.subTest(state=state):
                page = self.detail_page(_event(
                    review_state=state, ai_drafted=True, assessment_stale=True, **extra))
                final = page.select_one("#wvs-final-review")
                self.assertIsNotNone(final)
                self.assertIn("Final review", final.get_text(" ", strip=True))
                text = page.get_text(" ", strip=True)
                self.assertEqual("Review copy" in text, state != "approved")
                self.assertIn("analyst@example.org", text)
                self.assertIn("AI-assisted draft", text)
                self.assertIn("out of date", text)
                if state == "approved":
                    self.assertIn("reviewer@example.org", text)
                edit = page.select(f'a[href="{PREFIX}/{EVENT_UUID}/edit"]')
                self.assertEqual(len(edit), 1 if state == "draft" else 0)
                if edit:
                    self.assertEqual(edit[0].get_text(" ", strip=True), "Edit draft")
                self.assert_review_actions(page, state, publisher=False, stale=True)

    def test_detail_final_review_shows_explicit_missing_values(self):
        page = self.detail_page(_event(audience="", executive_assessment=""))
        self.assertIn("No audience selected", page.get_text(" ", strip=True))
        assessment = page.select_one("#wvs-assessment")
        self.assertIsNotNone(assessment)
        self.assertIn("No assessment recorded.", assessment.get_text(" ", strip=True))

    def test_detail_rejection_reason_is_escaped_and_outside_intelligence_sections(self):
        reason = '<img src=x onerror="alert(1)"> & "needs review"'
        for state in ("draft", "pending-review", "approved", "rejected"):
            with self.subTest(state=state):
                extra = {"approved_by": "reviewer@example.org"} if state == "approved" else {}
                page = self.detail_page(_event(review_state=state, rejection_reason=reason, **extra))
                text = page.get_text(" ", strip=True)
                label = "Rejection reason" if state == "rejected" else "Previous rejection reason"
                self.assertIn(label, text)
                self.assertIn(reason, text)
                self.assertNotIn(reason, str(page))
                self.assertIsNone(page.find("img", src="x"))
                for selector in ("#wvs-assessment", "#wvs-dataset"):
                    section = page.select_one(selector)
                    self.assertIsNotNone(section)
                    section_text = section.get_text(" ", strip=True)
                    self.assertNotIn(reason, section_text)
                    self.assertNotIn(label, section_text)
        blank = self.detail_page(_event(review_state="rejected", rejection_reason=""))
        blank_text = blank.get_text(" ", strip=True)
        self.assertIn("Rejection reason", blank_text)
        self.assertIn("No reason was given.", blank_text)

    def test_detail_assessment_uses_native_safe_markdown(self):
        literal = '<span data-private="yes">literal HTML</span>'
        assessment = (
            f"**Bold** and _emphasis_ with [safe](https://example.org). {literal} "
            "![](https://example.org/private.png) [unsafe](javascript:alert(1))"
        )
        page = self.detail_page(_event(executive_assessment=assessment))
        section = page.select_one("#wvs-assessment")
        self.assertIsNotNone(section)
        self.assertIsNotNone(section.select_one("strong"))
        self.assertIsNotNone(section.select_one("em"))
        self.assertIn(literal, section.get_text())
        self.assertNotIn(literal, str(section))
        self.assertIsNone(section.find("span", attrs={"data-private": "yes"}))
        self.assertIsNone(section.find("img"))
        safe = section.find("a", string=lambda value: value and value.strip() == "safe")
        self.assertIsNotNone(safe)
        self.assertEqual(safe["href"], "https://example.org")
        self.assertIsNone(section.find("a", string=lambda value: value and value.strip() == "unsafe"))
        self.assertTrue(all(a.get("href", "").startswith(("https://", "http://", "/"))
                            for a in section.find_all("a")))

    def test_detail_shared_dataset_renders_complete_saved_facts(self):
        data = _sample()
        source = data["advisories"][0]
        page = self.detail_page(_event(snapshot=data))
        dataset = page.select_one("#wvs-dataset")
        self.assertIsNotNone(dataset)
        register = dataset.select_one("#wvs-register")
        self.assertIsNotNone(register)
        text = dataset.get_text(" ", strip=True)
        for value in (source["title"], "Latest eligible published advisory per CVE.",
                      "Inventory lookup: Available", "Matched CVEs: 1",
                      "inventory lookup at capture", "Gateway: 1", "CWE-79: 1"):
            self.assertIn(value, text)
        row = register.select_one("tbody tr")
        for value in ("CVE-2026-12345", "9.8", "Critical", "Active", "Yes",
                      "Gateway", "CWE-79", "VEA-00042", "Authoritative"):
            self.assertIn(value, row.get_text(" ", strip=True))
        link = register.find("a", href=lambda href: href and href.endswith(source["uuid"]))
        self.assertIsNotNone(link)
        self.assertIn("VEA-00042", link.get_text(" ", strip=True))
        self.assertEqual([label.get_text(strip=True) for label in dataset.select(".chart-label")],
                         ["Severity", "Exploitation"])
        legends = dataset.select(".chart-legend")
        self.assertEqual(len(legends), 2)
        self.assertIn("Critical 1", legends[0].get_text(" ", strip=True))
        self.assertIn("Active 1", legends[1].get_text(" ", strip=True))
        self.assertNotIn(source["source_fingerprint"], str(page))
        self.assertNotIn("source_fingerprint", str(page))

    def test_detail_shared_dataset_preserves_unknown_zero_and_cve_less_facts(self):
        data = _sample()
        source = data["advisories"][0]
        without_cve = dict(source, uuid=str(UUID(int=2, version=4)), vea_id="VEA-00043",
                           title="Advisory without CVE", cve_ids=[], affected_product="",
                           source_fingerprint="b" * 64)
        data["advisories"].append(without_cve)
        data["vulnerabilities"][0].update(
            cvss=None, cvss_original="", severity="Unknown", affected_products=[], weaknesses=[],
            exploitation="Unknown", cisa_kev=None)
        data["statistics"] = snapshot.statistics(data["advisories"], data["vulnerabilities"])
        data["inventory"] = {"status": "disabled", "matched_cve_count": None, "matches": []}
        page = self.detail_page(_event(snapshot=data))
        dataset = page.select_one("#wvs-dataset")
        self.assertIsNotNone(dataset)
        register = dataset.select_one("#wvs-register")
        self.assertIsNotNone(register)
        headers = [th.get_text(strip=True) for th in register.select("thead th")]
        cells = [cell.get_text(" ", strip=True) for cell in
                 register.select_one("tbody tr").find_all(["th", "td"], recursive=False)]
        values = dict(zip(headers, cells))
        for field in ("CVSS", "Severity", "Exploitation", "CISA KEV", "Products", "Weaknesses"):
            self.assertEqual(values[field], "Unknown")
        text = dataset.get_text(" ", strip=True)
        self.assertIn("None attributed", text)
        self.assertIn("CVEs without attributed products: 1", text)
        self.assertIn("CVEs without attributed weaknesses: 1", text)
        self.assertIn("Inventory lookup: Disabled", text)
        self.assertIn("Matched CVE count is unavailable.", text)
        legends = dataset.select(".chart-legend")
        self.assertEqual(len(legends), 2)
        self.assertIn("High 0", legends[0].get_text(" ", strip=True))
        self.assertIn("Unknown 1", legends[0].get_text(" ", strip=True))
        self.assertIn("Active 0", legends[1].get_text(" ", strip=True))
        self.assertIn("KEV listed 0", legends[1].get_text(" ", strip=True))
        separate = dataset.select_one("#wvs-without-cve")
        self.assertIsNotNone(separate)
        self.assertEqual(len(separate.select("tbody tr")), 1)
        for value in ("VEA-00043", "Advisory without CVE", "Unknown"):
            self.assertIn(value, separate.get_text(" ", strip=True))
        link = separate.find("a", href=lambda href: href and href.endswith(without_cve["uuid"]))
        self.assertIsNotNone(link)
        self.assertNotIn("Advisory without CVE", register.get_text())
        self.assertNotIn(without_cve["source_fingerprint"], str(page))

        cve_less_data = dict(
            data, advisories=[without_cve], vulnerabilities=[],
            statistics=snapshot.statistics([without_cve], []))
        cve_less = self.detail_page(_event(snapshot=cve_less_data))
        cve_less_dataset = cve_less.select_one("#wvs-dataset")
        self.assertIsNotNone(cve_less_dataset)
        self.assertEqual(
            [kpi.get_text(strip=True) for kpi in cve_less_dataset.select(".record-kpi b")][:2],
            ["1", "0"])
        cve_less_text = cve_less.get_text(" ", strip=True)
        self.assertNotIn("No Vulnerability Advisories eligible for inclusion", cve_less_text)
        self.assertNotIn("No eligible advisories", cve_less_text)
        self.assertIsNone(cve_less_dataset.select_one("#wvs-register"))
        self.assertEqual(cve_less_dataset.select(".chart-label, .chart-legend"), [])
        cve_less_separate = cve_less_dataset.select_one("#wvs-without-cve")
        self.assertIsNotNone(cve_less_separate)
        self.assertEqual(len(cve_less_separate.select("tbody tr")), 1)
        self.assertIn("Advisory without CVE", cve_less_separate.get_text(" ", strip=True))

        empty_data = dict(data, advisories=[], vulnerabilities=[], statistics=snapshot.statistics([], []))
        empty = self.detail_page(_event(snapshot=empty_data))
        empty_dataset = empty.select_one("#wvs-dataset")
        self.assertIsNotNone(empty_dataset)
        empty_text = empty.get_text(" ", strip=True)
        self.assertEqual(empty_text.count("No Vulnerability Advisories eligible for inclusion"), 1)
        self.assertNotIn("No eligible advisories", empty_text)
        self.assertIsNone(empty_dataset.select_one("#wvs-register"))
        self.assertEqual(empty_dataset.select(".chart-label, .chart-legend"), [])
        self.assertIsNone(empty_dataset.select_one("#wvs-without-cve"))

    def test_detail_recipients_preview_is_deferred_and_uses_fixed_saved_scope(self):
        with (
            mock.patch.object(misp_store, "list_stakeholders",
                              side_effect=AssertionError("Unexpected recipient lookup")) as lookup,
            mock.patch("webapp.weekly_vulnerability_summary.aggregation.build_snapshot",
                       side_effect=AssertionError("Unexpected intelligence generation")) as generate,
            mock.patch("notifier.email.send_email",
                       side_effect=AssertionError("Unexpected external send")) as send,
        ):
            page = self.detail_page(
                _event(audience="SOC, Threat Hunting"),
                query={"tlp": "red", "audience": "Other", "snapshot_token": "private-token",
                       "revision": "private-revision"})
        buttons = page.select('button[type="button"][data-recipients-url]')
        self.assertEqual(len(buttons), 1)
        self.assertEqual(len(page.select("#recipients-modal")), 1)
        self.assertEqual(page.select_one("#recipients-modal-body").get_text(strip=True), "")
        url = urlsplit(buttons[0]["data-recipients-url"])
        self.assertEqual(url.path, f"{PREFIX}/recipients")
        self.assertEqual(parse_qs(url.query, strict_parsing=True), {
            "tlp": ["amber+strict"], "audience": ["SOC", "Threat Hunting"],
        })
        self.assertNotIn("private-token", buttons[0]["data-recipients-url"])
        self.assertNotIn("private-revision", buttons[0]["data-recipients-url"])
        lookup.assert_not_called()
        generate.assert_not_called()
        send.assert_not_called()
        self.assertEqual(self.misp.mock_calls, [mock.call.get_event(EVENT_UUID, pythonify=True)])

    def test_detail_recipients_url_omits_missing_audience(self):
        page = self.detail_page(_event(audience=""))
        button = page.select_one('button[type="button"][data-recipients-url]')
        self.assertIsNotNone(button)
        url = urlsplit(button["data-recipients-url"])
        self.assertEqual(url.path, f"{PREFIX}/recipients")
        self.assertEqual(
            parse_qs(url.query, strict_parsing=True, keep_blank_values=True),
            {"tlp": ["amber+strict"]})

    def test_detail_unrecognised_audience_disables_preview_without_hiding_roles(self):
        page = self.detail_page(_event(audience="SOC, Retired role"))
        self.assertEqual(
            [badge.get_text(strip=True) for badge in page.select('.record-hero .chip-source')],
            ['SOC', 'Retired role'])
        final = page.select_one("#wvs-final-review")
        self.assertIsNotNone(final)
        self.assertIn("Email eligibility unavailable", final.get_text(" ", strip=True))
        self.assertIsNone(page.select_one("[data-recipients-url]"))
        self.assertIsNone(page.select_one("#recipients-modal"))
        self.assertIsNotNone(page.select_one("#wvs-register"))

    def test_detail_approval_does_not_confirm_publication_or_delivery(self):
        page = self.detail_page(_event(
            review_state="approved", approved_by="reviewer@example.org"))
        final = page.select_one("#wvs-final-review")
        self.assertIsNotNone(final)
        self.assertIn("Approval does not confirm MISP publication or email delivery.",
                      final.get_text(" ", strip=True))

    def review_summary(self, **fields):
        return store._wvs_ns(_event(**fields))

    def review_page(self, summary, *, publisher=True):
        with mock.patch.object(store, "get_wvs", return_value=summary) as get_wvs, \
             mock.patch.object(misp_session, "current_user_can_publish", return_value=publisher):
            response = self.client.get(f"{PREFIX}/{EVENT_UUID}")
        self.assertEqual(response.status_code, 200)
        get_wvs.assert_called_once_with(EVENT_UUID)
        self.assertEqual(self.misp.mock_calls, [])
        return BeautifulSoup(response.data, "html.parser")

    def assert_review_actions(self, page, state, *, revision=None, publisher=True,
                              complete=True, stale=False):
        expected = {"draft": ("submit", "reject", "approve"),
                    "pending-review": ("return", "reject", "approve"),
                    "rejected": ("reopen",), "approved": ()}[state]
        url = f"{PREFIX}/{EVENT_UUID}/review"
        final = page.select_one("#wvs-final-review")
        self.assertIsNotNone(final)
        self.assertEqual((final.find("form"), final.find_parent("form")), (None, None))
        self.assertEqual(page.select(f'[formaction^="{PREFIX}"]'), [])
        forms = page.find_all(
            "form", action=lambda action: action and action.startswith(PREFIX))
        self.assertEqual([form.get("action") for form in forms], [url] * len(expected))
        containers = page.select("div#wvs-review-actions")
        if not expected:
            self.assertEqual(containers, [])
            self.assertEqual(page.select("[name='action'], [name='revision'], [name='reason'], [name='confirm_stale']"), [])
            return
        self.assertEqual(len(containers), 1)
        actions = containers[0]
        self.assertEqual((actions.find_parent("section"), actions.find_parent(id="wvs-final-review")), (None, None))
        forms = actions.find_all("form")
        self.assertEqual(len(forms), len(expected))
        seen, revision_values = set(), set()
        for form in forms:
            self.assertIsNone(form.find_parent("form"))
            self.assertEqual((form.get("method", "").lower(), form.get("action")), ("post", url))
            hidden = form.select('input[type="hidden"][name="revision"]')
            buttons = form.select('button[name="action"]')
            self.assertEqual((len(hidden), len(buttons)), (1, 1))
            button = buttons[0]
            value = hidden[0].get("value", "")
            self.assertTrue(value and not hidden[0].has_attr("disabled"))
            if revision is not None:
                self.assertEqual(value, revision)
            revision_values.add(value)
            self.assertEqual(form.select('[name="csrf_token"]'), [])
            self.assertEqual((button.get("type", "submit"), button.get("formaction")), ("submit", None))
            action = button.get("value")
            seen.add(action)
            disabled = ((action == "submit" and not complete)
                        or (action == "approve" and (not complete or not publisher)))
            self.assertEqual(button.has_attr("disabled"), disabled)
            reasons = form.select('[name="reason"]')
            confirmations = form.select('[name="confirm_stale"]')
            warnings = [element.get("data-submit-confirm", "").strip()
                        for element in (form, button) if element.has_attr("data-submit-confirm")]
            self.assertEqual(
                (len(reasons), len(confirmations), len(warnings)),
                (int(action == "reject"), int(action == "approve" and stale),
                 int(action in {"approve", "reject"})))
            if action == "reject":
                reason = reasons[0]
                self.assertEqual((reason.has_attr("required"), reason.get("value", "").strip(),
                                  reason.get_text().strip()), (False, "", ""))
            if action == "approve" and stale:
                checkbox = confirmations[0]
                self.assertEqual((checkbox.name, checkbox.get("type"), checkbox.get("value"),
                                  checkbox.has_attr("required"), checkbox.has_attr("checked")),
                                 ("input", "checkbox", "1", True, False))
            warning = ("does not publish to MISP or send email" if action == "approve" else
                       "Reject this summary?" if action == "reject" else "")
            if warning:
                self.assertIn(warning, warnings[0])
        self.assertEqual((seen, len(seen)), (set(expected), len(forms)))
        self.assertEqual(len(revision_values), 1)

    def review_data(self, page, selected, **changes):
        button = page.select_one(f'#wvs-review-actions button[name="action"][value="{selected}"]')
        self.assertIsNotNone(button)
        form = button.find_parent("form")
        revision = form.select_one('input[type="hidden"][name="revision"]')
        token = page.select_one('meta[name="csrf-token"]')
        self.assertIsNotNone(revision)
        self.assertIsNotNone(token)
        data = MultiDict((
            ("action", selected), ("revision", revision.get("value", "")),
            ("csrf_token", token.get("content", ""))))
        for name, value in changes.items():
            data.poplist(name)
            if value is not None:
                data[name] = value
        return data

    def post_review(self, data, summary, *, actor_error=None, get_error=None,
                    errors=None, results=None, publisher=True):
        with mock.patch.multiple(
            store, _actor=mock.DEFAULT, get_wvs=mock.DEFAULT,
            **{name: mock.DEFAULT for name in REVIEW_WRITES}) as writes, \
             mock.patch.object(misp_session, "current_user_can_publish", return_value=publisher), \
             mock.patch("webapp.weekly_vulnerability_summary.aggregation.build_snapshot") as build, \
             mock.patch("notifier.email.send_email") as send:
            writes["_actor"].configure_mock(
                return_value="analyst@example.org", side_effect=actor_error)
            writes["get_wvs"].configure_mock(
                return_value=summary, side_effect=get_error)
            for name in REVIEW_WRITES:
                writes[name].configure_mock(
                    return_value=(results or {}).get(name, EVENT_UUID),
                    side_effect=(errors or {}).get(name))
            response = self.client.post(f"{PREFIX}/{EVENT_UUID}/review", data=data)
        self.assertEqual((build.mock_calls, send.mock_calls, self.misp.mock_calls), ([], [], []))
        return response, writes

    def assert_review_error(self, data, summary, status, **kwargs):
        response, writes = self.post_review(data, summary, **kwargs)
        self.assertEqual(response.status_code, status)
        for name in REVIEW_WRITES:
            writes[name].assert_not_called()
        return response, writes

    def test_detail_review_controls_reflect_revision_publisher_and_completeness(self):
        for state in ("draft", "pending-review"):
            summary = self.review_summary(review_state=state)
            for publisher in (True, False):
                with self.subTest(state=state, publisher=publisher):
                    page = self.review_page(summary, publisher=publisher)
                    self.assert_review_actions(page, state, revision=summary.revision, publisher=publisher)
        for fields in ({"audience": ""}, {"executive_assessment": ""}, {"audience": "SOC, Retired role"}):
            with self.subTest(incomplete=fields):
                summary = self.review_summary(**fields)
                page = self.review_page(summary)
                self.assert_review_actions(page, "draft", revision=summary.revision, complete=False)

    def test_review_post_dispatches_all_transitions_with_exact_revision(self):
        cases = (
            ("draft submit", "draft", {}, "submit", "submit", {}),
            ("draft reject", "draft", {}, "reject", "reject", {}),
            ("draft reject blank", "draft", {}, "reject", "reject", {"reason": ""}),
            ("draft approve", "draft", {}, "approve", "approve_draft", {}),
            ("pending return", "pending-review", {}, "return", "return_for_refinement", {}),
            ("pending reject", "pending-review", {}, "reject", "reject", {"reason": "Needs more evidence"}),
            ("pending approve", "pending-review", {}, "approve", "approve_reviewed", {}),
            ("rejected reopen", "rejected", {}, "reopen", "reopen", {}),
            ("stale draft approve", "draft", {"assessment_stale": True},
             "approve", "approve_draft", {"confirm_stale": "1"}),
            ("stale pending approve", "pending-review", {"assessment_stale": True},
             "approve", "approve_reviewed", {"confirm_stale": "1"}),
        )
        for label, state, extra, action, helper, posted in cases:
            with self.subTest(label):
                summary = self.review_summary(review_state=state, **extra)
                data = self.review_data(self.review_page(summary), action, **posted)
                response, writes = self.post_review(data, summary)
                self.assertEqual(response.status_code, 303)
                location = urlsplit(response.headers["Location"])
                self.assertEqual((location.path, location.query, location.fragment),
                                 (f"{PREFIX}/{EVENT_UUID}", "", ""))
                kwargs = ({"reason": posted.get("reason", "")} if action == "reject" else
                          {"confirm_stale": "confirm_stale" in posted} if action == "approve" else {})
                writes[helper].assert_called_once_with(EVENT_UUID, summary.revision, **kwargs)
                if action == "approve":
                    self.assertIs(writes[helper].call_args.kwargs["confirm_stale"], kwargs["confirm_stale"])
                for name in REVIEW_WRITES:
                    if name != helper:
                        writes[name].assert_not_called()

    def test_review_post_rejects_malformed_duplicate_and_protected_fields(self):
        summary = self.review_summary()
        page = self.review_page(summary)
        cases = (
            ("missing action", "submit", {"action": None}, None),
            ("missing revision", "submit", {"revision": None}, None),
            ("empty revision", "submit", {"revision": ""}, None),
            ("blank action", "submit", {"action": ""}, None),
            ("unknown action", "submit", {"action": "publish"}, None),
            ("duplicate action", "submit", {}, ("action", "reject")),
            ("duplicate revision", "submit", {}, ("revision", summary.revision)),
            ("duplicate csrf", "submit", {}, ("csrf_token", "second-token")),
            ("extra field", "submit", {"unexpected": "value"}, None),
            ("reason outside reject", "submit", {"reason": "Not allowed"}, None),
            ("confirmation outside approval", "submit", {"action": "reject", "confirm_stale": "1"}, None),
            ("confirmation on fresh approval", "submit", {"action": "approve", "confirm_stale": "1"}, None),
        )
        for label, selected, changes, extra in cases:
            with self.subTest(label):
                data = self.review_data(page, selected, **changes)
                if extra:
                    data.add(*extra)
                self.assert_review_error(data, summary, 400)
        for field in ("review_state", "approved_by", "creator", "actor"):
            with self.subTest(protected=field):
                data = self.review_data(page, "submit", **{field: "forged"})
                self.assert_review_error(data, summary, 400)
        stale = self.review_summary(assessment_stale=True)
        stale_page = self.review_page(stale)
        for value in ("", "0", "true", "01", "1 "):
            with self.subTest(confirmation=value):
                data = self.review_data(stale_page, "approve", confirm_stale=value)
                self.assert_review_error(data, stale, 400)
        data = self.review_data(stale_page, "reject", confirm_stale="1")
        self.assert_review_error(data, stale, 400)
        for action, field, value in (("approve", "confirm_stale", "1"), ("reject", "reason", "first")):
            with self.subTest(duplicate=field):
                data = self.review_data(stale_page, action, **{field: value})
                data.add(field, value)
                self.assert_review_error(data, stale, 400)

    def test_review_post_maps_csrf_actor_and_publisher_denials(self):
        summary = self.review_summary()
        page = self.review_page(summary)
        for label, token in (("missing", None), ("wrong", "wrong-token")):
            with self.subTest(csrf=label):
                data = self.review_data(page, "submit", csrf_token=token)
                _, writes = self.assert_review_error(data, summary, 403)
                self.assertEqual(writes["get_wvs"].mock_calls, [])
                self.assertEqual(writes["_actor"].mock_calls, [])
        data = self.review_data(page, "submit")
        response, _ = self.assert_review_error(data, summary, 403, actor_error=PermissionError("sensitive actor detail"))
        self.assertNotIn("sensitive actor detail", response.get_data(as_text=True))
        for state in ("draft", "pending-review"):
            with self.subTest(preflight=state):
                summary = self.review_summary(review_state=state, assessment_stale=True)
                data = self.review_data(self.review_page(summary), "approve", confirm_stale="1")
                self.assert_review_error(data, summary, 403, publisher=False)
        cases = (
            ("draft", {}, "approve", "approve_draft", {"confirm_stale": False}),
            ("pending-review", {}, "approve", "approve_reviewed", {"confirm_stale": False}),
            ("rejected", {"rejection_reason": "Needs work"}, "reopen", "reopen", {}),
        )
        for state, extra, action, helper, kwargs in cases:
            with self.subTest(late=state):
                summary = self.review_summary(review_state=state, **extra)
                data = self.review_data(self.review_page(summary), action)
                message = f"sensitive {action} detail"
                response, writes = self.post_review(data, summary, errors={helper: PermissionError(message)})
                self.assertEqual(response.status_code, 403)
                writes[helper].assert_called_once_with(EVENT_UUID, summary.revision, **kwargs)
                if action == "approve":
                    self.assertIs(writes[helper].call_args.kwargs["confirm_stale"], False)
                for name in REVIEW_WRITES:
                    if name != helper:
                        writes[name].assert_not_called()
                self.assertNotIn(message, response.get_data(as_text=True))

    def test_review_post_rejects_state_revision_and_completeness_conflicts(self):
        summary = self.review_summary()
        page = self.review_page(summary)
        for label, action, revision in (
            ("wrong revision", "submit", "outdated"),
            ("wrong state", "return", summary.revision),
        ):
            with self.subTest(label):
                data = self.review_data(page, "submit", action=action, revision=revision)
                self.assert_review_error(data, summary, 409)
        approved = self.review_summary(review_state="approved", approved_by="reviewer@example.org")
        data = self.review_data(page, "submit", revision=approved.revision)
        self.assert_review_error(data, approved, 409)
        stale = self.review_summary(assessment_stale=True)
        data = self.review_data(self.review_page(stale), "approve", revision="outdated", confirm_stale="1")
        self.assert_review_error(data, stale, 409)
        for fields in ({"audience": ""}, {"executive_assessment": ""}, {"audience": "SOC, Retired role"}):
            for action in ("submit", "approve"):
                with self.subTest(fields=fields, action=action):
                    summary = self.review_summary(**fields)
                    data = self.review_data(self.review_page(summary), action)
                    self.assert_review_error(data, summary, 409)
        summary = self.review_summary(review_state="pending-review", audience="SOC, Retired role")
        data = self.review_data(self.review_page(summary), "approve")
        self.assert_review_error(data, summary, 409)
        for state in ("draft", "pending-review"):
            with self.subTest(stale=state):
                summary = self.review_summary(review_state=state, assessment_stale=True)
                data = self.review_data(self.review_page(summary), "approve")
                self.assert_review_error(data, summary, 409)

    def test_review_post_maps_unavailable_races_and_sanitizes_backend_failures(self):
        summary = self.review_summary()
        data = self.review_data(self.review_page(summary), "submit")
        with mock.patch.object(config, "TAG_WVS", None):
            self.assert_review_error(data, summary, 503)
        self.assert_review_error(data, None, 404)
        for error, status in (
            (store.WVSStateChanged("sensitive race detail"), 409),
            (ValueError("sensitive late conflict"), 409),
            (store.WVSUpdateError("sensitive uncertain write"), 503),
            (RuntimeError("sensitive backend detail"), 503),
            (ConnectionError("sensitive transport detail"), 503),
        ):
            with self.subTest(error=type(error).__name__):
                response, writes = self.post_review(data, summary, errors={"submit": error})
                self.assertEqual(response.status_code, status)
                writes["submit"].assert_called_once_with(EVENT_UUID, summary.revision)
                self.assertNotIn(str(error), response.get_data(as_text=True))
                self.assertTrue(response.data.strip())
        wrong_uuid = str(UUID(int=2, version=4))
        response, writes = self.post_review(data, summary, results={"submit": wrong_uuid})
        self.assertEqual(response.status_code, 503)
        writes["submit"].assert_called_once_with(EVENT_UUID, summary.revision)
        self.assertNotIn(wrong_uuid, response.get_data(as_text=True))
        for error in (
            RuntimeError("sensitive read detail"),
            ValueError("sensitive stored detail"),
            ConnectionError("sensitive read transport"),
        ):
            with self.subTest(read_error=type(error).__name__):
                response, _ = self.assert_review_error(data, summary, 503, get_error=error)
                self.assertNotIn(str(error), response.get_data(as_text=True))
