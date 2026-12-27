"""Weekly Vulnerability Summary form navigation and route guards."""

import unittest
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlencode
from unittest import mock

from bs4 import BeautifulSoup
from werkzeug.datastructures import MultiDict

import config
from core import report_document
from tests import test_wvs_pages
from tests.test_wvs_pages import EVENT_UUID, PREFIX
from tests.test_wvs_snapshot import _sample
from webapp.models import STAKEHOLDER_ROLES, TLP_LEVELS
from webapp.weekly_vulnerability_summary import aggregation, routes, store


class WVSFormUI(unittest.TestCase):
    def setUp(self):
        self.pages = test_wvs_pages.WVSPages("runTest")
        self.addCleanup(self.pages.doCleanups)
        self.pages.setUp()
        self.client = self.pages.client

    def form_page(self, path, status=200):
        response = self.client.get(path)
        self.assertEqual(response.status_code, status)
        return BeautifulSoup(response.data, "html.parser")

    def csrf_token(self):
        with self.client.session_transaction() as session:
            return session["_csrf_token"]

    def sign_snapshot(self, snapshot, actor, start, end, tlp, revision=None):
        with self.pages.app.app_context():
            return routes._sign_snapshot(snapshot, actor, start, end, tlp, revision=revision)

    def load_snapshot(self, token, actor, revision=None):
        with self.pages.app.app_context():
            return routes._load_snapshot(token, actor, revision=revision)

    def snapshot_for_scope(self, token, actor, start, end, tlp, revision=None):
        with self.pages.app.app_context():
            return routes._snapshot_for_scope(token, actor, start, end, tlp, revision=revision)

    def assert_no_misp_io(self):
        self.assertEqual(self.pages.misp.mock_calls, [])

    def assert_form_contract(self, page, *, editing):
        nav = page.select_one(".form-steps")
        self.assertIsNotNone(nav)
        steps = [
            ("step-details", "Report details"),
            ("step-dataset", "Vulnerability dataset"),
            ("step-assessment", "Executive assessment"),
            ("step-review", "Review and distribution"),
        ]
        for step_id, label in steps:
            with self.subTest(step=step_id):
                link = nav.select_one(f'a[href="#{step_id}"]')
                card = page.select_one(f"#{step_id}.form-step")
                self.assertIsNotNone(link)
                self.assertIsNotNone(card)
                self.assertIn(label, link.get_text(" ", strip=True))
                self.assertIn(label, card.get_text(" ", strip=True))

        form = page.select_one("form#wvs-form")
        self.assertIsNotNone(form)
        self.assertEqual(form.get("method", "get").lower(), "post")
        self.assertTrue(form.has_attr("data-unsaved-warning"))
        revision = form.select_one('input[type="hidden"][name="revision"]')
        self.assertEqual(revision is not None, editing)

    def test_period_presets_cover_monday_sunday_and_year_crossover(self):
        sunday = date(2027, 1, 3)
        self.assertEqual(routes._period_presets(sunday), {
            "previous": (date(2026, 12, 21), date(2026, 12, 27)),
            "current": (date(2026, 12, 28), sunday),
            "trailing": (date(2026, 12, 28), sunday),
        })
        monday = date(2027, 1, 4)
        self.assertEqual(routes._period_presets(monday), {
            "previous": (date(2026, 12, 28), date(2027, 1, 3)),
            "current": (monday, monday),
            "trailing": (date(2026, 12, 29), monday),
        })

    def test_parse_period_accepts_single_and_long_ranges_and_rejects_invalid_ranges(self):
        today = datetime.now(timezone.utc).date()
        single = (today, today)
        with mock.patch.object(aggregation, "validate_period", wraps=aggregation.validate_period) as validate:
            self.assertEqual(routes._parse_period({"period_start": today.isoformat(), "period_end": today.isoformat()}),
                             single)
        validate.assert_called_once_with(*single)
        self.assertEqual(routes._parse_period({"period_start": "2000-01-01", "period_end": "2020-12-31"}),
                         (date(2000, 1, 1), date(2020, 12, 31)))
        tomorrow = today + timedelta(days=1)
        invalid = (
            {"period_start": "", "period_end": "2020-12-31"},
            {"period_start": "not-a-date", "period_end": "2020-12-31"},
            {"period_start": "2020-12-31", "period_end": "2020-12-30"},
            {"period_start": tomorrow.isoformat(), "period_end": tomorrow.isoformat()},
        )
        for form in invalid:
            with self.subTest(form=form), self.assertRaises(ValueError):
                routes._parse_period(form)

    def test_new_form_exposes_period_presets_and_defaults_to_previous_week(self):
        page = self.form_page(f"{PREFIX}/new")
        preset = page.select_one("select#period-preset")
        self.assertIsNotNone(preset)
        options = {option.get("value"): option for option in preset.select("option")}
        self.assertEqual(set(options), {"previous", "current", "trailing", "custom"})

        today_input = page.select_one('input[name="period_end"]')
        start_input = page.select_one('input[name="period_start"]')
        self.assertIsNotNone(today_input)
        self.assertIsNotNone(start_input)
        today = date.fromisoformat(today_input["max"])
        self.assertEqual(today, datetime.now(timezone.utc).date())
        self.assertTrue(start_input.has_attr("required"))
        self.assertTrue(today_input.has_attr("required"))
        self.assertEqual(start_input["max"], today.isoformat())
        self.assertEqual(today_input["max"], today.isoformat())
        previous = routes._period_presets(today)["previous"]
        self.assertEqual(options["previous"].get("selected"), "")
        for name, value in (("data-start", previous[0]), ("data-end", previous[1])):
            self.assertEqual(options["previous"][name], value.isoformat())
        self.assertEqual(start_input["value"], previous[0].isoformat())
        self.assertEqual(today_input["value"], previous[1].isoformat())
        for name in ("current", "trailing"):
            expected = routes._period_presets(today)[name]
            self.assertEqual(options[name]["data-start"], expected[0].isoformat())
            self.assertEqual(options[name]["data-end"], expected[1].isoformat())

    def test_new_form_defaults_required_metadata_and_native_choices(self):
        today = datetime.now(timezone.utc).date()
        previous = routes._period_presets(today)["previous"]
        expected_title = store._default_title(*previous)
        for department, company, expected_author in (
            ("Security Operations", "Example Org", "Security Operations"),
            ("", "Example Org", "Example Org"),
            ("", "", "CTI"),
        ):
            with self.subTest(expected_author=expected_author), mock.patch.multiple(
                config, BRAND_DEPARTMENT=department, BRAND_COMPANY=company,
            ):
                page = self.form_page(f"{PREFIX}/new")
            details = page.select_one("#step-details")
            title = details.select_one('input[name="title"]')
            author = details.select_one('input[name="author"]')
            self.assertTrue(title.has_attr("required"))
            self.assertTrue(author.has_attr("required"))
            self.assertEqual(title["value"], expected_title)
            self.assertEqual(author["value"], expected_author)

        radios = page.select('#step-details input[type="radio"][name="tlp"]')
        self.assertEqual({radio["value"] for radio in radios}, set(TLP_LEVELS))
        self.assertEqual([radio["value"] for radio in radios if radio.has_attr("checked")], ["amber"])
        audiences = page.select('#step-details input[type="checkbox"][name="audience"]')
        self.assertEqual({checkbox["value"] for checkbox in audiences}, set(STAKEHOLDER_ROLES))
        self.assertFalse(any(checkbox.has_attr("checked") for checkbox in audiences))

    def test_edit_form_preserves_and_escapes_saved_metadata(self):
        title = '<script>alert("title")</script>'
        author = 'Analyst & <Team>'
        event = test_wvs_pages._event(title=title, author=author, tlp="amber+strict",
                                      audience="SOC, Threat Hunting", period_start=date(2026, 2, 3),
                                      period_end=date(2026, 12, 13))
        with mock.patch.object(store, "get_wvs", return_value=store._wvs_ns(event)):
            page = self.form_page(f"{PREFIX}/{EVENT_UUID}/edit")
        self.assertEqual(page.select_one('#step-details input[name="title"]')["value"], title)
        self.assertEqual(page.select_one('#step-details input[name="author"]')["value"], author)
        self.assertIsNone(page.find("script", string=lambda text: text and 'alert("title")' in text))
        self.assertEqual([radio["value"] for radio in page.select(
            '#step-details input[type="radio"][name="tlp"][checked]')], ["amber+strict"])
        checked_audiences = page.select('#step-details input[type="checkbox"][name="audience"][checked]')
        self.assertEqual({checkbox["value"] for checkbox in checked_audiences}, {"SOC", "Threat Hunting"})

    def test_parse_metadata_trims_and_ignores_server_controlled_fields(self):
        form = MultiDict([
            ("title", "  Weekly report  "),
            ("author", "  CTI Team  "),
            ("tlp", "amber+strict"),
            ("audience", "SOC"),
            ("audience", "Threat Hunting"),
            ("creator", "attacker@example.org"),
            ("review_state", "approved"),
        ])
        self.assertEqual(routes._parse_metadata(form), {
            "title": "Weekly report", "author": "CTI Team", "tlp": "amber+strict",
            "audience": "SOC, Threat Hunting",
        })
        empty_audience = MultiDict([("title", "Title"), ("author", "Author"), ("tlp", "amber")])
        self.assertEqual(routes._parse_metadata(empty_audience)["audience"], "")

    def test_parse_metadata_rejects_missing_required_values_and_unknown_choices(self):
        valid = {"title": "Title", "author": "Author", "tlp": "amber", "audience": "SOC"}
        missing_title = valid.copy()
        missing_title.pop("title")
        missing_author = valid.copy()
        missing_author.pop("author")
        invalid = (
            missing_title,
            missing_author,
            {**valid, "title": "  "},
            {**valid, "author": "  "},
            {**valid, "tlp": "AMBER"},
            {**valid, "audience": "Unknown role"},
        )
        for values in invalid:
            with self.subTest(values=values), self.assertRaises(ValueError):
                routes._parse_metadata(MultiDict(values))

    def test_generate_explicitly_builds_snapshot_without_saving_draft(self):
        data = {
            "action": "generate", "title": "Weekly report", "author": "CTI Team",
            "period_start": "2026-12-07", "period_end": "2026-12-13", "tlp": "amber+strict",
            "audience": ["SOC"],
        }
        with mock.patch.object(aggregation, "build_snapshot", return_value=_sample()) as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "_actor", return_value="analyst@example.org"):
            self.form_page(f"{PREFIX}/new")
            build.assert_not_called()
            data["csrf_token"] = self.csrf_token()
            response = self.client.post(f"{PREFIX}/new", data=data)

        self.assertEqual(response.status_code, 200)
        page = BeautifulSoup(response.data, "html.parser")
        self.assertIn("2026-12-14T00:01:00Z", page.get_text(" ", strip=True))
        self.assertEqual(page.select_one('input[name="title"]')["value"], "Weekly report")
        self.assertEqual(page.select_one('input[name="author"]')["value"], "CTI Team")
        self.assertEqual(page.select_one('input[name="period_start"]')["value"], "2026-12-07")
        self.assertEqual(page.select_one('input[name="period_end"]')["value"], "2026-12-13")
        self.assertEqual([radio["value"] for radio in page.select('input[name="tlp"][checked]')], ["amber+strict"])
        self.assertEqual([box["value"] for box in page.select('input[name="audience"][checked]')], ["SOC"])
        token_input = page.select_one('input[type="hidden"][name="snapshot_token"]')
        self.assertIsNotNone(token_input)
        token = token_input["value"]
        self.assertTrue(token)
        self.assertNotIn(token.encode(), response.request.query_string)
        with self.client.session_transaction() as session:
            self.assertNotIn(token, repr(dict(session)))
        cookie = self.client.get_cookie(self.pages.app.config["SESSION_COOKIE_NAME"])
        self.assertNotIn(token, cookie.value)
        build.assert_called_once_with(date(2026, 12, 7), date(2026, 12, 13), "amber+strict")
        create_draft.assert_not_called()
        self.assert_no_misp_io()

    def test_invalid_action_or_scope_does_not_generate(self):
        with mock.patch.object(aggregation, "build_snapshot") as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "_actor", return_value="analyst@example.org"):
            self.form_page(f"{PREFIX}/new")
            token = self.csrf_token()
            base = {
                "title": "Weekly report", "author": "CTI Team", "period_start": "2026-12-07",
                "period_end": "2026-12-13", "tlp": "amber+strict", "audience": ["SOC"],
                "csrf_token": token,
            }
            for values in (
                {**base, "action": "unexpected"},
                {**base, "action": "generate", "period_start": "2026-12-14"},
            ):
                with self.subTest(action=values["action"], start=values["period_start"]):
                    self.assertEqual(self.client.post(f"{PREFIX}/new", data=values).status_code, 400)
        build.assert_not_called()
        create_draft.assert_not_called()
        self.assert_no_misp_io()

    def test_generate_requires_client_session_csrf_token(self):
        with mock.patch.object(aggregation, "build_snapshot") as build:
            self.form_page(f"{PREFIX}/new")
            response = self.client.post(f"{PREFIX}/new", data={"action": "generate"})
        self.assertEqual(response.status_code, 403)
        build.assert_not_called()
        self.assert_no_misp_io()

    def test_generate_rejects_an_unauthorized_actor(self):
        with mock.patch.object(aggregation, "build_snapshot") as build, \
             mock.patch.object(store, "_actor", side_effect=PermissionError("not authorized")):
            self.form_page(f"{PREFIX}/new")
            data = {
                "action": "generate", "title": "Weekly report", "author": "CTI Team",
                "period_start": "2026-12-07", "period_end": "2026-12-13", "tlp": "amber+strict",
                "audience": ["SOC"], "csrf_token": self.csrf_token(),
            }
            response = self.client.post(f"{PREFIX}/new", data=data)
        self.assertEqual(response.status_code, 403)
        build.assert_not_called()
        self.assert_no_misp_io()

    def test_generation_source_failure_is_sanitized_not_empty(self):
        with mock.patch.object(aggregation, "build_snapshot", side_effect=RuntimeError("private source details")) as build, \
             mock.patch.object(store, "_actor", return_value="analyst@example.org"):
            self.form_page(f"{PREFIX}/new")
            data = {
                "action": "generate", "title": "Weekly report", "author": "CTI Team",
                "period_start": "2026-12-07", "period_end": "2026-12-13", "tlp": "amber+strict",
                "audience": ["SOC"], "csrf_token": self.csrf_token(),
            }
            with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
                response = self.client.post(f"{PREFIX}/new", data=data)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(b"private source details", response.data)
        self.assertNotIn(b"No Vulnerability Advisories eligible", response.data)
        build.assert_called_once()
        self.assert_no_misp_io()

    def test_snapshot_token_round_trips_with_actor_revision_and_exact_scope(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        actor, revision, tlp = "analyst@example.org", "revision-1", "amber+strict"
        token = self.sign_snapshot(_sample(), actor, start, end, tlp, revision=revision)
        loaded = self.load_snapshot(token, actor, revision=revision)
        self.assertEqual(set(loaded), {"snapshot", "period_start", "period_end", "tlp"})
        self.assertEqual(loaded, {
            "snapshot": _sample(), "period_start": start, "period_end": end, "tlp": tlp,
        })
        self.assertEqual(self.snapshot_for_scope(token, actor, start, end, tlp, revision=revision), _sample())
        for invalid_load in (
            lambda: self.load_snapshot(token, "other@example.org", revision=revision),
            lambda: self.load_snapshot(token, actor, revision="revision-2"),
            lambda: self.snapshot_for_scope(token, actor, start + timedelta(days=1), end, tlp, revision=revision),
            lambda: self.snapshot_for_scope(token, actor, start, end, "amber", revision=revision),
        ):
            with self.subTest(check=invalid_load), self.assertRaises(ValueError):
                invalid_load()

    def test_snapshot_token_rejects_tampering_and_invalid_snapshot_schema(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        token = self.sign_snapshot(_sample(), "analyst@example.org", start, end, "amber+strict")
        payload, signature = token.rsplit(".", 1)
        changed = "A" if signature[0] != "A" else "B"
        tampered = f"{payload}.{changed}{signature[1:]}"
        with self.assertRaises(ValueError):
            self.load_snapshot(tampered, "analyst@example.org")

        with self.assertRaises(ValueError):
            self.sign_snapshot({}, "analyst@example.org", start, end, "amber+strict")
        with self.pages.app.app_context():
            invalid_data = routes._snapshot_serializer().loads(token)
            invalid_data["snapshot"] = {}
            invalid = routes._snapshot_serializer().dumps(invalid_data)
        with self.assertRaises(ValueError):
            self.load_snapshot(invalid, "analyst@example.org")

    def test_snapshot_token_expires_after_two_hours(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        actor = "analyst@example.org"
        with mock.patch("itsdangerous.timed.time.time", return_value=100_000):
            token = self.sign_snapshot(_sample(), actor, start, end, "amber+strict")
        with mock.patch("itsdangerous.timed.time.time", return_value=107_200):
            self.assertEqual(self.load_snapshot(token, actor)["snapshot"], _sample())
        with mock.patch("itsdangerous.timed.time.time", return_value=107_201):
            with self.assertRaises(ValueError):
                self.load_snapshot(token, actor)

    def test_invalid_or_expired_prior_token_returns_400_without_generating(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        actor, tlp = "analyst@example.org", "amber+strict"
        with mock.patch("itsdangerous.timed.time.time", return_value=100_000):
            expired = self.sign_snapshot(_sample(), actor, start, end, tlp)
        data = {
            "action": "generate", "title": "Preserved title", "author": "Preserved author",
            "period_start": start.isoformat(), "period_end": end.isoformat(), "tlp": tlp,
            "audience": ["SOC"],
        }
        with mock.patch.object(aggregation, "build_snapshot") as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "_actor", return_value=actor):
            self.form_page(f"{PREFIX}/new")
            data["csrf_token"] = self.csrf_token()
            for token in ("invalid-token", expired):
                with self.subTest(token=token[:12]):
                    response = self.client.post(f"{PREFIX}/new", data={**data, "snapshot_token": token})
                    self.assertEqual(response.status_code, 400)
                    page = BeautifulSoup(response.data, "html.parser")
                    self.assertEqual(page.select_one('input[name="title"]')["value"], "Preserved title")
                    self.assertEqual(page.select_one('input[name="author"]')["value"], "Preserved author")
                    self.assertIsNone(page.select_one('input[name="snapshot_token"]'))
        build.assert_not_called()
        create_draft.assert_not_called()
        self.assert_no_misp_io()

    def test_large_snapshot_token_gets_friendly_413(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        actor, tlp = "analyst@example.org", "amber+strict"
        token = self.sign_snapshot(_sample(), actor, start, end, tlp)
        data = {
            "action": "generate", "title": "Weekly report", "author": "CTI Team",
            "period_start": start.isoformat(), "period_end": end.isoformat(), "tlp": tlp,
            "audience": ["SOC"],
        }
        with mock.patch.object(aggregation, "build_snapshot") as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "_actor", return_value=actor):
            self.form_page(f"{PREFIX}/new")
            data["csrf_token"] = self.csrf_token()
            baseline_size = len(urlencode(data, doseq=True).encode())
            content_limit = baseline_size + max(1, len(token) // 2)
            with mock.patch.object(self.pages.app.request_class, "max_content_length",
                                   new_callable=mock.PropertyMock, return_value=content_limit):
                response = self.client.post(f"{PREFIX}/new", data={**data, "snapshot_token": token})
        self.assertEqual(response.status_code, 413)
        page = BeautifulSoup(response.data, "html.parser")
        self.assertIsNotNone(page.find(role="alert"))
        self.assertIsNone(page.select_one('input[name="snapshot_token"]'))
        build.assert_not_called()
        create_draft.assert_not_called()
        self.assert_no_misp_io()

    def test_first_generated_snapshot_exceeds_content_limit(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        actor, tlp = "analyst@example.org", "amber+strict"
        data = {
            "action": "generate", "title": "Weekly report", "author": "CTI Team",
            "period_start": start.isoformat(), "period_end": end.isoformat(), "tlp": tlp,
            "audience": ["SOC"],
        }
        with mock.patch.object(aggregation, "build_snapshot", return_value=_sample()) as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "_actor", return_value=actor):
            self.form_page(f"{PREFIX}/new")
            data["csrf_token"] = self.csrf_token()
            self.assertLess(len(urlencode(data, doseq=True).encode()), 600)
            with mock.patch.object(self.pages.app.request_class, "max_content_length",
                                   new_callable=mock.PropertyMock, return_value=600):
                response = self.client.post(f"{PREFIX}/new", data=data)
        self.assertEqual(response.status_code, 413)
        self.assertIn(b"too large", response.data.lower())
        page = BeautifulSoup(response.data, "html.parser")
        self.assertIsNone(page.select_one('input[name="snapshot_token"]'))
        build.assert_called_once_with(start, end, tlp)
        create_draft.assert_not_called()
        self.assert_no_misp_io()

    def test_generated_token_that_exceeds_form_limit_returns_friendly_413(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        actor, tlp = "analyst@example.org", "amber+strict"
        previous_start = date(2026, 12, 6)
        previous_token = self.sign_snapshot(_sample(), actor, previous_start, end, tlp)
        data = {
            "action": "generate", "title": "Weekly report", "author": "CTI Team",
            "period_start": start.isoformat(), "period_end": end.isoformat(), "tlp": tlp,
            "audience": ["SOC"], "snapshot_token": previous_token,
        }
        with mock.patch.object(aggregation, "build_snapshot", return_value=_sample()) as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "_actor", return_value=actor):
            self.form_page(f"{PREFIX}/new")
            data["csrf_token"] = self.csrf_token()
            content_limit = len(urlencode(data, doseq=True).encode()) + 1
            large = content_limit + 1
            with mock.patch.object(self.pages.app.request_class, "max_content_length",
                                   new_callable=mock.PropertyMock, return_value=content_limit), \
                 mock.patch.object(routes, "_encoded_form_size", return_value=large) as encoded_form_size:
                response = self.client.post(f"{PREFIX}/new", data=data)
        self.assertEqual(response.status_code, 413)
        self.assertIn(b"too large", response.data.lower())
        page = BeautifulSoup(response.data, "html.parser")
        token_inputs = page.select('input[name="snapshot_token"]')
        self.assertEqual(len(token_inputs), 1)
        self.assertEqual(token_inputs[0]["value"], previous_token)
        encoded_form_size.assert_called_once()
        build.assert_called_once_with(start, end, tlp)
        create_draft.assert_not_called()
        self.assert_no_misp_io()

    def test_low_form_memory_size_does_not_limit_urlencoded_generation(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        actor, tlp = "analyst@example.org", "amber+strict"
        previous_token = self.sign_snapshot(_sample(), actor, start, end, tlp)
        data = {
            "action": "generate", "title": "Weekly report", "author": "CTI Team",
            "period_start": start.isoformat(), "period_end": end.isoformat(), "tlp": tlp,
            "audience": ["SOC"], "snapshot_token": previous_token,
        }
        native_limit = (report_document.max_mb() + 1) * 1024 * 1024
        with mock.patch.object(aggregation, "build_snapshot", return_value=_sample()) as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "_actor", return_value=actor):
            self.form_page(f"{PREFIX}/new")
            data["csrf_token"] = self.csrf_token()
            with mock.patch.dict(self.pages.app.config, {"MAX_FORM_MEMORY_SIZE": 1}):
                response = self.client.post(f"{PREFIX}/new", data=data)
        self.assertEqual(response.status_code, 200)
        page = BeautifulSoup(response.data, "html.parser")
        token_input = page.select_one('input[type="hidden"][name="snapshot_token"]')
        self.assertIsNotNone(token_input)
        returned_token = token_input["value"]
        self.assertEqual(self.snapshot_for_scope(returned_token, actor, start, end, tlp), _sample())
        form = page.select_one("form#wvs-form")
        self.assertEqual(form["data-form-limit"], str(native_limit))
        build.assert_called_once_with(start, end, tlp)
        create_draft.assert_not_called()
        self.assert_no_misp_io()

    def test_edit_refresh_uses_revision_and_rereads_saved_draft(self):
        summary = store._wvs_ns(test_wvs_pages._event())
        refreshed = store._wvs_ns(test_wvs_pages._event(
            period_start=date(2026, 12, 8), period_end=date(2026, 12, 13),
        ))
        path = f"{PREFIX}/{EVENT_UUID}/edit"
        data = {
            "action": "refresh", "revision": summary.revision, "title": "Unsaved revision",
            "author": summary.author, "period_start": "2026-12-07", "period_end": "2026-12-13",
            "tlp": "amber+strict", "audience": ["SOC"],
        }
        with mock.patch.object(store, "get_wvs", side_effect=[summary, summary, refreshed]) as get_wvs, \
             mock.patch.object(store, "refresh_draft", return_value=EVENT_UUID) as refresh, \
             mock.patch.object(store, "_actor", return_value="analyst@example.org"):
            self.form_page(path)
            data["csrf_token"] = self.csrf_token()
            response = self.client.post(path, data=data)
        self.assertEqual(response.status_code, 200)
        page = BeautifulSoup(response.data, "html.parser")
        self.assertEqual(page.select_one('input[name="title"]')["value"], "Unsaved revision")
        self.assertEqual(page.select_one('input[name="revision"]')["value"], refreshed.revision)
        self.assertIn("Other edits have not been saved.", page.get_text(" ", strip=True))
        refresh.assert_called_once_with(EVENT_UUID, summary.revision, start=date(2026, 12, 7),
                                        end=date(2026, 12, 13), tlp="amber+strict")
        self.assertEqual(get_wvs.call_count, 3)
        self.assert_no_misp_io()

    def test_edit_refresh_rejects_stale_revision_and_lower_tlp_without_refresh(self):
        summary = store._wvs_ns(test_wvs_pages._event())
        path = f"{PREFIX}/{EVENT_UUID}/edit"
        cases = (
            {"revision": "stale-revision", "tlp": "amber+strict", "form": False},
            {"revision": summary.revision, "tlp": "amber", "form": None},
        )
        for change in cases:
            with self.subTest(change=change), \
                 mock.patch.object(store, "get_wvs", return_value=summary), \
                 mock.patch.object(store, "refresh_draft") as refresh, \
                 mock.patch.object(store, "_actor", return_value="analyst@example.org"):
                self.form_page(path)
                data = {
                    "action": "refresh", "revision": change["revision"], "title": summary.title,
                    "author": summary.author, "period_start": "2026-12-07", "period_end": "2026-12-13",
                    "tlp": change["tlp"], "audience": ["SOC"], "csrf_token": self.csrf_token(),
                }
                response = self.client.post(path, data=data)
                self.assertEqual(response.status_code, 409)
                if change["form"] is False:
                    self.assertIsNone(BeautifulSoup(response.data, "html.parser").select_one("form#wvs-form"))
                refresh.assert_not_called()
        self.assert_no_misp_io()

    def test_edit_form_uses_saved_custom_period(self):
        start, end = date(2026, 2, 3), date(2026, 12, 13)
        event = test_wvs_pages._event(period_start=start, period_end=end)
        with mock.patch.object(store, "get_wvs", return_value=store._wvs_ns(event)):
            page = self.form_page(f"{PREFIX}/{EVENT_UUID}/edit")
        self.assertEqual(page.select_one("select#period-preset option[selected]")["value"], "custom")
        self.assertEqual(page.select_one('input[name="period_start"]')["value"], start.isoformat())
        self.assertEqual(page.select_one('input[name="period_end"]')["value"], end.isoformat())

    def test_new_and_edit_share_four_step_form(self):
        with mock.patch.object(store, "get_wvs", return_value=store._wvs_ns(test_wvs_pages._event())) as get_wvs:
            for path, editing in ((f"{PREFIX}/new", False), (f"{PREFIX}/{EVENT_UUID}/edit", True)):
                with self.subTest(path=path):
                    page = self.form_page(path)
                    self.assert_form_contract(page, editing=editing)
                    self.assertIsNone(page.select_one('input[name="snapshot_token"]'))
            get_wvs.assert_called_once_with(EVENT_UUID)

        self.assert_no_misp_io()

    def test_list_and_draft_detail_link_to_new_and_edit(self):
        draft = test_wvs_pages._event()
        with mock.patch.object(store, "list_wvs", return_value=[store._wvs_ns(draft)]):
            listing = self.form_page(f"{PREFIX}/")
        new_link = listing.select_one(f'a[href="{PREFIX}/new"]')
        self.assertIsNotNone(new_link)

        summary = store._wvs_ns(draft)
        with mock.patch.object(store, "get_wvs", return_value=summary):
            detail = self.form_page(f"{PREFIX}/{EVENT_UUID}")
        edit_link = detail.select_one(f'a[href="{PREFIX}/{EVENT_UUID}/edit"]')
        self.assertIsNotNone(edit_link)
        self.assert_no_misp_io()

    def test_frozen_states_hide_edit_link_and_reject_direct_edit(self):
        for state in ("pending-review", "approved", "rejected"):
            with self.subTest(state=state):
                event = test_wvs_pages._event(
                    review_state=state,
                    approved_by="reviewer@example.org" if state == "approved" else "",
                )
                summary = store._wvs_ns(event)
                with mock.patch.object(store, "get_wvs", return_value=summary):
                    detail = self.form_page(f"{PREFIX}/{EVENT_UUID}")
                    self.assertIsNone(detail.select_one(f'a[href="{PREFIX}/{EVENT_UUID}/edit"]'))
                    edit = self.form_page(f"{PREFIX}/{EVENT_UUID}/edit", status=409)
                    self.assertIsNone(edit.select_one("form#wvs-form"))
        self.assert_no_misp_io()

    def test_missing_and_unavailable_edit_targets_return_expected_status(self):
        with mock.patch.object(store, "get_wvs", return_value=None):
            self.form_page(f"{PREFIX}/{EVENT_UUID}/edit", status=404)
        with mock.patch.object(store, "get_wvs", side_effect=RuntimeError("backend unavailable")):
            with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
                self.form_page(f"{PREFIX}/{EVENT_UUID}/edit", status=503)
        self.assert_no_misp_io()

