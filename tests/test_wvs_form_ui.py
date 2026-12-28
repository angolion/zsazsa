"""Weekly Vulnerability Summary form navigation and route guards."""

import unittest
from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlencode
from unittest import mock

from bs4 import BeautifulSoup
from flask import url_for
from werkzeug.datastructures import MultiDict

import config
from core import report_document
from tests import test_wvs_pages
from tests.test_wvs_pages import EVENT_UUID, PREFIX
from tests.test_wvs_snapshot import _sample
from webapp.models import STAKEHOLDER_ROLES, TLP_LEVELS
from webapp.weekly_vulnerability_summary import aggregation, routes, snapshot, store


NO_ADVISORIES_ASSESSMENT = (
    "No Vulnerability Advisories eligible for inclusion in this summary were published during the reporting period. "
    "This does not indicate an absence of vulnerabilities or exploitation activity within the wider threat environment."
)
MARKDOWN_FIELD_DEFINITION = "window.zsazsaMarkdownField = function"
MARKDOWN_FIELD_INITIALIZER = (
    "document.querySelectorAll('textarea[data-markdown]').forEach(window.zsazsaMarkdownField);"
)
MARKDOWN_ASSESSMENT_SOURCE = (
    "## Findings\n\n"
    "- **Raw** Markdown & <b>HTML-like text</b>\n"
    "</textarea><img id=\"wvs-markdown-source-injection\" src=x>\n"
    "> Preserve this line"
)


def _empty_sample():
    return dict(
        _sample(), advisories=[], vulnerabilities=[], statistics=snapshot.statistics([], []),
        inventory={"status": "disabled", "matched_cve_count": None, "matches": []},
    )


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

    def assessment_editor(self, page):
        editor = page.select_one('#step-assessment textarea[name="executive_assessment"]')
        self.assertIsNotNone(editor)
        self.assertFalse(editor.has_attr("disabled"))
        self.assertFalse(editor.has_attr("readonly"))
        return editor

    def assert_markdown_assessment_editor(self, page):
        editors = page.select('textarea[name="executive_assessment"]')
        self.assertEqual(len(editors), 1)
        editor = editors[0]
        self.assertEqual(editor.get("id"), "wvs-executive-assessment")
        self.assertIsNotNone(editor.find_parent(id="step-assessment"))
        self.assertTrue(editor.has_attr("data-markdown"))
        self.assertFalse(editor.has_attr("disabled"))
        self.assertFalse(editor.has_attr("readonly"))
        initializers = [
            script for script in page.find_all("script")
            if MARKDOWN_FIELD_INITIALIZER in script.decode_contents()
        ]
        self.assertEqual(len(initializers), 1)
        self.assertIn(MARKDOWN_FIELD_DEFINITION, initializers[0].decode_contents())
        self.assertTrue(any(
            script is initializers[0] for script in editor.find_all_next("script")
        ))
        return editor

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

    def saved_dataset_page(self, data, start, end, tlp, **event_fields):
        snapshot.validate(data)
        summary = store._wvs_ns(test_wvs_pages._event(
            snapshot=data, period_start=start, period_end=end, tlp=tlp, **event_fields,
        ))
        with mock.patch.object(store, "get_wvs", return_value=summary), \
             mock.patch.object(aggregation, "build_snapshot") as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "refresh_draft") as refresh_draft, \
             mock.patch.object(store, "update_draft") as update_draft:
            page = self.form_page(f"{PREFIX}/{EVENT_UUID}/edit")
        build.assert_not_called()
        for write in (create_draft, refresh_draft, update_draft):
            write.assert_not_called()
        self.assert_no_misp_io()
        return page

    def generated_dataset_page(self, data, start, end, tlp, *, token=None, assessment=""):
        snapshot.validate(data)
        actor = "analyst@example.org"
        form = {
            "action": "generate", "title": "Weekly report", "author": "CTI Team",
            "period_start": start.isoformat(), "period_end": end.isoformat(), "tlp": tlp,
            "audience": ["SOC"], "executive_assessment": assessment,
        }
        if token is not None:
            form["snapshot_token"] = token
        with mock.patch.object(aggregation, "build_snapshot", return_value=data) as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "refresh_draft") as refresh_draft, \
             mock.patch.object(store, "update_draft") as update_draft, \
             mock.patch.object(store, "_actor", return_value=actor):
            if token is None:
                self.form_page(f"{PREFIX}/new")
                build.assert_not_called()
            form["csrf_token"] = self.csrf_token()
            response = self.client.post(f"{PREFIX}/new", data=form)
        self.assertEqual(response.status_code, 200)
        build.assert_called_once_with(start, end, tlp)
        for write in (create_draft, refresh_draft, update_draft):
            write.assert_not_called()
        self.assert_no_misp_io()
        return response, BeautifulSoup(response.data, "html.parser")

    def regenerate_dataset_page(self, page, data, start, end, tlp, assessment):
        token = page.select_one('input[type="hidden"][name="snapshot_token"]')["value"]
        return self.generated_dataset_page(
            data, start, end, tlp, token=token, assessment=assessment,
        )

    def assert_dataset(self, page, data, start, end, tlp):
        dataset = page.select_one("#step-dataset div#wvs-dataset")
        self.assertIsNotNone(dataset)
        self.assertEqual(dataset.select("input, select, textarea, button, form"), [])
        stats = data["statistics"]
        keys = ("advisory_count", "unique_cve_count", "active_or_kev_count", "affected_product_count")
        self.assertEqual([b.get_text(strip=True) for b in dataset.select(".record-kpi b")],
                         [str(stats[key]) for key in keys])
        capture = dataset.select_one("time")
        self.assertIsNotNone(capture)
        self.assertEqual(capture.get("datetime"), data["generated_at"])
        self.assertEqual(capture.get_text(strip=True), data["generated_at"])
        text = dataset.get_text(" ", strip=True)
        for value in (start.isoformat(), end.isoformat(), tlp.upper()):
            self.assertIn(value, text)
        if data["advisories"]:
            self.assertNotIn("No eligible advisories", text)
        else:
            self.assertIn("No eligible advisories", text)

        rows = data["vulnerabilities"]
        legends = dataset.select(".chart-legend")
        register = dataset.select_one("table#wvs-register")
        if not rows:
            self.assertEqual(legends, [])
            self.assertIsNone(register)
            return dataset
        self.assertIn(f"Active exploitation: {stats['actively_exploited_count']}", text)
        self.assertIn(f"CISA KEV-listed: {stats['kev_listed_count']}", text)
        self.assertIsNotNone(register)
        self.assertEqual(len(legends), 2)
        distributions = (
            ("severity_distribution", snapshot.SEVERITIES),
            ("exploitation_distribution", snapshot.EXPLOITATION),
        )
        for legend, (key, categories) in zip(legends, distributions):
            self.assertEqual([count.get_text(strip=True) for count in legend.select("strong")],
                             [str(stats[key].get(label, 0)) for label in categories])
            text = legend.get_text(" ", strip=True)
            for label in categories:
                self.assertIn(label, text)

        sources = {source["uuid"]: source for source in data["advisories"]}
        body_rows = register.select("tbody tr")
        self.assertEqual(len(body_rows), len(rows))
        with self.pages.app.test_request_context():
            for row, body_row in zip(rows, body_rows):
                cells = body_row.find_all(["th", "td"], recursive=False)
                self.assertEqual(len(cells), 8)
                kev = {True: "Yes", False: "No", None: "Unknown"}[row["cisa_kev"]]
                expected = (
                    row["cve_id"], str(row["cvss"]) if row["cvss"] is not None else "Unknown",
                    row["severity"], row["exploitation"], kev,
                    ", ".join(row["affected_products"]) or "Unknown",
                    ", ".join(row["weaknesses"]) or "Unknown",
                )
                self.assertEqual([cell.get_text(" ", strip=True) for cell in cells[:7]], list(expected))
                authority = sources[row["authoritative_advisory_id"]]
                links = cells[7].select("a[href]")
                self.assertCountEqual(
                    [link["href"] for link in links],
                    [url_for("vea.detail", id=uid) for uid in row["advisory_ids"]],
                )
                badge = cells[7].select_one(".badge")
                self.assertIsNotNone(badge)
                self.assertEqual(badge.get_text(strip=True), "Authoritative")
                authority_link = badge.find_next_sibling("a")
                self.assertIsNotNone(authority_link)
                self.assertEqual(authority_link["href"], url_for("vea.detail", id=authority["uuid"]))
                self.assertIn(authority["vea_id"] or authority["uuid"],
                              authority_link.get_text(" ", strip=True))
        return dataset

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
        self.assertNotIn(NO_ADVISORIES_ASSESSMENT, self.assessment_editor(page).get_text())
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

    def test_first_empty_generation_with_blank_assessment_uses_default(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        page = self.generated_dataset_page(_empty_sample(), start, end, tlp)[1]
        self.assertEqual(self.assessment_editor(page).get_text(), NO_ADVISORIES_ASSESSMENT)

    def test_saved_empty_draft_without_assessment_uses_default(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        page = self.saved_dataset_page(
            _empty_sample(), start, end, tlp, executive_assessment="",
        )
        self.assertEqual(self.assessment_editor(page).get_text(), NO_ADVISORIES_ASSESSMENT)

    def test_saved_nonblank_assessment_precedes_default_and_escapes_textarea(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        assessment = '</textarea><img id="wvs-saved-assessment-injection" src=x>'
        page = self.saved_dataset_page(
            _empty_sample(), start, end, tlp, executive_assessment=assessment,
        )
        self.assertEqual(self.assessment_editor(page).get_text(), assessment)
        self.assertIsNone(page.select_one("#wvs-saved-assessment-injection"))

    def test_markdown_assessment_editor_integrates_editable_forms_only(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        new_page = self.form_page(f"{PREFIX}/new")
        self.assert_markdown_assessment_editor(new_page)

        assessment = "Saved **assessment**\n\n- Keep <this> as source"
        saved_page = self.saved_dataset_page(
            _sample(), start, end, tlp, executive_assessment=assessment,
        )
        editor = self.assert_markdown_assessment_editor(saved_page)
        self.assertEqual(editor.get_text(), assessment)

        summary = store._wvs_ns(test_wvs_pages._event(
            snapshot=_sample(), executive_assessment=assessment,
        ))
        with mock.patch.object(store, "get_wvs", return_value=summary):
            detail = self.form_page(f"{PREFIX}/{EVENT_UUID}")
        self.assertIsNone(detail.select_one('textarea[name="executive_assessment"]'))
        self.assertNotIn(MARKDOWN_FIELD_DEFINITION, str(detail))
        self.assertNotIn(MARKDOWN_FIELD_INITIALIZER, str(detail))
        self.assert_no_misp_io()

    def test_generation_round_trips_raw_multiline_markdown_assessment(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        response, page = self.generated_dataset_page(
            _sample(), start, end, tlp, assessment=MARKDOWN_ASSESSMENT_SOURCE,
        )
        editor = self.assert_markdown_assessment_editor(page)
        self.assertEqual(editor.get_text(), MARKDOWN_ASSESSMENT_SOURCE)
        self.assertIsNone(page.select_one("#wvs-markdown-source-injection"))
        self.assertNotIn(b'<img id="wvs-markdown-source-injection"', response.data)

    def test_empty_to_empty_regeneration_preserves_explicit_clear(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        page = self.generated_dataset_page(_empty_sample(), start, end, tlp)[1]
        self.assertEqual(self.assessment_editor(page).get_text(), NO_ADVISORIES_ASSESSMENT)
        page = self.regenerate_dataset_page(page, _empty_sample(), start, end, tlp, "")[1]
        self.assertEqual(self.assessment_editor(page).get_text(), "")

    def test_empty_to_nonempty_regeneration_preserves_analyst_assessment(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        page = self.generated_dataset_page(_empty_sample(), start, end, tlp)[1]
        assessment = 'Analyst </textarea><img id="wvs-posted-assessment-injection" src=x>'
        page = self.regenerate_dataset_page(page, _sample(), start, end, tlp, assessment)[1]
        self.assertEqual(self.assessment_editor(page).get_text(), assessment)
        self.assertIsNone(page.select_one("#wvs-posted-assessment-injection"))

    def test_empty_to_nonempty_regeneration_retains_default_with_review_cue(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        page = self.generated_dataset_page(_empty_sample(), start, end, tlp)[1]
        page = self.regenerate_dataset_page(
            page, _sample(), start, end, tlp, NO_ADVISORIES_ASSESSMENT,
        )[1]
        self.assertEqual(self.assessment_editor(page).get_text(), NO_ADVISORIES_ASSESSMENT)
        section = page.select_one("#step-assessment")
        cue = section.find(string=lambda text: text and "review" in text.lower())
        self.assertIsNotNone(cue)
        self.assertIsNone(cue.find_parent(hidden=True))

    def test_nonempty_to_empty_regeneration_with_blank_assessment_gets_suggestion(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        page = self.generated_dataset_page(_sample(), start, end, tlp)[1]
        page = self.regenerate_dataset_page(page, _empty_sample(), start, end, tlp, "")[1]
        self.assertEqual(self.assessment_editor(page).get_text(), NO_ADVISORIES_ASSESSMENT)

    def test_assessment_cleared_marker_round_trip(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        empty = _empty_sample()
        initial_form = self.form_page(f"{PREFIX}/new")
        page = self.generated_dataset_page(empty, start, end, tlp)[1]
        self.assertEqual(self.assessment_editor(page).get_text(), NO_ADVISORIES_ASSESSMENT)
        for initial_page in (initial_form, page):
            self.assert_markdown_assessment_editor(initial_page)
            markers = initial_page.select('input[name="assessment_cleared"]')
            self.assertTrue(all(marker.has_attr("disabled") for marker in markers))

        page = self.regenerate_dataset_page(
            page, _sample(), start, end, tlp, NO_ADVISORIES_ASSESSMENT,
        )[1]
        self.assertEqual(self.assessment_editor(page).get_text(), NO_ADVISORIES_ASSESSMENT)
        token = page.select_one('input[type="hidden"][name="snapshot_token"]')["value"]
        form = {
            "action": "generate", "title": "Weekly report", "author": "CTI Team",
            "period_start": start.isoformat(), "period_end": end.isoformat(), "tlp": tlp,
            "audience": ["SOC"], "snapshot_token": token, "executive_assessment": "",
            "assessment_cleared": "1", "csrf_token": self.csrf_token(),
        }
        with mock.patch.object(aggregation, "build_snapshot", return_value=empty) as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "refresh_draft") as refresh_draft, \
             mock.patch.object(store, "update_draft") as update_draft, \
             mock.patch.object(store, "_actor", return_value="analyst@example.org"):
            response = self.client.post(f"{PREFIX}/new", data=form)
        self.assertEqual(response.status_code, 200)
        page = BeautifulSoup(response.data, "html.parser")
        self.assertEqual(self.assessment_editor(page).get_text(), "")
        self.assert_markdown_assessment_editor(page)
        marker = page.select_one('input[type="hidden"][name="assessment_cleared"][value="1"]')
        self.assertIsNotNone(marker)
        self.assertFalse(marker.has_attr("disabled"))
        build.assert_called_once_with(start, end, tlp)
        for write in (create_draft, refresh_draft, update_draft):
            write.assert_not_called()
        self.assert_no_misp_io()

    def test_saved_and_generated_dataset_summary_and_register(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        data = _sample()
        first_uuid = data["advisories"][0]["uuid"]
        second_uuid = "198397b8-9888-4ec6-9d0b-a50f3939f2a6"
        second = dict(data["advisories"][0], uuid=second_uuid, vea_id="VEA-00043",
                      title="Second gateway advisory")
        data["advisories"].append(second)
        row = data["vulnerabilities"][0]
        row.update(advisory_ids=[first_uuid, second_uuid], authoritative_advisory_id=second_uuid)
        data["statistics"] = snapshot.statistics(data["advisories"], data["vulnerabilities"])

        saved = self.saved_dataset_page(data, start, end, tlp)
        generated = self.generated_dataset_page(data, start, end, tlp)[1]
        for kind, page in (("saved", saved), ("generated", generated)):
            with self.subTest(kind=kind):
                self.assert_dataset(page, data, start, end, tlp)
                self.assertNotIn(NO_ADVISORIES_ASSESSMENT, self.assessment_editor(page).get_text())

    def test_dataset_register_distinguishes_zero_missing_cvss_and_kev(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        data = _sample()
        first = data["vulnerabilities"][0]
        first.update(cvss=0.0, cvss_original="0.0", severity="None", cisa_kev=False)
        second_uuid, second_cve = "198397b8-9888-4ec6-9d0b-a50f3939f2a6", "CVE-2026-12346"
        second_source = dict(data["advisories"][0], uuid=second_uuid, vea_id="VEA-00043",
                             cve_ids=[second_cve])
        second = dict(first, cve_id=second_cve, cvss=None, cvss_original="Unknown",
                      severity="Unknown", exploitation="None known", cisa_kev=None,
                      authoritative_advisory_id=second_uuid, advisory_ids=[second_uuid])
        data["advisories"].append(second_source)
        data["vulnerabilities"].append(second)
        data["statistics"] = snapshot.statistics(data["advisories"], data["vulnerabilities"])

        page = self.generated_dataset_page(data, start, end, tlp)[1]
        dataset = self.assert_dataset(page, data, start, end, tlp)
        actual = []
        for row in dataset.select("table#wvs-register tbody tr"):
            cells = row.find_all(["th", "td"], recursive=False)
            actual.append([cells[1].get_text(strip=True), cells[2].get_text(strip=True),
                           cells[4].get_text(strip=True)])
        self.assertEqual(actual, [["0.0", "None", "No"], ["Unknown", "Unknown", "Unknown"]])

    def test_dataset_shows_recorded_inventory_evidence_when_lookup_is_unavailable(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        for status in ("disabled", "unavailable"):
            with self.subTest(status=status):
                data = _sample()
                match = {
                    "product": data["vulnerabilities"][0]["affected_products"][0],
                    "cve_ids": [data["vulnerabilities"][0]["cve_id"]],
                    "origin": "recorded",
                }
                data["inventory"] = {"status": status, "matched_cve_count": 1, "matches": [match]}
                page = self.generated_dataset_page(data, start, end, tlp)[1]
                dataset = self.assert_dataset(page, data, start, end, tlp)
                text = dataset.get_text(" ", strip=True)
                for value in (match["product"], match["cve_ids"][0], "recorded in advisory", status.capitalize()):
                    self.assertIn(value, text)
                self.assertIn("does not confirm version applicability", text)
                self.assertIn("patch status or compromise", text)

    def test_dataset_inventory_count_for_available_disabled_and_unavailable(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        for status, count in (("available", 0), ("disabled", None), ("unavailable", None)):
            with self.subTest(status=status):
                data = _sample()
                data["inventory"] = {"status": status, "matched_cve_count": count, "matches": []}
                page = self.generated_dataset_page(data, start, end, tlp)[1]
                dataset = self.assert_dataset(page, data, start, end, tlp)
                text = dataset.get_text(" ", strip=True)
                if status == "available":
                    self.assertIn("Matched CVEs: 0", text)
                    self.assertNotIn("Matched CVE count is unavailable", text)
                else:
                    self.assertNotIn("Matched CVEs: 0", text)
                    self.assertIn("Matched CVE count is unavailable", text)

    def test_dataset_empty_and_cve_less_advisories(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        empty = _sample()
        empty.update(
            advisories=[], vulnerabilities=[], statistics=snapshot.statistics([], []),
            inventory={"status": "disabled", "matched_cve_count": None, "matches": []},
        )
        page = self.generated_dataset_page(empty, start, end, tlp)[1]
        dataset = self.assert_dataset(page, empty, start, end, tlp)
        self.assertIsNone(dataset.select_one("#wvs-without-cve"))

        data = _sample()
        source = data["advisories"][0]
        source.update(
            cve_ids=[], title='<img id="wvs-injected" src=x>',
            affected_product='Gateway <script id="wvs-injected-script">alert(1)</script>',
        )
        data.update(
            advisories=[source], vulnerabilities=[], statistics=snapshot.statistics([source], []),
            inventory={"status": "disabled", "matched_cve_count": None, "matches": []},
        )
        response, page = self.generated_dataset_page(data, start, end, tlp)
        dataset = self.assert_dataset(page, data, start, end, tlp)
        self.assertNotIn(NO_ADVISORIES_ASSESSMENT, self.assessment_editor(page).get_text())
        without_cve = dataset.select_one("#wvs-without-cve")
        self.assertIsNotNone(without_cve)
        with self.pages.app.test_request_context():
            href = url_for("vea.detail", id=source["uuid"])
        self.assertEqual([link["href"] for link in without_cve.select("a[href]")], [href])
        text = without_cve.get_text(" ", strip=True)
        for value in (source["vea_id"], source["title"], source["affected_product"]):
            self.assertIn(value, text)
        self.assertIsNone(dataset.select_one("#wvs-injected, #wvs-injected-script"))
        self.assertNotIn(b'<img id="wvs-injected"', response.data)
        self.assertNotIn(b'<script id="wvs-injected-script">', response.data)

    def test_invalid_action_or_scope_does_not_generate(self):
        assessment = "Keep this edited assessment"
        with mock.patch.object(aggregation, "build_snapshot") as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "_actor", return_value="analyst@example.org"):
            self.form_page(f"{PREFIX}/new")
            token = self.csrf_token()
            base = {
                "title": "Weekly report", "author": "CTI Team", "period_start": "2026-12-07",
                "period_end": "2026-12-13", "tlp": "amber+strict", "audience": ["SOC"],
                "csrf_token": token, "executive_assessment": assessment,
            }
            for values in (
                {**base, "action": "unexpected"},
                {**base, "action": "generate", "period_start": "2026-12-14"},
            ):
                with self.subTest(action=values["action"], start=values["period_start"]):
                    response = self.client.post(f"{PREFIX}/new", data=values)
                    self.assertEqual(response.status_code, 400)
                    page = BeautifulSoup(response.data, "html.parser")
                    self.assertEqual(self.assessment_editor(page).get_text(), assessment)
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
                "audience": ["SOC"], "executive_assessment": MARKDOWN_ASSESSMENT_SOURCE,
                "csrf_token": self.csrf_token(),
            }
            with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
                response = self.client.post(f"{PREFIX}/new", data=data)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(b"private source details", response.data)
        self.assertNotIn(b"No Vulnerability Advisories eligible", response.data)
        page = BeautifulSoup(response.data, "html.parser")
        editor = self.assert_markdown_assessment_editor(page)
        self.assertEqual(editor.get_text(), MARKDOWN_ASSESSMENT_SOURCE)
        self.assertIsNone(page.select_one("#wvs-markdown-source-injection"))
        self.assertNotIn(b'<img id="wvs-markdown-source-injection"', response.data)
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
        assessment = "Keep this edited assessment"
        with mock.patch("itsdangerous.timed.time.time", return_value=100_000):
            expired = self.sign_snapshot(_sample(), actor, start, end, tlp)
        data = {
            "action": "generate", "title": "Preserved title", "author": "Preserved author",
            "period_start": start.isoformat(), "period_end": end.isoformat(), "tlp": tlp,
            "audience": ["SOC"], "executive_assessment": assessment,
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
                    self.assertEqual(self.assessment_editor(page).get_text(), assessment)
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
        assessment = "Unsaved assessment"
        data = {
            "action": "refresh", "revision": summary.revision, "title": "Unsaved revision",
            "author": summary.author, "period_start": "2026-12-07", "period_end": "2026-12-13",
            "tlp": "amber+strict", "audience": ["SOC"], "executive_assessment": assessment,
        }
        with mock.patch.object(store, "get_wvs", side_effect=[summary, summary, refreshed]) as get_wvs, \
             mock.patch.object(store, "refresh_draft", return_value=EVENT_UUID) as refresh, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "update_draft") as update_draft, \
             mock.patch.object(store, "_actor", return_value="analyst@example.org"):
            self.form_page(path)
            data["csrf_token"] = self.csrf_token()
            response = self.client.post(path, data=data)
        self.assertEqual(response.status_code, 200)
        page = BeautifulSoup(response.data, "html.parser")
        self.assertEqual(page.select_one('input[name="title"]')["value"], "Unsaved revision")
        self.assertEqual(page.select_one('input[name="revision"]')["value"], refreshed.revision)
        self.assertEqual(self.assessment_editor(page).get_text(), assessment)
        self.assertIn("Other edits have not been saved.", page.get_text(" ", strip=True))
        refresh.assert_called_once_with(EVENT_UUID, summary.revision, start=date(2026, 12, 7),
                                        end=date(2026, 12, 13), tlp="amber+strict")
        create_draft.assert_not_called()
        update_draft.assert_not_called()
        self.assertEqual(get_wvs.call_count, 3)
        self.assert_no_misp_io()

    def test_edit_refresh_empty_snapshot_honors_posted_assessment(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        path = f"{PREFIX}/{EVENT_UUID}/edit"
        for saved_assessment, expected in (("Saved assessment", ""), ("", NO_ADVISORIES_ASSESSMENT)):
            with self.subTest(saved_assessment=saved_assessment):
                summary = store._wvs_ns(test_wvs_pages._event(
                    snapshot=_sample(), executive_assessment=saved_assessment,
                ))
                refreshed = store._wvs_ns(test_wvs_pages._event(
                    snapshot=_empty_sample(), executive_assessment=saved_assessment,
                ))
                form = {
                    "action": "refresh", "revision": summary.revision,
                    "title": summary.title, "author": summary.author,
                    "period_start": start.isoformat(), "period_end": end.isoformat(),
                    "tlp": tlp, "audience": ["SOC"], "executive_assessment": "",
                }
                with mock.patch.object(store, "get_wvs", side_effect=[summary, summary, refreshed]) as get_wvs, \
                     mock.patch.object(store, "refresh_draft", return_value=EVENT_UUID) as refresh, \
                     mock.patch.object(store, "create_draft") as create_draft, \
                     mock.patch.object(store, "update_draft") as update_draft, \
                     mock.patch.object(store, "_actor", return_value="analyst@example.org"):
                    self.form_page(path)
                    form["csrf_token"] = self.csrf_token()
                    response = self.client.post(path, data=form)
                self.assertEqual(response.status_code, 200)
                page = BeautifulSoup(response.data, "html.parser")
                self.assertEqual(self.assessment_editor(page).get_text(), expected)
                refresh.assert_called_once_with(EVENT_UUID, summary.revision, start=start, end=end, tlp=tlp)
                create_draft.assert_not_called()
                update_draft.assert_not_called()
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

    def test_saved_detail_renders_existing_default_assessment_only_once(self):
        for assessment in (NO_ADVISORIES_ASSESSMENT, NO_ADVISORIES_ASSESSMENT + "\n"):
            with self.subTest(trailing_newline=assessment.endswith("\n")):
                summary = store._wvs_ns(test_wvs_pages._event(
                    snapshot=_empty_sample(), executive_assessment=assessment,
                ))
                with mock.patch.object(store, "get_wvs", return_value=summary):
                    page = self.form_page(f"{PREFIX}/{EVENT_UUID}")
                self.assertEqual(page.get_text(" ", strip=True).count(NO_ADVISORIES_ASSESSMENT), 1)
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
