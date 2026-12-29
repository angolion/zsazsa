"""Weekly Vulnerability Summary form navigation and route guards."""

import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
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
from webapp import misp_store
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


WVS_PRODUCT = "Weekly vulnerability summary"
SAVED_UUID = "1c1d6a8e-61b4-4f0b-9a55-1f4f1d2f0a02"
FORM_START = date(2026, 12, 7)
FORM_END = date(2026, 12, 13)
FORM_TLP = "amber+strict"


def _recipient(name, *, role="SOC", clearance="red", products=(WVS_PRODUCT,),
               channels=("mail-a",), uuid=None, id=None, email=""):
    return SimpleNamespace(
        name=name, uuid=uuid or f"uuid-{name}", id=id or f"id-{name}", role=role,
        tlp_clearance=clearance, products=list(products),
        notification_channels=list(channels), email=email,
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

    def assessment_review_marker(self, page):
        markers = page.select('form#wvs-form input[name="assessment_review"]')
        self.assertLessEqual(len(markers), 1)
        if not markers:
            return None
        self.assertEqual(markers[0].get("type"), "hidden")
        return markers[0].get("value", "")

    def assessment_context(self, page):
        contexts = page.select('form#wvs-form input[name="assessment_context"]')
        self.assertLessEqual(len(contexts), 1)
        if not contexts:
            return None
        self.assertEqual(contexts[0].get("type"), "hidden")
        return contexts[0].get("value", "")

    def assert_native_save(self, page, expected=True):
        button = page.select_one("form#wvs-form #wvs-save-draft")
        if not expected:
            self.assertIsNone(button)
            return
        self.assertIsNotNone(button)
        self.assertEqual(button.name, "button")
        self.assertEqual(button.get("type", "submit"), "submit")
        self.assertEqual((button.get("name"), button.get("value")), ("action", "save"))
        self.assertIsNone(button.get("formaction"))
        review = page.select_one("form#wvs-form #step-review")
        self.assertIsNotNone(review)
        self.assertIs(review.find_next(id="wvs-save-draft"), button)
        self.assertIsNone(button.find_parent(id="step-review"))
        for action in ("submit", "publish"):
            self.assertIsNone(page.select_one(
                f'form#wvs-form [name="action"][value="{action}"]'
            ))

    def assert_assessment_warning(self, page, expected=True):
        warning = page.select_one(
            "#step-assessment #wvs-assessment-stale-warning[role='alert']"
        )
        marker = self.assessment_review_marker(page)
        if not expected:
            self.assertIsNone(warning)
            self.assertIsNone(marker)
            return
        self.assertIsNotNone(warning)
        self.assertFalse(warning.has_attr("hidden"))
        self.assertIsNone(warning.find_parent(hidden=True))
        text = warning.get_text(" ", strip=True)
        self.assertIn("out of date", text)
        self.assertIn("Review", text)
        self.assertTrue(marker)
        input_marker = page.select_one('form#wvs-form input[name="assessment_review"]')
        self.assertFalse(input_marker.has_attr("disabled"))

    def saved_dataset_page(self, data, start, end, tlp, *, summary=None, **event_fields):
        snapshot.validate(data)
        if summary is None:
            summary = store._wvs_ns(test_wvs_pages._event(
                snapshot=data, period_start=start, period_end=end, tlp=tlp, **event_fields,
            ))
        with mock.patch.object(store, "get_wvs", return_value=summary) as get_wvs, \
             mock.patch.object(aggregation, "build_snapshot") as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "refresh_draft") as refresh_draft, \
             mock.patch.object(store, "update_draft") as update_draft:
            page = self.form_page(f"{PREFIX}/{EVENT_UUID}/edit")
        get_wvs.assert_called_once_with(EVENT_UUID)
        build.assert_not_called()
        for write in (create_draft, refresh_draft, update_draft):
            write.assert_not_called()
        self.assert_no_misp_io()
        return page

    def generated_dataset_page(self, data, start, end, tlp, *, token=None, classification_token=None,
                               assessment="", assessment_review=None, build_error=None, status=200,
                               assessment_context=None):
        snapshot.validate(data)
        actor = "analyst@example.org"
        form = {
            "action": "generate", "title": "Weekly report", "author": "CTI Team",
            "period_start": start.isoformat(), "period_end": end.isoformat(), "tlp": tlp,
            "audience": ["SOC"], "executive_assessment": assessment,
        }
        if token is not None:
            form["snapshot_token"] = token
        if classification_token is not None:
            form["classification_token"] = classification_token
        if assessment_review is not None:
            form["assessment_review"] = assessment_review
        if assessment_context is not None:
            form["assessment_context"] = assessment_context
        with mock.patch.object(aggregation, "build_snapshot", return_value=data,
                               side_effect=build_error) as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "refresh_draft") as refresh_draft, \
             mock.patch.object(store, "update_draft") as update_draft, \
             mock.patch.object(store, "_actor", return_value=actor):
            if token is None:
                self.form_page(f"{PREFIX}/new")
                build.assert_not_called()
            form["csrf_token"] = self.csrf_token()
            response = self.client.post(f"{PREFIX}/new", data=form)
        self.assertEqual(response.status_code, status)
        build.assert_called_once_with(start, end, tlp)
        for write in (create_draft, refresh_draft, update_draft):
            write.assert_not_called()
        self.assert_no_misp_io()
        return response, BeautifulSoup(response.data, "html.parser")

    def generated_page(self, data=None, *, start=FORM_START, end=FORM_END, tlp=FORM_TLP, **kwargs):
        data = _sample() if data is None else data
        return self.generated_dataset_page(data, start, end, tlp, **kwargs)[1]

    def wvs_summary(self, data=None, **event_fields):
        data = _sample() if data is None else data
        fields = {"snapshot": data, "period_start": FORM_START, "period_end": FORM_END, "tlp": FORM_TLP}
        fields.update(event_fields)
        return store._wvs_ns(test_wvs_pages._event(**fields))

    def saved_page(self, data=None, **event_fields):
        data = _sample() if data is None else data
        summary = self.wvs_summary(data, **event_fields)
        page = self.saved_dataset_page(
            data, summary.period_start, summary.period_end, summary.tlp, summary=summary,
        )
        return summary, page

    def regenerate_dataset_page(self, page, data, start, end, tlp, assessment,
                                build_error=None, status=200):
        token = page.select_one('input[type="hidden"][name="snapshot_token"]')["value"]
        classification = page.select_one('input[type="hidden"][name="classification_token"]')
        return self.generated_dataset_page(
            data, start, end, tlp, token=token,
            classification_token=classification["value"] if classification is not None else None,
            assessment=assessment, assessment_review=self.assessment_review_marker(page),
            assessment_context=self.assessment_context(page),
            build_error=build_error, status=status,
        )

    def roundtrip_form(self, page, start, end, tlp, *, action="generate", assessment="",
                       title="Weekly report", author="CTI Team", audience=("SOC",), **changes):
        form = {
            "action": action, "title": title, "author": author,
            "period_start": start.isoformat(), "period_end": end.isoformat(), "tlp": tlp,
            "audience": list(audience), "executive_assessment": assessment,
        }
        for name in ("revision", "snapshot_token", "classification_token", "assessment_context",
                     "assessment_review", "assessment_cleared"):
            control = page.select_one(f'form#wvs-form input[type="hidden"][name="{name}"]')
            if control is not None and not control.has_attr("disabled"):
                form[name] = control.get("value", "")
        form.update(changes)
        form["csrf_token"] = self.csrf_token()
        return form

    def refresh_saved_dataset_page(self, page, summary, refreshed, start, end, tlp, assessment,
                                   *, submit_review_marker=True, context=True, **changes):
        revision = page.select_one('input[type="hidden"][name="revision"]')["value"]
        self.assertEqual(revision, summary.revision)
        form = {
            "action": "refresh", "revision": revision, "title": summary.title,
            "author": summary.author, "period_start": start.isoformat(),
            "period_end": end.isoformat(), "tlp": tlp, "audience": ["SOC"],
            "executive_assessment": assessment,
        }
        marker = self.assessment_review_marker(page)
        if submit_review_marker and marker is not None:
            form["assessment_review"] = marker
        context = self.assessment_context(page) if context is True else context
        if context is not None and context is not False:
            form["assessment_context"] = context
        form.update(changes)
        path = f"{PREFIX}/{EVENT_UUID}/edit"
        with mock.patch.object(store, "get_wvs", side_effect=[summary, refreshed]) as get_wvs, \
             mock.patch.object(store, "refresh_draft", return_value=EVENT_UUID) as refresh, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "update_draft") as update_draft, \
             mock.patch.object(store, "_actor", return_value="analyst@example.org"):
            form["csrf_token"] = self.csrf_token()
            response = self.client.post(path, data=form)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(get_wvs.call_count, 2)
        refresh.assert_called_once_with(EVENT_UUID, revision, start=start, end=end, tlp=tlp)
        create_draft.assert_not_called()
        update_draft.assert_not_called()
        self.assert_no_misp_io()
        return response, BeautifulSoup(response.data, "html.parser")

    def save_form(self, page, start, end, tlp, **changes):
        changes.setdefault("title", page.select_one('input[name="title"]').get("value", ""))
        changes.setdefault("author", page.select_one('input[name="author"]').get("value", ""))
        changes.setdefault("assessment", self.assessment_editor(page).get_text())
        changes.setdefault("audience", tuple(
            box["value"] for box in page.select('input[name="audience"][checked]')
        ))
        return self.roundtrip_form(page, start, end, tlp, action="save", **changes)

    def post_save(self, form, *, summary=None, actor="analyst@example.org",
                  actor_error=None, csrf=True, write=None, write_kwargs=None, get_error=None):
        form = MultiDict(form)
        form.poplist("csrf_token")
        if csrf:
            form["csrf_token"] = self.csrf_token()
        path = f"{PREFIX}/{EVENT_UUID}/edit" if summary is not None else f"{PREFIX}/new"
        with mock.patch.multiple(
            store, _actor=mock.DEFAULT, get_wvs=mock.DEFAULT,
            create_draft=mock.DEFAULT, update_draft=mock.DEFAULT,
            refresh_draft=mock.DEFAULT, create_lower_tlp_draft=mock.DEFAULT,
            delete_draft=mock.DEFAULT, regenerate_unsaved_downgrade=mock.DEFAULT,
            submit=mock.DEFAULT,
        ) as patches, \
             mock.patch.object(aggregation, "build_snapshot") as build, \
             mock.patch("notifier.email.send_email") as send:
            patches["_actor"].return_value = actor
            patches["_actor"].side_effect = actor_error
            patches["get_wvs"].return_value = summary
            patches["get_wvs"].side_effect = get_error
            if write:
                patches[write].return_value = (
                    SAVED_UUID if write == "create_draft" else EVENT_UUID
                )
                for key, value in (write_kwargs or {}).items():
                    setattr(patches[write], key, value)
            response = self.client.post(path, data=form)
        build.assert_not_called()
        for name in set(patches) - {"_actor", "get_wvs", write}:
            patches[name].assert_not_called()
        send.assert_not_called()
        self.assert_no_misp_io()
        return response, patches

    def assert_save_redirect(self, response, expected_id):
        self.assertEqual(response.status_code, 303)
        location = response.headers["Location"]
        self.assertTrue(location.endswith(f"{PREFIX}/{expected_id}"))
        self.assertNotIn("/edit", location)

    def assert_save_retained(self, response, form, status=400):
        self.assertEqual(response.status_code, status)
        page = BeautifulSoup(response.data, "html.parser")
        self.assertEqual(page.select_one('input[name="title"]').get("value", ""), form.get("title", ""))
        self.assertEqual(page.select_one('input[name="author"]').get("value", ""), form.get("author", ""))
        expected = form.get("executive_assessment", "").replace("\r\n", "\n").replace("\r", "\n")
        actual = self.assessment_editor(page).get_text().replace("\r\n", "\n").replace("\r", "\n")
        self.assertEqual(actual, expected)
        if expected.strip():
            self.assert_assessment_warning(page)
        return page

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
        self.assert_assessment_warning(page, True)

    def test_nonempty_to_empty_regeneration_with_blank_assessment_gets_suggestion(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        page = self.generated_dataset_page(_sample(), start, end, tlp)[1]
        page = self.regenerate_dataset_page(page, _empty_sample(), start, end, tlp, "")[1]
        self.assertEqual(self.assessment_editor(page).get_text(), NO_ADVISORIES_ASSESSMENT)
        self.assert_assessment_warning(page, False)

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

    def test_persisted_stale_get_shows_warning_ai_attribution_and_assessment(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        assessment = "Saved **assessment**\n\nKeep this text."
        page = self.saved_dataset_page(
            _sample(), start, end, tlp, executive_assessment=assessment,
            assessment_stale=True, ai_drafted=True,
        )
        section = page.select_one("#step-assessment")
        self.assertIn("AI-assisted draft", section.get_text(" ", strip=True))
        self.assertEqual(self.assessment_editor(page).get_text(), assessment)
        self.assert_assessment_warning(page)

    def test_unsaved_regeneration_warns_for_date_or_meaningful_evidence_change(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        assessment = "Analyst assessment\nwith evidence."
        changed_evidence = _sample()
        changed_evidence["advisories"][0]["source_fingerprint"] = "b" * 64
        cases = (
            ("date", _sample(), start - timedelta(days=1), end),
            ("evidence with unchanged dates", changed_evidence, start, end),
        )
        for label, data, changed_start, changed_end in cases:
            with self.subTest(change=label):
                page = self.generated_dataset_page(
                    _sample(), start, end, tlp, assessment=assessment,
                )[1]
                self.assert_assessment_warning(page, False)
                page = self.regenerate_dataset_page(
                    page, data, changed_start, changed_end, tlp, assessment,
                )[1]
                self.assertEqual(self.assessment_editor(page).get_text(), assessment)
                self.assert_assessment_warning(page)

    def test_unsaved_warning_sticks_and_requires_substantive_revision_to_clear(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        original = "First line\nSecond line"
        changed = _sample()
        changed["advisories"][0]["source_fingerprint"] = "b" * 64
        page = self.generated_dataset_page(_sample(), start, end, tlp, assessment=original)[1]
        page = self.regenerate_dataset_page(page, changed, start, end, tlp, original)[1]
        self.assert_assessment_warning(page)

        page = self.regenerate_dataset_page(page, changed, start, end, tlp, original)[1]
        self.assert_assessment_warning(page)
        normalized = " \r\nFirst line\r\nSecond line\r\n "
        page = self.regenerate_dataset_page(page, changed, start, end, tlp, normalized)[1]
        self.assert_assessment_warning(page)

        token = page.select_one('input[type="hidden"][name="snapshot_token"]')["value"]
        with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
            failed = self.regenerate_dataset_page(
                page, changed, start, end, tlp, original,
                build_error=RuntimeError("private source"), status=503,
            )[1]
        self.assert_assessment_warning(failed)
        self.assertEqual(self.assessment_editor(failed).get_text(), original)
        self.assertEqual(
            failed.select_one('input[type="hidden"][name="snapshot_token"]')["value"], token,
        )

        revised = original + "\nSubstantive revision"
        page = self.regenerate_dataset_page(failed, changed, start, end, tlp, revised)[1]
        self.assertEqual(self.assessment_editor(page).get_text(), revised)
        self.assert_assessment_warning(page, False)

    def test_no_warning_for_first_capture_capture_time_only_or_blank_assessment(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        assessment = "Analyst\nassessment"
        page = self.generated_dataset_page(_sample(), start, end, tlp, assessment=assessment)[1]
        self.assert_assessment_warning(page, False)

        capture_only = _sample()
        capture_only["generated_at"] = "2026-12-14T00:02:00Z"
        page = self.regenerate_dataset_page(page, capture_only, start, end, tlp, assessment)[1]
        self.assert_assessment_warning(page, False)

        blank = self.generated_dataset_page(_sample(), start, end, tlp, assessment="")[1]
        self.assert_assessment_warning(blank, False)
        changed = _sample()
        changed["advisories"][0]["source_fingerprint"] = "b" * 64
        blank = self.regenerate_dataset_page(blank, changed, start, end, tlp, "")[1]
        self.assertEqual(self.assessment_editor(blank).get_text(), "")
        self.assert_assessment_warning(blank, False)

    def test_saved_refresh_warns_for_changed_dataset_even_with_posted_revision(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        saved = "Saved assessment\nOriginal text"
        posted = "Posted revision\nDifferent text"
        fields = dict(executive_assessment=saved, assessment_stale=True, ai_drafted=True)
        summary = store._wvs_ns(test_wvs_pages._event(
            snapshot=_sample(), period_start=start, period_end=end, tlp=tlp, **fields,
        ))
        page = self.saved_dataset_page(_sample(), start, end, tlp, summary=summary)
        self.assert_assessment_warning(page)

        changed = _sample()
        changed["advisories"][0]["source_fingerprint"] = "b" * 64
        refreshed = store._wvs_ns(test_wvs_pages._event(
            snapshot=changed, period_start=start, period_end=end, tlp=tlp, **fields,
        ))
        _, page = self.refresh_saved_dataset_page(
            page, summary, refreshed, start, end, tlp, posted,
        )
        self.assertEqual(self.assessment_editor(page).get_text(), posted)
        self.assert_assessment_warning(page)

    def test_unchanged_saved_refresh_clears_warning_only_for_substantive_revision(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        saved = "Saved assessment\nOriginal text"
        capture_only = _sample()
        capture_only["generated_at"] = "2026-12-14T00:02:00Z"
        cases = (
            ("same text without client marker", saved, False, True),
            ("outer spaces and browser CRLF", " \r\nSaved assessment\r\nOriginal text\r\n ", True, True),
            ("internal Markdown new paragraph", saved.replace("\n", "\n\n"), True, False),
            ("substantive revision", saved + "\nRevised", True, False),
        )
        for label, posted, submit_marker, expected in cases:
            with self.subTest(edit=label):
                fields = dict(executive_assessment=saved, assessment_stale=True, ai_drafted=True)
                summary = store._wvs_ns(test_wvs_pages._event(
                    snapshot=_sample(), period_start=start, period_end=end, tlp=tlp, **fields,
                ))
                refreshed = store._wvs_ns(test_wvs_pages._event(
                    snapshot=capture_only, period_start=start, period_end=end, tlp=tlp, **fields,
                ))
                page = self.saved_dataset_page(_sample(), start, end, tlp, summary=summary)
                _, page = self.refresh_saved_dataset_page(
                    page, summary, refreshed, start, end, tlp, posted,
                    submit_review_marker=submit_marker,
                )
                self.assert_assessment_warning(page, expected)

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

    def test_encoded_form_size_counts_only_nonempty_review_marker_as_submitted(self):
        start, end, tlp = date(2026, 12, 7), date(2026, 12, 13), "amber+strict"
        original_size = routes._encoded_form_size

        def browser_size(page):
            form = page.select_one("form#wvs-form")
            self.assertIsNotNone(form)
            fields = []
            for control in form.select("input[name], textarea[name], button[name]"):
                if control.has_attr("disabled"):
                    continue
                if control.name == "textarea":
                    value = control.get_text()
                elif control.name == "button":
                    if control.get("type", "submit") != "submit" or control.get("value") != "generate":
                        continue
                    value = control["value"]
                else:
                    kind = control.get("type", "text").lower()
                    if kind in ("radio", "checkbox") and not control.has_attr("checked"):
                        continue
                    if kind in ("submit", "reset", "button", "image", "file"):
                        continue
                    value = control.get("value", "")
                if control["name"] != "assessment_review" or value:
                    fields.append((control["name"], value))
            csrf = page.select_one('meta[name="csrf-token"]')
            self.assertIsNotNone(csrf)
            fields.append(("csrf_token", csrf["content"]))
            fields = [
                (name, value.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n"))
                for name, value in fields
            ]
            return len(urlencode(fields, safe="*").replace("~", "%7E").encode("utf-8"))

        def measured(call, *args, **kwargs):
            sizes = []

            def measure_size(*args, **kwargs):
                size = original_size(*args, **kwargs)
                sizes.append(size)
                return size

            with mock.patch.object(routes, "_encoded_form_size", side_effect=measure_size):
                _, page = call(*args, **kwargs)
            self.assertEqual(sizes, [browser_size(page)])
            return page

        blank = measured(
            self.generated_dataset_page, _sample(), start, end, tlp,
            assessment="", assessment_review="",
        )
        self.assertEqual(self.assessment_editor(blank).get_text(), "")
        self.assert_assessment_warning(blank, False)

        assessment = "Analyst assessment\r\nwith evidence & review ~ *"
        current = measured(
            self.generated_dataset_page, _sample(), start, end, tlp, assessment=assessment,
        )
        unchanged = measured(
            self.regenerate_dataset_page, current, _sample(), start, end, tlp, assessment,
        )
        self.assert_assessment_warning(unchanged, False)

        changed = _sample()
        changed["advisories"][0]["source_fingerprint"] = "b" * 64
        stale = measured(self.regenerate_dataset_page, blank, changed, start, end, tlp, assessment)
        self.assert_assessment_warning(stale)

        token = stale.select_one('input[type="hidden"][name="snapshot_token"]')["value"]
        classification_token = stale.select_one(
            'input[type="hidden"][name="classification_token"]'
        )["value"]
        self.form_page(f"{PREFIX}/new")
        forged = measured(
            self.generated_dataset_page, changed, start, end, tlp, token=token,
            classification_token=classification_token,
            assessment=assessment, assessment_review="arbitrary & forged",
            assessment_context=None,
        )
        self.assertEqual(
            self.assessment_editor(forged).get_text().replace("\r\n", "\n"),
            assessment.replace("\r\n", "\n"),
        )
        self.assert_assessment_warning(forged)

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
        summary, page = self.saved_page()
        refreshed = self.wvs_summary(period_start=FORM_START + timedelta(days=1))
        _, page = self.refresh_saved_dataset_page(
            page, summary, refreshed, FORM_START, FORM_END, FORM_TLP, "Unsaved assessment",
            title="Unsaved revision",
        )
        self.assertEqual(page.select_one('input[name="title"]')["value"], "Unsaved revision")
        self.assertEqual(page.select_one('input[name="revision"]')["value"], refreshed.revision)
        self.assertEqual(self.assessment_editor(page).get_text(), "Unsaved assessment")
        self.assertIn("Other edits have not been saved.", page.get_text(" ", strip=True))

    def test_edit_refresh_empty_snapshot_honors_posted_assessment(self):
        for saved, expected in (("Saved assessment", ""), ("", NO_ADVISORIES_ASSESSMENT)):
            with self.subTest(saved_assessment=saved):
                summary, page = self.saved_page(executive_assessment=saved)
                refreshed = self.wvs_summary(_empty_sample(), executive_assessment=saved)
                _, page = self.refresh_saved_dataset_page(
                    page, summary, refreshed, FORM_START, FORM_END, FORM_TLP, "",
                )
                self.assertEqual(self.assessment_editor(page).get_text(), expected)

    def test_edit_refresh_rejects_stale_revision_and_lower_tlp_without_refresh(self):
        summary, page = self.saved_page()
        cases = (
            ("stale revision", {"revision": "stale-revision"}, False),
            ("lower TLP", {"tlp": "amber"}, None),
        )
        for label, changes, form_expected in cases:
            with self.subTest(case=label), \
                 mock.patch.object(store, "get_wvs", return_value=summary), \
                 mock.patch.object(store, "refresh_draft") as refresh, \
                 mock.patch.object(store, "_actor", return_value="analyst@example.org"):
                form = self.roundtrip_form(
                    page, FORM_START, FORM_END, FORM_TLP, action="refresh",
                    assessment=summary.executive_assessment, title=summary.title, author=summary.author,
                )
                form.update(changes)
                response = self.client.post(f"{PREFIX}/{EVENT_UUID}/edit", data=form)
                self.assertEqual(response.status_code, 409)
                if form_expected is False:
                    self.assertIsNone(BeautifulSoup(response.data, "html.parser").select_one("form#wvs-form"))
                refresh.assert_not_called()
                self.assert_no_misp_io()

    def test_edit_form_uses_saved_custom_period(self):
        start, end = date(2026, 2, 3), date(2026, 12, 13)
        _, page = self.saved_page(period_start=start, period_end=end)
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

    def test_native_save_and_context_are_present_only_with_a_dataset(self):
        initial = self.form_page(f"{PREFIX}/new")
        self.assert_native_save(initial, False)
        self.assertIsNone(self.assessment_context(initial))
        for label, data in (("populated", _sample()), ("empty", _empty_sample())):
            generated = self.generated_page(data, assessment="Analyst assessment")
            _, saved = self.saved_page(data)
            for target, page in (("new", generated), ("edit", saved)):
                with self.subTest(dataset=label, target=target):
                    self.assertTrue(self.assessment_context(page))
                    self.assert_native_save(page)
                    self.assert_assessment_warning(page, False)

    def test_save_create_uses_exact_signed_snapshot_and_server_staleness(self):
        changed = _sample()
        changed["advisories"][0]["source_fingerprint"] = "b" * 64
        current = self.generated_page(assessment="Current assessment")
        empty_data = _empty_sample()
        empty = self.generated_page(empty_data)
        empty = self.regenerate_dataset_page(
            empty, empty_data, FORM_START, FORM_END, FORM_TLP, "",
        )[1]
        stale = self.generated_page(assessment="Original assessment")
        stale = self.regenerate_dataset_page(
            stale, changed, FORM_START, FORM_END, FORM_TLP, "Original assessment",
        )[1]
        cases = (
            ("current", current, _sample(), "Current assessment", False, ("SOC", "Threat Hunting")),
            ("empty", empty, empty_data, "", False, ()),
            ("stale", stale, changed, "Original assessment", True, ("SOC", "Threat Hunting")),
            ("revised", stale, changed, "Original assessment\nRevised", False, ("SOC", "Threat Hunting")),
        )
        for label, page, data, assessment, expected_stale, audience in cases:
            with self.subTest(case=label):
                form = self.save_form(
                    page, FORM_START, FORM_END, FORM_TLP, assessment=assessment,
                    title="  Edited title  ", author="  Editor  ", audience=audience,
                )
                response, patches = self.post_save(form, write="create_draft")
                self.assert_save_redirect(response, SAVED_UUID)
                patches["create_draft"].assert_called_once_with({
                    "title": "Edited title", "author": "Editor",
                    "period_start": FORM_START, "period_end": FORM_END, "tlp": FORM_TLP,
                    "audience": ", ".join(audience), "snapshot": data,
                    "executive_assessment": assessment, "assessment_stale": expected_stale,
                })

    def test_save_edit_updates_only_editable_fields_and_review_flag(self):
        cases = (
            ("current", "Saved assessment", "Saved assessment", False, False, ("SOC",)),
            ("stale", "Saved assessment", "Saved assessment", True, True, ("SOC",)),
            ("revised", "Saved assessment", "Saved assessment\nRevised", True, False, ("SOC",)),
            ("empty", "", "", False, False, ()),
        )
        for label, saved, posted, persisted_stale, expected_review, audience in cases:
            with self.subTest(case=label):
                summary, page = self.saved_page(
                    executive_assessment=saved, assessment_stale=persisted_stale,
                )
                form = self.save_form(
                    page, FORM_START, FORM_END, FORM_TLP, assessment=posted,
                    title="  Edited title  ", author="  Editor  ", audience=audience,
                )
                revision = self.token(page, "revision")
                self.assertEqual(form["revision"], revision)
                response, patches = self.post_save(form, summary=summary, write="update_draft")
                self.assert_save_redirect(response, EVENT_UUID)
                patches["update_draft"].assert_called_once_with(
                    EVENT_UUID,
                    {"title": "Edited title", "author": "Editor", "audience": ", ".join(audience),
                     "executive_assessment": posted},
                    revision, require_review=expected_review,
                )

    def test_save_after_refresh_uses_new_revision_and_retained_edit(self):
        original, edited = "Assessment A", "Assessment B"
        summary, page = self.saved_page(executive_assessment=original)
        changed = _sample()
        changed["advisories"][0]["source_fingerprint"] = "b" * 64
        refreshed = self.wvs_summary(
            changed, executive_assessment=original, assessment_stale=True,
        )
        _, page = self.refresh_saved_dataset_page(
            page, summary, refreshed, FORM_START, FORM_END, FORM_TLP, edited,
        )
        self.assertEqual(self.assessment_editor(page).get_text(), edited)
        self.assert_assessment_warning(page)
        for label, posted, expected_review in (
            ("retained", edited, True), ("revised", edited + "\nC", False),
        ):
            with self.subTest(case=label):
                form = self.save_form(page, FORM_START, FORM_END, FORM_TLP, assessment=posted)
                revision = self.token(page, "revision")
                self.assertEqual(form["revision"], revision)
                self.assertEqual(revision, refreshed.revision)
                self.assertNotEqual(revision, summary.revision)
                response, patches = self.post_save(form, summary=refreshed, write="update_draft")
                self.assert_save_redirect(response, EVENT_UUID)
                patches["update_draft"].assert_called_once_with(
                    EVENT_UUID,
                    {"title": refreshed.title, "author": refreshed.author, "audience": "SOC",
                     "executive_assessment": posted},
                    revision, require_review=expected_review,
                )

    def test_save_context_proof_is_mandatory_and_fail_closed(self):
        assessment = "Original assessment"
        changed = _sample()
        changed["advisories"][0]["source_fingerprint"] = "b" * 64
        current = self.generated_page(assessment=assessment)
        stale = self.regenerate_dataset_page(
            current, changed, FORM_START, FORM_END, FORM_TLP, assessment,
        )[1]
        other = self.generated_page(tlp="red", assessment=assessment)
        summary, saved = self.saved_page(
            changed, executive_assessment=assessment, assessment_stale=True,
        )
        _, other_saved = self.saved_page(executive_assessment=assessment, assessment_stale=True)
        targets = (("new", stale, other, None), ("edit", saved, other_saved, summary))
        for target, page, other_page, target_summary in targets:
            for label in ("missing", "blank", "tampered", "swapped", "marker-missing", "marker-tampered"):
                with self.subTest(target=target, case=label):
                    form = self.save_form(page, FORM_START, FORM_END, FORM_TLP)
                    field = "assessment_review" if label.startswith("marker-") else "assessment_context"
                    if label in {"missing", "marker-missing"}:
                        form.pop(field)
                    elif label == "blank":
                        form[field] = ""
                    elif label in {"tampered", "marker-tampered"}:
                        form[field] += "tampered"
                    else:
                        form["assessment_context"] = self.assessment_context(other_page)
                        other_marker = self.assessment_review_marker(other_page)
                        if other_marker is None:
                            form.pop("assessment_review")
                        else:
                            form["assessment_review"] = other_marker
                    response, _ = self.post_save(form, summary=target_summary)
                    retained = self.assert_save_retained(response, form)
                    if target_summary is None:
                        self.assertEqual(
                            self.token(retained, "snapshot_token"), self.token(page, "snapshot_token"),
                        )
                    else:
                        self.assertEqual(
                            retained.select_one('input[name="revision"]')["value"],
                            self.token(page, "revision"),
                        )

        current_summary, current_saved = self.saved_page(executive_assessment=assessment)
        for target, page, target_summary in (
            ("new", current, None), ("edit", current_saved, current_summary),
        ):
            with self.subTest(target=target, case="forged marker"):
                form = self.save_form(page, FORM_START, FORM_END, FORM_TLP)
                form["assessment_review"] = "forged marker"
                response, _ = self.post_save(form, summary=target_summary)
                self.assert_save_retained(response, form)

        empty_data = _empty_sample()
        empty = self.generated_page(empty_data)
        empty = self.regenerate_dataset_page(
            empty, empty_data, FORM_START, FORM_END, FORM_TLP, "",
        )[1]
        form = self.save_form(empty, FORM_START, FORM_END, FORM_TLP)
        form.pop("assessment_context")
        response, _ = self.post_save(form)
        retained = self.assert_save_retained(response, form)
        self.assert_assessment_warning(retained, False)

    def test_save_rejects_missing_expired_tampered_and_wrong_actor_snapshots(self):
        assessment = "Retained assessment"
        actor = "analyst@example.org"
        initial = self.form_page(f"{PREFIX}/new")
        current = self.generated_page(assessment=assessment)
        expired = self.expired_call(self.generated_page, assessment=assessment)
        tampered = self.save_form(current, FORM_START, FORM_END, FORM_TLP)
        tampered["snapshot_token"] += "tampered"
        cases = (
            ("missing snapshot", self.roundtrip_form(
                initial, FORM_START, FORM_END, FORM_TLP, action="save", assessment=assessment,
            ), actor),
            ("expired", self.save_form(expired, FORM_START, FORM_END, FORM_TLP), actor),
            ("cross-actor", self.save_form(current, FORM_START, FORM_END, FORM_TLP), "other@example.org"),
            ("tampered", tampered, actor),
        )
        for label, form, posting_actor in cases:
            with self.subTest(case=label):
                response, _ = self.post_save(form, actor=posting_actor)
                self.assertEqual(response.status_code, 400)
                if label == "missing snapshot":
                    page = BeautifulSoup(response.data, "html.parser")
                    self.assertIsNone(page.select_one('input[name="snapshot_token"]'))

    def test_save_rejects_malformed_unknown_and_cross_scope_posts(self):
        new_page = self.generated_page(assessment="Retained assessment")
        summary, edit_page = self.saved_page(executive_assessment="Saved assessment")
        invalid = (
            ("unknown", {"unexpected": "value"}),
            ("server staleness", {"assessment_stale": False}),
            ("malformed start", {"period_start": "07/12/2026"}),
            ("malformed end", {"period_end": "2026-02-30"}),
            ("invalid TLP", {"tlp": "invalid"}),
            ("missing title", {"title": " "}),
            ("missing author", {"author": ""}),
        )
        scopes = [
            ("start", FORM_START + timedelta(days=1), FORM_END, FORM_TLP),
            ("end", FORM_START, FORM_END - timedelta(days=1), FORM_TLP),
        ]
        scopes.extend(
            (f"TLP {target}", FORM_START, FORM_END, target)
            for target in TLP_LEVELS if target != FORM_TLP
        )
        for target, page, target_summary in (
            ("new", new_page, None), ("edit", edit_page, summary),
        ):
            for label, changes in invalid:
                with self.subTest(target=target, case=label):
                    form = self.save_form(page, FORM_START, FORM_END, FORM_TLP)
                    form.update(changes)
                    response, _ = self.post_save(form, summary=target_summary)
                    self.assertEqual(response.status_code, 400)
            with self.subTest(target=target, case="duplicate title"):
                form = MultiDict(self.save_form(page, FORM_START, FORM_END, FORM_TLP))
                form.add("title", form.get("title"))
                response, _ = self.post_save(form, summary=target_summary)
                self.assertEqual(response.status_code, 400)
            for label, posted_start, posted_end, posted_tlp in scopes:
                with self.subTest(target=target, case=label):
                    form = self.save_form(page, posted_start, posted_end, posted_tlp)
                    response, _ = self.post_save(form, summary=target_summary)
                    self.assertEqual(response.status_code, 409)

    def test_save_requires_csrf_and_permission(self):
        new_page = self.generated_page(assessment="Retained assessment")
        summary, edit_page = self.saved_page(executive_assessment="Saved assessment")
        targets = (
            ("new", new_page, None, "create_draft"),
            ("edit", edit_page, summary, "update_draft"),
        )
        for target, page, target_summary, write in targets:
            cases = (
                ("csrf", {"csrf": False}, None),
                ("actor", {"actor_error": PermissionError("private actor detail")}, "private actor detail"),
                ("write", {
                    "write": write,
                    "write_kwargs": {"side_effect": PermissionError("private write detail")},
                }, "private write detail"),
            )
            for label, kwargs, secret in cases:
                with self.subTest(target=target, case=label):
                    form = self.save_form(page, FORM_START, FORM_END, FORM_TLP)
                    response, patches = self.post_save(form, summary=target_summary, **kwargs)
                    self.assertEqual(response.status_code, 403)
                    if secret:
                        self.assertNotIn(secret, response.get_data(as_text=True))
                    if label == "write":
                        patches[write].assert_called_once()

    def test_save_edit_rejects_missing_stale_revision_and_state_conflicts(self):
        summary, page = self.saved_page(executive_assessment="Saved assessment")
        locked = self.wvs_summary(
            executive_assessment="Saved assessment", review_state="pending-review",
        )
        cases = (
            ("missing revision", None, summary),
            ("stale revision", "stale-revision", summary),
            ("locked", None, locked),
        )
        for label, revision, target_summary in cases:
            with self.subTest(case=label):
                form = self.save_form(page, FORM_START, FORM_END, FORM_TLP)
                if label == "missing revision":
                    form.pop("revision")
                elif revision is not None:
                    form["revision"] = revision
                response, _ = self.post_save(form, summary=target_summary)
                self.assertEqual(response.status_code, 409)
        with self.subTest(case="update conflict"):
            form = self.save_form(page, FORM_START, FORM_END, FORM_TLP)
            response, patches = self.post_save(
                form, summary=summary, write="update_draft",
                write_kwargs={"side_effect": store.WVSStateChanged("private conflict")},
            )
            self.assertEqual(response.status_code, 409)
            patches["update_draft"].assert_called_once()

    def test_save_persistence_failures_and_invalid_uuids_are_sanitized(self):
        new_page = self.generated_page(assessment="Retained assessment")
        summary, edit_page = self.saved_page(executive_assessment="Saved assessment")
        targets = (
            ("new", new_page, None, "create_draft"),
            ("edit", edit_page, summary, "update_draft"),
        )
        for target, page, target_summary, write in targets:
            cases = [
                ("runtime", {"side_effect": RuntimeError(f"private {target} runtime detail")},
                 f"private {target} runtime detail"),
                ("timeout", {"side_effect": TimeoutError(f"private {target} timeout detail")},
                 f"private {target} timeout detail"),
                ("invalid UUID", {"return_value": "private-invalid-uuid"}, "private-invalid-uuid"),
                ("missing UUID", {"return_value": None}, None),
            ]
            if write == "update_draft":
                cases.append(("wrong UUID", {"return_value": SAVED_UUID}, None))
            for label, kwargs, secret in cases:
                with self.subTest(target=target, case=label):
                    with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
                        response, patches = self.post_save(
                            self.save_form(page, FORM_START, FORM_END, FORM_TLP),
                            summary=target_summary, write=write, write_kwargs=kwargs,
                        )
                    self.assertEqual(response.status_code, 503)
                    patches[write].assert_called_once()
                    if secret:
                        self.assertNotIn(secret, response.get_data(as_text=True))
        with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
            response, _ = self.post_save(
                self.save_form(edit_page, FORM_START, FORM_END, FORM_TLP), summary=summary,
                get_error=RuntimeError("private read detail"),
            )
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("private read detail", response.get_data(as_text=True))

    def test_regeneration_and_refresh_without_valid_context_retain_text_as_stale(self):
        assessment = "Retained nonblank assessment"
        current = self.generated_page(assessment=assessment)
        token = self.token(current, "snapshot_token")
        classification = self.token(current, "classification_token")
        for label, context in (
            ("missing", None), ("invalid", "invalid"), ("valid", self.assessment_context(current)),
        ):
            with self.subTest(action="generate", context=label):
                page = self.generated_page(
                    token=token, classification_token=classification, assessment=assessment,
                    assessment_review=self.assessment_review_marker(current), assessment_context=context,
                )
                self.assertEqual(self.assessment_editor(page).get_text(), assessment)
                self.assert_assessment_warning(page, label != "valid")

        summary, saved = self.saved_page(executive_assessment=assessment)
        capture_only = _sample()
        capture_only["generated_at"] = "2026-12-14T00:02:00Z"
        refreshed = self.wvs_summary(capture_only, executive_assessment=assessment)
        for label, context in (("missing", False), ("invalid", "invalid"), ("valid", True)):
            with self.subTest(action="refresh", context=label):
                _, page = self.refresh_saved_dataset_page(
                    saved, summary, refreshed, FORM_START, FORM_END, FORM_TLP, assessment,
                    context=context,
                )
                self.assertEqual(self.assessment_editor(page).get_text(), assessment)
                self.assert_assessment_warning(page, label != "valid")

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

    def duplicate_report(self, number, **changes):
        values = dict(
            uuid=f"00000000-0000-4000-8000-{number:012d}", wvs_id=f"WVS-{number:03d}",
            period_start=date(2026, 12, 7), period_end=date(2026, 12, 13),
            tlp="amber+strict", audience="SOC, Incident Response", review_state="draft",
            title="Sensitive report title", executive_assessment="Sensitive report assessment",
        )
        return SimpleNamespace(**(values | changes))

    def duplicate_form(self, **changes):
        data = MultiDict([
            ("period_start", "2026-12-07"), ("period_end", "2026-12-13"),
            ("tlp", "amber+strict"),
            ("audience", "Incident Response"), ("audience", "SOC"), ("audience", "SOC"),
            ("exclude_uuid", EVENT_UUID),
        ])
        for name, value in changes.items():
            if value is None:
                data.poplist(name)
            elif isinstance(value, (list, tuple)):
                data.setlist(name, value)
            else:
                data[name] = value
        return data

    def post_duplicate_check(self, data, *, csrf=True, actor_side_effect=None,
                             reports=(), lookup_side_effect=None):
        headers = {"X-CSRF-Token": self.csrf_token()} if csrf else {}
        with mock.patch.object(store, "_actor", return_value="analyst@example.org",
                               side_effect=actor_side_effect) as actor, \
             mock.patch.object(store, "list_wvs", return_value=list(reports),
                               side_effect=lookup_side_effect) as lookup, \
             mock.patch.object(aggregation, "build_snapshot") as build, \
             mock.patch.object(store, "create_draft") as create_draft, \
             mock.patch.object(store, "refresh_draft") as refresh_draft, \
             mock.patch.object(store, "update_draft") as update_draft:
            response = self.client.post(
                f"{PREFIX}/check-duplicates", data=data, headers=headers,
                content_type="application/x-www-form-urlencoded",
            )
        build.assert_not_called()
        for write in (create_draft, refresh_draft, update_draft):
            write.assert_not_called()
        if csrf:
            actor.assert_called_once_with()
        else:
            actor.assert_not_called()
        self.assert_no_misp_io()
        return response, lookup

    def test_duplicate_warning_contract_on_new_and_edit_forms(self):
        summary = store._wvs_ns(test_wvs_pages._event())
        with mock.patch.object(store, "get_wvs", return_value=summary) as get_wvs:
            for path, editing in ((f"{PREFIX}/new", False), (f"{PREFIX}/{EVENT_UUID}/edit", True)):
                with self.subTest(path=path):
                    page = self.form_page(path)
                    warning = page.select_one("#step-details #wvs-duplicate-warning")
                    self.assertIsNotNone(warning)
                    self.assertTrue(warning.has_attr("hidden"))
                    self.assertEqual(warning.get("role"), "status")
                    self.assertEqual(warning.get("aria-live"), "polite")
                    self.assertEqual(warning.get("data-url"), f"{PREFIX}/check-duplicates")
                    self.assertEqual(warning.has_attr("data-exclude-uuid"), editing)
                    if editing:
                        self.assertEqual(warning["data-exclude-uuid"], summary.uuid)
                    self.assertEqual(warning.select("[name]"), [])
                    self.assertIsNone(page.select_one('form#wvs-form [name="exclude_uuid"]'))
        get_wvs.assert_called_once_with(EVENT_UUID)
        self.assert_no_misp_io()

    def test_duplicate_check_matches_exact_scope_and_returns_minimal_links(self):
        self.form_page(f"{PREFIX}/new")
        match = self.duplicate_report(1, audience="ir, soc, SOC")
        approved = self.duplicate_report(
            2, review_state="approved", audience="Incident Response, SOC",
        )
        reports = [
            match, approved,
            self.duplicate_report(3, period_start=date(2026, 12, 6)),
            self.duplicate_report(4, period_end=date(2026, 12, 12)),
            self.duplicate_report(5, tlp="amber"),
            self.duplicate_report(6, audience="SOC"),
            self.duplicate_report(7, audience="SOC, Incident Response, Other"),
            self.duplicate_report(8, uuid=EVENT_UUID),
            self.duplicate_report(9, review_state="rejected"),
        ]
        response, lookup = self.post_duplicate_check(self.duplicate_form(), reports=reports)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        lookup.assert_called_once_with()
        with self.pages.app.test_request_context():
            expected = [
                {"wvs_id": report.wvs_id,
                 "url": url_for("weekly_vulnerability_summary.detail", id=report.uuid)}
                for report in (match, approved)
            ]
        self.assertEqual(response.get_json(), {"ok": True, "matches": expected})

    def test_duplicate_check_allows_empty_audience_and_distinguishes_no_matches(self):
        self.form_page(f"{PREFIX}/new")
        empty = self.duplicate_report(1, audience="")
        nonempty = self.duplicate_report(2, audience="SOC")
        response, lookup = self.post_duplicate_check(
            self.duplicate_form(audience=None, exclude_uuid=None), reports=[empty, nonempty],
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["ok"], True)
        self.assertEqual(
            [match["wvs_id"] for match in response.get_json()["matches"]], [empty.wvs_id],
        )
        lookup.assert_called_once_with()

        response, lookup = self.post_duplicate_check(
            self.duplicate_form(exclude_uuid=None), reports=[empty],
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"ok": True, "matches": []})
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        lookup.assert_called_once_with()

    def test_duplicate_check_failures_are_503_and_sanitized(self):
        self.form_page(f"{PREFIX}/new")
        for error in (RuntimeError("runtime sensitive detail"), ValueError("value sensitive detail")):
            with self.subTest(error=type(error).__name__):
                with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
                    response, lookup = self.post_duplicate_check(
                        self.duplicate_form(exclude_uuid=None), lookup_side_effect=error,
                    )
                self.assertEqual(response.status_code, 503)
                self.assertEqual(response.get_json(), {"ok": False})
                self.assertEqual(response.headers.get("Cache-Control"), "no-store")
                lookup.assert_called_once_with()
                body = response.get_data(as_text=True)
                self.assertNotIn(str(error), body)
                self.assertNotIn("sensitive detail", body)

    def test_duplicate_check_rejects_invalid_forms_before_lookup(self):
        self.form_page(f"{PREFIX}/new")
        cases = [
            ("missing start", self.duplicate_form(period_start=None)),
            ("missing end", self.duplicate_form(period_end=None)),
            ("missing TLP", self.duplicate_form(tlp=None)),
            ("invalid start", self.duplicate_form(period_start="07/12/2026")),
            ("invalid end", self.duplicate_form(period_end="2026-02-30")),
            ("reversed dates", self.duplicate_form(period_start="2026-12-14")),
            ("unknown role", self.duplicate_form(audience=["SOC", "Unknown"])),
            ("bad TLP", self.duplicate_form(tlp="invalid")),
            ("bad UUID", self.duplicate_form(exclude_uuid="not-a-uuid")),
            ("blank UUID", self.duplicate_form(exclude_uuid="")),
            ("extra field", self.duplicate_form(unexpected="value")),
        ]
        for name in ("period_start", "period_end", "tlp", "exclude_uuid"):
            data = self.duplicate_form()
            data.add(name, data.get(name))
            cases.append((f"duplicate {name}", data))
        for label, data in cases:
            with self.subTest(case=label):
                response, lookup = self.post_duplicate_check(data)
                self.assertEqual(response.status_code, 400)
                lookup.assert_not_called()

    def test_duplicate_check_requires_actor_and_csrf(self):
        self.form_page(f"{PREFIX}/new")
        response, lookup = self.post_duplicate_check(
            self.duplicate_form(), actor_side_effect=PermissionError("not authorized"),
        )
        self.assertEqual(response.status_code, 403)
        lookup.assert_not_called()

        response, lookup = self.post_duplicate_check(self.duplicate_form(), csrf=False)
        self.assertEqual(response.status_code, 403)
        lookup.assert_not_called()

    def expired_call(self, callback, *args, **kwargs):
        original_sign = routes._sign_snapshot
        def sign_at_expiry(*args, **kwargs):
            with mock.patch("itsdangerous.timed.time.time", return_value=100_000):
                return original_sign(*args, **kwargs)
        with mock.patch.object(routes, "_sign_snapshot", side_effect=sign_at_expiry):
            return callback(*args, **kwargs)

    def generate_page(self, data, start, end, tlp, *, expired=False, **kwargs):
        if expired:
            return self.expired_call(self.generated_dataset_page, data, start, end, tlp, **kwargs)
        return self.generated_dataset_page(data, start, end, tlp, **kwargs)

    def post_new(self, form, *, actor="analyst@example.org", data=None,
                 regenerate=False, regenerate_error=None):
        original_regenerate = store.regenerate_unsaved_downgrade
        with mock.patch.multiple(
            store, _actor=mock.DEFAULT, create_draft=mock.DEFAULT,
            create_lower_tlp_draft=mock.DEFAULT, refresh_draft=mock.DEFAULT,
            update_draft=mock.DEFAULT, delete_draft=mock.DEFAULT,
            regenerate_unsaved_downgrade=mock.DEFAULT,
        ) as patches, \
             mock.patch.object(aggregation, "build_snapshot", return_value=data) as build:
            patches["_actor"].return_value = actor
            regeneration = patches["regenerate_unsaved_downgrade"]
            if regenerate:
                regeneration.side_effect = original_regenerate
            if regenerate_error is not None:
                regeneration.side_effect = regenerate_error
            response = self.client.post(f"{PREFIX}/new", data=form)
        return response, build, patches

    def check_new(self, response, build, patches, status, *, builds=0, regenerations=0):
        self.assertEqual(response.status_code, status)
        self.assertEqual(build.call_count, builds)
        self.assertEqual(patches["regenerate_unsaved_downgrade"].call_count, regenerations)
        for name, write in patches.items():
            if name not in {"_actor", "regenerate_unsaved_downgrade"}:
                write.assert_not_called()
        self.assert_no_misp_io()
        return BeautifulSoup(response.data, "html.parser")

    def token(self, page, name):
        field = page.select_one(f'form#wvs-form input[type="hidden"][name="{name}"]')
        self.assertIsNotNone(field)
        self.assertTrue(field["value"])
        return field["value"]

    def fresh(self, page, actor, start, end, tlp, data, old=None):
        value = self.token(page, "snapshot_token")
        classification = self.token(page, "classification_token")
        if old is not None:
            self.assertNotEqual(value, old)
        self.assertEqual(self.snapshot_for_scope(value, actor, start, end, tlp), data)
        with self.pages.app.app_context():
            self.assertEqual(routes._load_classification(classification, actor, snapshot_token=value), tlp)

    def post_saved(self, form, summary, *, create_kwargs=None):
        with mock.patch.multiple(
            store, _actor=mock.DEFAULT, get_wvs=mock.DEFAULT,
            create_lower_tlp_draft=mock.DEFAULT, create_draft=mock.DEFAULT,
            refresh_draft=mock.DEFAULT, update_draft=mock.DEFAULT,
            delete_draft=mock.DEFAULT, regenerate_unsaved_downgrade=mock.DEFAULT,
        ) as patches, \
             mock.patch.object(aggregation, "build_snapshot") as build:
            patches["_actor"].return_value = "analyst@example.org"
            patches["get_wvs"].return_value = summary
            for key, value in (create_kwargs or {}).items():
                setattr(patches["create_lower_tlp_draft"], key, value)
            response = self.client.post(f"{PREFIX}/{EVENT_UUID}/edit", data=form)
        return response, patches, build

    def check_saved(self, response, patches, build, status, summary, target, *, lower_calls=0):
        self.assertEqual(response.status_code, status)
        patches["get_wvs"].assert_called_once_with(EVENT_UUID)
        build.assert_not_called()
        self.assertEqual(patches["create_lower_tlp_draft"].call_count, lower_calls)
        if lower_calls:
            patches["create_lower_tlp_draft"].assert_called_once_with(EVENT_UUID, summary.revision, target, confirmed=True)
        for name in ("create_draft", "refresh_draft", "update_draft", "delete_draft", "regenerate_unsaved_downgrade"):
            patches[name].assert_not_called()
        self.assert_no_misp_io()

    def test_classification_pair_recovers_expired_snapshot_for_same_or_stricter_tlp(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        actor, source = "analyst@example.org", "amber+strict"
        assessment = "Keep this edited assessment"
        changed = _sample()
        changed["advisories"][0]["source_fingerprint"] = "b" * 64
        for target in (source, "red"):
            with self.subTest(target=target):
                _, generated = self.generate_page(_sample(), start, end, source, expired=True, assessment="Original assessment")
                old = self.token(generated, "snapshot_token")
                old_classification = self.token(generated, "classification_token")
                form = self.roundtrip_form(generated, start, end, target, assessment=assessment)
                response, build, patches = self.post_new(form)
                recovery = self.check_new(response, build, patches, 400)
                self.assertIsNone(recovery.select_one('input[name="snapshot_token"]'))
                self.assertNotEqual(self.token(recovery, "classification_token"), old_classification)
                self.assertEqual(self.assessment_editor(recovery).get_text(), assessment)
                form = self.roundtrip_form(recovery, start, end, target, assessment=assessment)
                response, build, patches = self.post_new(form, data=changed)
                page = self.check_new(response, build, patches, 200, builds=1)
                build.assert_called_once_with(start, end, target)
                self.assertEqual(self.assessment_editor(page).get_text(), assessment)
                self.assert_assessment_warning(page)
                self.fresh(page, actor, start, end, target, changed, old)

    def test_lower_tlp_requires_confirmed_reset_for_active_and_expired_snapshots(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        actor, source, target = "analyst@example.org", "amber+strict", "amber"
        empty = _empty_sample()
        values = dict(assessment="Old assessment", title="Edited title", author="Edited author",
                      audience=("Incident Response", "SOC"))
        for expired in (False, True):
            with self.subTest(expired=expired):
                _, generated = self.generate_page(_sample(), start, end, source, expired=expired, assessment=values["assessment"])
                old = self.token(generated, "snapshot_token")
                form = self.roundtrip_form(generated, start, end, target, **values)
                response, build, patches = self.post_new(form)
                conflict = self.check_new(response, build, patches, 400 if expired else 409)
                if expired:
                    self.assertIsNone(conflict.select_one('input[name="snapshot_token"]'))
                    form = self.roundtrip_form(conflict, start, end, target, **values)
                    response, build, patches = self.post_new(form)
                    conflict = self.check_new(response, build, patches, 409)
                else:
                    failed = self.roundtrip_form(
                        conflict, start, end, target, action="confirm_downgrade", **values,
                    )
                    response, build, patches = self.post_new(failed, regenerate_error=ValueError("regeneration secret"))
                    failed_page = self.check_new(response, build, patches, 503, regenerations=1)
                    self.assertEqual(self.token(failed_page, "snapshot_token"), old)
                    self.assertEqual(self.assessment_editor(failed_page).get_text(), "Old assessment")
                    retry = self.roundtrip_form(failed_page, start, end, target, **values)
                    response, build, patches = self.post_new(retry)
                    self.check_new(response, build, patches, 409)
                confirm = self.roundtrip_form(conflict, start, end, target, action="confirm_downgrade", **values)
                response, build, patches = self.post_new(confirm, data=empty, regenerate=True)
                page = self.check_new(response, build, patches, 200, builds=1, regenerations=1)
                build.assert_called_once_with(start, end, target)
                args, kwargs = patches["regenerate_unsaved_downgrade"].call_args
                draft = args[0]
                self.assertEqual(args[1], target)
                self.assertEqual(kwargs, {"confirmed": True})
                self.assertEqual(set(draft), {"tlp", "period_start", "period_end", "title", "author", "audience"})
                self.assertEqual((draft["title"], draft["author"], draft["audience"]),
                                 ("Edited title", "Edited author", "Incident Response, SOC"))
                self.assertEqual(page.select_one('input[name="title"]')["value"], "Edited title")
                self.assertEqual(page.select_one('input[name="author"]')["value"], "Edited author")
                self.assertEqual(page.select_one('input[name="period_start"]')["value"], start.isoformat())
                self.assertEqual(page.select_one('input[name="period_end"]')["value"], end.isoformat())
                self.assertEqual(page.select_one('input[name="tlp"][checked]')["value"], target)
                self.assertEqual({field["value"] for field in page.select('input[name="audience"][checked]')},
                                 {"Incident Response", "SOC"})
                self.assertEqual(self.assessment_editor(page).get_text(), "")
                self.assert_assessment_warning(page, False)
                self.assert_dataset(page, empty, start, end, target)
                feedback = page.select_one('div.alert.alert-info[role="status"]:not([hidden])')
                self.assertIsNotNone(feedback)
                text = feedback.get_text(" ", strip=True).lower()
                for word in ("review", "title", "author", "audience"):
                    self.assertIn(word, text)
                self.fresh(page, actor, start, end, target, empty, old)

    def test_valid_snapshot_sidecars_cannot_bypass_lower_gate_or_confirmation_guards(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        source = "amber+strict"
        assessment = "Keep this assessment"
        for sidecar in ("missing", "tampered", "swapped"):
            with self.subTest(sidecar=sidecar):
                _, generated = self.generated_dataset_page(
                    _sample(), start, end, source, assessment=assessment,
                )
                form = self.roundtrip_form(generated, start, end, "amber", assessment=assessment)
                if sidecar == "missing":
                    form.pop("classification_token")
                elif sidecar == "tampered":
                    form["classification_token"] += "tampered"
                else:
                    _, other = self.generated_dataset_page(_sample(), start, end, "red")
                    form["classification_token"] = self.token(other, "classification_token")
                response, build, patches = self.post_new(form)
                conflict = self.check_new(response, build, patches, 409)
                self.assertEqual(self.token(conflict, "snapshot_token"),
                                 self.token(generated, "snapshot_token"))
        for label, target in (("same", source), ("stricter", "red"),
                              ("invalid", "invalid"), ("duplicate", "amber")):
            with self.subTest(confirmation=label):
                form = self.roundtrip_form(
                    generated, start, end, target, action="confirm_downgrade", assessment=assessment,
                )
                if label == "duplicate":
                    form = MultiDict(form)
                    form.add("action", "generate")
                response, build, patches = self.post_new(form)
                self.check_new(response, build, patches, 400)

    def test_unverifiable_pairs_require_confirmation_at_every_tlp(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)
        actor, source = "analyst@example.org", "amber+strict"
        assessment = "Do not silently discard this assessment"
        cases = (
            ("tampered snapshot", False, actor), ("tampered sidecar", True, actor),
            ("swapped sidecar", True, actor), ("missing sidecar", True, actor),
            ("wrong actor", False, "other@example.org"),
            ("wrong actor", True, "other@example.org"), ("blank fields", False, actor),
        )
        for label, expired, posting_actor in cases:
            with self.subTest(case=label, expired=expired):
                _, generated = self.generate_page(_sample(), start, end, source, expired=expired, assessment=assessment)
                old_classification = self.token(generated, "classification_token")
                form = self.roundtrip_form(generated, start, end, source, assessment=assessment)
                if label == "tampered snapshot":
                    form["snapshot_token"] += "tampered"
                elif label == "tampered sidecar":
                    form["classification_token"] += "tampered"
                elif label == "swapped sidecar":
                    _, other = self.generated_dataset_page(_sample(), start, end, "red")
                    form["classification_token"] = self.token(other, "classification_token")
                elif label == "missing sidecar":
                    form.pop("classification_token")
                elif label == "blank fields":
                    form.update(snapshot_token="", classification_token="")
                response, build, patches = self.post_new(form, actor=posting_actor)
                recovery = self.check_new(response, build, patches, 400)
                self.assertIsNone(recovery.select_one('input[name="snapshot_token"]'))
                self.assertNotEqual(self.token(recovery, "classification_token"), old_classification)
                self.assertEqual(self.assessment_editor(recovery).get_text(), assessment)
                self.assert_downgrade_modal(recovery, editing=False, required=set(TLP_LEVELS))
                for target in TLP_LEVELS:
                    attempt = self.roundtrip_form(recovery, start, end, target, assessment=assessment)
                    response, build, patches = self.post_new(attempt, actor=posting_actor)
                    self.check_new(response, build, patches, 409)
                confirm = self.roundtrip_form(recovery, start, end, "clear", action="confirm_downgrade", assessment=assessment)
                response, build, patches = self.post_new(confirm, actor=posting_actor, data=_empty_sample())
                page = self.check_new(response, build, patches, 200, builds=1)
                build.assert_called_once_with(start, end, "clear")
                self.assertEqual(self.assessment_editor(page).get_text(), "")
                self.assert_assessment_warning(page, False)
                self.fresh(page, posting_actor, start, end, "clear", _empty_sample())

    def saved_downgrade_form(self, summary, target, **changes):
        form = {
            "action": "confirm_downgrade", "revision": summary.revision,
            "title": "Submitted title", "author": "Submitted author",
            "period_start": "2026-01-01", "period_end": "2026-01-07",
            "tlp": target, "audience": ["Other"],
            "executive_assessment": "Submitted assessment", "assessment_review": "submitted-marker",
        }
        form.update(changes)
        form["csrf_token"] = self.csrf_token()
        return form

    def test_saved_confirm_downgrade_post_contract(self):
        self.form_page(f"{PREFIX}/new")
        source = "amber+strict"
        summary = store._wvs_ns(test_wvs_pages._event(tlp=source))
        new_uuid = "1c1d6a8e-61b4-4f0b-9a55-1f4f1d2f0a02"
        form = self.saved_downgrade_form(summary, "amber")
        response, patches, build = self.post_saved(form, summary, create_kwargs={"return_value": new_uuid})
        self.check_saved(response, patches, build, 303, summary, "amber", lower_calls=1)
        self.assertTrue(response.headers["Location"].endswith(f"{PREFIX}/{new_uuid}/edit"))
        self.assertNotEqual(new_uuid, EVENT_UUID)
        cases = (
            ("stale", "draft", source, {"revision": "stale"}, {}, 409, 0),
            ("missing revision", "draft", source, {"revision": ""}, {}, 409, 0),
            ("not draft", "pending-review", "amber", {}, {}, 409, 0),
            ("same", "draft", source, {}, {}, 400, 0),
            ("stricter", "draft", "red", {}, {}, 400, 0),
            ("invalid", "draft", "invalid", {}, {}, 400, 0),
            ("duplicate", "draft", "amber", {}, {}, 400, 0),
            ("value error", "draft", "amber", {}, {"side_effect": ValueError("sensitive detail")}, 503, 1),
            ("timeout", "draft", "amber", {}, {"side_effect": TimeoutError("sensitive detail")}, 503, 1),
            ("none", "draft", "amber", {}, {"return_value": None}, 503, 1),
            ("invalid UUID", "draft", "amber", {}, {"return_value": "invalid"}, 503, 1),
            ("same UUID", "draft", "amber", {}, {"return_value": EVENT_UUID}, 503, 1),
        )
        for label, state, target, changes, create_kwargs, status, lower_calls in cases:
            with self.subTest(case=label):
                summary = store._wvs_ns(test_wvs_pages._event(tlp=source, review_state=state))
                form = self.saved_downgrade_form(summary, target, **changes)
                if label == "duplicate":
                    form = MultiDict(form)
                    form.add("action", "generate")
                response, patches, build = self.post_saved(form, summary, create_kwargs=create_kwargs)
                self.check_saved(response, patches, build, status, summary, target, lower_calls=lower_calls)
                if status == 503:
                    self.assertNotIn("sensitive detail", response.get_data(as_text=True))

    def assert_downgrade_modal(self, page, *, editing, required):
        modal = page.select_one("#wvs-downgrade-modal")
        self.assertIsNotNone(modal)
        for tlp in TLP_LEVELS:
            radio = page.select_one(f'form#wvs-form input[type="radio"][name="tlp"][value="{tlp}"]')
            self.assertIsNotNone(radio)
            self.assertEqual(radio.has_attr("data-requires-confirmation"), tlp in required, tlp)
        cancel = modal.select_one('.modal-footer button[type="button"]')
        self.assertIsNotNone(cancel)
        self.assertEqual(cancel.get_text(" ", strip=True), "Cancel")
        self.assertEqual(modal.select_one(".modal-header button").get("aria-label"), "Close")
        confirm = modal.select_one('button[form="wvs-form"][name="action"][value="confirm_downgrade"]')
        self.assertIsNotNone(confirm)
        self.assertEqual(confirm.get("type", "submit"), "submit")
        self.assertEqual(confirm.get_text(" ", strip=True), "Create new draft" if editing else "Rebuild and clear")
        self.assertEqual(modal.select('button[value*="delete"], input[value*="delete"], a[href*="delete"]'), [])
        self.assertFalse(any("delete" in button.get_text(" ", strip=True).lower() for button in modal.select("button")))

    def test_downgrade_modal_is_conditional_and_marks_confirmation_radios(self):
        start, end = date(2026, 12, 7), date(2026, 12, 13)

        def no_modal(page):
            self.assertIsNone(page.select_one("#wvs-downgrade-modal"))
            self.assertEqual(page.select('input[name="tlp"][data-requires-confirmation]'), [])

        no_modal(self.form_page(f"{PREFIX}/new"))
        for source, data in (("clear", _empty_sample()), ("amber+strict", _sample()),
                             ("red", _sample())):
            with self.subTest(source=source):
                _, generated = self.generated_dataset_page(data, start, end, source)
                saved = self.saved_dataset_page(data, start, end, source)
                required = set(TLP_LEVELS[:TLP_LEVELS.index(source)])
                for page, editing in ((generated, False), (saved, True)):
                    if required:
                        self.assert_downgrade_modal(page, editing=editing, required=required)
                    else:
                        no_modal(page)

    def recipient_response(self, people, query=None, *, status=200, channels=None,
                           actor_error=None, lookup_error=None, smtp=True, tag=True):
        query = {"tlp": "amber", "audience": "SOC"} if query is None else query
        channels = [{"id": "mail-a", "type": "email", "enabled": True,
                     "recipient": "hidden@private.test"}] if channels is None else channels
        actor = mock.Mock(return_value="analyst@example.org", side_effect=actor_error)
        lookup = mock.Mock(return_value=people, side_effect=lookup_error)
        with mock.patch.object(store, "_actor", actor), \
             mock.patch.object(misp_store, "list_stakeholders", lookup), \
             mock.patch.multiple(config, TAG_WVS=tag, NOTIFICATION_CHANNELS=channels, create=True,
                                 SMTP_HOST="smtp.private.test" if smtp else "",
                                 SMTP_FROM="sender@private.test"), \
             mock.patch("notifier.email.send_email") as send, \
             mock.patch.object(aggregation, "build_snapshot") as build, \
             mock.patch.multiple(store, create_draft=mock.DEFAULT, refresh_draft=mock.DEFAULT,
                                 update_draft=mock.DEFAULT) as writes:
            response = self.client.get(f"{PREFIX}/recipients", query_string=query)
        self.assertEqual(response.status_code, status)
        self.assertEqual(response.headers.get("Cache-Control"), "no-store")
        send.assert_not_called()
        build.assert_not_called()
        for write in writes.values():
            write.assert_not_called()
        self.assert_no_misp_io()
        return response, BeautifulSoup(response.data, "html.parser"), lookup, actor

    def test_review_recipients_are_read_only_and_not_loaded_with_the_form(self):
        with mock.patch.object(misp_store, "list_stakeholders") as lookup:
            new = self.form_page(f"{PREFIX}/new")
            saved = self.saved_dataset_page(
                _empty_sample(), date(2026, 12, 7), date(2026, 12, 13), "amber+strict",
                audience="SOC, Incident Response",
            )
        lookup.assert_not_called()
        for page, expected in ((new, []), (saved, ["SOC", "Incident Response"])):
            with self.subTest(audience=expected):
                review = page.select_one("#step-review")
                audience = review.select_one("#wvs-review-audience")
                self.assertIsNotNone(audience)
                chips = audience.select(".chip-source")
                self.assertEqual([c.get_text(" ", strip=True) for c in chips], expected)
                if not expected:
                    self.assertIn("No audience selected", audience.get_text(" ", strip=True))
                self.assertEqual(review.select("input, select, textarea, [name], a[href*='edit']"), [])
                button = review.select_one("#wvs-preview-recipients")
                self.assertIsNotNone(button)
                self.assertEqual(button.get("type"), "button")
                self.assertFalse(button.has_attr("name"))
                self.assertEqual(button.get("data-wvs-recipients-url"), f"{PREFIX}/recipients")
                self.assertFalse(button.has_attr("data-recipients-url"))
                self.assertEqual(page.select("[data-recipients-url]"), [])
                self.assertEqual(len(page.select("#recipients-modal")), 1)

    def test_recipients_filters_aliases_and_counts_selected_email_destinations(self):
        channels = [
            {"id": "mail-a", "type": "email", "recipient": "shared@private.test", "enabled": True},
            {"id": "mail-b", "type": "email", "recipient": "second@private.test", "enabled": True},
            {"id": "mail-copy", "type": "email", "recipient": "shared@private.test", "enabled": True},
            {"id": "mail-blank", "type": "email", "recipient": " ", "enabled": True},
            {"id": "mail-off", "type": "email", "recipient": "off@private.test", "enabled": False},
            {"id": "mail-chat", "type": "mattermost", "recipient": "chat@private.test", "enabled": True},
            {"id": "mail-unused", "type": "email", "recipient": "unused@private.test", "enabled": True},
        ]
        injection = 'Alice <img id="wvs-recipient-injection" src=x>'
        people = [
            _recipient(injection, role="soc", clearance="TLP:RED",
                       channels=("mail-a", "mail-b", "mail-copy"), uuid="private-uuid",
                       id="private-id", email="alice@private.test"),
            _recipient("Bob", role="IR", clearance="amber-strict", channels=("mail-b", "mail-copy")),
            _recipient("TLP blocked", clearance="amber"),
            _recipient("Audience blocked", role="IT Security"),
            _recipient("No channel", channels=(), email="contact@private.test"),
            _recipient("Blank channel", channels=("mail-blank",)),
            _recipient("Disabled channel", channels=("mail-off",)),
            _recipient("Deleted channel", channels=("mail-deleted",)),
            _recipient("Wrong type", channels=("mail-chat",)),
            _recipient("Other product", products=("Vulnerability advisory",), channels=("mail-unused",)),
            _recipient("Near miss", products=("weekly vulnerability summary",), channels=("mail-unused",)),
        ]
        query = MultiDict([("tlp", "amber+strict"), ("audience", "SOC"),
                           ("audience", "Incident Response")])
        response, page, lookup, _ = self.recipient_response(people, query, channels=channels)
        lookup.assert_called_once_with(strict=True)
        destinations = page.select_one("#wvs-email-destinations")
        self.assertIsNotNone(destinations)
        self.assertIn("Unique email destinations: 2", destinations.get_text(" ", strip=True))
        ok = " ".join(b.get_text(" ", strip=True) for b in page.select(".delivery-ok"))
        blocked = " ".join(b.parent.get_text(" ", strip=True) for b in page.select(".delivery-blocked"))
        none = " ".join(b.get_text(" ", strip=True) for b in page.select(".delivery-none"))
        self.assertEqual(len(page.select(".delivery-ok")), 2)
        self.assertEqual(len(page.select(".delivery-blocked")), 7)
        for name in (injection, "Bob"):
            self.assertIn(name, ok)
        for name in ("TLP blocked", "Audience blocked", "No channel", "Blank channel",
                     "Disabled channel", "Deleted channel", "Wrong type"):
            self.assertIn(name, blocked)
        for name in ("Other product", "Near miss"):
            self.assertIn(name, none)
        for reason in ("tlp", "clearance", "audience", "enabled", "email"):
            self.assertIn(reason, blocked.lower())
        raw = response.get_data(as_text=True)
        for secret in ("private-uuid", "private-id", "alice@private.test", "shared@private.test",
                       "second@private.test", "off@private.test", "unused@private.test",
                       "contact@private.test", "chat@private.test", "mail-a", "mail-b",
                       "mail-copy", "mail-blank", "mail-off", "mail-chat", "mail-unused",
                       "mail-deleted"):
            self.assertNotIn(secret, raw)
        self.assertIsNone(page.select_one("#wvs-recipient-injection"))
        self.assertIn(injection, page.get_text(" ", strip=True))
        self.assertNotIn(injection, raw)
        self.assertIn("&lt;img", raw)

    def test_recipients_empty_audience_no_people_and_missing_smtp_are_distinct(self):
        person = _recipient("Eligible")
        channels = [{"id": "mail-a", "type": "email", "enabled": True,
                     "recipient": "destination@private.test"}]
        cases = (
            ("empty audience", [person], {"tlp": "amber"}, True, 0),
            ("no stakeholders", [], {"tlp": "amber", "audience": "SOC"}, True, 0),
            ("missing SMTP", [person], {"tlp": "amber", "audience": "SOC"}, False, 1),
        )
        for label, people, query, smtp, count in cases:
            with self.subTest(case=label):
                response, page, lookup, _ = self.recipient_response(
                    people, query, channels=channels, smtp=smtp,
                )
                lookup.assert_called_once_with(strict=True)
                text = page.get_text(" ", strip=True)
                raw = response.get_data(as_text=True)
                self.assertNotIn("destination@private.test", raw)
                self.assertNotIn("mail-a", raw)
                self.assertIn(f"Unique email destinations: {count}", text)
                self.assertEqual(len(page.select(".delivery-ok")), count)
                if label == "missing SMTP":
                    self.assertIn("SMTP is not configured", text)
                    eligible = page.select_one(".delivery-ok")
                    self.assertIn("Eligible", eligible.get_text(" ", strip=True))
                    continue
                if label == "no stakeholders":
                    self.assertIn("No stakeholders configured", text)
                    self.assertEqual(page.select(".delivery-ok, .delivery-blocked, .delivery-none"), [])
                    continue
                self.assertTrue(page.select(".delivery-blocked"))
                self.assertIn("audience", text.lower())

    def test_recipients_without_configured_or_selected_channels_cannot_broadcast(self):
        configured = [{"id": "mail-a", "type": "email", "enabled": True,
                       "recipient": "destination@private.test"}]
        cases = (("no configured channels", [], ("mail-a",)),
                 ("empty selection", configured, ()))
        for label, channels, selected in cases:
            with self.subTest(case=label):
                response, page, _, _ = self.recipient_response(
                    [_recipient("Blocked", channels=selected)], channels=channels,
                )
                text = page.get_text(" ", strip=True)
                self.assertIn("Unique email destinations: 0", text)
                self.assertIn("no enabled email channel", text)
                self.assertEqual(page.select(".delivery-ok"), [])
                self.assertEqual(len(page.select(".delivery-blocked")), 1)
                raw = response.get_data(as_text=True)
                self.assertNotIn("mail-a", raw)
                self.assertNotIn("destination@private.test", raw)

    def test_recipients_reject_bad_queries_and_sanitize_failures(self):
        malformed = (
            {}, {"tlp": "pink"}, {"tlp": "amber", "audience": "Unknown"},
            {"tlp": "amber", "extra": "1"},
            MultiDict([("tlp", "amber"), ("tlp", "red")]),
        )
        for query in malformed:
            with self.subTest(query=query):
                _, _, lookup, _ = self.recipient_response([], query, status=400)
                lookup.assert_not_called()
        response, _, lookup, actor = self.recipient_response([], tag=False, status=503)
        actor.assert_not_called()
        lookup.assert_not_called()
        self.assertIn("unavailable", response.get_data(as_text=True))
        response, _, lookup, actor = self.recipient_response(
            [], actor_error=PermissionError("denied"), status=403,
        )
        actor.assert_called_once_with()
        lookup.assert_not_called()
        self.assertIn("not authorized", response.get_data(as_text=True))
        with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
            response, _, lookup, actor = self.recipient_response(
                [], actor_error=RuntimeError("sensitive actor failure"), status=503,
            )
        actor.assert_called_once_with()
        lookup.assert_not_called()
        self.assertNotIn("sensitive actor failure", response.get_data(as_text=True))
        with self.assertLogs("webapp.weekly_vulnerability_summary.routes", "WARNING"):
            response, _, lookup, _ = self.recipient_response(
                [], lookup_error=RuntimeError("sensitive strict failure"), status=503,
            )
        lookup.assert_called_once_with(strict=True)
        self.assertNotIn("sensitive strict failure", response.get_data(as_text=True))
