"""WVS storage contracts using local PyMISP objects, never a live MISP instance."""

import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from uuid import UUID

from pymisp import MISPEvent

import config
from core import db
from webapp import misp_session, misp_store
from webapp.weekly_vulnerability_summary import rendering, snapshot, store
from tests.test_wvs_snapshot import _sample

TAG = 'zsazsa:ctiproduct="weekly-vulnerability-summary"'


def _data(**changes):
    return dict(wvs_id="WVS-001", title="Weekly Vulnerability Summary", author="CTI",
                creator="analyst@example.org", period_start=date(2026, 12, 7), period_end=date(2026, 12, 13),
                tlp="amber+strict", audience="SOC", executive_assessment="Review gateway updates.",
                methodology="Latest eligible published advisory per CVE.", review_state="draft",
                snapshot=_sample()) | changes


def _sized_snapshot(count, product="Gateway"):
    data = _sample()
    source = data["advisories"][0]
    row = data["vulnerabilities"][0]
    advisories, vulnerabilities = [], []
    for index in range(1, count + 1):
        uuid = str(UUID(int=index, version=4))
        cve = f"CVE-2026-{10000 + index}"
        advisories.append(dict(source, uuid=uuid, vea_id=f"VEA-{index:05d}",
                               title=f"{product} advisory {index}", cve_ids=[cve], affected_product=product))
        vulnerabilities.append(dict(row, cve_id=cve, affected_products=[product],
                                     authoritative_advisory_id=uuid, advisory_ids=[uuid]))
    return dict(data, advisories=advisories, vulnerabilities=vulnerabilities,
                statistics=snapshot.statistics(advisories, vulnerabilities),
                inventory={"status": "disabled", "matched_cve_count": None, "matches": []})


class ObjectContract(unittest.TestCase):
    def test_native_object_and_optional_fields(self):
        obj = store._object(_data(audience="soc, SOC", assessment_stale=True))
        self.assertEqual(obj.name, store.OBJECT_NAME)
        self.assertEqual(misp_store._obj_attr(obj, "audience"), "SOC")
        self.assertEqual(misp_store._obj_attr(obj, "period-start"), "2026-12-07")
        self.assertEqual(misp_store._obj_attr(obj, "assessment-stale"), "true")
        self.assertEqual(snapshot.loads(misp_store._obj_attr(obj, "intelligence-snapshot")), _sample())
        for field in ("approved-by", "rejection-reason", "ai-drafted"):
            self.assertIsNone(misp_store._obj_attr(obj, field))
        self.assertTrue(all(a.type == "text" and a.disable_correlation for a in obj.attributes))

    def test_round_trip_includes_all_conditional_relations_across_states(self):
        for fields in (dict(review_state="draft", executive_assessment="", audience=""),
                       dict(review_state="pending-review", ai_drafted=True, assessment_stale=True),
                       dict(review_state="approved", approved_by="reviewer@example.org"),
                       dict(review_state="rejected", rejection_reason="Explain impact")):
            with self.subTest(state=fields["review_state"]):
                values = _data(**fields)
                report = store._read_object(store._object(values))
                for key, value in values.items():
                    self.assertEqual(getattr(report, key), value)
                self.assertEqual(report.ai_drafted, fields.get("ai_drafted", False))
                self.assertEqual(report.assessment_stale, fields.get("assessment_stale", False))

    def test_invalid_stored_fields_are_not_defaulted(self):
        for key, value in (("period-end", "20261213"), ("intelligence-snapshot", "{}"),
                           ("assessment-stale", "false"), ("title", "")):
            obj = store._object(_data(assessment_stale=True))
            obj.get_attributes_by_relation(key)[0].value = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                store._read_object(obj)
        obj = store._object(_data())
        obj.attributes.append(obj.attributes[0])
        with self.assertRaises(ValueError):
            store._read_object(obj)

    def test_deleted_attributes_are_ignored(self):
        obj = store._object(_data(assessment_stale=True))
        obj.get_attributes_by_relation("assessment-stale")[0].deleted = True
        self.assertFalse(store._read_object(obj).assessment_stale)
        obj.get_attributes_by_relation("intelligence-snapshot")[0].deleted = True
        with self.assertRaises(ValueError):
            store._read_object(obj)

    def test_required_metadata_and_snapshot_scope(self):
        for change in (dict(title=""), dict(creator=""), dict(author=" "), dict(wvs_id="WVS-1"),
                       dict(assessment_stale="true"), dict(assessment_stale=True, executive_assessment=""),
                       dict(period_end=date(2026, 12, 8)), dict(tlp="amber"), dict(tlp="invalid"),
                       dict(methodology=""), dict(review_state="approved"), dict(snapshot={}),
                       dict(review_state="pending-review", audience="")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                store._object(_data(**change))


class Markdown(unittest.TestCase):
    def render(self, **fields):
        report = store._read_object(store._object(_data(**fields)))
        with mock.patch.object(misp_store, "_misp", side_effect=AssertionError("unexpected read")):
            return rendering.render_markdown(report)

    def test_complete_ordered_report_from_captured_intelligence(self):
        text = self.render(executive_assessment="# Key points\nReview gateway updates.")
        sections = ["## Executive assessment", "## Headline figures", "## Severity", "## Exploitation",
                    "## Affected technologies", "## Weaknesses", "## Organisational relevance",
                    "## Vulnerability register", "## Methodology and limitations"]
        positions = [text.index(section) for section in sections]
        self.assertEqual(positions, sorted(positions))
        for value in ("WVS-001", "2026-12-07", "2026-12-13", "CTI", "TLP:AMBER+STRICT", "Review copy",
                      "### Key points", "CVE-2026-12345", "9.8", "Critical", "Active", "CWE-79", "VEA-00042",
                      "Gateway", "lookup", "Latest eligible published advisory per CVE."):
            self.assertIn(value, text)
        self.assertNotIn("source_fingerprint", text)
        self.assertNotIn("Review copy", self.render(review_state="approved", approved_by="publisher"))

    def test_empty_and_cve_less_reports_and_escaped_fields(self):
        data = _sample()
        source = data["advisories"].pop()
        data.update(vulnerabilities=[], statistics=snapshot.statistics([], []),
                    inventory={"status": "disabled", "matched_cve_count": None, "matches": []})
        text = self.render(snapshot=data, executive_assessment="No eligible advisories.")
        self.assertIn("No eligible advisories.", text)
        self.assertIn("Unique CVEs: 0", text)
        for missing in ("## Severity", "## Vulnerability register", "## Organisational relevance", "without CVE"):
            self.assertNotIn(missing, text)
        source.update(cve_ids=[], title="Title | text\n## Injected", vea_id="")
        data.update(advisories=[source], statistics=snapshot.statistics([source], []))
        text = self.render(snapshot=data)
        self.assertIn("## Advisories without CVE identifiers", text)
        self.assertIn(source["uuid"], text)
        self.assertIn(r"Title \| text", text)
        self.assertNotIn("\n## Injected", text)


class EventStorage(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(config, "TAG_WVS", TAG, create=True))
        self.misp = self.enterContext(mock.patch.object(misp_store, "_misp")).return_value
        self.misp.add_event.side_effect = self._add_event
        self.misp.tag.side_effect = self._tag
        self.misp.add_object.side_effect = self._add_object
        self.misp.add_event_report.side_effect = self._add_report
        self.misp.get_event.side_effect = self._get_event
        self.misp.update_object.side_effect = self._update_object
        self.misp.delete_attribute.side_effect = self._delete_attribute
        self.misp.update_event.side_effect = self._rename
        self.misp.update_event_report.side_effect = self._update_report
        self.sso = self.enterContext(mock.patch.object(misp_session, "sso_configured", return_value=False))
        self.enterContext(mock.patch.object(misp_session, "current_user_email", return_value="analyst@example.org"))
        self.enterContext(mock.patch.object(store, "_reserve_id", return_value="WVS-001"))

    def _add_event(self, event, pythonify):
        self.event = deepcopy(event)
        self.event.id = "42"
        return deepcopy(self.event)

    def _tag(self, uuid, name, local=False):
        self.assertEqual(uuid, self.event.uuid)
        self.event.add_tag({"name": name, "local": local})
        return {}

    def _add_object(self, event_id, obj):
        self.assertEqual(event_id, self.event.id)
        return self.event.add_object(deepcopy(obj))

    def _update_object(self, obj):
        old = next(o for o in self.event.objects if o.uuid == obj.uuid)
        for attr in obj.attributes:
            existing = next((a for a in old.attributes if a.uuid == attr.uuid), None)
            if existing is None:
                old.attributes.append(deepcopy(attr))
            else:
                existing.value = attr.value
        return old

    def _delete_attribute(self, uuid):
        attr = next(a for obj in self.event.objects for a in obj.attributes if a.uuid == uuid)
        attr.deleted = True
        return {}

    def _rename(self, payload):
        self.assertEqual(payload["Event"]["id"], self.event.id)
        self.event.info = payload["Event"]["info"]
        return self.event

    def _update_report(self, report, report_id):
        stored = next(r for r in self.event.event_reports if r.id == report_id)
        self.assertEqual(report.uuid, stored.uuid)
        stored.content = report.content
        return stored

    def _get_event(self, uuid, pythonify):
        self.assertEqual(uuid, self.event.uuid)
        self.assertTrue(pythonify)
        return deepcopy(self.event)

    def _get_serialized_event(self, uuid, pythonify):
        wire = self._get_event(uuid, pythonify).to_json().encode("utf-8")
        event = MISPEvent()
        event.load(wire)
        return event

    def _add_report(self, uuid, report):
        self.assertEqual(uuid, self.event.uuid)
        stored = self.event.add_event_report(report.name, report.content, distribution=report.distribution)
        stored.id = "19"
        return stored

    def test_get_by_uuid_uses_only_saved_intelligence(self):
        uuid = store.create_draft(_data())
        self.misp.get_event.reset_mock()
        report = store.get_wvs(uuid)
        self.misp.get_event.assert_called_once_with(uuid, pythonify=True)
        self.assertEqual((report.id, report.uuid, report.wvs_id), (uuid, uuid, "WVS-001"))
        self.assertEqual(report.misp_url, f"{config.MISP_WEBAPP_URL}/events/view/{uuid}")
        self.assertEqual(report.snapshot, _sample())
        self.misp.search.assert_not_called()

    def test_lookup_rejects_non_uuids_missing_and_unrelated_events(self):
        for value in (None, 42, "42", "WVS-001", "review"):
            self.assertIsNone(store.get_wvs(value))
        self.misp.get_event.assert_not_called()
        uuid = store.create_draft(_data())
        self.event.objects.clear()
        self.event.tags.clear()
        self.assertIsNone(store.get_wvs(uuid))
        self.misp.get_event.side_effect = [None, {"errors": "not found"}]
        self.assertIsNone(store.get_wvs(uuid))
        self.assertIsNone(store.get_wvs(uuid))

    def test_lookup_rejects_partial_or_wrong_wvs(self):
        uuid = store.create_draft(_data())
        self.misp.get_event.side_effect = None
        self.misp.get_event.return_value = self.event
        with self.assertRaisesRegex(ValueError, "UUID"):
            store.get_wvs(_sample()["advisories"][0]["uuid"])
        self.event.event_reports.clear()
        with self.assertRaisesRegex(ValueError, "Event Report"):
            store.get_wvs(uuid)

    def test_list_by_descending_number_and_review_state(self):
        store.create_draft(_data())
        first = self.event
        uuid = self._create_record(wvs_id="WVS-1000", review_state="pending-review")
        report = store._read_object(self.event.objects[0])
        misp_store._write_product_report(self.misp, uuid, report.wvs_id, rendering.render_markdown(report))
        self.misp.search.return_value = [first, self.event]
        self.misp.get_event.reset_mock()
        self.assertEqual([r.wvs_id for r in store.list_wvs()], ["WVS-1000", "WVS-001"])
        self.assertEqual([r.uuid for r in store.list_wvs("draft")], [first.uuid])
        self.assertEqual(store.list_wvs("approved"), [])
        self.assertEqual(self.misp.search.call_args.kwargs["tags"], [TAG])
        self.misp.get_event.assert_not_called()

    def test_list_retrieves_missing_event_reports_and_refuses_incomplete_reads(self):
        uuid = store.create_draft(_data())
        partial = deepcopy(self.event)
        partial.event_reports.clear()
        self.misp.search.return_value = [partial]
        self.assertEqual([r.uuid for r in store.list_wvs()], [uuid])
        self.event.event_reports.clear()
        with self.assertRaisesRegex(ValueError, "Event Report"):
            store.list_wvs()
        self.misp.get_event.side_effect = [None]
        with self.assertRaises(RuntimeError):
            store.list_wvs()

    def test_list_distinguishes_empty_from_failed_search(self):
        self.misp.search.return_value = []
        self.assertEqual(store.list_wvs(), [])
        self.misp.search.return_value = {"errors": "unavailable"}
        with self.assertRaises(RuntimeError):
            store.list_wvs()

    def test_edit_preserves_event_object_attribute_and_report_uuids(self):
        uuid = store.create_draft(_data())
        obj = self.event.objects[0]
        ids = {a.object_relation: a.uuid for a in obj.attributes}
        report_uuid = self.event.event_reports[0].uuid
        changes = dict(title="Revised title", executive_assessment="Revised assessment", author="SOC")
        self.assertEqual(store.update_draft(uuid, changes, store.get_wvs(uuid).revision), uuid)
        self.assertEqual(self.event.objects[0].uuid, obj.uuid)
        self.assertEqual({a.object_relation: a.uuid for a in self.event.objects[0].attributes}, ids)
        self.assertEqual(self.event.event_reports[0].uuid, report_uuid)
        self.assertIn("Revised assessment", self.event.event_reports[0].content)
        self.assertEqual(self.event.info, "[zsazsa:wvs] WVS-001: Revised title")
        self.assertEqual(store.get_wvs(uuid).snapshot, _sample())
        self.misp.add_object.assert_called_once()
        self.misp.add_event_report.assert_called_once()
        self.misp.delete_event_report.assert_not_called()

    def test_edit_removes_and_restores_optional_attribute(self):
        uuid = store.create_draft(_data())
        original = self.event.objects[0].get_attributes_by_relation("audience")[0]
        store.update_draft(uuid, {"audience": ""}, store.get_wvs(uuid).revision)
        self.misp.delete_attribute.assert_called_once_with(original.uuid)
        self.assertEqual(store.get_wvs(uuid).audience, "")
        store.update_draft(uuid, {"audience": "SOC"}, store.get_wvs(uuid).revision)
        self.assertEqual(store.get_wvs(uuid).audience, "SOC")
        self.assertTrue(original.deleted)
        self.misp.update_event.assert_not_called()

    def test_edit_rejects_protected_fields_missing_event_and_non_drafts(self):
        uuid = store.create_draft(_data())
        for key in ("wvs_id", "creator", "review_state", "approved_by", "snapshot", "tlp", "period_start"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                store.update_draft(uuid, {key: "unexpected"}, store.get_wvs(uuid).revision)
        with self.assertRaises(RuntimeError):
            store.update_draft("42", {}, "invalid")
        for state in ("approved", "pending-review", "rejected"):
            uuid = self._create_record(review_state=state, approved_by="publisher" if state == "approved" else "")
            report = store._read_object(self.event.objects[0])
            misp_store._write_product_report(self.misp, uuid, report.wvs_id, rendering.render_markdown(report))
            with self.subTest(state=state), self.assertRaisesRegex(ValueError, "drafts"):
                store.update_draft(uuid, {"title": "changed"}, store.get_wvs(uuid).revision)
        self.misp.update_object.assert_not_called()

    def test_revision_binds_event_and_detects_changes_without_timestamp_advance(self):
        first = store.create_draft(_data())
        previous = store.get_wvs(first).revision
        uuid = store.create_draft(_data())
        revision = store.get_wvs(uuid).revision
        self.assertNotEqual(previous, revision)
        for stale in (previous, None, ""):
            with self.assertRaises(store.WVSStateChanged):
                store.update_draft(uuid, {"title": "stale"}, stale)
        self.misp.update_object.assert_not_called()
        store.update_draft(uuid, {"audience": ""}, revision)
        self.assertNotEqual(store.get_wvs(uuid).revision, revision)
        with self.assertRaises(store.WVSStateChanged):
            store.update_draft(uuid, {"title": "late"}, revision)
        self.misp.update_object.assert_called_once()

    def test_concurrent_edits_from_one_revision_have_one_winner(self):
        uuid = store.create_draft(_data())
        revision = store.get_wvs(uuid).revision

        def edit(title):
            try:
                store.update_draft(uuid, {"title": title}, revision)
                return title
            except store.WVSStateChanged:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(edit, ["One", "Two", "Three", "Four"]))
        self.assertEqual([r for r in results if r], [store.get_wvs(uuid).title])
        self.misp.update_object.assert_called_once()

    def test_missing_sso_actor_cannot_write(self):
        uuid = store.create_draft(_data())
        revision = store.get_wvs(uuid).revision
        self.sso.return_value = True
        with self.assertRaises(PermissionError):
            store.update_draft(uuid, {"title": "changed"}, revision)
        with self.assertRaises(PermissionError):
            store.create_draft(_data())
        self.misp.update_object.assert_not_called()
        self.misp.add_event.assert_called_once()

    def test_refused_update_keeps_existing_event_and_exposes_partial_save(self):
        uuid = store.create_draft(_data())
        revision = store.get_wvs(uuid).revision
        self.misp.update_event_report.side_effect = [{"errors": "refused"}]
        with self.assertRaisesRegex(store.WVSUpdateError, "Check the event") as caught:
            store.update_draft(uuid, {"title": "New title"}, revision)
        self.assertIn("refused", str(caught.exception.__cause__))
        with self.assertRaisesRegex(ValueError, "Event Report"):
            store.get_wvs(uuid)
        with self.assertRaisesRegex(ValueError, "Event Report"):
            store.update_draft(uuid, {"title": "retry"}, revision)
        self.misp.update_object.assert_called_once()
        self.misp.delete_event.assert_not_called()
        self.misp.publish.assert_not_called()

    def test_silent_partial_updates_never_succeed(self):
        for method, changes in ((self.misp.update_object, {"author": "New"}),
                                (self.misp.update_event, {"title": "New"}),
                                (self.misp.update_event_report, {"executive_assessment": "New"}),
                                (self.misp.delete_attribute, {"audience": ""})):
            uuid = store.create_draft(_data())
            revision = store.get_wvs(uuid).revision
            with self.subTest(method=method):
                original_side_effect = method.side_effect
                try:
                    method.side_effect = [{}]
                    with self.assertRaises(store.WVSUpdateError):
                        store.update_draft(uuid, changes, revision)
                finally:
                    method.side_effect = original_side_effect
        self.misp.delete_event.assert_not_called()
        self.misp.publish.assert_not_called()

    def test_readback_rejects_replaced_identities_and_conflicting_tags(self):
        def change_uuid(item):
            item.uuid = _sample()["advisories"][0]["uuid"]

        for damage in (lambda e: change_uuid(e.objects[0]), lambda e: change_uuid(e.objects[0].attributes[0]),
                       lambda e: change_uuid(e.event_reports[0]), lambda e: e.add_tag("tlp:clear"),
                       lambda e: e.add_tag('workflow:state="complete"')):
            uuid = store.create_draft(_data())
            revision = store.get_wvs(uuid).revision

            def update(report, report_id, damage=damage):
                self._update_report(report, report_id)
                damage(self.event)
                return {}

            with self.subTest(damage=damage):
                method = self.misp.update_event_report
                original_side_effect = method.side_effect
                try:
                    method.side_effect = update
                    with self.assertRaises(store.WVSUpdateError):
                        store.update_draft(uuid, {"title": "Revised"}, revision)
                finally:
                    method.side_effect = original_side_effect
        self.misp.delete_event.assert_not_called()
        self.misp.publish.assert_not_called()

    def test_create_persists_one_organisation_only_event_report(self):
        data = _data(wvs_id="WVS-099", creator="forged", review_state="approved", approved_by="forged")
        uuid = store.create_draft(data)
        self.assertEqual(uuid, self.event.uuid)
        self.assertEqual(len(self.event.event_reports), 1)
        stored = self.event.event_reports[0]
        self.assertEqual(stored.name, "WVS-001")
        self.assertEqual(int(stored.distribution), 0)
        report = store._read_object(self.event.objects[0])
        self.assertEqual(report.creator, "analyst@example.org")
        self.assertEqual(report.review_state, "draft")
        self.assertEqual(report.approved_by, "")
        self.assertEqual(stored.content, rendering.render_markdown(report))
        self.assertEqual(data["wvs_id"], "WVS-099")
        self.misp.publish.assert_not_called()

    def test_snapshot_sizes_round_trip_through_pymisp_and_storage(self):
        self.misp.get_event.side_effect = self._get_serialized_event
        for name, intelligence in (("large", _sized_snapshot(256)),
                                   ("multibyte", _sized_snapshot(1, "Passerelle réseau — 東京 🛰️")),
                                   ("empty", _sized_snapshot(0))):
            canonical = snapshot.dumps(intelligence)
            expected_snapshot = canonical.encode("utf-8")
            data = _data(snapshot=intelligence)
            with self.subTest(fixture=name, snapshot_bytes=len(expected_snapshot)):
                if name == "multibyte":
                    self.assertGreater(len(expected_snapshot), len(canonical))
                uuid = store.create_draft(data)
                prior = store.get_wvs(uuid)
                self.assertEqual(prior.snapshot, intelligence)
                self.assertEqual(self.event.event_reports[0].content, rendering.render_markdown(SimpleNamespace(**data)))

                # PyMISP decodes the numeric report ID to an integer on read-back.
                stored_report = self.event.event_reports[0]
                stored_report.id = int(stored_report.id)
                changes = {"executive_assessment": "Review mitigations."}
                self.assertEqual(store.update_draft(uuid, changes, prior.revision), uuid)
                self.assertEqual(store.get_wvs(uuid).snapshot, intelligence)

                event = self._get_serialized_event(uuid, pythonify=True)
                stored_snapshot = misp_store._obj_attr(event.objects[0], "intelligence-snapshot")
                self.assertEqual(stored_snapshot.encode("utf-8"), expected_snapshot)
                expected_markdown = rendering.render_markdown(SimpleNamespace(**(data | changes)))
                self.assertEqual(event.event_reports[0].content.encode("utf-8"), expected_markdown.encode("utf-8"))
        self.misp.search.assert_not_called()
        self.misp.delete_event.assert_not_called()
        self.misp.publish.assert_not_called()

    def test_oversized_snapshot_write_refusal_preserves_prior_draft(self):
        self.misp.get_event.side_effect = self._get_serialized_event
        intelligence = _sized_snapshot(256)
        uuid = store.create_draft(_data(snapshot=intelligence))
        prior = store.get_wvs(uuid)
        before = self.event.to_json().encode("utf-8")
        self.misp.update_object.side_effect = [{"errors": "Simulated oversized snapshot refusal"}]

        with self.assertRaises(store.WVSUpdateError) as caught:
            store.update_draft(uuid, {"title": "Revised"}, prior.revision)

        self.assertIn("Simulated oversized snapshot refusal", str(caught.exception.__cause__))
        self.misp.update_object.assert_called_once()
        submitted = self.misp.update_object.call_args.args[0]
        self.assertEqual(misp_store._obj_attr(submitted, "intelligence-snapshot"), snapshot.dumps(intelligence))
        self.assertEqual(self.event.to_json().encode("utf-8"), before)
        self.assertEqual(store.get_wvs(uuid), prior)
        self.misp.update_event.assert_not_called()
        self.misp.update_event_report.assert_not_called()
        self.misp.delete_event.assert_not_called()
        self.misp.publish.assert_not_called()

    def test_silently_truncated_large_snapshot_fails_creation_readback(self):
        def truncate(event_id, obj):
            stored = self._add_object(event_id, obj)
            attr = stored.get_attributes_by_relation("intelligence-snapshot")[0]
            attr.value = attr.value[:-4096]
            return stored

        self.misp.add_object.side_effect = truncate
        self.misp.get_event.side_effect = self._get_serialized_event
        with self.assertRaisesRegex(ValueError, "Malformed WVS snapshot JSON"):
            store.create_draft(_data(snapshot=_sized_snapshot(256)))

        self.misp.get_event.assert_called_once_with(self.event.uuid, pythonify=True)
        self.misp.delete_event.assert_called_once_with(self.event.uuid)
        self.misp.publish.assert_not_called()

    def test_report_and_verification_failures_clean_up_only_the_new_event(self):
        for method in (self.misp.add_event_report, self.misp.get_event):
            with self.subTest(method=method):
                original_side_effect = method.side_effect
                try:
                    method.side_effect = RuntimeError("failed")
                    self.misp.delete_event.reset_mock()
                    with self.assertRaisesRegex(RuntimeError, "failed"):
                        store.create_draft(_data())
                    self.misp.delete_event.assert_called_once_with(self.event.uuid)
                    self.assertNotEqual(self.event.uuid, _sample()["advisories"][0]["uuid"])
                finally:
                    method.side_effect = original_side_effect

    def test_cleanup_failure_does_not_hide_report_failure(self):
        self.misp.add_event_report.side_effect = RuntimeError("report refused")
        self.misp.delete_event.side_effect = RuntimeError("delete refused")
        with self.assertLogs(misp_store.logger, "WARNING") as logs, self.assertRaisesRegex(RuntimeError, "report refused"):
            store.create_draft(_data())
        self.assertIn(self.event.uuid, logs.output[0])

    def test_unexpected_creation_uuid_is_never_used_for_report_or_cleanup(self):
        with mock.patch.object(misp_store, "_add_record", return_value=_sample()["advisories"][0]["uuid"]), \
                self.assertRaisesRegex(RuntimeError, "UUID"):
            store.create_draft(_data())
        self.misp.add_event_report.assert_not_called()
        self.misp.delete_event.assert_not_called()

    def test_partial_or_misdirected_write_never_verifies(self):
        def change_creator(event):
            event.objects[0].get_attributes_by_relation("creator")[0].value = "other"

        for damage in (lambda e: e.objects.clear(), lambda e: e.event_reports.clear(),
                       lambda e: setattr(e.event_reports[0], "content", "truncated"),
                       lambda e: setattr(e.event_reports[0], "distribution", 3),
                       lambda e: setattr(e, "uuid", "different"), lambda e: setattr(e, "info", "different"),
                       lambda e: e.add_tag("tlp:clear"), lambda e: e.add_tag('workflow:state="complete"'),
                       lambda e: setattr(next(t for t in e.tags if t.name == TAG), "local", False), change_creator):
            def damaged(uuid, pythonify, damage=damage):
                event = self._get_event(uuid, pythonify)
                damage(event)
                return event

            self.misp.get_event.side_effect = damaged
            with self.subTest(damage=damage), self.assertRaises((ValueError, RuntimeError)):
                store.create_draft(_data())
        self.misp.publish.assert_not_called()

    def _create_record(self, **fields):
        obj = store._object(_data(**fields))
        return store._add_record(self.misp, store._read_object(obj), obj)

    def test_creation_uses_an_independent_event_and_local_product_tag(self):
        with mock.patch.object(config, "MISP_EVENT_DISTRIBUTION", 1):
            uuid = self._create_record()
        self.assertEqual(uuid, self.event.uuid)
        self.assertEqual(self.event.info, "[zsazsa:wvs] WVS-001: Weekly Vulnerability Summary")
        self.assertEqual((self.event.distribution, self.event.threat_level_id, self.event.analysis), (1, 4, 2))
        self.assertFalse(getattr(self.event, "extends_uuid", None))
        self.assertEqual([o.name for o in self.event.objects], [store.OBJECT_NAME])
        self.assertNotIn(TAG, [tag.name for tag in self.misp.add_event.call_args.args[0].tags])
        self.misp.tag.assert_called_once_with(uuid, TAG, local=True)

    def test_native_tlp_and_workflow_tags(self):
        for state, tag in (("draft", "draft"), ("pending-review", "ongoing"), ("approved", "complete"),
                           ("rejected", "rejected")):
            with self.subTest(state=state):
                self._create_record(review_state=state, approved_by="publisher" if state == "approved" else "")
                created = self.misp.add_event.call_args.args[0]
                self.assertCountEqual([t.name for t in created.tags],
                                      ["tlp:amber+strict", f'workflow:state="{tag}"'])

    def test_object_failure_removes_only_the_new_event(self):
        self.misp.add_object.side_effect = RuntimeError("write failed")
        with self.assertRaises(RuntimeError):
            self._create_record()
        self.misp.delete_event.assert_called_once_with(self.event.uuid)


class ReservedId(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(mock.patch.object(config, "DB_FILE", str(Path(tmp) / "test.db"), create=True))
        self.enterContext(mock.patch.object(config, "TAG_WVS", TAG, create=True))
        db.init_db()
        self.misp = mock.Mock()
        self.misp.search.return_value = []

    def test_native_counter_and_growth(self):
        self.assertEqual(store._reserve_id(self.misp), "WVS-001")
        self.assertEqual(self.misp.search.call_args.kwargs["tags"], [TAG])
        self.misp.search.return_value = [SimpleNamespace(info="[zsazsa:wvs] WVS-998: report")]
        self.assertEqual(store._reserve_id(self.misp), "WVS-999")
        self.misp.search.return_value = []
        self.assertEqual(store._reserve_id(self.misp), "WVS-1000")

    def test_parallel_claims_never_share_an_id(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            ids = list(pool.map(store._reserve_id, [self.misp] * 8))
        self.assertEqual(sorted(ids), [f"WVS-{number:03d}" for number in range(1, 9)])

    def test_failed_search_never_allocates(self):
        self.misp.search.return_value = {"errors": "unavailable"}
        with self.assertRaises(RuntimeError):
            store._reserve_id(self.misp)
        self.misp.search.return_value = []
        self.assertEqual(store._reserve_id(self.misp), "WVS-001")
