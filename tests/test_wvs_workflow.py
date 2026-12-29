"""WVS lifecycle tests using only the in-memory MISP storage fixture."""

import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
from threading import Event
from types import SimpleNamespace
from unittest import mock

from flask import Flask, g

from tests import test_wvs_store as fixtures
from webapp.weekly_vulnerability_summary import store


class DuplicateWarnings(unittest.TestCase):
    def test_duplicates_match_exact_scope_and_ignore_current_and_rejected(self):
        data = fixtures._data(audience="SOC, IR")

        def report(uuid, **changes):
            return SimpleNamespace(**(data | {"uuid": uuid} | changes))

        matches = [report("draft", audience="ir, soc, SOC"),
                   report("pending", review_state="pending-review"),
                   report("approved", review_state="approved")]
        reports = matches + [report("self"), report("rejected", review_state="rejected"),
                             report("overlap", period_end=data["period_end"].replace(day=12)),
                             report("other-tlp", tlp="red"), report("other-audience", audience="SOC")]
        with mock.patch.object(store, "list_wvs", return_value=reports):
            self.assertEqual(store.find_duplicates(data["period_start"], data["period_end"], data["tlp"],
                                                   data["audience"], exclude_uuid="self"), matches)

    def test_duplicate_search_validates_scope_and_does_not_hide_lookup_failure(self):
        data = fixtures._data()
        start, end, tlp, audience = (data[key] for key in ("period_start", "period_end", "tlp", "audience"))
        with mock.patch.object(store, "list_wvs", side_effect=RuntimeError("lookup failed")) as lookup:
            with self.assertRaises(ValueError):
                store.find_duplicates(end, start, tlp, audience)
            with self.assertRaises(ValueError):
                store.find_duplicates(start, end, "invalid", audience)
            lookup.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "lookup failed"):
                store.find_duplicates(start, end, tlp, audience)


class Workflow(unittest.TestCase):
    def setUp(self):
        self.backend = fixtures.EventStorage()
        self.addCleanup(self.backend.doCleanups)
        self.backend.setUp()
        self.audit = self.enterContext(mock.patch.object(store.audit, "record"))
        self.misp = self.backend.misp
        self.misp.tag.side_effect = lambda event, name, local=False: self.backend._tag(
            getattr(event, "uuid", event), name, local=local)
        self.misp.untag.side_effect = self._untag

    def _untag(self, event, name):
        self.assertEqual(event.uuid, self.backend.event.uuid)
        tags = self.backend.event.tags
        tags[:] = [tag for tag in tags if tag.name != name]
        return {}

    def test_incomplete_draft_can_be_saved(self):
        uuid = store.create_draft(fixtures._data(audience="", executive_assessment=""))
        self.assertFalse(hasattr(self.backend.event, "published"))
        current = store.get_wvs(uuid)
        self.assertEqual((current.review_state, current.audience, current.executive_assessment), ("draft", "", ""))
        self.assertEqual(store.update_draft(uuid, {"title": "In progress"}, current.revision), uuid)
        self.backend.event.published = False
        current = store.get_wvs(uuid)
        self.assertEqual(store.update_draft(uuid, {"title": "Still in progress"}, current.revision), uuid)

    def test_published_event_cannot_be_treated_as_a_draft(self):
        uuid = store.create_draft(fixtures._data())
        revision = store.get_wvs(uuid).revision
        self.backend.event.published = True
        with self.assertRaisesRegex(ValueError, "published"):
            store.update_draft(uuid, {"title": "Changed"}, revision)
        self.misp.update_object.assert_not_called()
        self.misp.update_event_report.assert_not_called()
        self.assertTrue(self.backend.event.published)

    def test_submit_persists_pending_state_and_preserves_intelligence(self):
        uuid = store.create_draft(fixtures._data())
        current = store.get_wvs(uuid)
        report_uuid = self.backend.event.event_reports[0].uuid
        self.assertEqual(store.submit(uuid, current.revision), uuid)
        pending = store.get_wvs(uuid)
        self.assertEqual(pending.review_state, "pending-review")
        self.assertNotEqual(pending.revision, current.revision)
        self.assertEqual(pending.snapshot, current.snapshot)
        self.assertEqual(pending.executive_assessment, current.executive_assessment)
        self.assertEqual(self.backend.event.event_reports[0].uuid, report_uuid)
        self.assertIn('workflow:state="ongoing"', {tag.name for tag in self.backend.event.tags})
        with self.assertRaises(store.WVSStateChanged):
            store.submit(uuid, current.revision)
        with self.assertRaisesRegex(ValueError, "draft"):
            store.submit(uuid, pending.revision)
        self.misp.publish.assert_not_called()

    def test_submit_requires_audience_assessment_revision_and_actor(self):
        for fields, missing in (({"audience": " , "}, "audience"),
                                ({"executive_assessment": " "}, "executive_assessment")):
            with self.subTest(field=missing):
                uuid = store.create_draft(fixtures._data(**fields))
                with self.assertRaisesRegex(ValueError, missing):
                    store.submit(uuid, store.get_wvs(uuid).revision)
        uuid = store.create_draft(fixtures._data())
        with self.assertRaises(store.WVSStateChanged):
            store.submit(uuid, None)
        revision = store.get_wvs(uuid).revision
        self.backend.sso.return_value = True
        with self.assertRaises(PermissionError):
            store.submit(uuid, revision)
        self.misp.update_object.assert_not_called()
        self.misp.update_event_report.assert_not_called()

    def test_return_for_refinement_requires_pending_revision_and_actor(self):
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        with self.assertRaisesRegex(ValueError, "pending-review"):
            store.return_for_refinement(uuid, draft.revision)
        store.submit(uuid, draft.revision)
        pending = store.get_wvs(uuid)
        self.misp.update_object.reset_mock()
        with self.assertRaises(store.WVSStateChanged):
            store.return_for_refinement(uuid, draft.revision)
        self.backend.sso.return_value = True
        with self.assertRaises(PermissionError):
            store.return_for_refinement(uuid, pending.revision)
        self.misp.update_object.assert_not_called()
        self.backend.sso.return_value = False
        self.assertEqual(store.return_for_refinement(uuid, pending.revision), uuid)
        refined = store.get_wvs(uuid)
        self.assertEqual(refined.review_state, "draft")
        self.assertEqual(refined.snapshot, pending.snapshot)
        self.assertEqual(refined.executive_assessment, pending.executive_assessment)
        store.update_draft(uuid, {"title": "Refined"}, refined.revision)
        self.misp.publish.assert_not_called()

    def test_reject_draft_and_pending_with_optional_reason(self):
        for from_pending, reason in ((False, None), (True, "  Explain the impact.  ")):
            with self.subTest(from_pending=from_pending):
                uuid = store.create_draft(fixtures._data())
                if from_pending:
                    store.submit(uuid, store.get_wvs(uuid).revision)
                current = store.get_wvs(uuid)
                kwargs = {} if reason is None else {"reason": reason}
                self.assertEqual(store.reject(uuid, current.revision, **kwargs), uuid)
                rejected = store.get_wvs(uuid)
                self.assertEqual(rejected.review_state, "rejected")
                self.assertEqual(rejected.rejection_reason, (reason or "").strip())
                self.assertEqual(rejected.snapshot, current.snapshot)
                self.assertEqual(rejected.executive_assessment, current.executive_assessment)
                with self.assertRaisesRegex(ValueError, "draft or pending-review"):
                    store.reject(uuid, rejected.revision)
        self.misp.publish.assert_not_called()

    def test_reject_checks_revision_actor_and_reason_before_write(self):
        uuid = store.create_draft(fixtures._data())
        revision = store.get_wvs(uuid).revision
        with self.assertRaises(store.WVSStateChanged):
            store.reject(uuid, "old-revision")
        with self.assertRaisesRegex(ValueError, "reason"):
            store.reject(uuid, revision, reason=["not text"])
        self.backend.sso.return_value = True
        with self.assertRaises(PermissionError):
            store.reject(uuid, revision)
        self.misp.update_object.assert_not_called()

    def test_reopen_keeps_internal_feedback_through_edit_and_resubmission(self):
        reason = "Internal feedback only."
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        with self.assertRaisesRegex(ValueError, "rejected"):
            store.reopen(uuid, draft.revision)
        store.reject(uuid, draft.revision, reason)
        rejected = store.get_wvs(uuid)
        self.misp.update_object.reset_mock()
        with self.assertRaises(store.WVSStateChanged):
            store.reopen(uuid, draft.revision)
        self.backend.sso.return_value = True
        with self.assertRaises(PermissionError):
            store.reopen(uuid, rejected.revision)
        self.misp.update_object.assert_not_called()
        self.backend.sso.return_value = False
        self.assertEqual(store.reopen(uuid, rejected.revision), uuid)
        reopened = store.get_wvs(uuid)
        self.assertEqual(reopened.review_state, "draft")
        self.assertEqual(reopened.snapshot, rejected.snapshot)
        self.assertEqual(reopened.rejection_reason, reason)
        self.assertNotIn(reason, self.backend.event.event_reports[0].content)
        store.update_draft(uuid, {"title": "Refined"}, reopened.revision)
        edited = store.get_wvs(uuid)
        self.assertEqual(edited.rejection_reason, reason)
        store.submit(uuid, edited.revision)
        pending = store.get_wvs(uuid)
        self.assertEqual(pending.rejection_reason, reason)
        self.assertNotIn(reason, self.backend.event.event_reports[0].content)
        store.reject(uuid, pending.revision, "New feedback.")
        rejected_again = store.get_wvs(uuid)
        self.assertEqual(rejected_again.rejection_reason, "New feedback.")
        store.reopen(uuid, rejected_again.revision)
        store.reject(uuid, store.get_wvs(uuid).revision, " ")
        self.assertEqual(store.get_wvs(uuid).rejection_reason, "")
        self.misp.publish.assert_not_called()

    def test_direct_approval_uses_native_publisher_permission_and_server_actor(self):
        uuid = store.create_draft(fixtures._data(assessment_stale=True))
        draft = store.get_wvs(uuid)
        with Flask(__name__).app_context():
            self.backend.sso.return_value = True
            with self.assertRaises(PermissionError):
                store.approve_draft(uuid, draft.revision)
            g.misp_user = {"email": "publisher@example.org", "Role": {"perm_publish": "0"}}
            with self.assertRaisesRegex(PermissionError, "MISP publish rights"):
                store.approve_draft(uuid, draft.revision)
            self.misp.update_object.assert_not_called()
            g.misp_user["Role"]["perm_publish"] = "1"
            store.misp_session.current_user_email.return_value = g.misp_user["email"]
            with self.assertRaises(store.WVSStateChanged):
                store.approve_draft(uuid, "outdated")
            self.assertEqual(store.approve_draft(uuid, draft.revision, confirm_stale=True), uuid)
        approved = store.get_wvs(uuid)
        self.assertEqual((approved.review_state, approved.approved_by), ("approved", "publisher@example.org"))
        self.assertEqual(approved.creator, draft.creator)
        self.assertEqual(approved.snapshot, draft.snapshot)
        self.assertTrue(approved.assessment_stale)
        self.assertIn('workflow:state="complete"', {tag.name for tag in self.backend.event.tags})
        self.assertNotIn("Review copy", self.backend.event.event_reports[0].content)
        self.assertFalse(getattr(self.backend.event, "published", False))
        self.misp.publish.assert_not_called()

    def test_direct_approval_requires_complete_draft(self):
        for fields, missing in (({"audience": ""}, "audience"),
                                ({"executive_assessment": ""}, "executive_assessment")):
            with self.subTest(field=missing):
                uuid = store.create_draft(fixtures._data(**fields))
                with self.assertRaisesRegex(ValueError, missing):
                    store.approve_draft(uuid, store.get_wvs(uuid).revision)
        uuid = store.create_draft(fixtures._data())
        store.submit(uuid, store.get_wvs(uuid).revision)
        self.misp.update_object.reset_mock()
        with self.assertRaisesRegex(ValueError, "draft"):
            store.approve_draft(uuid, store.get_wvs(uuid).revision)
        self.misp.update_object.assert_not_called()
        self.misp.publish.assert_not_called()

    def test_direct_approval_fails_closed_on_partial_or_published_readback(self):
        for unexpectedly_published in (False, True):
            with self.subTest(unexpectedly_published=unexpectedly_published):
                uuid = store.create_draft(fixtures._data())
                revision = store.get_wvs(uuid).revision

                def change_report(report, report_id):
                    if unexpectedly_published:
                        self.backend.event.published = True
                        return self.backend._update_report(report, report_id)
                    return {}

                self.misp.update_event_report.side_effect = change_report
                with self.assertRaises(store.WVSUpdateError):
                    store.approve_draft(uuid, revision)
                if not unexpectedly_published:
                    with self.assertRaisesRegex(ValueError, "Event Report"):
                        store.get_wvs(uuid)
        self.misp.delete_event.assert_not_called()
        self.misp.publish.assert_not_called()

    def test_reviewed_approval_requires_pending_revision_and_publisher(self):
        reason = "Previous internal feedback."
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        with self.assertRaisesRegex(ValueError, "pending-review"):
            store.approve_reviewed(uuid, draft.revision)
        store.reject(uuid, draft.revision, reason)
        rejected = store.get_wvs(uuid)
        with self.assertRaisesRegex(ValueError, "pending-review"):
            store.approve_reviewed(uuid, rejected.revision)
        store.reopen(uuid, rejected.revision)
        store.submit(uuid, store.get_wvs(uuid).revision)
        pending = store.get_wvs(uuid)
        self.misp.update_object.reset_mock()
        with self.assertRaises(store.WVSStateChanged):
            store.approve_reviewed(uuid, rejected.revision)
        with Flask(__name__).app_context():
            self.backend.sso.return_value = True
            with self.assertRaises(PermissionError):
                store.approve_reviewed(uuid, pending.revision)
            g.misp_user = {"email": "reviewer@example.org", "Role": {"perm_publish": False}}
            with self.assertRaisesRegex(PermissionError, "MISP publish rights"):
                store.approve_reviewed(uuid, pending.revision)
            self.misp.update_object.assert_not_called()
            g.misp_user["Role"]["perm_publish"] = True
            store.misp_session.current_user_email.return_value = g.misp_user["email"]
            self.assertEqual(store.approve_reviewed(uuid, pending.revision), uuid)
        approved = store.get_wvs(uuid)
        expected = dict(vars(pending), review_state="approved", approved_by="reviewer@example.org",
                        revision=approved.revision)
        self.assertEqual(vars(approved), expected)
        self.assertNotEqual(approved.revision, pending.revision)
        self.assertIn('workflow:state="complete"', {tag.name for tag in self.backend.event.tags})
        self.assertNotIn(reason, self.backend.event.event_reports[0].content)
        self.assertFalse(getattr(self.backend.event, "published", False))
        self.misp.publish.assert_not_called()

    def test_approval_locks_every_mutation_with_or_without_publication(self):
        uuid = store.create_draft(fixtures._data())
        store.approve_draft(uuid, store.get_wvs(uuid).revision)
        for published in (False, True):
            with self.subTest(published=published):
                self.backend.event.published = published
                approved = store.get_wvs(uuid)
                original = self.backend.event.to_json()
                self.misp.reset_mock()
                with self.assertRaisesRegex(ValueError, "locked"):
                    store.update_draft(uuid, {"title": "Changed"}, approved.revision)
                for mutate in (store.submit, store.return_for_refinement, store.reject, store.reopen,
                               store.approve_draft, store.approve_reviewed):
                    with self.subTest(action=mutate.__name__), self.assertRaisesRegex(ValueError, "locked"):
                        mutate(uuid, approved.revision)
                self.assertEqual(self.backend.event.to_json(), original)
                self.assertEqual(store.get_wvs(uuid), approved)
                self.assertEqual({call[0] for call in self.misp.mock_calls}, {"get_event"})

    def test_refresh_replaces_the_whole_draft_snapshot_in_place(self):
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        old_object = self.backend.event.objects[0].uuid
        old_report = self.backend.event.event_reports[0].uuid
        start, end = draft.period_start.replace(day=14), draft.period_end.replace(day=20)
        with mock.patch.object(store.misp_store, "list_veas", return_value=[]) as sources:
            self.assertEqual(store.refresh_draft(uuid, draft.revision, start=start, end=end), uuid)
            sources.assert_called_once_with(strict=True)
        updated = store.get_wvs(uuid)
        self.assertEqual((updated.period_start, updated.period_end, updated.tlp), (start, end, draft.tlp))
        self.assertEqual((updated.snapshot["advisories"], updated.snapshot["vulnerabilities"]), ([], []))
        self.assertEqual(updated.snapshot["statistics"]["advisory_count"], 0)
        self.assertEqual(updated.executive_assessment, draft.executive_assessment)
        self.assertEqual(updated.wvs_id, draft.wvs_id)
        self.assertEqual(self.backend.event.objects[0].uuid, old_object)
        self.assertEqual(self.backend.event.event_reports[0].uuid, old_report)
        self.assertIn("Published advisories: 0", self.backend.event.event_reports[0].content)
        self.misp.publish.assert_not_called()

    def test_refresh_failures_leave_the_previous_draft_unchanged(self):
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        scope = dict(start=draft.period_start, end=draft.period_end)
        with mock.patch.object(store.misp_store, "list_veas", side_effect=RuntimeError("incomplete source read")):
            with self.assertRaisesRegex(RuntimeError, "incomplete source read"):
                store.refresh_draft(uuid, draft.revision, **scope)
        with mock.patch.object(store.aggregation, "build_snapshot", return_value={}):
            with self.assertRaises(ValueError):
                store.refresh_draft(uuid, draft.revision, **scope)
        with self.assertRaisesRegex(ValueError, "draft field"):
            store.update_draft(uuid, {"snapshot": {}}, draft.revision)
        self.misp.update_object.assert_not_called()
        self.misp.update_event_report.assert_not_called()
        self.assertEqual(store.get_wvs(uuid), draft)

    def test_refresh_checks_actor_state_and_revision_before_generation(self):
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        scope = dict(start=draft.period_start, end=draft.period_end)
        with mock.patch.object(store.aggregation, "build_snapshot") as build:
            with self.assertRaises(store.WVSStateChanged):
                store.refresh_draft(uuid, "outdated", **scope)
            self.backend.sso.return_value = True
            with self.assertRaises(PermissionError):
                store.refresh_draft(uuid, draft.revision, **scope)
            self.backend.sso.return_value = False
            store.submit(uuid, draft.revision)
            pending = store.get_wvs(uuid)
            with self.assertRaisesRegex(ValueError, "drafts"):
                store.refresh_draft(uuid, pending.revision, **scope)
            build.assert_not_called()

    def test_refresh_ignores_capture_time_and_row_order_but_detects_source_change(self):
        captured = fixtures._sized_snapshot(2)
        uuid = store.create_draft(fixtures._data(snapshot=captured, ai_drafted=True))
        draft = store.get_wvs(uuid)
        scope = dict(start=draft.period_start, end=draft.period_end)
        reordered = deepcopy(captured)
        reordered["generated_at"] = "2026-12-15T00:00:00Z"
        reordered["advisories"].reverse()
        reordered["vulnerabilities"].reverse()
        with mock.patch.object(store.aggregation, "build_snapshot", return_value=reordered):
            store.refresh_draft(uuid, draft.revision, **scope)
        current = store.get_wvs(uuid)
        self.assertFalse(current.assessment_stale)
        changed = deepcopy(reordered)
        changed["advisories"][0]["source_fingerprint"] = "b" * 64
        with mock.patch.object(store.aggregation, "build_snapshot", return_value=changed):
            store.refresh_draft(uuid, current.revision, **scope)
            stale = store.get_wvs(uuid)
            self.assertTrue(stale.assessment_stale)
            self.assertTrue(stale.ai_drafted)
            self.assertEqual(stale.executive_assessment, draft.executive_assessment)
            store.refresh_draft(uuid, stale.revision, **scope)
        self.assertTrue(store.get_wvs(uuid).assessment_stale)

    def test_refresh_marks_scope_changes_stale_only_when_there_is_an_assessment(self):
        for assessment in ("", "Review historical impact."):
            with self.subTest(assessment=assessment):
                uuid = store.create_draft(fixtures._data(executive_assessment=assessment))
                draft = store.get_wvs(uuid)
                with mock.patch.object(store.aggregation, "build_snapshot", return_value=draft.snapshot):
                    store.refresh_draft(uuid, draft.revision,
                                        start=draft.period_start.replace(day=6), end=draft.period_end)
                updated = store.get_wvs(uuid)
                self.assertEqual(updated.assessment_stale, bool(assessment))
                self.assertEqual(updated.executive_assessment, assessment)

    def test_manual_assessment_revision_clears_stale_not_ai_attribution(self):
        uuid = store.create_draft(fixtures._data(assessment_stale=True, ai_drafted=True))
        draft = store.get_wvs(uuid)
        store.update_draft(uuid, {"title": "Renamed", "author": "Reviewer", "audience": "IR"}, draft.revision)
        current = store.get_wvs(uuid)
        self.assertTrue(current.assessment_stale)
        store.update_draft(uuid, {"executive_assessment": current.executive_assessment + " "}, current.revision)
        current = store.get_wvs(uuid)
        self.assertTrue(current.assessment_stale)
        store.update_draft(uuid, {"executive_assessment": "Revised impact."}, current.revision)
        current = store.get_wvs(uuid)
        self.assertFalse(current.assessment_stale)
        self.assertTrue(current.ai_drafted)
        store.update_draft(uuid, {"executive_assessment": ""}, current.revision)
        current = store.get_wvs(uuid)
        self.assertFalse(current.assessment_stale)
        self.assertFalse(current.ai_drafted)

    def test_require_review_carries_refresh_stale_through_later_edits(self):
        uuid = store.create_draft(fixtures._data(ai_drafted=True))
        draft = store.get_wvs(uuid)
        changed = deepcopy(draft.snapshot)
        changed["advisories"][0]["source_fingerprint"] = "b" * 64
        self.assertNotEqual(changed["advisories"][0]["source_fingerprint"],
                            draft.snapshot["advisories"][0]["source_fingerprint"])
        with mock.patch.object(store.aggregation, "build_snapshot", return_value=changed):
            store.refresh_draft(uuid, draft.revision, start=draft.period_start, end=draft.period_end)
        current = store.get_wvs(uuid)
        self.assertTrue(current.assessment_stale)

        store.update_draft(uuid, {"executive_assessment": "Posted replacement."},
                           current.revision, require_review=True)
        current = store.get_wvs(uuid)
        self.assertEqual((current.executive_assessment, current.assessment_stale, current.ai_drafted),
                         ("Posted replacement.", True, True))

        store.update_draft(uuid, {"executive_assessment": ""}, current.revision,
                           require_review=True)
        current = store.get_wvs(uuid)
        self.assertEqual((current.executive_assessment, current.assessment_stale, current.ai_drafted),
                         ("", False, False))

        store.update_draft(uuid, {"executive_assessment": "Reviewed replacement."},
                           current.revision, require_review=True)
        current = store.get_wvs(uuid)
        self.assertEqual((current.executive_assessment, current.assessment_stale, current.ai_drafted),
                         ("Reviewed replacement.", True, False))

    def test_metadata_and_normalized_assessment_edits_preserve_stale(self):
        uuid = store.create_draft(fixtures._data(
            executive_assessment="First line\nSecond line", assessment_stale=True, ai_drafted=True))
        current = store.get_wvs(uuid)
        for changes in ({"title": "Renamed", "author": "Reviewer", "audience": "IR"},
                        {"executive_assessment": "\r\nFirst line\r\nSecond line\r\n"}):
            with self.subTest(changes=changes):
                store.update_draft(uuid, changes, current.revision, require_review=False)
                current = store.get_wvs(uuid)
                self.assertEqual((current.assessment_stale, current.ai_drafted), (True, True))

    def test_require_review_is_keyword_only_and_preserves_update_guards(self):
        uuid = store.create_draft(fixtures._data(assessment_stale=True, ai_drafted=True))
        current = store.get_wvs(uuid)
        with self.assertRaises(TypeError):
            store.update_draft(uuid, {}, current.revision, True)
        for changes in ({"assessment_stale": False}, {"ai_drafted": False}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                store.update_draft(uuid, changes, current.revision, require_review=True)
        with self.assertRaises(store.WVSStateChanged):
            store.update_draft(uuid, {"title": "Late"}, "outdated", require_review=True)
        self.misp.update_object.assert_not_called()

        store.submit(uuid, current.revision)
        pending = store.get_wvs(uuid)
        self.misp.update_object.reset_mock()
        with self.assertRaisesRegex(ValueError, "draft"):
            store.update_draft(uuid, {"title": "Late"}, pending.revision, require_review=True)
        self.misp.update_object.assert_not_called()

    def test_both_approval_paths_require_explicit_confirmation_of_stale_assessment(self):
        for approve in (store.approve_draft, store.approve_reviewed):
            with self.subTest(path=approve.__name__):
                uuid = store.create_draft(fixtures._data(assessment_stale=True))
                if approve is store.approve_reviewed:
                    store.submit(uuid, store.get_wvs(uuid).revision)
                current = store.get_wvs(uuid)
                self.misp.update_object.reset_mock()
                for kwargs in ({}, {"confirm_stale": False}, {"confirm_stale": "true"}, {"confirm_stale": 1}):
                    with self.assertRaisesRegex(ValueError, "out-of-date"):
                        approve(uuid, current.revision, **kwargs)
                self.misp.update_object.assert_not_called()
                with mock.patch.object(store.aggregation, "build_snapshot") as build:
                    self.assertEqual(approve(uuid, current.revision, confirm_stale=True), uuid)
                    build.assert_not_called()
                approved = store.get_wvs(uuid)
                self.assertEqual(approved.review_state, "approved")
                self.assertTrue(approved.assessment_stale)
                self.assertEqual(approved.snapshot, current.snapshot)
                self.assertEqual(approved.executive_assessment, current.executive_assessment)
        self.misp.publish.assert_not_called()

    def test_confirmation_does_not_override_other_approval_guards(self):
        uuid = store.create_draft(fixtures._data(assessment_stale=True))
        current = store.get_wvs(uuid)
        with self.assertRaises(store.WVSStateChanged):
            store.approve_draft(uuid, "outdated", confirm_stale=True)
        with self.assertRaisesRegex(ValueError, "pending-review"):
            store.approve_reviewed(uuid, current.revision, confirm_stale=True)
        with Flask(__name__).app_context():
            g.misp_user = {"email": "analyst@example.org", "Role": {"perm_publish": False}}
            with self.assertRaises(PermissionError):
                store.approve_draft(uuid, current.revision, confirm_stale=True)
        tag = next(tag for tag in self.backend.event.tags if tag.name.startswith("tlp:"))
        tag.name = "tlp:clear"
        with self.assertRaisesRegex(ValueError, "classification"):
            store.approve_draft(uuid, current.revision, confirm_stale=True)
        self.misp.update_object.assert_not_called()
        self.misp.publish.assert_not_called()

    def test_delete_uses_native_nonpublisher_permission_and_only_selected_event(self):
        other_uuid = store.create_draft(fixtures._data(title="Other WVS"))
        other = self.backend.event
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        source_uuid = draft.snapshot["advisories"][0]["uuid"]
        source = type(other)()
        source.uuid = source_uuid
        source.info = "Source advisory"
        events = {other_uuid: other, uuid: self.backend.event, source_uuid: source}
        untouched = {uid: events[uid].to_json() for uid in (other_uuid, source_uuid)}

        def get_event(target, pythonify):
            self.assertTrue(pythonify)
            if target not in events:
                return {"errors": (404, "not found")}
            return deepcopy(events[target])

        def delete_event(target):
            del events[target]
            return {}

        self.misp.get_event.side_effect = get_event
        self.misp.delete_event.side_effect = delete_event
        with Flask(__name__).app_context():
            self.backend.sso.return_value = True
            g.misp_user = {"email": "another.analyst@example.org", "Role": {"perm_publish": False}}
            store.misp_session.current_user_email.return_value = g.misp_user["email"]
            self.assertNotEqual(draft.creator, g.misp_user["email"])
            self.assertEqual(store.delete_draft(uuid, draft.revision), uuid)
        self.misp.delete_event.assert_called_once_with(uuid)
        self.audit.assert_called_with("delete", "weekly_vulnerability_summary", entity_id=uuid,
                                      entity_label=draft.wvs_id)
        self.assertIsNone(store.get_wvs(uuid))
        self.assertEqual({uid: event.to_json() for uid, event in events.items()}, untouched)

    def test_delete_refuses_missing_actor_revision_and_wrong_product_identity(self):
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        with self.assertRaises(store.WVSStateChanged):
            store.delete_draft(uuid, None)
        with self.assertRaisesRegex(RuntimeError, "not found"):
            store.delete_draft("42", draft.revision)
        self.backend.sso.return_value = True
        with self.assertRaises(PermissionError):
            store.delete_draft(uuid, draft.revision)
        self.backend.sso.return_value = False
        self.misp.get_event.side_effect = lambda *args, **kwargs: deepcopy(self.backend.event)
        with self.assertRaisesRegex(ValueError, "UUID"):
            store.delete_draft(draft.snapshot["advisories"][0]["uuid"], draft.revision)
        self.backend.event.objects.clear()
        self.backend.event.tags.clear()
        with self.assertRaisesRegex(RuntimeError, "not found"):
            store.delete_draft(uuid, draft.revision)
        self.misp.delete_event.assert_not_called()

    def test_delete_rejects_all_non_draft_states(self):
        for transition in (store.submit, store.reject, store.approve_draft):
            with self.subTest(transition=transition.__name__):
                uuid = store.create_draft(fixtures._data())
                transition(uuid, store.get_wvs(uuid).revision)
                report = store.get_wvs(uuid)
                with self.assertRaisesRegex(ValueError, "drafts"):
                    store.delete_draft(uuid, report.revision)
        self.misp.delete_event.assert_not_called()

    def test_delete_propagates_refusal_and_rejects_silent_failure(self):
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        self.audit.reset_mock()
        self.misp.delete_event.return_value = {"errors": (403, "refused")}
        with self.assertRaisesRegex(RuntimeError, "refused"):
            store.delete_draft(uuid, draft.revision)
        self.misp.delete_event.return_value = {}
        with self.assertRaisesRegex(store.WVSUpdateError, "deletion could not be verified"):
            store.delete_draft(uuid, draft.revision)
        self.assertEqual(store.get_wvs(uuid), draft)
        self.audit.assert_not_called()

    def test_audit_records_verified_lifecycle_actions_without_report_contents(self):
        uuid = store.create_draft(fixtures._data(title="Restricted title"))
        original = store.get_wvs(uuid)

        def update(action, *args, **kwargs):
            action(uuid, *args, store.get_wvs(uuid).revision, **kwargs)

        update(store.update_draft, {"executive_assessment": "Restricted narrative"})
        draft = store.get_wvs(uuid)
        with mock.patch.object(store.aggregation, "build_snapshot", return_value=draft.snapshot):
            update(store.refresh_draft, start=draft.period_start, end=draft.period_end)
        update(store.submit)
        update(store.return_for_refinement)
        update(store.reject, reason="Restricted feedback")
        update(store.reopen)
        update(store.submit)
        update(store.approve_reviewed)
        self.assertEqual(self.audit.call_args_list, [
            mock.call(action, "weekly_vulnerability_summary", entity_id=uuid, entity_label=original.wvs_id)
            for action in ("create", "update", "refresh", "submit", "return-for-refinement",
                           "reject", "reopen", "submit", "approve")
        ])
        self.misp.publish.assert_not_called()

    def test_audit_sink_failure_does_not_invalidate_verified_write(self):
        self.audit.side_effect = RuntimeError("audit unavailable")
        with self.assertLogs(store.audit.logger, "ERROR") as logs:
            uuid = store.create_draft(fixtures._data())
        self.assertIn("Could not audit the create of WVS-001", logs.output[0])
        self.assertEqual(store.get_wvs(uuid).review_state, "draft")

    def test_same_timestamp_reverts_do_not_revive_stale_forms(self):
        for revert in ("workflow", "edit"):
            with self.subTest(revert=revert):
                uuid = store.create_draft(fixtures._data())
                self.backend.event.timestamp = datetime(2026, 12, 24, tzinfo=timezone.utc)
                timestamp = self.backend.event.timestamp
                original = store.get_wvs(uuid)
                if revert == "workflow":
                    store.submit(uuid, original.revision)
                    middle = store.get_wvs(uuid)
                    store.return_for_refinement(uuid, middle.revision)
                else:
                    store.update_draft(uuid, {"title": "Temporary"}, original.revision)
                    middle = store.get_wvs(uuid)
                    store.update_draft(uuid, {"title": original.title}, middle.revision)
                restored = store.get_wvs(uuid)
                self.assertEqual(self.backend.event.timestamp, timestamp)
                self.assertEqual(restored, SimpleNamespace(**(vars(original) | {"revision": restored.revision})))
                self.assertEqual(len({original.revision, middle.revision, restored.revision}), 3)
                self.misp.update_object.reset_mock()
                for stale in (original.revision, middle.revision):
                    with self.assertRaises(store.WVSStateChanged):
                        store.update_draft(uuid, {"title": "Late edit"}, stale)
                    with self.assertRaises(store.WVSStateChanged):
                        store.approve_draft(uuid, stale)
                    with self.assertRaises(store.WVSStateChanged):
                        store.delete_draft(uuid, stale)
                self.misp.update_object.assert_not_called()
                self.misp.delete_event.assert_not_called()

    def test_list_rereads_changed_event_without_invalidating_other_event(self):
        other_uuid = store.create_draft(fixtures._data(title="Other draft"))
        other = store.get_wvs(other_uuid)
        other_event = deepcopy(self.backend.event)
        uuid = store.create_draft(fixtures._data())
        original = store.get_wvs(uuid)
        store.submit(uuid, original.revision)
        pending = store.get_wvs(uuid)
        stale_search_event = deepcopy(self.backend.event)
        store.return_for_refinement(uuid, pending.revision)
        restored = store.get_wvs(uuid)
        get_event = self.misp.get_event.side_effect
        self.misp.get_event.side_effect = lambda uid, pythonify: (
            deepcopy(other_event) if uid == other_uuid else get_event(uid, pythonify))
        self.misp.search.return_value = [other_event, stale_search_event]
        self.misp.get_event.reset_mock()
        found = {report.uuid: report for report in store.list_wvs("draft")}
        self.assertEqual(found, {uuid: restored, other_uuid: other})
        self.misp.get_event.assert_called_once_with(uuid, pythonify=True)
        self.assertEqual(store.get_wvs(other_uuid).revision, other.revision)

    def test_prior_process_revision_does_not_revive_after_restart(self):
        uuid = store.create_draft(fixtures._data())
        previous = store.get_wvs(uuid)
        with mock.patch.multiple(store, _revision_process="new process", _revision_generations={}):
            current = store.get_wvs(uuid)
            self.assertNotEqual(current.revision, previous.revision)
            with self.assertRaises(store.WVSStateChanged):
                store.update_draft(uuid, {"title": "Old form"}, previous.revision)
            store.update_draft(uuid, {"title": "Current form"}, current.revision)

    def test_reads_cannot_pair_pre_write_state_with_post_write_generation(self):
        uuid = store.create_draft(fixtures._data())
        original = store.get_wvs(uuid)
        first_read_ready = Event()
        release_read = Event()
        writer_started = Event()
        get_event = self.misp.get_event.side_effect

        def pause_first_read(uid, pythonify):
            snapshot = get_event(uid, pythonify)
            if not first_read_ready.is_set():
                first_read_ready.set()
                if not release_read.wait(5):
                    raise AssertionError("Reader was not released")
            return snapshot

        def write():
            writer_started.set()
            return store.update_draft(uuid, {"title": "Changed"}, original.revision)

        self.misp.get_event.side_effect = pause_first_read
        with ThreadPoolExecutor(max_workers=2) as pool:
            reader = pool.submit(store.get_wvs, uuid)
            try:
                self.assertTrue(first_read_ready.wait(5))
                writer = pool.submit(write)
                self.assertTrue(writer_started.wait(5))
                self.misp.update_object.assert_not_called()
            finally:
                release_read.set()
            self.assertEqual(reader.result(timeout=5), original)
            self.assertEqual(writer.result(timeout=5), uuid)
        changed = store.get_wvs(uuid)
        self.assertEqual(changed.title, "Changed")
        self.assertNotEqual(changed.revision, original.revision)

    def test_approval_races_edit_and_delete_with_only_the_first_write_succeeding(self):
        for competitor in ("edit", "delete"):
            for first in ("approve", competitor):
                with self.subTest(competitor=competitor, first=first):
                    self._assert_approval_race(competitor, first)

    def _assert_approval_race(self, competitor, first):
        uuid = store.create_draft(fixtures._data())
        original = store.get_wvs(uuid)
        entered_write = Event()
        release_write = Event()
        second_started = Event()
        deleted = Event()
        get_event = self.backend._get_event

        def pause_first_write():
            if not entered_write.is_set():
                entered_write.set()
                if not release_write.wait(5):
                    raise AssertionError("Writer was not released")

        def update_object(obj):
            pause_first_write()
            return self.backend._update_object(obj)

        def delete_event(target):
            self.assertEqual(target, uuid)
            pause_first_write()
            deleted.set()
            return {}

        def lookup(target, pythonify):
            if deleted.is_set():
                return {"errors": (404, "not found")}
            return get_event(target, pythonify)

        operations = {
            "approve": lambda: store.approve_draft(uuid, original.revision),
            "edit": lambda: store.update_draft(uuid, {"title": "Competing edit"}, original.revision),
            "delete": lambda: store.delete_draft(uuid, original.revision),
        }
        second = competitor if first == "approve" else "approve"

        def compete():
            second_started.set()
            return operations[second]()

        self.misp.get_event.side_effect = lookup
        self.misp.update_object.side_effect = update_object
        self.misp.delete_event.side_effect = delete_event
        self.audit.reset_mock()
        self.misp.update_object.reset_mock()
        self.misp.delete_event.reset_mock()
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                leader = pool.submit(operations[first])
                try:
                    self.assertTrue(entered_write.wait(5))
                    follower = pool.submit(compete)
                    self.assertTrue(second_started.wait(5))
                finally:
                    release_write.set()
                self.assertEqual(leader.result(timeout=5), uuid)
                if first == "delete":
                    with self.assertRaisesRegex(RuntimeError, "not found"):
                        follower.result(timeout=5)
                else:
                    with self.assertRaises(store.WVSStateChanged):
                        follower.result(timeout=5)
            action = "update" if first == "edit" else first
            self.audit.assert_called_once_with(action, "weekly_vulnerability_summary", entity_id=uuid,
                                               entity_label=original.wvs_id)
            self.assertEqual(self.misp.update_object.call_count, int(first != "delete"))
            self.assertEqual(self.misp.delete_event.call_count, int(first == "delete"))
            final = store.get_wvs(uuid)
            if first == "approve":
                self.assertEqual((final.review_state, final.title), ("approved", original.title))
            elif first == "edit":
                self.assertEqual((final.review_state, final.title), ("draft", "Competing edit"))
            else:
                self.assertIsNone(final)
        finally:
            self.misp.get_event.side_effect = self.backend._get_event
            self.misp.update_object.side_effect = self.backend._update_object
            self.misp.delete_event.side_effect = None

    def test_submit_blocks_on_failed_or_silent_workflow_tag_write(self):
        for reply in ({"errors": "refused"}, {}):
            with self.subTest(reply=reply):
                uuid = store.create_draft(fixtures._data())
                revision = store.get_wvs(uuid).revision
                self.audit.reset_mock()
                tag = self.misp.tag.side_effect
                self.misp.tag.side_effect = lambda *args, **kwargs: reply
                try:
                    with self.assertRaises(store.WVSUpdateError):
                        store.submit(uuid, revision)
                finally:
                    self.misp.tag.side_effect = tag
                with self.assertRaisesRegex(ValueError, "workflow"):
                    store.get_wvs(uuid)
                self.audit.assert_not_called()
        self.misp.delete_event.assert_not_called()
        self.misp.publish.assert_not_called()
