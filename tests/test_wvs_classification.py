"""WVS classification changes against isolated, in-memory MISP fixtures."""

import unittest
from copy import deepcopy
from datetime import date
from unittest import mock

from tests import test_wvs_store as fixtures
from webapp.weekly_vulnerability_summary import store


class Classification(unittest.TestCase):
    def setUp(self):
        self.backend = fixtures.EventStorage()
        self.addCleanup(self.backend.doCleanups)
        self.backend.setUp()
        self.audit = self.enterContext(mock.patch.object(store.audit, "record"))
        self.misp = self.backend.misp
        self.misp.tag.side_effect = lambda event, name, local=False: self.backend._tag(
            getattr(event, "uuid", event), name, local=local)
        self.misp.untag.side_effect = self._untag

    def _untag(self, uuid, name):
        self.assertEqual(getattr(uuid, "uuid", uuid), self.backend.event.uuid)
        tags = self.backend.event.tags
        tags[:] = [tag for tag in tags if tag.name != name]
        return {}

    def _refresh(self, draft, tlp):
        return store.refresh_draft(draft.uuid, draft.revision, start=draft.period_start,
                                   end=draft.period_end, tlp=tlp)

    def _mock_independent_creation(self):
        original = self.backend.event

        def add_event(event, pythonify):
            self.backend._add_event(event, pythonify)
            self.backend.event.id = "43"
            return deepcopy(self.backend.event)

        def get_event(uuid, pythonify):
            return deepcopy(original) if uuid == original.uuid else self.backend._get_event(uuid, pythonify)

        def add_object(uuid, obj):
            self.assertEqual(uuid, self.backend.event.uuid)
            return self.backend._add_object(self.backend.event.id, obj)

        self.misp.add_event.side_effect = add_event
        self.misp.get_event.side_effect = get_event
        self.misp.add_object.side_effect = add_object
        store._reserve_id.return_value = "WVS-002"
        return original

    def test_new_draft_title_and_author_defaults(self):
        periods = ((date(2026, 12, 7), date(2026, 12, 13), "7–13 December 2026"),
                   (date(2026, 12, 7), date(2026, 12, 7), "7 December 2026"),
                   (date(2026, 11, 30), date(2026, 12, 6), "30 November–6 December 2026"),
                   (date(2025, 12, 29), date(2026, 1, 4), "29 December 2025–4 January 2026"))
        brands = ((" Team ", "Company", "Team"), (" ", " Company ", "Company"),
                  ("", "", "CTI"), (None, " ", "CTI"))
        for (start, end, label), (department, company, author) in zip(periods, brands, strict=True):
            with self.subTest(label=label), mock.patch.multiple(store.config, BRAND_DEPARTMENT=department,
                                                                BRAND_COMPANY=company):
                data = fixtures._data(period_start=start, period_end=end, snapshot=fixtures._sized_snapshot(0))
                del data["title"], data["author"]
                report = store.get_wvs(store.create_draft(data))
                self.assertEqual(report.title, f"Weekly Vulnerability Summary — {label}")
                self.assertEqual(report.author, author)
                self.assertEqual(report.creator, "analyst@example.org")
                store.update_draft(report.uuid, {"title": "Custom", "author": "Manual"}, report.revision)
                edited = store.get_wvs(report.uuid)
                self.assertEqual((edited.title, edited.author), ("Custom", "Manual"))

    def test_confirmed_saved_downgrade_starts_a_fresh_independent_draft(self):
        uuid = store.create_draft(fixtures._data(title="Restricted title", author="Original author",
                                               methodology="Original methodology", assessment_stale=True,
                                               ai_drafted=True))
        store.reject(uuid, store.get_wvs(uuid).revision, "Internal feedback")
        store.reopen(uuid, store.get_wvs(uuid).revision)
        original = store.get_wvs(uuid)
        self.assertEqual(original.rejection_reason, "Internal feedback")
        self._mock_independent_creation()
        store.misp_session.current_user_email.return_value = "new.creator@example.org"
        with mock.patch.object(store.misp_store, "list_veas", return_value=[]) as sources, \
                mock.patch.multiple(store.config, BRAND_DEPARTMENT="Team", BRAND_COMPANY="Company"):
            new_uuid = store.create_lower_tlp_draft(uuid, original.revision, "amber", confirmed=True)
            sources.assert_called_once_with(strict=True)
        lowered = store.get_wvs(new_uuid)
        self.assertNotEqual(lowered.uuid, original.uuid)
        self.assertEqual(lowered.wvs_id, "WVS-002")
        self.assertEqual((lowered.period_start, lowered.period_end), (original.period_start, original.period_end))
        self.assertEqual(lowered.tlp, "amber")
        self.assertEqual(lowered.title, "Weekly Vulnerability Summary — 7–13 December 2026")
        self.assertEqual((lowered.author, lowered.creator), ("Team", "new.creator@example.org"))
        self.assertEqual(lowered.review_state, "draft")
        self.assertEqual((lowered.audience, lowered.executive_assessment, lowered.rejection_reason,
                          lowered.approved_by), ("", "", "", ""))
        self.assertFalse(lowered.assessment_stale or lowered.ai_drafted)
        self.assertEqual(lowered.snapshot["advisories"], [])
        self.assertIn("TLP:AMBER", lowered.methodology)
        self.assertNotIn("Original methodology", lowered.methodology)
        self.assertFalse(getattr(self.backend.event, "extends_uuid", None))
        self.assertEqual(store.get_wvs(uuid), original)
        self.audit.assert_called_with("create-lower-tlp", "weekly_vulnerability_summary", entity_id=new_uuid,
                                      entity_label=lowered.wvs_id)
        self.misp.delete_event.assert_not_called()
        self.misp.publish.assert_not_called()

    def test_saved_downgrade_guards_block_generation_and_writes(self):
        uuid = store.create_draft(fixtures._data())
        original = store.get_wvs(uuid)
        wire = self.backend.event.to_json()
        self.misp.reset_mock()
        with mock.patch.object(store.aggregation, "build_snapshot") as build:
            with self.assertRaisesRegex(ValueError, "confirm"):
                store.create_lower_tlp_draft(uuid, original.revision, "amber")
            with self.assertRaises(store.WVSStateChanged):
                store.create_lower_tlp_draft(uuid, "outdated", "amber", confirmed=True)
            with self.assertRaisesRegex(ValueError, "lower"):
                store.create_lower_tlp_draft(uuid, original.revision, "red", confirmed=True)
            self.backend.sso.return_value = True
            with self.assertRaises(PermissionError):
                store.create_lower_tlp_draft(uuid, original.revision, "amber", confirmed=True)
            self.backend.sso.return_value = False
            build.assert_not_called()
        self.assertEqual(self.backend.event.to_json(), wire)
        self.assertEqual({call[0] for call in self.misp.mock_calls}, {"get_event"})

    def test_saved_downgrade_refuses_non_draft_state_before_generation(self):
        for transition in (store.submit, store.reject, store.approve_draft):
            with self.subTest(transition=transition.__name__):
                uuid = store.create_draft(fixtures._data())
                transition(uuid, store.get_wvs(uuid).revision)
                original = store.get_wvs(uuid)
                self.misp.reset_mock()
                with mock.patch.object(store.aggregation, "build_snapshot") as build:
                    with self.assertRaisesRegex(ValueError, "drafts"):
                        store.create_lower_tlp_draft(uuid, original.revision, "amber", confirmed=True)
                    build.assert_not_called()
                self.assertEqual(store.get_wvs(uuid), original)
                self.assertEqual({call[0] for call in self.misp.mock_calls}, {"get_event"})

    def test_saved_downgrade_source_failure_or_duplicate_identifier_does_not_create_event(self):
        uuid = store.create_draft(fixtures._data())
        original = store.get_wvs(uuid)
        wire = self.backend.event.to_json()
        self.misp.reset_mock()
        with mock.patch.object(store.misp_store, "list_veas", side_effect=RuntimeError("incomplete VEA read")):
            with self.assertRaisesRegex(RuntimeError, "incomplete VEA read"):
                store.create_lower_tlp_draft(uuid, original.revision, "amber", confirmed=True)
        with mock.patch.object(store.misp_store, "list_veas", return_value=[]):
            with self.assertRaisesRegex(RuntimeError, "distinct WVS identifier"):
                store.create_lower_tlp_draft(uuid, original.revision, "amber", confirmed=True)
        self.assertEqual(self.backend.event.to_json(), wire)
        self.assertEqual({call[0] for call in self.misp.mock_calls}, {"get_event"})

    def test_misdirected_creation_never_targets_original_or_unrelated_event(self):
        for failure in ("create-original", "create-unrelated", "read-original", "read-unrelated"):
            with self.subTest(failure=failure):
                uuid = store.create_draft(fixtures._data())
                revision = store.get_wvs(uuid).revision
                original = self._mock_independent_creation()
                original_wire = original.to_json()
                unrelated = deepcopy(original)
                unrelated.uuid = fixtures._sample()["advisories"][0]["uuid"]
                unrelated_wire = unrelated.to_json()
                self.misp.reset_mock()
                target = original if failure.endswith("original") else unrelated
                if failure.startswith("create"):
                    self.misp.add_event.side_effect = lambda *args, **kwargs: deepcopy(target)
                else:
                    self.misp.get_event.side_effect = lambda uid, pythonify: deepcopy(
                        original if uid == uuid else target)
                with mock.patch.object(store.misp_store, "list_veas", return_value=[]):
                    with self.assertRaisesRegex(RuntimeError, "independent WVS event"):
                        store.create_lower_tlp_draft(uuid, revision, "amber", confirmed=True)
                self.misp.tag.assert_not_called()
                self.misp.add_object.assert_not_called()
                self.misp.add_event_report.assert_not_called()
                self.misp.delete_event.assert_not_called()
                self.assertEqual(original.to_json(), original_wire)
                self.assertEqual(unrelated.to_json(), unrelated_wire)
                self.misp.add_event.side_effect = self.backend._add_event
                self.misp.get_event.side_effect = self.backend._get_event
                self.misp.add_object.side_effect = self.backend._add_object
                store._reserve_id.return_value = "WVS-001"

    def test_first_independent_read_transport_failure_only_cleans_a_verified_empty_event(self):
        for outcome in ("empty", "delete-refused", "original", "unrelated", "wrong-id", "nonempty",
                        "uncertain", "retry-timeout"):
            with self.subTest(outcome=outcome):
                uuid = store.create_draft(fixtures._data())
                revision = store.get_wvs(uuid).revision
                original = self._mock_independent_creation()
                original_wire = original.to_json()
                unrelated = deepcopy(original)
                unrelated.uuid = fixtures._sample()["advisories"][0]["uuid"]
                unrelated_wire = unrelated.to_json()
                get_event = self.misp.get_event.side_effect
                error = TimeoutError("initial independent event read timed out")
                new_reads = []

                def read_candidate(uid, pythonify):
                    if uid == uuid:
                        return get_event(uid, pythonify)
                    new_reads.append(uid)
                    if len(new_reads) == 1:
                        raise error
                    if outcome == "retry-timeout":
                        raise TimeoutError("verification also timed out")
                    if outcome == "original":
                        return deepcopy(original)
                    if outcome == "unrelated":
                        return deepcopy(unrelated)
                    if outcome == "uncertain":
                        return {"errors": (503, "unavailable")}
                    candidate = get_event(uid, pythonify)
                    if outcome == "wrong-id":
                        candidate.id = "44"
                    elif outcome == "nonempty":
                        candidate.add_attribute("text", "Content was added by another process")
                    return candidate

                self.misp.reset_mock()
                self.audit.reset_mock()
                self.misp.get_event.side_effect = read_candidate
                if outcome == "delete-refused":
                    self.misp.delete_event.return_value = {"errors": (403, "refused")}
                with mock.patch.object(store.misp_store, "list_veas", return_value=[]):
                    with self.assertRaises(TimeoutError) as failure:
                        store.create_lower_tlp_draft(uuid, revision, "amber", confirmed=True)
                self.assertIs(failure.exception, error)
                new_uuid = self.backend.event.uuid
                self.assertNotIn(new_uuid, (uuid, unrelated.uuid))
                self.assertEqual(new_reads, [new_uuid, new_uuid])
                if outcome in ("empty", "delete-refused"):
                    self.misp.delete_event.assert_called_once_with(new_uuid)
                else:
                    self.misp.delete_event.assert_not_called()
                self.misp.tag.assert_not_called()
                self.misp.add_object.assert_not_called()
                self.misp.add_event_report.assert_not_called()
                self.audit.assert_not_called()
                self.assertEqual(original.to_json(), original_wire)
                self.assertEqual(unrelated.to_json(), unrelated_wire)
                self.misp.add_event.side_effect = self.backend._add_event
                self.misp.get_event.side_effect = self.backend._get_event
                self.misp.add_object.side_effect = self.backend._add_object
                self.misp.delete_event.return_value = {}
                store._reserve_id.return_value = "WVS-001"

    def test_partial_downgrade_cleans_only_the_verified_new_event(self):
        for failure in ("object", "report", "silent-report"):
            with self.subTest(failure=failure):
                uuid = store.create_draft(fixtures._data())
                revision = store.get_wvs(uuid).revision
                original = self._mock_independent_creation()
                original_wire = original.to_json()
                self.misp.reset_mock()
                self.audit.reset_mock()
                if failure == "object":
                    self.misp.add_object.side_effect = RuntimeError("write refused")
                elif failure == "report":
                    self.misp.add_event_report.side_effect = RuntimeError("write refused")
                else:
                    self.misp.add_event_report.side_effect = lambda *args, **kwargs: {}
                with mock.patch.object(store.misp_store, "list_veas", return_value=[]):
                    with self.assertRaises((RuntimeError, ValueError)):
                        store.create_lower_tlp_draft(uuid, revision, "amber", confirmed=True)
                self.assertNotEqual(self.backend.event.uuid, uuid)
                self.misp.delete_event.assert_called_once_with(self.backend.event.uuid)
                self.audit.assert_not_called()
                self.assertEqual(original.to_json(), original_wire)
                self.misp.add_event.side_effect = self.backend._add_event
                self.misp.get_event.side_effect = self.backend._get_event
                self.misp.add_object.side_effect = self.backend._add_object
                self.misp.add_event_report.side_effect = self.backend._add_report
                store._reserve_id.return_value = "WVS-001"

    def test_misdirected_cleanup_readback_never_deletes_the_returned_event(self):
        uuid = store.create_draft(fixtures._data())
        revision = store.get_wvs(uuid).revision
        original = self._mock_independent_creation()
        original_wire = original.to_json()
        unrelated = deepcopy(original)
        unrelated.uuid = fixtures._sample()["advisories"][0]["uuid"]
        unrelated_wire = unrelated.to_json()
        get_event = self.misp.get_event.side_effect

        def misdirect_after_report(uid, pythonify):
            if uid != uuid and self.backend.event.event_reports:
                return deepcopy(unrelated)
            return get_event(uid, pythonify)

        self.misp.get_event.side_effect = misdirect_after_report
        with mock.patch.object(store.misp_store, "list_veas", return_value=[]), \
                self.assertLogs(store.logger, "WARNING") as logs, self.assertRaisesRegex(RuntimeError, "verify"):
            store.create_lower_tlp_draft(uuid, revision, "amber", confirmed=True)
        self.assertIn("Skipping cleanup of unverified WVS event", logs.output[0])
        self.misp.delete_event.assert_not_called()
        self.assertEqual(original.to_json(), original_wire)
        self.assertEqual(unrelated.to_json(), unrelated_wire)

    def test_confirmed_unsaved_downgrade_rebuilds_with_only_allowed_metadata(self):
        draft = fixtures._data(title="Editable title", author="Editable author", audience="SOC, IR",
                               methodology="Restricted source methodology", assessment_stale=True,
                               ai_drafted=True, ai_output="restricted",
                               rejection_reason="restricted", arbitrary="restricted")
        original = deepcopy(draft)
        fresh = fixtures._sized_snapshot(0)
        with mock.patch.object(store.aggregation, "build_snapshot", return_value=fresh) as build:
            lowered = store.regenerate_unsaved_downgrade(draft, "amber", confirmed=True)
            build.assert_called_once_with(draft["period_start"], draft["period_end"], "amber")
        retained = {key: draft[key] for key in ("period_start", "period_end", "title", "author", "audience")}
        methodology = lowered["methodology"]
        self.assertIn("2026-12-07 through 2026-12-13", methodology)
        self.assertIn("eligible for TLP:AMBER.", methodology)
        self.assertNotIn(draft["methodology"], methodology)
        self.assertEqual(lowered, dict(retained, tlp="amber", snapshot=fresh, methodology=methodology,
                                       executive_assessment="", assessment_stale=False, ai_drafted=False))
        self.assertEqual(draft, original)
        self.assertEqual(self.misp.mock_calls, [])
        self.audit.assert_not_called()

        uuid = store.create_draft(lowered)
        saved = store.get_wvs(uuid)
        self.assertEqual(saved.methodology, methodology)
        self.assertIn(methodology, self.backend.event.event_reports[0].content)
        with mock.patch.object(store.aggregation, "build_snapshot", return_value=fresh):
            store.refresh_draft(uuid, saved.revision, start=date(2026, 12, 8), end=saved.period_end)
            shifted = store.get_wvs(uuid)
            self.assertIn("2026-12-08 through 2026-12-13", shifted.methodology)
            self.assertNotIn(methodology, self.backend.event.event_reports[0].content)
            self._refresh(shifted, "amber+strict")
        tightened = store.get_wvs(uuid)
        markdown = self.backend.event.event_reports[0].content
        self.assertIn(tightened.methodology, markdown)
        self.assertIn("eligible for TLP:AMBER+STRICT.", tightened.methodology)
        self.assertNotIn("eligible for TLP:AMBER.", markdown)

    def test_first_save_generates_missing_methodology_and_approval_freezes_it(self):
        data = fixtures._data()
        del data["methodology"]
        uuid = store.create_draft(data)
        saved = store.get_wvs(uuid)
        self.assertIn("eligible for TLP:AMBER+STRICT.", saved.methodology)
        self.assertIn(saved.methodology, self.backend.event.event_reports[0].content)
        store.approve_draft(uuid, saved.revision)
        approved = store.get_wvs(uuid)
        self.assertEqual(approved.methodology, saved.methodology)
        wire = self.backend.event.to_json()
        with mock.patch.object(store.aggregation, "build_snapshot") as build:
            with self.assertRaisesRegex(ValueError, "locked"):
                self._refresh(approved, "red")
            build.assert_not_called()
        self.assertEqual(self.backend.event.to_json(), wire)

    def test_unsaved_downgrade_cancellation_and_failure_leave_input_unchanged(self):
        draft = fixtures._data(assessment_stale=True, ai_drafted=True)
        original = deepcopy(draft)
        with mock.patch.object(store.aggregation, "build_snapshot", side_effect=RuntimeError("read failed")) as build:
            for confirmed in (False, "true", 1):
                with self.assertRaisesRegex(ValueError, "confirm"):
                    store.regenerate_unsaved_downgrade(draft, "amber", confirmed=confirmed)
            for tlp in ("amber+strict", "red", "invalid"):
                with self.assertRaises(ValueError):
                    store.regenerate_unsaved_downgrade(draft, tlp, confirmed=True)
            build.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "read failed"):
                store.regenerate_unsaved_downgrade(draft, "amber", confirmed=True)
        self.assertEqual(draft, original)
        self.assertEqual(self.misp.mock_calls, [])

    def test_tightening_verifies_tags_before_storing_newly_eligible_evidence(self):
        uuid = store.create_draft(fixtures._data(tlp="amber", snapshot=fixtures._sized_snapshot(0)))
        draft = store.get_wvs(uuid)
        obj_uuid = self.backend.event.objects[0].uuid
        report_uuid = self.backend.event.event_reports[0].uuid

        def update_classified(obj):
            self.assertEqual([tag.name for tag in self.backend.event.tags if tag.name.startswith("tlp:")],
                             ["tlp:amber+strict"])
            return self.backend._update_object(obj)

        self.misp.update_object.side_effect = update_classified
        with mock.patch.object(store.aggregation, "build_snapshot", return_value=fixtures._sample()) as build:
            self.assertEqual(self._refresh(draft, "amber+strict"), uuid)
            build.assert_called_once_with(draft.period_start, draft.period_end, "amber+strict")
        updated = store.get_wvs(uuid)
        self.assertEqual((updated.wvs_id, updated.tlp), (draft.wvs_id, "amber+strict"))
        self.assertEqual(updated.snapshot, fixtures._sample())
        self.assertEqual(updated.executive_assessment, draft.executive_assessment)
        self.assertTrue(updated.assessment_stale)
        self.assertEqual(self.backend.event.objects[0].uuid, obj_uuid)
        self.assertEqual(self.backend.event.event_reports[0].uuid, report_uuid)
        self.audit.assert_called_with("tighten-tlp", "weekly_vulnerability_summary", entity_id=uuid,
                                      entity_label=updated.wvs_id)
        self.misp.publish.assert_not_called()

    def test_tightening_without_evidence_change_does_not_make_assessment_stale(self):
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        with mock.patch.object(store.aggregation, "build_snapshot", return_value=draft.snapshot):
            self._refresh(draft, "red")
        self.assertFalse(store.get_wvs(uuid).assessment_stale)

    def test_existing_conflicts_and_in_place_downgrade_are_blocked_before_generation(self):
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        with mock.patch.object(store.aggregation, "build_snapshot") as build:
            with self.assertRaisesRegex(ValueError, "lower TLP"):
                self._refresh(draft, "amber")
            self.backend.event.add_tag("TLP:RED")
            with self.assertRaisesRegex(ValueError, "classification"):
                self._refresh(draft, "red")
            build.assert_not_called()
        self.misp.update_object.assert_not_called()

    def test_silent_stricter_tag_attach_keeps_the_old_label_and_blocks_content(self):
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        self.misp.tag.side_effect = lambda *args, **kwargs: {}
        with mock.patch.object(store.aggregation, "build_snapshot", return_value=draft.snapshot):
            with self.assertRaises(store.WVSUpdateError):
                self._refresh(draft, "red")
        self.misp.untag.assert_not_called()
        self.misp.update_object.assert_not_called()
        self.misp.update_event_report.assert_not_called()
        self.assertEqual(store.get_wvs(uuid), draft)

    def test_conflicting_tag_after_silent_untag_blocks_content_and_future_reads(self):
        uuid = store.create_draft(fixtures._data())
        draft = store.get_wvs(uuid)
        self.misp.untag.side_effect = lambda *args, **kwargs: {}
        with mock.patch.object(store.aggregation, "build_snapshot", return_value=draft.snapshot):
            with self.assertRaises(store.WVSUpdateError):
                self._refresh(draft, "red")
        self.misp.update_object.assert_not_called()
        self.misp.update_event_report.assert_not_called()
        self.misp.delete_event.assert_not_called()
        with self.assertRaisesRegex(ValueError, "classification"):
            store.get_wvs(uuid)
