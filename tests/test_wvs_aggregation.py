"""Reporting scope and intelligence aggregation for the Weekly Vulnerability Summary."""

import unittest
from datetime import date, datetime
from types import SimpleNamespace
from unittest import mock

from core import asset_inventory
from webapp import misp_store
from webapp.weekly_vulnerability_summary import aggregation, snapshot

START = date(2024, 2, 26)
END = date(2024, 3, 3)


def _vea(**changes):
    fields = dict(uuid="8a98203f-047e-4680-868f-53d1b3d3f0e2", vea_id="VEA-00042", title="Gateway advisory",
                  review_state="approved", published=True, published_at=datetime(2024, 2, 29, 12), tlp="green",
                  cve_id="CVE-2024-12345", cve_baselines={}, cvss="9.8 CRITICAL", cwe="CWE-79",
                  observed_exploitation="Yes", cisa_kev="Yes", exploit_availability="PoC public",
                  affected_product="Gateway", exposure="", summary="Published analysis", threat_actor_interest="",
                  worst_case="", most_likely="", immediate_actions=[], source_reliability="", information_credibility="")
    return SimpleNamespace(**(fields | changes))


def _eligible(*advisories, tlp="green"):
    with mock.patch.object(misp_store, "list_veas", return_value=list(advisories)):
        return aggregation._eligible_advisories(START, END, tlp)


class AdvisorySelection(unittest.TestCase):
    def test_requires_both_approval_and_publication(self):
        published = _vea()
        for state in ("draft", "pending-review", "rejected"):
            with self.subTest(state=state):
                self.assertEqual(_eligible(_vea(review_state=state)), [])
        self.assertEqual(_eligible(_vea(published=False)), [])
        self.assertEqual(_eligible(published), [published])
    def test_last_publication_only_and_inclusive_utc_limits(self):
        for timestamp in ("2024-02-26T00:00:00", "2024-03-03T23:59:59.999999Z", "2024-03-04T00:30:00+01:00"):
            vea = _vea(published_at=datetime.fromisoformat(timestamp), created_at=datetime(2023, 10, 1))
            with self.subTest(timestamp=timestamp):
                self.assertEqual(_eligible(vea), [vea])
        for timestamp in (None, "2024-02-29", datetime(2024, 3, 4), datetime.fromisoformat("2024-02-26T00:00+01:00")):
            with self.subTest(timestamp=timestamp):
                vea = _vea(published_at=timestamp, created_at=datetime(2024, 2, 28), resent_at=datetime(2024, 2, 29))
                self.assertEqual(_eligible(vea), [])

    def test_tlp_is_checked_before_using_evidence(self):
        for report in misp_store.TLP_LEVELS:
            for source in (*misp_store.TLP_LEVELS, "TLP:WHITE", "amber-strict", "bad"):
                with self.subTest(report=report, source=source):
                    self.assertEqual(bool(_eligible(_vea(tlp=source), tlp=report)),
                                     misp_store._tlp_cleared(report, source))
        with mock.patch.object(misp_store, "list_veas") as read, self.assertRaises(ValueError):
            aggregation._eligible_advisories(START, END, "unrecognised")
        read.assert_not_called()

    def test_duplicate_events_are_counted_once_and_conflicting_revisions_abort(self):
        first = _vea()
        other = _vea(uuid="a669cd7a-798b-4a74-9076-9de09789e0e5")
        self.assertEqual(_eligible(other, first, _vea()), [first, other])
        with self.assertRaises(ValueError):
            _eligible(first, _vea(cvss="4.0"))

    def test_strict_read_and_empty_population(self):
        with mock.patch.object(misp_store, "list_veas", return_value=[]) as read:
            self.assertEqual(aggregation._eligible_advisories(START, END, "green"), [])
            read.assert_called_once_with(strict=True)
        for bad in (None, {}, {"errors": "failed"}):
            with mock.patch.object(misp_store, "list_veas", return_value=bad), self.assertRaises(RuntimeError):
                aggregation._eligible_advisories(START, END, "green")

    def test_strict_pagination_failure_is_not_an_empty_report(self):
        for pages in (({"errors": "failed"},), ([object()], {"errors": "failed"}), ([object()], [object()])):
            with self.subTest(pages=pages), mock.patch.object(misp_store, "_misp") as client, \
                    mock.patch.object(misp_store, "_SEARCH_PAGE_SIZE", 1), \
                    mock.patch.object(misp_store, "_SEARCH_MAX_PAGES", 2):
                client.return_value.search.side_effect = pages
                with self.assertRaises(RuntimeError):
                    aggregation._eligible_advisories(START, END, "green")


class Consolidation(unittest.TestCase):
    def test_metrics_use_unique_cves_and_never_fill_gaps_from_an_older_assessment(self):
        early = _vea()
        latest = _vea(uuid="a669cd7a-798b-4a74-9076-9de09789e0e5", published_at=datetime(2024, 3, 1),
                      cve_id="CVE-2024-12346, CVE-2024-12345, CVE-2024-12347", affected_product="Gateway, Server",
                      cve_baselines={"CVE-2024-12345": {"cvss": "3.1", "cisa_kev": "No"}})
        data = aggregation._consolidate(_eligible(latest, early))
        self.assertEqual(data, aggregation._consolidate(_eligible(early, latest)))
        revised, active, unknown = data["vulnerabilities"]
        self.assertEqual(revised["cvss"], 3.1)
        self.assertEqual(revised["exploitation"], "Unknown")
        self.assertEqual(revised["affected_products"], [])
        self.assertEqual(revised["weaknesses"], [])
        self.assertEqual(active["exploitation"], "Active")
        self.assertIsNone(unknown["cvss"])
        self.assertEqual(data["statistics"], {
            "advisory_count": 2, "advisories_without_cve_count": 0, "unique_cve_count": 3,
            "affected_product_count": 2, "actively_exploited_count": 1, "kev_listed_count": 1,
            "active_or_kev_count": 1, "severity_distribution": {"Critical": 1, "Low": 1, "Unknown": 1},
            "exploitation_distribution": {"Unknown": 2, "Active": 1},
            "product_counts": {"Gateway": 1, "Server": 1}, "weakness_counts": {"CWE-79": 1},
        })
    def test_latest_then_numeric_id_then_lowest_uuid(self):
        first = aggregation._advisory(_vea(vea_id="VEA-99999"))
        second = dict(first, uuid="a669cd7a-798b-4a74-9076-9de09789e0e5", vea_id="VEA-100000")
        for overrides, expected in (({"published_at": "2024-02-28T15:00:00Z"}, first), ({}, second),
                                    ({"vea_id": "VEA-99999"}, first), ({"vea_id": ""}, first)):
            other = second | overrides
            for sources in ([other, first], [first, other]):
                row = aggregation._references("CVE-2024-12345", sources)
                self.assertEqual(row["authoritative_advisory_id"], expected["uuid"])
                self.assertEqual(row["advisory_ids"], [first["uuid"], second["uuid"]])

    def test_only_link_sources_containing_the_cve_even_when_ids_are_missing(self):
        first = aggregation._advisory(_vea(vea_id="", cve_id="CVE-2024-12345, CVE-2024-54321"))
        other = aggregation._advisory(_vea(vea_id="", uuid="a669cd7a-798b-4a74-9076-9de09789e0e5"))
        grouped = aggregation._sources_by_cve([other, first])
        rows = {cve: aggregation._references(cve, sources) for cve, sources in grouped.items()}
        self.assertEqual(rows["CVE-2024-12345"]["advisory_ids"], [first["uuid"], other["uuid"]])
        self.assertEqual(rows["CVE-2024-54321"]["advisory_ids"], [first["uuid"]])
    def test_cve_less_sources_have_their_own_evidence_but_no_register_entry(self):
        source = aggregation._advisory(_vea(cve_id="vendor advisory only", tlp="TLP:WHITE"))
        self.assertEqual(source["cve_ids"], [])
        self.assertEqual(source["affected_product"], "Gateway")
        self.assertEqual(source["tlp"], "clear")
        self.assertEqual(source["published_at"], "2024-02-29T12:00:00+00:00")
        self.assertEqual(aggregation._sources_by_cve([source]), {})
        self.assertNotIn("summary", source)
    def test_normalised_cves_keep_first_valid_identifier_as_primary(self):
        source = _vea(cve_id="CVE-1, cve-2024-12345 / CVE-2024-0001, CVE-2024-12345; CVE-2024-123")
        self.assertEqual(aggregation._cve_ids(source), ["CVE-2024-12345", "CVE-2024-0001"])
        self.assertEqual(aggregation._cve_ids(_vea(cve_id=None, title="CVE-2024-12345")), [])


class Attribution(unittest.TestCase):
    def test_only_explicit_cwe_identifiers_are_attributed(self):
        vea = _vea(cwe="cwe-79: Cross-site scripting, CWE-20; CWE-79, notCWE-30, CWE-1X")
        self.assertEqual(aggregation._facts(vea, "CVE-2024-12345", primary=True)["weaknesses"],
                         ["CWE-79", "CWE-20"])
        self.assertEqual(aggregation._facts(vea, "CVE-2024-12346", primary=False)["weaknesses"], [])
        self.assertEqual(aggregation._weaknesses("Unknown"), [])
    def test_primary_product_labels_are_distinct_and_not_inferred(self):
        vea = _vea(affected_product=" Vendor Gateway, Vendor Server, vendor gateway, Unknown\nN/A")
        row = aggregation._facts(vea, "CVE-2024-12345", primary=True)
        self.assertEqual(row["affected_products"], ["Vendor Gateway", "Vendor Server"])
        self.assertEqual(aggregation._facts(vea, "CVE-2024-12346", primary=False)["affected_products"], [])
        self.assertEqual(aggregation._products(None), [])
    def test_kev_is_independent_and_secondary_kev_is_individually_attributed(self):
        primary = aggregation._facts(_vea(), "CVE-2024-12345", primary=True)
        self.assertEqual(primary["exploitation"], "Active")
        self.assertIs(primary["cisa_kev"], True)
        for value, expected in (("Yes", True), ("No", False), ("Unknown", None), (None, None)):
            with self.subTest(value=value):
                vea = _vea(cve_baselines={"CVE-2024-12346": {"cisa_kev": value}})
                row = aggregation._facts(vea, "CVE-2024-12346", primary=False)
                self.assertIs(row["cisa_kev"], expected)
                self.assertEqual(row["exploitation"], "KEV listed" if expected else "Unknown")
                self.assertIsNone(row["cvss"])
    def test_primary_exploitation_does_not_spread_to_other_cves(self):
        for observed, availability, status in (("Yes: observed", "PoC public", "Active"),
                                               ("No", "PoC public", "PoC public"),
                                               ("", "Weaponised", "Weaponised"),
                                               ("No", "None known", "None known"), ("", "unmapped", "Unknown")):
            with self.subTest(status=status):
                vea = _vea(observed_exploitation=observed, exploit_availability=availability, cisa_kev="No")
                self.assertEqual(aggregation._facts(vea, "CVE-2024-12345", primary=True)["exploitation"], status)
                self.assertEqual(aggregation._facts(vea, "CVE-2024-12346", primary=False)["exploitation"], "Unknown")
    def test_cvss_leading_value_and_unknown_are_distinct_from_zero(self):
        for value, score, label in ((0, 0, "None"), ("0.1", 0.1, "Low"), ("6.9", 6.9, "Medium"),
                                    ("7.0 (HIGH)", 7, "High"), ("10.0", 10, "Critical"), (None, None, "Unknown"),
                                    ("10.1", None, "Unknown"), ("-1", None, "Unknown"), ("N/A", None, "Unknown")):
            with self.subTest(value=value):
                row = aggregation._facts(_vea(cvss=value), "CVE-2024-12345", primary=True)
                self.assertEqual(row["cvss"], score)
                self.assertEqual(row["cvss_original"], "" if value is None else str(value))
                self.assertEqual(row["severity"], label)
        secondary = aggregation._facts(_vea(), "CVE-2024-12346", primary=False)
        self.assertIsNone(secondary["cvss"])
    def test_primary_uses_published_values_and_secondary_only_its_baseline(self):
        vea = _vea(cve_id="CVE-2024-12345, CVE-2024-12346", cve_baselines={
            "CVE-2024-12345": {"cvss": "5.0", "cisa_kev": "No"},
            "cve-2024-12346": {"cvss": "7.2", "cisa_kev": "No", "title": "not evidence"},
        })
        self.assertEqual(aggregation._evidence(vea, "CVE-2024-12345", primary=True),
                         {"cvss": "9.8 CRITICAL", "cisa_kev": "Yes"})
        self.assertEqual(aggregation._evidence(vea, "CVE-2024-12346", primary=False),
                         {"cvss": "7.2", "cisa_kev": "No"})
        for baselines in ({}, {"CVE-2024-12346": None}):
            vea.cve_baselines = baselines
            self.assertEqual(aggregation._evidence(vea, "CVE-2024-12346", primary=False), {})


class Inventory(unittest.TestCase):
    def test_disabled_failed_and_successful_zero_are_distinct(self):
        veas = [_vea()]
        rows = aggregation._consolidate(veas)["vulnerabilities"]
        with mock.patch.object(asset_inventory, "enabled", return_value=False) as enabled, \
                mock.patch.object(asset_inventory, "find", return_value=None) as find:
            self.assertEqual(aggregation._inventory(veas, rows),
                             {"status": "disabled", "matched_cve_count": None, "matches": []})
            find.assert_not_called()
            enabled.return_value = True
            self.assertEqual(aggregation._inventory(veas, rows),
                             {"status": "available", "matched_cve_count": 0, "matches": []})
            find.side_effect = asset_inventory.InventoryError("unavailable")
            self.assertEqual(aggregation._inventory(veas, rows),
                             {"status": "unavailable", "matched_cve_count": None, "matches": []})

    def test_lookup_failure_discards_partial_results_but_retains_recorded_evidence(self):
        veas = [_vea(affected_product="Gateway, Server", exposure="In the asset inventory: Server 10")]
        rows = aggregation._consolidate(veas)["vulnerabilities"]
        with mock.patch.object(asset_inventory, "enabled", return_value=True), \
                mock.patch.object(asset_inventory, "find", side_effect=[object(), asset_inventory.InventoryError()]):
            result = aggregation._inventory(veas, rows)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["matched_cve_count"], 1)
        self.assertEqual(result["matches"], [{"product": "Server", "cve_ids": ["CVE-2024-12345"], "origin": "recorded"}])
    def test_current_lookup_once_per_product_never_copies_asset_rows(self):
        rows = [{"cve_id": "CVE-2024-12345", "affected_products": ["Gateway", "Server"]},
                {"cve_id": "CVE-2024-12346", "affected_products": ["Gateway"]}]
        with mock.patch.object(asset_inventory, "find", side_effect=[asset_inventory.Asset("Vendor", "Gateway", "7.2"),
                                                                    None]) as find:
            self.assertEqual(aggregation._lookup_matches(rows), [
                {"product": "Gateway", "cve_ids": ["CVE-2024-12345", "CVE-2024-12346"], "origin": "lookup"}])
            self.assertEqual(find.call_args_list, [mock.call("", "Gateway"), mock.call("", "Server")])
    def test_only_attributable_recorded_evidence_without_asset_details(self):
        vea = _vea(cve_id="CVE-2024-12345, CVE-2024-12346", affected_product="Gateway, Server",
                   exposure="In the asset inventory: Vendor Gateway 7.2")
        register = aggregation._consolidate([vea])["vulnerabilities"]
        self.assertEqual(aggregation._recorded_matches([vea], register), [
            {"product": "Gateway", "cve_ids": ["CVE-2024-12345"], "origin": "recorded"}])
        for exposure in ("", "In the asset inventory: X", "In the asset inventory: Gateway Server 7.2"):
            vea.exposure = exposure
            self.assertEqual(aggregation._recorded_matches([vea], register), [])

    def test_superseded_asset_evidence_is_not_carried_forward(self):
        early = _vea(exposure="In the asset inventory: Gateway 7.2")
        latest = _vea(uuid="a669cd7a-798b-4a74-9076-9de09789e0e5", published_at=datetime(2024, 3, 1))
        veas = [early, latest]
        self.assertEqual(aggregation._recorded_matches(veas, aggregation._consolidate(veas)["vulnerabilities"]), [])


class SnapshotGeneration(unittest.TestCase):
    def build(self, *sources):
        with mock.patch.object(misp_store, "list_veas", return_value=list(sources)), \
                mock.patch.object(asset_inventory, "enabled", return_value=False):
            return aggregation.build_snapshot(START, END, "green")

    def test_empty_and_tlp_excluded_periods_are_indistinguishable(self):
        empty = self.build()
        excluded = self.build(_vea(tlp="red"), _vea(published=False), _vea(review_state="draft"))
        self.assertFalse(snapshot.intelligence_changed(empty, excluded))
        self.assertEqual(empty["advisories"], [])
        self.assertEqual(empty["vulnerabilities"], [])
        self.assertTrue(all(not value for value in empty["statistics"].values()))
        self.assertEqual(snapshot.loads(snapshot.dumps(empty)), empty)

    def test_only_cve_less_advisories_still_make_a_nonempty_report(self):
        result = self.build(_vea(cve_id="no assigned identifier"))
        self.assertTrue(snapshot.intelligence_changed(self.build(), result))
        self.assertEqual(result["statistics"]["advisory_count"], 1)
        self.assertEqual(result["statistics"]["advisories_without_cve_count"], 1)
        self.assertEqual(result["statistics"]["affected_product_count"], 0)
        self.assertEqual(result["vulnerabilities"], [])
        self.assertEqual(result["advisories"][0]["affected_product"], "Gateway")
        self.assertEqual(result["advisories"][0]["cve_ids"], [])

    def test_mixed_population_includes_each_advisory_once(self):
        identified = _vea(cve_id="invalid and CVE-2024-12345, cve-2024-12345")
        other = _vea(uuid="a669cd7a-798b-4a74-9076-9de09789e0e5", cve_id="", affected_product="Other")
        result = self.build(other, identified, other)
        self.assertEqual(result["statistics"]["advisory_count"], 2)
        self.assertEqual(result["statistics"]["advisories_without_cve_count"], 1)
        self.assertEqual(result["statistics"]["unique_cve_count"], 1)
        self.assertEqual(result["statistics"]["product_counts"], {"Gateway": 1})

    def test_round_trip_excludes_restricted_sources_and_non_report_fields(self):
        eligible = _vea(exposure="In the asset inventory: Vendor Gateway 7.2", detection_rules="internal rule",
                        patch_sla_internal="internal SLA", source_event_uuid="collection-event")
        restricted = _vea(tlp="red", title="Restricted title", cve_id="CVE-2024-11111", summary="Secret")
        result = self.build(restricted, eligible)
        text = snapshot.dumps(result)
        self.assertEqual(snapshot.loads(text), result)
        self.assertEqual(result["statistics"]["advisory_count"], 1)
        self.assertEqual(result["inventory"]["matched_cve_count"], 1)
        for private in ("Restricted title", "CVE-2024-11111", "Published analysis", "Vendor Gateway 7.2",
                        "internal rule", "internal SLA", "collection-event"):
            self.assertNotIn(private, text)
        self.assertFalse(snapshot.intelligence_changed(result, self.build(eligible)))

    def test_source_revision_follows_only_permitted_drafting_fields(self):
        vea = _vea()
        original = self.build(vea)
        fingerprint = original["advisories"][0]["source_fingerprint"]
        self.assertEqual(fingerprint, aggregation.source_fingerprint(vea))
        self.assertEqual(set(aggregation.assessment_evidence(vea)), {
            "title", "summary", "threat_actor_interest", "worst_case", "most_likely", "immediate_actions",
            "source_reliability", "information_credibility",
        })
        self.assertEqual(fingerprint, aggregation.source_fingerprint(_vea(exposure="private", source_description="text")))
        vea.summary = "Revised published analysis"
        self.assertTrue(snapshot.intelligence_changed(original, self.build(vea)))
        self.assertNotIn(vea.summary, snapshot.dumps(original))

    def test_generation_never_returns_an_unvalidated_record(self):
        with self.assertRaises(ValueError):
            self.build(_vea(uuid="invalid"))
        with mock.patch.object(misp_store, "list_veas", side_effect=RuntimeError("read failed")), \
                self.assertRaises(RuntimeError):
            aggregation.build_snapshot(START, END, "green")


class ReportingPeriod(unittest.TestCase):
    def test_default_is_previous_complete_monday_to_sunday(self):
        for today in (date(2026, 12, 28), date(2027, 1, 3)):
            self.assertEqual(aggregation.reporting_period(today=today), (date(2026, 12, 21), date(2026, 12, 27)))
    def test_current_week_stops_at_today(self):
        monday = date(2026, 12, 28)
        for today in (monday, date(2027, 1, 1), date(2027, 1, 3)):
            self.assertEqual(aggregation.reporting_period("current-week", today=today), (monday, today))

    def test_trailing_seven_includes_today_and_leap_day(self):
        today = date(2024, 3, 2)
        self.assertEqual(aggregation.reporting_period("trailing-seven", today=today), (date(2024, 2, 25), today))

    def test_custom_range_is_not_limited_to_a_week(self):
        today = date(2026, 12, 23)
        period = aggregation.reporting_period("custom", start="2025-12-01", end="2026-12-23", today=today)
        self.assertEqual(period, (date(2025, 12, 1), today))
        for start in (None, "", "2025-02-29", "20251201", "2026-12-24", "2026-W51-1"):
            with self.subTest(start=start), self.assertRaises(ValueError):
                aggregation.reporting_period("custom", start=start, end="2026-12-23", today=today)
        with self.assertRaises(ValueError):
            aggregation.reporting_period("unexpected", today=today)

    def test_inclusive_single_day_and_leap_day(self):
        leap = date(2024, 2, 29)
        self.assertEqual(aggregation.validate_period(leap, leap, today=leap), (leap, leap))

    def test_invalid_bounds(self):
        today = date(2026, 12, 23)
        for start, end in ((None, today), (today, ""), (datetime(2026, 12, 1), today),
                           (today, date(2026, 12, 22)), (today, date(2026, 12, 24))):
            with self.subTest(start=start, end=end), self.assertRaises(ValueError):
                aggregation.validate_period(start, end, today=today)
