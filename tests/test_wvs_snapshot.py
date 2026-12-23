"""Weekly Vulnerability Summary object and intelligence snapshot contracts."""

import json
import unittest
from copy import deepcopy
from pathlib import Path
from uuid import UUID

from webapp import misp_store
from webapp.weekly_vulnerability_summary import snapshot


class SummaryTemplate(unittest.TestCase):
    name = "zsazsa-weekly-vulnerability-summary"
    relations = (
        "wvs-id", "title", "author", "creator", "period-start", "period-end", "tlp", "audience",
        "executive-assessment", "assessment-stale", "ai-drafted", "intelligence-snapshot",
        "methodology", "review-state", "approved-by", "rejection-reason",
    )

    def test_template_identity_and_relations(self):
        path = Path(misp_store._OBJECTS_PATH) / self.name / "definition.json"
        template = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(template["name"], self.name)
        self.assertEqual(template["meta-category"], "intelligence")
        self.assertEqual(template["version"], 1)
        self.assertEqual(UUID(template["uuid"]).version, 4)
        self.assertCountEqual(template["attributes"], self.relations)
        for field in template["attributes"].values():
            self.assertEqual(field["misp-attribute"], "text")
            self.assertIs(field["disable_correlation"], True)
            self.assertFalse(field.get("multiple"))

    def test_native_builder_loads_every_relation_without_fallback(self):
        with self.assertNoLogs("pymisp", "WARNING"):
            obj = misp_store._build_obj(self.name)
            self.assertEqual(str(obj.template_uuid), "0bc2603f-24a8-45fa-aebe-75d7d2194390")
            for relation in self.relations:
                misp_store._oa(obj, relation, "value")
        self.assertCountEqual([a.object_relation for a in obj.attributes], self.relations)
        self.assertTrue(all(a.type == "text" and a.disable_correlation for a in obj.attributes))


def _sample():
    source = "9f4d0b38-0cfb-4373-8011-2df98851ce56"
    cve = "CVE-2026-12345"
    return {
        "schema_version": 1,
        "generated_at": "2026-12-14T00:01:00Z",
        "advisories": [{
            "uuid": source, "vea_id": "VEA-00042", "title": "Gateway advisory",
            "published_at": "2026-12-09T12:00:00+00:00", "tlp": "amber+strict",
            "cve_ids": [cve], "affected_product": "Gateway", "source_fingerprint": "a" * 64,
        }],
        "vulnerabilities": [{
            "cve_id": cve, "cvss": 9.8, "cvss_original": "9.8 CRITICAL", "severity": "Critical",
            "affected_products": ["Gateway"], "weaknesses": ["CWE-79"],
            "exploitation": "Active", "cisa_kev": True,
            "authoritative_advisory_id": source, "advisory_ids": [source],
        }],
        "statistics": {
            "advisory_count": 1, "advisories_without_cve_count": 0, "unique_cve_count": 1,
            "affected_product_count": 1, "actively_exploited_count": 1, "kev_listed_count": 1,
            "active_or_kev_count": 1, "severity_distribution": {"Critical": 1},
            "exploitation_distribution": {"Active": 1}, "product_counts": {"Gateway": 1},
            "weakness_counts": {"CWE-79": 1},
        },
        "inventory": {
            "status": "available", "matched_cve_count": 1,
            "matches": [{"product": "Gateway", "cve_ids": [cve], "origin": "lookup"}],
        },
    }


class SnapshotJSON(unittest.TestCase):
    def test_stable_utf8_json_without_mutating_the_input(self):
        data = _sample()
        data["advisories"][0]["title"] = "Gateway — atualização"
        original = json.dumps(data)
        encoded = snapshot.dumps(data)
        self.assertIn("atualização", encoded)
        self.assertEqual(encoded, snapshot.dumps(dict(reversed(data.items()))))
        self.assertEqual(json.loads(encoded), data)
        self.assertEqual(json.dumps(data), original)

    def test_round_trip(self):
        data = _sample()
        self.assertEqual(snapshot.loads(snapshot.dumps(data)), data)

    def test_refuse_malformed_or_ambiguous_json(self):
        text = snapshot.dumps(_sample())
        for invalid in (None, b"{}", "", "null", "[]", "{}", "[" * 2000, text[:-1], text + "{}",
                        text.replace('"title":', '"title":"lost","title":'),
                        text.replace("Gateway advisory", r"\ud800"),
                        *(text.replace("9.8", value, 1) for value in ("NaN", "Infinity", "-Infinity", "1e999"))):
            with self.subTest(invalid=str(invalid)[:60]), self.assertRaises(ValueError):
                snapshot.loads(invalid)

    def test_refuse_invalid_writes(self):
        for value in (None, {}, [], {**_sample(), "inventory": None}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                snapshot.dumps(value)
        data = _sample()
        data["advisories"][0]["title"] = "broken\ud800"
        with self.assertRaises(ValueError):
            snapshot.dumps(data)


class SnapshotReferences(unittest.TestCase):
    def test_authority_and_complete_references(self):
        other = "198397b8-9888-4ec6-9d0b-a50f3939f2a6"
        for original_id, other_id, other_time, other_wins in (
            ("VEA-99999", "VEA-100000", "2026-12-08T12:00:00Z", False),
            ("VEA-99999", "VEA-100000", "2026-12-09T12:00:00Z", True),
            ("VEA-00042", "VEA-42", "2026-12-09T12:00:00Z", True),
            ("VEA-00042", "broken", "2026-12-09T12:00:00Z", False),
            ("", "", "2026-12-09T12:00:00Z", True),
        ):
            with self.subTest(ids=(original_id, other_id), other_time=other_time):
                data = _sample()
                first = data["advisories"][0]
                first["vea_id"] = original_id
                data["advisories"].append(dict(first, uuid=other, vea_id=other_id, published_at=other_time))
                data["statistics"]["advisory_count"] = 2
                row = data["vulnerabilities"][0]
                row["advisory_ids"].append(other)
                winner, loser = (other, first["uuid"]) if other_wins else (first["uuid"], other)
                row["authoritative_advisory_id"] = winner
                snapshot.validate(data)
                data["advisories"].reverse()
                snapshot.validate(data)
                row["authoritative_advisory_id"] = loser
                with self.assertRaises(ValueError):
                    snapshot.validate(data)
                row["authoritative_advisory_id"] = winner
                row["advisory_ids"] = [winner]
                with self.assertRaises(ValueError):
                    snapshot.validate(data)

    def test_duplicate_rows_or_orphaned_cves(self):
        for field in ("advisories", "vulnerabilities"):
            data = _sample()
            data[field] *= 2
            with self.subTest(field=field), self.assertRaises(ValueError):
                snapshot.validate(data)
        data = _sample()
        data["advisories"][0]["cve_ids"].append("CVE-2026-0002")
        with self.assertRaises(ValueError):
            snapshot.validate(data)

    def test_invalid_source_links_on_read_and_write(self):
        for ids in ([], ["VEA-00042"], ["missing"], _sample()["vulnerabilities"][0]["advisory_ids"] * 2):
            data = _sample()
            data["vulnerabilities"][0]["advisory_ids"] = ids
            with self.subTest(ids=ids):
                with self.assertRaises(ValueError):
                    snapshot.dumps(data)
                with self.assertRaises(ValueError):
                    snapshot.loads(json.dumps(data))

    def test_inventory_evidence_must_be_supported(self):
        for key, value in (("product", "Other"), ("cve_ids", ["CVE-2026-0002"]),
                           ("origin", "assumed"), ("hostname", "internal")):
            data = _sample()
            data["inventory"]["matches"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                snapshot.validate(data)
        data = _sample()
        data["inventory"]["status"] = "unavailable"
        with self.assertRaises(ValueError):
            snapshot.validate(data)
        data["inventory"]["matches"][0]["origin"] = "recorded"
        snapshot.validate(data)
        data["inventory"]["matches"] *= 2
        with self.assertRaises(ValueError):
            snapshot.validate(data)


class SnapshotTotals(unittest.TestCase):
    def test_every_metric_is_verified_on_read_and_write(self):
        for field in _sample()["statistics"]:
            with self.subTest(field=field):
                data = _sample()
                metric = data["statistics"][field]
                if isinstance(metric, dict):
                    metric[next(iter(metric))] += 1
                else:
                    data["statistics"][field] += 1
                with self.assertRaises(ValueError):
                    snapshot.loads(json.dumps(data))
                with self.assertRaises(ValueError):
                    snapshot.dumps(data)

    def test_overlap_and_multiple_products(self):
        data = _sample()
        rows = data["vulnerabilities"]
        for cve, status, kev in (("CVE-2026-12346", "KEV listed", True), ("CVE-2026-12347", "Active", False)):
            data["advisories"][0]["cve_ids"].append(cve)
            rows.append(dict(rows[0], cve_id=cve, exploitation=status, cisa_kev=kev,
                             affected_products=["Gateway", "Server"], weaknesses=["CWE-79", "CWE-20"]))
        stats = snapshot.statistics(data["advisories"], rows)
        self.assertEqual(stats["actively_exploited_count"], 2)
        self.assertEqual(stats["kev_listed_count"], 2)
        self.assertEqual(stats["active_or_kev_count"], 3)
        self.assertEqual(stats["affected_product_count"], 2)
        self.assertEqual(stats["product_counts"], {"Gateway": 3, "Server": 2})
        self.assertEqual(stats["weakness_counts"], {"CWE-79": 3, "CWE-20": 2})
        data["statistics"] = stats
        snapshot.validate(data)

    def test_score_and_severity_consistency(self):
        for score, text, label in ((None, "", "Unknown"), (None, "10.1", "Unknown"), (0, "0.0", "None"),
                                   (0.1, "0.1", "Low"), (4, "4.0", "Medium"), (7, "7", "High"),
                                   (9, "9.0", "Critical"), (10, "10.0 (CRITICAL)", "Critical")):
            with self.subTest(score=score):
                data = _sample()
                row = data["vulnerabilities"][0]
                row.update(cvss=score, cvss_original=text, severity=label)
                data["statistics"]["severity_distribution"] = {label: 1}
                snapshot.validate(data)
                row["cvss_original"] = "8.8"
                with self.assertRaises(ValueError):
                    snapshot.validate(data)
                row.update(cvss_original=text, severity="Low" if label != "Low" else "High")
                with self.assertRaises(ValueError):
                    snapshot.validate(data)

    def test_kev_cannot_disagree_with_exploitation(self):
        for status, kev in (("KEV listed", False), ("KEV listed", None), ("Unknown", True)):
            data = _sample()
            data["vulnerabilities"][0].update(exploitation=status, cisa_kev=kev)
            data["statistics"] = snapshot.statistics(data["advisories"], data["vulnerabilities"])
            with self.subTest(status=status, kev=kev), self.assertRaises(ValueError):
                snapshot.validate(data)

    def test_inventory_evidence_is_counted_by_unique_cve(self):
        data = _sample()
        inventory = data["inventory"]
        inventory["matches"].append(dict(inventory["matches"][0], origin="recorded"))
        snapshot.validate(data)
        inventory["matched_cve_count"] = 2
        with self.assertRaises(ValueError):
            snapshot.validate(data)
        inventory["matches"] = []
        for status, expected in (("disabled", None), ("unavailable", None), ("available", 0)):
            with self.subTest(status=status):
                inventory.update(status=status, matched_cve_count=expected)
                snapshot.validate(data)
                inventory["matched_cve_count"] = 0 if expected is None else None
                with self.assertRaises(ValueError):
                    snapshot.validate(data)


class RefreshComparison(unittest.TestCase):
    def test_change_in_capture_time_order_or_zero_bins_is_not_new_intelligence(self):
        before = _sample()
        first = before["advisories"][0]
        first["cve_ids"].append("CVE-2026-12346")
        second = dict(deepcopy(first), uuid="9f4d0b38-0cfb-4373-8011-2df98851ce57", vea_id="VEA-00041")
        before["advisories"].append(second)
        row = before["vulnerabilities"][0]
        row["advisory_ids"].append(second["uuid"])
        row["affected_products"].append("Router")
        before["vulnerabilities"].append(dict(deepcopy(row), cve_id="CVE-2026-12346"))
        before["statistics"] = snapshot.statistics(before["advisories"], before["vulnerabilities"])
        after = deepcopy(before)
        after["generated_at"] = "2026-12-15T00:00:00Z"
        after["advisories"].reverse()
        after["advisories"][0]["published_at"] = "2026-12-09T12:00:00Z"
        after["vulnerabilities"].reverse()
        after["vulnerabilities"][0]["advisory_ids"].reverse()
        after["vulnerabilities"][0]["affected_products"].reverse()
        after["statistics"]["severity_distribution"]["Low"] = 0
        original = deepcopy(after)
        self.assertFalse(snapshot.intelligence_changed(before, after))
        self.assertEqual(original, after)
        after["advisories"][0]["cve_ids"] = list(reversed(first["cve_ids"]))
        self.assertTrue(snapshot.intelligence_changed(before, after))

    def test_changed_evidence_even_with_identical_headlines(self):
        before = _sample()
        for key, value in (("source_fingerprint", "b" * 64), ("tlp", "green"),
                           ("published_at", "2026-12-09T18:00:00Z")):
            after = deepcopy(before)
            after["advisories"][0][key] = value
            with self.subTest(key=key):
                self.assertTrue(snapshot.intelligence_changed(before, after))
        after = deepcopy(before)
        after["vulnerabilities"][0].update(cvss=9.9, cvss_original="9.9")
        self.assertTrue(snapshot.intelligence_changed(before, after))
        after = deepcopy(before)
        after["inventory"]["matches"][0]["origin"] = "recorded"
        self.assertTrue(snapshot.intelligence_changed(before, after))

    def test_invalid_refresh_is_not_comparable(self):
        with self.assertRaises(ValueError):
            snapshot.intelligence_changed(_sample(), {})


class SnapshotEdgeCases(unittest.TestCase):
    def test_explicit_empty_is_not_the_same_as_missing_or_cve_less(self):
        data = _sample()
        source = data["advisories"].pop()
        data["vulnerabilities"] = []
        data["statistics"] = snapshot.statistics([], [])
        data["inventory"] = {"status": "disabled", "matched_cve_count": None, "matches": []}
        empty = snapshot.loads(snapshot.dumps(data))
        self.assertTrue(all(not value for value in empty["statistics"].values()))
        source["cve_ids"] = []
        data["advisories"].append(source)
        with self.assertRaises(ValueError):
            snapshot.dumps(data)
        data["statistics"] = snapshot.statistics([source], [])
        saved = snapshot.loads(snapshot.dumps(data))
        self.assertEqual(saved["statistics"]["advisories_without_cve_count"], 1)
        self.assertEqual(saved["statistics"]["advisory_count"], 1)
        self.assertEqual(saved["statistics"]["unique_cve_count"], 0)
        self.assertEqual(saved["statistics"]["affected_product_count"], 0)
        self.assertTrue(snapshot.intelligence_changed(empty, saved))

    def test_unattributed_evidence_remains_unknown(self):
        data = _sample()
        data["vulnerabilities"][0].update(cvss=None, cvss_original="not scored", severity="Unknown",
                                           cisa_kev=None, exploitation="Unknown", affected_products=[], weaknesses=[])
        data["statistics"] = snapshot.statistics(data["advisories"], data["vulnerabilities"])
        data["inventory"] = {"status": "unavailable", "matched_cve_count": None, "matches": []}
        result = snapshot.loads(snapshot.dumps(data))
        self.assertIsNone(result["vulnerabilities"][0]["cvss"])
        self.assertIsNone(result["vulnerabilities"][0]["cisa_kev"])
        self.assertEqual(result["statistics"]["severity_distribution"], {"Unknown": 1})
        self.assertEqual(result["statistics"]["exploitation_distribution"], {"Unknown": 1})
        self.assertEqual(result["statistics"]["product_counts"], {})
        self.assertEqual(result["statistics"]["weakness_counts"], {})

    def test_incomplete_nested_records_and_unsupported_versions_are_not_empty(self):
        for path in (("advisories", 0, "published_at"), ("vulnerabilities", 0, "cisa_kev"),
                     ("inventory", "matches", 0, "origin"), ("inventory", "status"),
                     ("statistics", "active_or_kev_count"), ("statistics", "severity_distribution")):
            data = _sample()
            target = data
            for key in path[:-1]:
                target = target[key]
            del target[path[-1]]
            with self.subTest(path=path), self.assertRaises(ValueError):
                snapshot.loads(json.dumps(data))
        for version in (0, 2, None, "1", True):
            with self.subTest(version=version), self.assertRaises(ValueError):
                snapshot.loads(json.dumps(dict(_sample(), schema_version=version)))

    def test_duplicate_categories_and_fabricated_zero_bins(self):
        for field in ("weaknesses", "affected_products"):
            data = _sample()
            data["vulnerabilities"][0][field] *= 2
            with self.subTest(field=field), self.assertRaises(ValueError):
                snapshot.dumps(data)
        for field in ("product_counts", "weakness_counts", "severity_distribution", "exploitation_distribution"):
            data = _sample()
            data["statistics"][field]["Invented"] = 0
            with self.subTest(field=field), self.assertRaises(ValueError):
                snapshot.loads(json.dumps(data))


class SnapshotSchema(unittest.TestCase):
    def test_complete_snapshot(self):
        snapshot.validate(_sample())

    def test_required_fields_and_types(self):
        for field in _sample():
            with self.subTest(field=field), self.assertRaises(ValueError):
                data = _sample()
                del data[field]
                snapshot.validate(data)
        for field, value in (("schema_version", True), ("schema_version", 1.0), ("schema_version", 2),
                             ("generated_at", "2026-12-14"), ("generated_at", "2026-12-14T00:00:00+02:00"),
                             ("advisories", {}), ("vulnerabilities", None), ("unexpected", [])):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                snapshot.validate({**_sample(), field: value})

    def test_invalid_nested_values(self):
        for section, key, value in (
            ("advisories", "uuid", "not-a-uuid"), ("advisories", "tlp", "private"),
            ("advisories", "published_at", "yesterday"), ("advisories", "summary", "raw text"),
            ("advisories", "cve_ids", ["CVE-1"]), ("vulnerabilities", "cve_id", "cve-2026-12345"),
            ("vulnerabilities", "cvss", True), ("vulnerabilities", "cvss", 10.1),
            ("vulnerabilities", "cvss", float("nan")), ("vulnerabilities", "cisa_kev", 1),
            ("vulnerabilities", "severity", "Urgent"), ("vulnerabilities", "exploitation", "Maybe"),
            ("vulnerabilities", "affected_products", ["Unknown"]), ("vulnerabilities", "weaknesses", [""]),
            ("statistics", "advisory_count", True), ("statistics", "product_counts", {"Gateway": -1}),
            ("inventory", "status", "unchecked"), ("inventory", "matched_cve_count", -1),
        ):
            with self.subTest(section=section, key=key, value=value), self.assertRaises(ValueError):
                data = _sample()
                target = data[section]
                if isinstance(target, list):
                    target = target[0]
                target[key] = value
                snapshot.validate(data)
