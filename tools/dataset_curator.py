#!/usr/bin/env python3
"""Curate historical IoC datasets for SOC Lab research staging.

This tool is intentionally conservative. It never promotes an historical label to
"scientifically verified" without an explicit verification timestamp/source.
It produces reproducible candidate/quarantine/conflict datasets and metadata.
Only Python stdlib is required so the laboratory can run it without adding a
spreadsheet dependency to the platform containers.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import ipaddress
import json
import re
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Iterable

XLSX_NS = {"a": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
           "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _col_index(cell_ref: str) -> int:
    letters = re.match(r"([A-Z]+)", cell_ref or "")
    if not letters:
        return 0
    n = 0
    for ch in letters.group(1):
        n = n * 26 + (ord(ch) - 64)
    return n - 1


def read_first_sheet_xlsx(path: Path) -> list[dict[str, str]]:
    """Read first worksheet using XLSX XML directly (stdlib only)."""
    with zipfile.ZipFile(path) as z:
        shared: list[str] = []
        if "xl/sharedStrings.xml" in z.namelist():
            root = ET.fromstring(z.read("xl/sharedStrings.xml"))
            for si in root.findall("a:si", XLSX_NS):
                shared.append("".join((x.text or "") for x in si.iter("{http://schemas.openxmlformats.org/spreadsheetml/2006/main}t")))

        workbook = ET.fromstring(z.read("xl/workbook.xml"))
        sheets = workbook.find("a:sheets", XLSX_NS)
        if sheets is None or len(sheets) == 0:
            return []
        rid = sheets[0].attrib["{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"]
        rels = ET.fromstring(z.read("xl/_rels/workbook.xml.rels"))
        relmap = {x.attrib["Id"]: x.attrib["Target"] for x in rels}
        target = relmap[rid].lstrip("/")
        if not target.startswith("xl/"):
            target = "xl/" + target
        sheet = ET.fromstring(z.read(target))
        raw_rows = sheet.findall(".//a:sheetData/a:row", XLSX_NS)

        rows: list[list[str]] = []
        for raw_row in raw_rows:
            values: dict[int, str] = {}
            for cell in raw_row.findall("a:c", XLSX_NS):
                idx = _col_index(cell.attrib.get("r", "A1"))
                typ = cell.attrib.get("t")
                v = cell.find("a:v", XLSX_NS)
                if v is None:
                    inline = cell.find("a:is/a:t", XLSX_NS)
                    val = inline.text if inline is not None and inline.text else ""
                else:
                    val = v.text or ""
                    if typ == "s":
                        try:
                            val = shared[int(val)]
                        except (ValueError, IndexError):
                            pass
                values[idx] = val.strip()
            if values:
                width = max(values) + 1
                rows.append([values.get(i, "") for i in range(width)])
        if not rows:
            return []
        header = [x.strip() for x in rows[0]]
        out: list[dict[str, str]] = []
        for row in rows[1:]:
            padded = row + [""] * (len(header) - len(row))
            out.append({header[i]: padded[i].strip() for i in range(len(header))})
        return out


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return [{str(k).strip(): (v or "").strip() for k, v in row.items()} for row in csv.DictReader(f)]


def normalize_excel_label(value: str) -> str:
    x = (value or "").strip().lower()
    if x in {"malicioso", "maliciosa"}:
        return "MALICIOUS"
    if x in {"no maliciosa", "no malicioso", "benigno", "benigna"}:
        return "BENIGN"
    return "REVIEW"


def valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_iso(value: str) -> dt.datetime | None:
    if not value:
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def write_csv(path: Path, rows: Iterable[dict[str, object]], fields: list[str]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for row in rows:
            w.writerow(row)
            n += 1
    return n


def curate(excel_path: Path, csv_path: Path, output_dir: Path, as_of: dt.date | None = None) -> dict[str, object]:
    as_of = as_of or dt.datetime.now(dt.timezone.utc).date()
    excel_rows = read_first_sheet_xlsx(excel_path)
    abuse_rows = read_csv(csv_path)

    excel_by_ip: dict[str, dict[str, str]] = {}
    excel_invalid = 0
    for row in excel_rows:
        ip = row.get("ip", "").strip()
        if not valid_ip(ip):
            excel_invalid += 1
            continue
        excel_by_ip[ip] = row

    abuse_by_ip: dict[str, dict[str, str]] = {}
    abuse_invalid = 0
    for row in abuse_rows:
        ip = row.get("ip", "").strip()
        if not valid_ip(ip):
            abuse_invalid += 1
            continue
        abuse_by_ip[ip] = row

    all_ips = sorted(set(excel_by_ip) | set(abuse_by_ip), key=lambda x: tuple(int(p) for p in x.split(".")) if "." in x else (0,))
    candidate_rows: list[dict[str, object]] = []
    quarantine_rows: list[dict[str, object]] = []
    conflict_rows: list[dict[str, object]] = []
    scientific_rows: list[dict[str, object]] = []

    class_counts = Counter()
    reason_counts = Counter()
    overlap = 0
    discordant = 0

    fields = [
        "ip", "label", "label_quality", "scientific_eligible", "engineering_eligible",
        "excel_classification", "excel_abuse_confidence_score", "excel_total_reports", "excel_domain", "excel_country", "excel_state",
        "csv_abuse_confidence_score", "csv_country_code", "csv_last_reported_at", "age_days_at_as_of",
        "provenance", "quarantine_reason", "target_leakage_warning"
    ]

    for ip in all_ips:
        erow = excel_by_ip.get(ip)
        crow = abuse_by_ip.get(ip)
        if erow and crow:
            overlap += 1

        excel_label = normalize_excel_label(erow.get("clasificacion", "") if erow else "") if erow else ""
        csv_score = crow.get("abuse_confidence_score", "") if crow else ""
        csv_time = parse_iso(crow.get("last_reported_at", "") if crow else "")
        age_days = (as_of - csv_time.date()).days if csv_time else ""

        provenance = "+".join(x for x, present in [("registroTotalIps", bool(erow)), ("completo", bool(crow))] if present)
        label = excel_label if erow else "REVIEW"
        label_quality = "HISTORICAL_UNVERIFIED"
        scientific_eligible = "false"
        engineering_eligible = "false"
        reason = ""

        if erow:
            if excel_label in {"BENIGN", "MALICIOUS"}:
                engineering_eligible = "true"
            else:
                reason = "EXCEL_REVIEW_LABEL"

        if crow and not erow:
            # Score=100 is evidence, not an independently verified ground truth.
            label = "REVIEW"
            label_quality = "STALE_POSITIVE_CANDIDATE"
            reason = "CSV_POSITIVE_ONLY_REQUIRES_REVALIDATION"

        if erow and crow:
            if excel_label == "MALICIOUS":
                label_quality = "CONSISTENT_HISTORICAL_SOURCES"
                # Still not scientifically verified because the Excel has no per-row verification time.
                engineering_eligible = "true"
                if age_days != "" and int(age_days) > 180:
                    reason = "STALE_POSITIVE_REQUIRES_REVALIDATION"
            elif excel_label == "BENIGN":
                label_quality = "CONFLICTING_SOURCES"
                engineering_eligible = "false"
                reason = "CONFLICT_EXCEL_BENIGN_VS_CSV_SCORE_100"
                discordant += 1
            else:
                label_quality = "UNRESOLVED"
                engineering_eligible = "false"
                reason = "CONFLICT_OR_REVIEW"
                discordant += 1

        # Current source lacks independent label verification timestamps; keep scientific set empty by policy.
        if scientific_eligible == "true":
            scientific_rows.append({})

        row = {
            "ip": ip,
            "label": label,
            "label_quality": label_quality,
            "scientific_eligible": scientific_eligible,
            "engineering_eligible": engineering_eligible,
            "excel_classification": erow.get("clasificacion", "") if erow else "",
            "excel_abuse_confidence_score": erow.get("abuse_confidence_score", "") if erow else "",
            "excel_total_reports": erow.get("total_reportes", "") if erow else "",
            "excel_domain": erow.get("dominio", "") if erow else "",
            "excel_country": erow.get("pais", "") if erow else "",
            "excel_state": erow.get("estado", "") if erow else "",
            "csv_abuse_confidence_score": csv_score,
            "csv_country_code": crow.get("country_code", "") if crow else "",
            "csv_last_reported_at": crow.get("last_reported_at", "") if crow else "",
            "age_days_at_as_of": age_days,
            "provenance": provenance,
            "quarantine_reason": reason,
            "target_leakage_warning": "DO_NOT_USE_ABUSE_SCORE_AS_FEATURE_IF_LABEL_DERIVED_FROM_REPUTATION"
        }
        class_counts[label] += 1
        if reason:
            reason_counts[reason] += 1
            quarantine_rows.append(row)
        else:
            candidate_rows.append(row)
        if label_quality in {"CONFLICTING_SOURCES", "UNRESOLVED"}:
            conflict_rows.append(row)

    output_dir.mkdir(parents=True, exist_ok=True)
    n_candidate = write_csv(output_dir / "dataset_candidate_v1.csv", candidate_rows, fields)
    n_quarantine = write_csv(output_dir / "dataset_quarantine_v1.csv", quarantine_rows, fields)
    n_conflicts = write_csv(output_dir / "dataset_conflicts_v1.csv", conflict_rows, fields)
    n_scientific = write_csv(output_dir / "dataset_scientific_ready_v1.csv", scientific_rows, fields)

    metadata: dict[str, object] = {
        "schema_version": "research-dataset-0.9.0",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "as_of_date": as_of.isoformat(),
        "source_files": {
            "registroTotalIps.xlsx": {"sha256": sha256_file(excel_path), "rows": len(excel_rows), "invalid_ip_rows": excel_invalid},
            "completo.csv": {"sha256": sha256_file(csv_path), "rows": len(abuse_rows), "invalid_ip_rows": abuse_invalid},
        },
        "unique_ips": len(all_ips),
        "overlap_ips": overlap,
        "discordant_or_unresolved_overlap": discordant,
        "outputs": {
            "dataset_candidate_v1.csv": n_candidate,
            "dataset_quarantine_v1.csv": n_quarantine,
            "dataset_conflicts_v1.csv": n_conflicts,
            "dataset_scientific_ready_v1.csv": n_scientific,
        },
        "label_counts": dict(class_counts),
        "quarantine_reason_counts": dict(reason_counts),
        "scientific_training_allowed": False,
        "scientific_blockers": [
            "registroTotalIps.xlsx has no per-row observation/verification timestamp",
            "completo.csv contains only AbuseIPDB score=100 candidates and no negative class",
            "historical reputation may be stale and must be revalidated",
            "abuse_confidence_score must not be used as a feature if it materially determines the label (target leakage risk)",
            "cross-source conflicts require provenance-aware adjudication",
        ],
        "recommended_next_label_states": ["BENIGN_VERIFIED", "MALICIOUS_VERIFIED", "REVIEW", "STALE", "CONFLICT"],
    }
    (output_dir / "dataset_metadata_v1.json").write_text(json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")
    return metadata


def main() -> int:
    p = argparse.ArgumentParser(description="Curate historical IoC datasets conservatively for SOC Lab research staging")
    p.add_argument("--excel", type=Path, required=True, help="Path to registroTotalIps.xlsx")
    p.add_argument("--csv", type=Path, required=True, help="Path to completo.csv")
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--as-of", help="YYYY-MM-DD; defaults to current UTC date")
    args = p.parse_args()
    as_of = dt.date.fromisoformat(args.as_of) if args.as_of else None
    metadata = curate(args.excel, args.csv, args.output_dir, as_of=as_of)
    print(json.dumps(metadata, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
