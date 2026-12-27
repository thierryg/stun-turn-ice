# CVE Catalog

Machine-readable companion to [Module 15](../../docs/15-cve-and-vulnerability-analysis/README.md).

- `catalog.csv` — spreadsheet-friendly.
- `catalog.json` — generated from the CSV (`kev` as boolean).

Columns: `cve, product, component, class, impact, remediation, kev`.

Regenerate JSON after editing the CSV:
```bash
python3 -I -c "import csv,json;rows=list(csv.DictReader(open('references/cve/catalog.csv')));[r.update(kev=r['kev'].strip().lower()=='yes') for r in rows];json.dump(rows,open('references/cve/catalog.json','w'),indent=2)"
```

The `class` column groups each CVE into the five recurring bug classes from
Module 15 so detections and hardening generalize across vendors.
