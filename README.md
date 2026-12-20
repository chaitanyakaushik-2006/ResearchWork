# Windows-APT 2025 Dataset

## Overview

The *Windows-APT 2025* dataset provides a curated collection of host-level and network telemetry generated from controlled, repeatable simulations of Advanced Persistent Threat (APT)-inspired attack scenarios on Windows systems.
All data were produced in a dedicated laboratory environment using Windows 10 hosts, the MITRE Caldera adversary emulation framework, Sysmon, and Wazuh.

The dataset is designed to support reproducible research in host-based intrusion detection, ATT&CK-mapped behavioral analysis, and evaluation of security analytics on Windows environments.

---

## Version 4 Supplement

Version 4 includes a **scenario-mapping supplement** located in the `scenario_mapping_supplement/` folder. This supplement provides an optional derived row-level scenario mapping for analyses that benefit from scenario context, covering all 102,011 log rows.

**All v3 files are unchanged.** Their SHA-256 checksums remain valid.

Per-row `Scenario_ID` values are computed using IDF-weighted technique matching and episode context, providing soft scenario labels for scenario-stratified analysis. For highest-confidence labels, filter on `Attribution_Strength IN ('UNIQUE-MATCH', 'NARROWED')`.

See `scenario_mapping_supplement/README_supplement_v4.md` for full usage instructions.

---

## Dataset Contents

### CSV Log Files

The dataset includes multiple CSV files capturing telemetry over different collection periods:

- **Per-period log files**
  `1-11-November.csv`, `12-13-December.csv`, `14-17-December.csv`, etc.
  Each file contains host and network events collected during specific simulation windows.

- **Combined log file**
  `combined.csv`
  A consolidated file containing all per-period logs merged into a single dataset for convenience.

### Supplementary Metadata Files

- **`scenario_manifest.csv`**
  Provides scenario-level metadata, including:
  - Scenario identifier and name
  - Associated MITRE ATT&CK threat groups
  - Simulated tactics and techniques
  - Expected artifacts and reference links

- **`validation_summary.csv`**
  Summarizes execution and validation results for each scenario, including:
  - Number of runs
  - Expected versus observed techniques
  - Average success ratios
  - Notes from manual validation and secondary review

- **`checksums.sha256`**
  SHA-256 checksums for data integrity verification.

---

## File Structure

```text
Windows-APT-2025/
├── *.csv                                       # Per-period log files (v3, unchanged)
├── combined.csv                                # Merged log file (v3, unchanged)
├── scenario_manifest.csv                       # Scenario metadata and ATT&CK mappings
├── validation_summary.csv                      # Scenario validation and reproducibility summary
├── checksums.sha256                            # Integrity checksums (v3 files)
├── README.md                                   # This file
│
├── scripts/                                    # Helper scripts
│   ├── README.md                               # Script usage guide
│   ├── load_and_merge_logs.py                  # Load and merge per-period CSVs  [requires pandas]
│   └── parse_attack_mapping_and_filter.py      # Filter by ATT&CK tactic/technique/group  [requires pandas]
│
└── scenario_mapping_supplement/                # v4 scenario-mapping supplement (NEW)
    ├── README_supplement_v4.md                 # Supplement overview and usage guide
    ├── build_scenario_mapping_v4.py            # v4 attribution engine  [no dependencies]
    ├── scenario_mapping_walkthrough.ipynb      # Notebook walkthrough with diagnostics
    └── log_to_scenario_mapping.csv             # Row-level scenario mapping for all 102,011 rows
```

---

## Requirements

| Component | Requirement |
|---|---|
| `scripts/load_and_merge_logs.py` | Python 3.8+, `pandas` (`pip install pandas`) |
| `scripts/parse_attack_mapping_and_filter.py` | Python 3.8+, `pandas` (`pip install pandas`) |
| `scenario_mapping_supplement/build_scenario_mapping_v4.py` | Python 3.8+, **no third-party dependencies** (stdlib only) |
| `scenario_mapping_supplement/scenario_mapping_walkthrough.ipynb` | Python 3.8+, `pandas`, `matplotlib`, Jupyter |

---

## Understanding the Log Fields

Each log entry contains rich telemetry collected from Sysmon and Wazuh.
Key fields include (see Table 2 in the accompanying article for a complete description):

- **Timestamp** — Time when the event was recorded
- **Agent Name** — Host or agent that generated the event (`Maryam` = Wazuh manager host, not an attack endpoint)
- **Full-log** — Raw event content, including executed commands and parameters
- **MITRE Tactic / Technique** — ATT&CK mappings associated with the event
- **File Hashes (MD5, SHA256)** — Hashes of involved files when applicable
- **Source and Destination IP/Port** — Network-related attributes

---

## Loading and Merging the Logs

Load and merge all per-period CSV files into a single dataset:

```bash
python scripts/load_and_merge_logs.py --data-dir . --out merged_logs.csv
```

This script automatically detects per-period CSV files, excludes metadata files by default, and produces a unified CSV. See `scripts/README.md` for all options.

---

## Using `scenario_manifest.csv`

Filter scenarios by MITRE ATT&CK tactics, techniques, or threat groups:

```bash
# Filter by technique
python scripts/parse_attack_mapping_and_filter.py \
  --scenario-manifest scenario_manifest.csv \
  --technique T1059.003 \
  --out-scenarios filtered_scenarios.csv

# Filter by tactic
python scripts/parse_attack_mapping_and_filter.py \
  --scenario-manifest scenario_manifest.csv \
  --tactic "Discovery" \
  --out-scenarios filtered_scenarios.csv
```

See `scripts/README.md` for all options including group filtering and log subsetting.

---

## Using `validation_summary.csv`

The `validation_summary.csv` file supports reproducibility and quality assessment by:

- Summarizing execution consistency across repeated runs
- Highlighting scenarios with stable and well-observed behavior
- Comparing expected versus observed technique execution rates

Researchers can use this file to prioritize scenarios for benchmarking or model evaluation.

---

## Using the Scenario-Mapping Supplement (v4)

The supplement provides an optional derived `Scenario_ID` for each of the 102,011 log rows, enabling scenario-stratified analysis. Join it with any log file on `(Source_CSV, Row_Index)`:

```python
import pandas as pd

# Load the combined log
logs = pd.read_csv("combined.csv", low_memory=False)
logs["Row_Index"] = logs.index
logs["Source_CSV"] = "combined.csv"

# Load the v4 mapping
mapping = pd.read_csv(
    "scenario_mapping_supplement/log_to_scenario_mapping.csv",
    low_memory=False
)

# Join
merged = logs.merge(mapping, on=["Source_CSV", "Row_Index"], how="left")

# Use only higher-confidence attributions (UNIQUE-MATCH + NARROWED = 6.2% of rows)
reliable = merged[merged["Attribution_Strength"].isin(["UNIQUE-MATCH", "NARROWED"])]
print(reliable.groupby("Scenario_Name").size())
```

To regenerate the mapping from scratch (e.g. after modifying `scenario_manifest.csv`):

```bash
python scenario_mapping_supplement/build_scenario_mapping_v4.py \
    --data-dir . \
    --out-dir scenario_mapping_supplement/ \
    --verbose
```

For an interactive walkthrough with diagnostics and charts, open `scenario_mapping_supplement/scenario_mapping_walkthrough.ipynb`.

---

## Example Analysis Workflow

A typical research workflow using this dataset:

1. **Merge per-period logs** into a single dataset using `scripts/load_and_merge_logs.py`
2. **Select scenarios of interest** using `scenario_manifest.csv` and `scripts/parse_attack_mapping_and_filter.py`
3. **Attach scenario labels** by joining with `scenario_mapping_supplement/log_to_scenario_mapping.csv` on `(Source_CSV, Row_Index)` — restrict to `UNIQUE-MATCH` or `NARROWED` rows for higher confidence
4. **Filter or label logs** based on ATT&CK tactics or techniques
5. **Train or evaluate** intrusion detection and anomaly detection models
6. **Assess reproducibility** using `validation_summary.csv`

---

## Reproducibility Notes

All data were generated under controlled conditions using repeatable adversary emulation scenarios.
While the dataset reflects realistic APT-inspired behavior on Windows systems, it represents simulated activity and does not capture the full diversity of real-world threat environments or advanced in-memory and kernel-level attacks.

---

## License

This dataset is released under the **Creative Commons Attribution 4.0 International (CC BY 4.0)** license.

---

## Citation

If you use this dataset, please cite:

> Mozaffari, M.; Yazdinejad, A.; Dehghantanha, A. (2026).
> *Windows-APT 2025: A Dataset for APT-Inspired Attack Scenarios on Windows Systems*.
> Data in Brief, 65, 112569. doi: 10.1016/j.dib.2026.112569.
> Mendeley Data, V3, doi: 10.17632/b8fmtzvpy8.3

---

## Contact

For questions or issues related to the dataset, please refer to the associated Data in Brief article or contact the corresponding author.
