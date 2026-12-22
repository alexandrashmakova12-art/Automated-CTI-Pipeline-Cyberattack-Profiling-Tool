# Automated CTI Pipeline & Cyberattack Profiling Tool

An end-to-end Python pipeline for automated collection, heuristic NLP filtering, hierarchical clustering, and MITRE ATT&CK mapping of unstructured Ukrainian-language cyber incident reports from **CERT-UA**.

Developed as a Master's thesis research project at Igor Sikorsky Kyiv Polytechnic Institute (Department of Information Security), this tool transforms raw OSINT text into actionable, standardized Cyber Threat Intelligence (CTI) without relying on cloud LLMs—making it suitable for **air-gapped / closed enterprise environments**.

---

##  Problem & Solution

* **Problem:** CERT-UA publishes critical operational reports on targeted cyberattacks (APT) against critical infrastructure and the defense sector, but they are provided as unstructured natural-language text. Manual extraction of Indicators of Compromise (IoCs) and TTPs creates delays in SOC response.
* **Solution:** A deterministic, mathematically explainable local pipeline that collects incident reports, filters out noise, clusters attacks by behavioral signature (TTPs), and exports an interactive heatmap layer for **MITRE ATT&CK Navigator**.

---

##  Architecture

The pipeline consists of three sequential scripts:

1. **`api_prot.py` — Data Collection & IoC Extraction**
   * Bypasses dynamic Angular SPA pagination via the internal API endpoint (`/api/articles/all`).
   * Uses `undetected_chromedriver` to render pages and bypass WAF protection.
   * Parses specific DOM containers (`div.ql-editor`) with `BeautifulSoup` and extracts structured IoCs (IPv4, MD5, SHA-256) using Regular Expressions (`re`).
   * Outputs: `cert_ua_reports.json`.

2. **`filter_v2.py` — Three-Level Heuristic NLP Filtering**
   * **Blacklist filtering:** Removes educational materials, webinars, and irrelevant announcements.
   * **Structural validation:** Drops reports lacking technical indicators.
   * **Whitelist filtering:** Isolates targeted attacks against Ukraine's Defense-Industrial Complex (DIC) and military logistics.
   * Outputs: `opk_filtered_reports.json`.

3. **`cluster.py` — Clustering & MITRE ATT&CK Mapping**
   * Cleans unique IoCs to prevent sparse matrix inflation and focus strictly on behavioral patterns (TTPs).
   * Vectorizes reports via **TF-IDF** (`max_df=0.5`, `min_df=2`).
   * Computes **Cosine Distance** to normalize report length differences.
   * Applies **Hierarchical Clustering (Ward's method)**—chosen over K-Means because it is deterministic and requires no prior assumption of cluster count.
   * Maps top TF-IDF cluster markers to MITRE ATT&CK techniques and generates a JSON layer (`mitre_opk_layer.json`) for Navigator.
   * Outputs: `dendrogram_profiles.png` and `mitre_opk_layer.json`.

---

##  Key Results

From an initial dataset of **145 CERT-UA reports**, the pipeline isolated **36 high-relevance incidents** targeting the defense sector and grouped them into **5 distinct tactical profiles** at a Ward linkage distance threshold of **~1.10**:

| Profile | Focus / Primary Vector | Key Markers (TF-IDF) | Associated Groups | MITRE ATT&CK Techniques |
| :--- | :--- | :--- | :--- | :--- |
| **Profile 1** | Phishing & Macro Execution | `xls`, `pe`, `powershell`, `макрос` | UAC-0056 (Cobalt Strike), UAC-0010 | `T1059.005`, `T1204.002`, `T1059.001` |
| **Profile 2** | Multi-stage Droppers & DLL Side-Loading | `dll`, `hta`, `bat`, `zip`, `lnk`, `cve` | UAC-0247, UAC-0185 | `T1218.005`, `T1560.001`, `T1574.002`, `T1059.003` |
| **Profile 3** | Script-based Attacks & LotL | `powershell`, `python`, `windows`, `md5` | UAC-0149, UAC-0001 (APT28) | `T1059.006`, `T1059.003`, `T1059.001` |
| **Profile 4** | Remote Access & C2 Channels | `rdp`, `викрадення`, `повідомлень` | UAC-0200 (DarkCrystal RAT), UAC-0010 | `T1021.001` |
| **Profile 5** | Espionage & Data Exfiltration | `листів`, `spectr`, `rar`, `стілер` | UAC-0020 (Vermin), UAC-0226 | `T1560.001`, `T1059.001`, `T1566` |

### Hierarchical Clustering Dendrogram
![Dendrogram](dendrogram_profiles.png)

### MITRE ATT&CK Navigator Heatmap (Key Tactics Fragment)
![MITRE ATT&CK Heatmap](mitre_heatmap.png)
> **Full interactive matrix:** Upload [`mitre_opk_layer.json`](mitre_opk_layer.json) to the [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (*Open Existing Layer → Upload from local*) to explore all tactics, colors, and marker comments.
---

##  Tech Stack

* **Language:** Python 3.13
* **Scraping & Parsing:** `undetected_chromedriver`, `BeautifulSoup4`, `requests`, `re`
* **Data Processing & ML:** `pandas`, `numpy`, `scikit-learn` (TF-IDF, Cosine Distance), `scipy` (Ward's Hierarchical Clustering)
* **Visualization & CTI:** `matplotlib`, MITRE ATT&CK Navigator (JSON Layers)

---

##  Repository Structure

```text
├── api_prot.py                 # Module 1: API harvesting, WAF bypass, IoC extraction
├── filter_v2.py                # Module 2: 3-level heuristic NLP filtering
├── cluster.py                  # Module 3: TF-IDF, Ward clustering & MITRE mapping
├── cert_ua_reports.json        # Raw scraped CERT-UA dataset
├── opk_filtered_reports.json   # Filtered dataset (36 defense-sector incidents)
├── dendrogram_profiles.png     # Hierarchical clustering visualization
├── mitre_opk_layer.json        # Generated MITRE ATT&CK Navigator layer
├── requirements.txt            # Python dependencies
└── README.md

Usage
Clone the repository:

Bash
git clone [https://github.com/](https://github.com/)<your-username>/<repo-name>.git
cd <repo-name>
Install dependencies:

Bash
pip install -r requirements.txt
Run the pipeline sequentially:

Bash
python api_prot.py
python filter_v2.py
python cluster.py
Visualize results:

Open dendrogram_profiles.png to inspect the clustering tree.

Upload mitre_opk_layer.json to the MITRE ATT&CK Navigator (Open Existing Layer → Upload from local).
