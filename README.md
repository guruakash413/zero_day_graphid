# ZERO//TRACE — Graph-Based Zero-Day Network Intrusion Detection Platform

**ZERO//TRACE** is a Django + MySQL threat intelligence platform that detects unseen zero-day network anomalies using **k-NN topological graph enrichment** and **self-supervised autoencoder reconstruction error**—without relying on static attack signatures.

## Core Capabilities

- **Role-Based Access Control (RBAC):** Dedicated **Admin** console (dataset ingestion, model training, topology & latent-space diagnostics) and **Operator (`USER`)** console (live zero-day scanning, node forensics, PDF audit reports).
- **Self-Supervised ML & Graph Engine (`ml_engine/pipeline.py`):**
  - Automatic CSV schema inspection, `±inf`/`NaN` sanitization, and numeric feature alignment.
  - `NetworkX` + `NearestNeighbors` k-NN similarity graphs extracting graph density, clustering coefficient, shortest path length, and local neighborhood distances.
  - Nominal-only `MLPRegressor` autoencoder calibrated at the **95th-percentile** training MSE threshold.
  - Outlier-robust **20-chunk subgraph inference** combining median chunk error and a 20% flow violation ratio.
- **Interactive Visualizations:** D3.js force-directed network topologies, Chart.js training loss & performance charts, and interactive **t-SNE / PCA** latent embedding inspection.
- **Automated Reporting:** One-click `ReportLab` PDF exports for both training benchmarks and zero-day detection scans.

## Tech Stack

- **Backend:** Python 3, Django, MySQL
- **Machine Learning & Graphs:** `scikit-learn`, `NetworkX`, `pandas`, `numpy`, `joblib`
- **Frontend & Reporting:** HTML5, CSS3, JavaScript, D3.js, Chart.js, ReportLab

## Local Setup (Windows / PowerShell)

1. **Clone & create a virtual environment:**
   ```powershell
   python -m venv zdenv
   .\zdenv\Scripts\activate