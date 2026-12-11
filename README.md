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

- **Backend:** Python 3.11+, Django, MySQL
- **Machine Learning & Graphs:** `scikit-learn`, `NetworkX`, `pandas`, `numpy`, `joblib`
- **Frontend & Reporting:** HTML5, CSS3, JavaScript, D3.js, Chart.js, ReportLab

## Local Setup (Windows / PowerShell)

1. **Clone the repository and enter the project folder:**
   ```powershell
   git clone [https://github.com/guruakash413/zero_day_graphid.git](https://github.com/guruakash413/zero_day_graphid.git)
   cd zero_day_graphid
   ```

2. **Create and activate a virtual environment:**
   ```powershell
   python -m venv zdenv
   .\zdenv\Scripts\activate
   ```

3. **Install dependencies** *(using `python -m pip` avoids Windows Application Control blocking `pip.exe`)*:
   ```powershell
   python -m pip install -r requirements.txt
   ```

4. **Configure environment variables & MySQL:**
   ```powershell
   Copy-Item .env.example .env
   ```
   Open `.env`, set your `SECRET_KEY` and MySQL credentials, and ensure the target MySQL database exists.

5. **Apply database migrations and create an Admin account:**
   ```powershell
   python manage.py check
   python manage.py migrate
   python manage.py createsuperuser
   ```

6. **Run the development server:**
   ```powershell
   python manage.py runserver
   ```
   Open `http://127.0.0.1:8000/` in your browser.