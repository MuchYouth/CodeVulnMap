# sim_web

Standalone static RAG/trace source viewer. This directory carries its default input data under `sim_web/data`, so it can be moved or served as its own project.

## Local data layout

The default build reads only paths inside this directory:

- `data/csv/`: target/signature CSV datasets.
- `data/analysis/retrieval/`: RAG retrieval inspection CSV.
- `data/analysis/query_local_panels/`: optional embedding projection points for the Overview map.
- `data/trace/signature-db-ori/`: trace JSON signature DB.
- `data/sources/projects-repo/`: primary checked-out source repositories.
- `data/sources/repo-sub/`: fallback checked-out source repositories.
- `data/indexes/`: optional FAISS/metadata index artifacts used when embedding evidence is enabled.

## Build a sample page

Create and activate the local virtual environment first when embedding evidence or heatmaps are needed:

```bash
cd sim_web
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

```bash
python3 sim_web/build_site.py \
  --query-id 1 \
  --top-k 2 \
  --match-method embedding \
  --require-embedding \
  --skip-heatmap \
  --output-dir sim_web/dist
```

Open `sim_web/dist/index.html` in a browser.

The generated page has two views:

- `Trace Match`: inspect one selected target query and one selected retrieved rank.
- `Overview`: scan all generated target/rank results with a query-rank metric table, distance-vs-embedding-evidence scatter plot, and source-resolve matrix.

## Build every query

```bash
python3 sim_web/build_site.py \
  --all-queries \
  --top-k 6 \
  --match-method embedding \
  --require-embedding \
  --skip-heatmap \
  --output-dir sim_web/dist
```

For all-query builds, `--skip-heatmap` is recommended unless the occlusion heatmap runtime budget is ready. Embedding evidence still runs with `--skip-heatmap`; it only skips the slower line-removal heatmap.

## Full command shape

```bash
python3 sim_web/build_site.py \
  --inspection-csv sim_web/data/analysis/retrieval/rag_retrieval_inspection_cve_signature_db_k6.csv \
  --signature-csv sim_web/data/csv/signature_db_Vul_data.csv \
  --target-dataset-csv sim_web/data/csv/cve_Real_Vul_data.csv \
  --signature-db-dir sim_web/data/trace/signature-db-ori \
  --projects-repo-root sim_web/data/sources/projects-repo \
  --fallback-projects-repo-root sim_web/data/sources/repo-sub \
  --gitmodules sim_web/data/sources/.gitmodules \
  --points-csv sim_web/data/analysis/query_local_panels/query_local_rag_points.csv \
  --index-dir sim_web/data/indexes \
  --index-name signature_db_Vul_data_codebert \
  --query-id 1 \
  --top-k 6 \
  --match-method embedding \
  --require-embedding \
  --max-line-matches 12 \
  --min-match-score 0.18 \
  --trace-context-lines 3 \
  --output-dir sim_web/dist
```

If the local project source directories are empty, populate `sim_web/data/sources/projects-repo` or `sim_web/data/sources/repo-sub`, or provide a populated `--projects-repo-root`.

Embedding evidence and heatmaps require `numpy`, `torch`, `transformers`, and local CodeBERT model files. Without those dependencies, the builder still creates the page and records a warning unless `--require-embedding` or `--require-heatmap` is passed.

Embedding evidence is enabled by default. It links target-code windows with retrieved-source windows using the same color group in the browser and draws a connector for the selected evidence pair. `--match-method lexical` remains available only as a lightweight debug fallback; it is not the intended presentation evidence.
