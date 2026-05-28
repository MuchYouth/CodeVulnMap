#!/usr/bin/env python3
"""Build a standalone static RAG/trace source viewer.

This script intentionally does not import external project modules. It reads
local CSV, trace JSON, source repositories, and optional FAISS/CodeBERT
artifacts as plain inputs, then writes a self-contained site under sim_web/dist.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import json
import math
import os
import pickle
import re
import shutil
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any


SCRIPT_DIR = Path(__file__).resolve().parent
DATA_ROOT = SCRIPT_DIR / "data"
DEFAULT_INSPECTION_CSV = DATA_ROOT / "analysis/retrieval/rag_retrieval_inspection_cve_signature_db_k6.csv"
DEFAULT_SIGNATURE_CSV = DATA_ROOT / "csv/signature_db_Vul_data.csv"
DEFAULT_TARGET_CSV = DATA_ROOT / "csv/cve_Real_Vul_data.csv"
DEFAULT_SIGNATURE_DB_DIR = DATA_ROOT / "trace/signature-db-ori"
DEFAULT_PROJECTS_REPO_ROOT = DATA_ROOT / "sources/projects-repo"
DEFAULT_FALLBACK_PROJECTS_REPO_ROOT = DATA_ROOT / "sources/repo-sub"
DEFAULT_GITMODULES = DATA_ROOT / "sources/.gitmodules"
DEFAULT_INDEX_DIR = DATA_ROOT / "indexes"
DEFAULT_OUTPUT_DIR = SCRIPT_DIR / "dist"
DEFAULT_POINTS_CSV = DATA_ROOT / "analysis/query_local_panels/query_local_rag_points.csv"
CODE_URL_RE = re.compile(
    r"https?://github\.com/(?P<repo>[^/]+/[^/]+)/blob/(?P<branch>[^/]+)/(?P<path>[^#]+)(?:#L(?P<line>\d+)(?:-L?(?P<end>\d+))?)?"
)
REPO_ALIASES = {
    "juliet-test-suite-c": "juliet-test-suites-c",
    "owasp-tutorial": "tutorial",
}
SOURCE_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
LINE_MATCH_COLORS = [
    "match-a",
    "match-b",
    "match-c",
    "match-d",
    "match-e",
    "match-f",
    "match-g",
    "match-h",
    "match-i",
    "match-j",
    "match-k",
    "match-l",
]
DANGER_TOKENS = {
    "alloca",
    "atoi",
    "calloc",
    "execl",
    "execle",
    "execlp",
    "execv",
    "execve",
    "execvp",
    "fgets",
    "fprintf",
    "fscanf",
    "free",
    "gets",
    "malloc",
    "memcpy",
    "memmove",
    "popen",
    "printf",
    "recv",
    "scanf",
    "snprintf",
    "sprintf",
    "strcat",
    "strcpy",
    "strlen",
    "strncat",
    "strncpy",
    "system",
    "vfprintf",
    "vprintf",
    "vsnprintf",
    "vsprintf",
}


@dataclass(frozen=True)
class ResolvedFile:
    file_id: str
    path: Path
    display_path: str
    lines: list[str]
    embedded_line_numbers: set[int]
    heatmap: dict[int, float]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inspection-csv", default=str(DEFAULT_INSPECTION_CSV))
    parser.add_argument("--signature-csv", default=str(DEFAULT_SIGNATURE_CSV))
    parser.add_argument("--target-dataset-csv", default=str(DEFAULT_TARGET_CSV))
    parser.add_argument("--metadata-csv", default="", help="Optional sample metadata CSV keyed by sample_id, unique_id, file_name, or project.")
    parser.add_argument("--points-csv", default=str(DEFAULT_POINTS_CSV), help="Optional embedding projection CSV for local candidate maps.")
    parser.add_argument("--ground-truth-csv", default="", help="Optional relevance/answer CSV keyed by query_sample_id and retrieved_sample_id.")
    parser.add_argument("--signature-db-dir", default=str(DEFAULT_SIGNATURE_DB_DIR))
    parser.add_argument("--projects-repo-root", default=str(DEFAULT_PROJECTS_REPO_ROOT))
    parser.add_argument("--fallback-projects-repo-root", default=str(DEFAULT_FALLBACK_PROJECTS_REPO_ROOT))
    parser.add_argument("--gitmodules", default=str(DEFAULT_GITMODULES))
    parser.add_argument("--index-dir", default=str(DEFAULT_INDEX_DIR))
    parser.add_argument("--index-name", default="signature_db_Vul_data_codebert")
    parser.add_argument("--embedding-model-name", default="microsoft/codebert-base")
    parser.add_argument("--embedding-max-length", type=int, default=512)
    parser.add_argument("--embedding-truncation-side", choices=("left", "right"), default="left")
    parser.add_argument("--query-id", default=None, help="Only include this query_sample_id.")
    parser.add_argument(
        "--all-queries",
        action="store_true",
        help="Include every query in the inspection CSV. Without this or --query-id, only the first query is built.",
    )
    parser.add_argument("--top-k", type=int, default=6)
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--skip-heatmap", action="store_true", help="Do not compute CodeBERT occlusion heatmaps.")
    parser.add_argument("--match-method", choices=("lexical", "embedding", "hybrid"), default="embedding")
    parser.add_argument("--max-line-matches", type=int, default=12)
    parser.add_argument("--min-match-score", type=float, default=0.18)
    parser.add_argument("--trace-context-lines", type=int, default=3)
    parser.add_argument("--disable-line-matches", action="store_true")
    parser.add_argument(
        "--require-heatmap",
        action="store_true",
        help="Fail if CodeBERT/FAISS heatmap dependencies or artifacts are unavailable.",
    )
    parser.add_argument(
        "--require-embedding",
        action="store_true",
        help="Fail if CodeBERT embedding dependencies are unavailable for embedding evidence.",
    )
    parser.add_argument("--verbose", action="store_true")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    inspection_csv = resolve_existing_path(
        Path(args.inspection_csv),
        [
            DATA_ROOT / "analysis/retrieval/rag_retrieval_inspection_cve_signature_db_k6.csv",
        ],
    )
    inspection_rows = read_csv_rows(inspection_csv)
    metadata_rows = read_optional_csv(Path(args.metadata_csv)) if args.metadata_csv else []
    ground_truth_rows = read_optional_csv(Path(args.ground_truth_csv)) if args.ground_truth_csv else []
    points_csv = resolve_existing_path(Path(args.points_csv), [DEFAULT_POINTS_CSV]) if args.points_csv else None
    points_rows = read_optional_csv(points_csv) if points_csv and points_csv.exists() else []
    selected_rows = select_rows(
        inspection_rows,
        query_id=args.query_id,
        top_k=args.top_k,
        all_queries=args.all_queries,
    )
    if not selected_rows:
        raise SystemExit("No RAG inspection rows matched the requested filters.")

    target_records = load_real_vul_records(Path(args.target_dataset_csv))
    signature_records = load_real_vul_records(Path(args.signature_csv))
    metadata_index = build_metadata_index(metadata_rows)
    ground_truth_index = build_ground_truth_index(ground_truth_rows)
    target_by_id = {str(row["sample_id"]): row for row in target_records}
    signature_by_unique_id = {
        sample_unique_id(str(row.get("unique_id") or row.get("sample_id", ""))): row
        for row in signature_records
    }
    repo_hints = read_gitmodules(Path(args.gitmodules))
    project_cache: dict[Path, list[Path]] = {}
    file_text_cache: dict[Path, list[str] | None] = {}
    warnings: list[str] = []

    embedding_engine = None
    needs_embedding_engine = (not args.skip_heatmap) or args.match_method in {"embedding", "hybrid"}
    require_embedding_engine = args.require_embedding or args.require_heatmap
    if needs_embedding_engine:
        try:
            embedding_engine = HeatmapEngine(
                index_dir=Path(args.index_dir),
                index_name=args.index_name,
                embedding_model_name=args.embedding_model_name,
                embedding_max_length=args.embedding_max_length,
                embedding_truncation_side=args.embedding_truncation_side,
                cache_dir=output_dir / ".cache",
                require=require_embedding_engine,
            )
        except Exception as exc:
            feature = "Embedding evidence and heatmap" if args.match_method in {"embedding", "hybrid"} else "Heatmap"
            message = f"{feature} disabled: {type(exc).__name__}: {exc}"
            if require_embedding_engine:
                raise
            warnings.append(message)
            print(f"WARN: {message}", file=sys.stderr)

    grouped: dict[str, list[dict[str, str]]] = {}
    for row in selected_rows:
        grouped.setdefault(str(row["query_sample_id"]), []).append(row)

    queries = []
    for query_id in sorted(grouped, key=sort_key):
        rows = sorted(grouped[query_id], key=lambda row: int(row.get("rank") or 0))
        target = target_by_id.get(query_id, {})
        query_metadata = merge_metadata(target, lookup_metadata(metadata_index, target, query_id))
        query_code = str(target.get("code") or rows[0].get("query_snippet", ""))
        query_item = {
            "id": query_id,
            "project": rows[0].get("query_project", ""),
            "label": rows[0].get("query_label", ""),
            "metadata": query_metadata,
            "code": split_lines(query_code),
            "retrieved": [],
        }
        for row in rows:
            retrieved_item = build_retrieved_item(
                row=row,
                signature_by_unique_id=signature_by_unique_id,
                query_metadata=query_metadata,
                metadata_index=metadata_index,
                ground_truth_index=ground_truth_index,
                signature_db_dir=Path(args.signature_db_dir),
                projects_roots=[Path(args.projects_repo_root), Path(args.fallback_projects_repo_root)],
                repo_hints=repo_hints,
                project_cache=project_cache,
                file_text_cache=file_text_cache,
                heatmap_engine=None if args.skip_heatmap else embedding_engine,
                line_match_engine=embedding_engine,
                query_code=query_code,
                embedding_max_length=args.embedding_max_length,
                embedding_truncation_side=args.embedding_truncation_side,
                match_method=args.match_method,
                max_line_matches=args.max_line_matches,
                min_match_score=args.min_match_score,
                trace_context_lines=args.trace_context_lines,
                disable_line_matches=args.disable_line_matches,
                warnings=warnings,
                verbose=args.verbose,
            )
            query_item["retrieved"].append(retrieved_item)
        query_item["summary"] = summarize_query(query_item)
        queries.append(query_item)

    enrich_retrieval_summaries(queries)
    overview = build_overview(queries)
    site_data = {
        "generated_by": "sim_web/build_site.py",
        "inputs": {
            "inspection_csv": str(inspection_csv),
            "signature_csv": str(Path(args.signature_csv)),
            "target_dataset_csv": str(Path(args.target_dataset_csv)),
            "metadata_csv": str(Path(args.metadata_csv)) if args.metadata_csv else "",
            "points_csv": str(points_csv) if points_csv else "",
            "ground_truth_csv": str(Path(args.ground_truth_csv)) if args.ground_truth_csv else "",
            "signature_db_dir": str(Path(args.signature_db_dir)),
            "projects_repo_root": str(Path(args.projects_repo_root)),
            "fallback_projects_repo_root": str(Path(args.fallback_projects_repo_root)),
            "index_dir": str(Path(args.index_dir)),
            "index_name": args.index_name,
        },
        "heatmap": {
            "enabled": embedding_engine is not None and not args.skip_heatmap,
            "method": "line occlusion, score=max(0, masked_l2-baseline_l2)",
            "embedding_max_length": args.embedding_max_length,
            "embedding_truncation_side": args.embedding_truncation_side,
        },
        "embedding_evidence": {
            "enabled": not args.disable_line_matches,
            "method": args.match_method,
            "max_line_matches": args.max_line_matches,
            "min_match_score": args.min_match_score,
            "trace_context_lines": args.trace_context_lines,
            "embedding_model_name": args.embedding_model_name,
            "embedding_max_length": args.embedding_max_length,
            "embedding_truncation_side": args.embedding_truncation_side,
        },
        "line_matching": {
            "enabled": not args.disable_line_matches,
            "method": args.match_method,
            "note": "Compatibility alias. Values are embedding evidence unless --match-method lexical is explicitly used.",
            "max_line_matches": args.max_line_matches,
            "min_match_score": args.min_match_score,
            "trace_context_lines": args.trace_context_lines,
        },
        "overview": overview,
        "projection_points": build_projection_points(points_rows, selected_rows),
        "queries": queries,
        "warnings": warnings,
    }

    write_site(output_dir, site_data)
    print(f"Wrote sim_web site: {output_dir / 'index.html'}")
    print(f"Queries: {len(queries)}, retrieved items: {sum(len(q['retrieved']) for q in queries)}")
    if warnings:
        print(f"Warnings: {len(warnings)} (also embedded in the page)")


def build_retrieved_item(
    row: dict[str, str],
    signature_by_unique_id: dict[str, dict[str, Any]],
    query_metadata: dict[str, Any],
    metadata_index: dict[str, dict[str, Any]],
    ground_truth_index: dict[tuple[str, str], dict[str, Any]],
    signature_db_dir: Path,
    projects_roots: list[Path],
    repo_hints: dict[str, Path],
    project_cache: dict[Path, list[Path]],
    file_text_cache: dict[Path, list[str] | None],
    heatmap_engine: "HeatmapEngine | None",
    line_match_engine: "HeatmapEngine | None",
    query_code: str,
    embedding_max_length: int,
    embedding_truncation_side: str,
    match_method: str,
    max_line_matches: int,
    min_match_score: float,
    trace_context_lines: int,
    disable_line_matches: bool,
    warnings: list[str],
    verbose: bool,
) -> dict[str, Any]:
    sample_id = str(row.get("retrieved_sample_id", ""))
    unique_id = sample_unique_id(sample_id)
    signature_record = signature_by_unique_id.get(unique_id)
    retrieved_metadata = merge_metadata(
        signature_record or row,
        lookup_metadata(metadata_index, signature_record or row, sample_id),
    )
    ground_truth = ground_truth_index.get((str(row.get("query_sample_id", "")), sample_id), {})
    signature_path = None
    signature = None
    trace_index = 1
    if signature_record:
        signature_path = resolve_signature_path(signature_record, signature_db_dir)
        trace_index = parse_trace_index(str(signature_record.get("file_name", "")))
        if signature_path and signature_path.exists():
            try:
                signature = json.loads(signature_path.read_text(encoding="utf-8", errors="replace"))
            except Exception as exc:
                warnings.append(f"Could not read trace JSON {signature_path}: {exc}")
        else:
            warnings.append(f"Could not resolve trace JSON for {sample_id}")
    else:
        warnings.append(f"Could not map retrieved sample id to signature CSV row: {sample_id}")

    traces = normalize_bug_traces(signature or {})
    trace = traces[min(max(trace_index - 1, 0), len(traces) - 1)] if traces else []
    package_name = (
        str(signature_record.get("project", ""))
        if signature_record
        else str(row.get("retrieved_project") or "")
    )
    project_roots = resolve_project_roots(package_name, signature or {}, projects_roots, repo_hints)
    if not any(has_source_files(root) for root in project_roots):
        warnings.append(
            "No checked-out source files found for "
            f"{package_name}; populate sim_web/data/sources/projects-repo or sim_web/data/sources/repo-sub, "
            "or provide --projects-repo-root with populated repositories."
        )

    trace_steps = []
    files_by_id: dict[str, ResolvedFile] = {}
    retrieved_code = str(signature_record.get("code") or signature_record.get("processed_func") or row.get("retrieved_snippet", "")) if signature_record else row.get("retrieved_snippet", "")

    for index, elem in enumerate(trace, start=1):
        rel_path, line_number = trace_location(elem)
        step = {
            "index": index,
            "file_id": "",
            "display_path": rel_path or "",
            "line": line_number,
            "column": safe_int(elem.get("column_number")),
            "description": str(elem.get("description", "")),
            "feature": parse_feature(elem.get("feature")),
            "category": trace_step_category(elem),
            "resolved": False,
        }
        resolved_path = None
        for project_root in project_roots:
            resolved_path = find_local_file(
                project_root,
                rel_path or "",
                project_cache=project_cache,
                project_prefix=package_name.rsplit("-", 1)[0] if package_name else None,
            )
            if resolved_path:
                break
        if resolved_path:
            lines = read_file_lines(resolved_path, file_text_cache)
            if lines is not None and line_number and 1 <= line_number <= len(lines):
                file_id = file_id_for(resolved_path)
                if file_id not in files_by_id:
                    files_by_id[file_id] = ResolvedFile(
                        file_id=file_id,
                        path=resolved_path,
                        display_path=display_path(resolved_path, project_roots),
                        lines=lines,
                        embedded_line_numbers=set(),
                        heatmap={},
                    )
                step["file_id"] = file_id
                step["display_path"] = files_by_id[file_id].display_path
                step["resolved"] = True
            else:
                warnings.append(f"Line not found for {rel_path}:{line_number} ({sample_id})")
        else:
            warnings.append(f"Source unresolved for {rel_path}:{line_number} ({sample_id})")
        trace_steps.append(step)

    if heatmap_engine and files_by_id:
        try:
            score_files(
                heatmap_engine=heatmap_engine,
                query_code=query_code,
                retrieved_code=retrieved_code,
                files_by_id=files_by_id,
                embedding_max_length=embedding_max_length,
                embedding_truncation_side=embedding_truncation_side,
            )
        except Exception as exc:
            message = f"Heatmap failed for {sample_id}: {type(exc).__name__}: {exc}"
            warnings.append(message)
            if verbose:
                print(f"WARN: {message}", file=sys.stderr)

    line_matches = []
    if not disable_line_matches and files_by_id:
        line_matches = build_line_matches(
            query_code=query_code,
            files_by_id=files_by_id,
            trace_steps=trace_steps,
            method=match_method,
            max_matches=max_line_matches,
            min_score=min_match_score,
            trace_context_lines=trace_context_lines,
            heatmap_engine=line_match_engine,
            warnings=warnings,
        )
    embedding_evidence = line_matches if match_method in {"embedding", "hybrid"} else []

    item_summary_source = {
        "rank": safe_int(row.get("rank")) or 0,
        "sample_id": sample_id,
        "label": row.get("retrieved_label", ""),
        "query_label": row.get("query_label", ""),
        "project": row.get("retrieved_project", ""),
        "faiss_l2_distance": safe_float(row.get("faiss_l2_distance")),
        "lexical_jaccard": safe_float(row.get("lexical_jaccard")),
        "trace_steps": trace_steps,
        "line_matches": line_matches,
        "files": list(files_by_id.values()),
        "unresolved": not bool(files_by_id),
        "bug_type": str((signature or {}).get("bug_type", "")),
        "qualifier": str((signature or {}).get("qualifier", "")),
        "query_metadata": query_metadata,
        "metadata": retrieved_metadata,
        "ground_truth": ground_truth,
    }
    summary = summarize_retrieved(item_summary_source)

    file_payloads = []
    for resolved in files_by_id.values():
        file_payloads.append(
            {
                "id": resolved.file_id,
                "path": resolved.display_path,
                "line_count": len(resolved.lines),
                "lines": resolved.lines,
                "embedded_lines": sorted(resolved.embedded_line_numbers),
                "heatmap": {str(k): round(v, 6) for k, v in sorted(resolved.heatmap.items())},
            }
        )

    return {
        "rank": safe_int(row.get("rank")) or 0,
        "sample_id": sample_id,
        "label": row.get("retrieved_label", ""),
        "project": row.get("retrieved_project", ""),
        "dataset_type": row.get("retrieved_dataset_type", ""),
        "source": row.get("retrieved_source", ""),
        "metadata": retrieved_metadata,
        "ground_truth": ground_truth,
        "faiss_l2_distance": safe_float(row.get("faiss_l2_distance")),
        "lexical_jaccard": safe_float(row.get("lexical_jaccard")),
        "signature_path": str(signature_path) if signature_path else "",
        "bug_type": str((signature or {}).get("bug_type", "")),
        "bug_type_hum": str((signature or {}).get("bug_type_hum", "")),
        "qualifier": str((signature or {}).get("qualifier", "")),
        "procedure": str((signature or {}).get("procedure", "")),
        "trace_index": trace_index,
        "trace_steps": trace_steps,
        "line_matches": line_matches,
        "embedding_evidence": embedding_evidence,
        "summary": summary,
        "files": file_payloads,
        "unresolved": not bool(file_payloads),
    }


def score_files(
    heatmap_engine: "HeatmapEngine",
    query_code: str,
    retrieved_code: str,
    files_by_id: dict[str, ResolvedFile],
    embedding_max_length: int,
    embedding_truncation_side: str,
) -> None:
    baseline_retrieved_embedding = heatmap_engine.embed(retrieved_code)
    query_embedding = heatmap_engine.embed(query_code)
    baseline_distance = l2_distance(query_embedding, baseline_retrieved_embedding)
    embedded_text = tokenizer_window_text(
        heatmap_engine.tokenizer,
        retrieved_code,
        max_length=embedding_max_length,
        truncation_side=embedding_truncation_side,
    )
    all_file_lines = []
    for resolved in files_by_id.values():
        for line_number, line in enumerate(resolved.lines, start=1):
            all_file_lines.append((resolved, line_number, line))

    raw_scores: list[tuple[ResolvedFile, int, float]] = []
    for resolved, line_number, line in all_file_lines:
        if not line.strip():
            continue
        if line.strip() not in embedded_text:
            continue
        resolved.embedded_line_numbers.add(line_number)
        masked_code = remove_line_once(retrieved_code, line)
        if masked_code == retrieved_code:
            continue
        masked_embedding = heatmap_engine.embed(masked_code)
        masked_distance = l2_distance(query_embedding, masked_embedding)
        raw_scores.append((resolved, line_number, max(0.0, masked_distance - baseline_distance)))

    max_score = max((score for _, _, score in raw_scores), default=0.0)
    for resolved, line_number, score in raw_scores:
        resolved.heatmap[line_number] = score / max_score if max_score > 0 else 0.0


def build_line_matches(
    query_code: str,
    files_by_id: dict[str, ResolvedFile],
    trace_steps: list[dict[str, Any]],
    method: str,
    max_matches: int,
    min_score: float,
    trace_context_lines: int,
    heatmap_engine: "HeatmapEngine | None",
    warnings: list[str],
) -> list[dict[str, Any]]:
    if max_matches <= 0:
        return []
    if method in {"embedding", "hybrid"}:
        if heatmap_engine is None:
            warnings.append(
                f"Embedding evidence requested with --match-method {method}, "
                "but CodeBERT dependencies/model are unavailable; evidence was left empty."
            )
            return []
        return build_embedding_evidence(
            query_code=query_code,
            files_by_id=files_by_id,
            trace_steps=trace_steps,
            max_matches=max_matches,
            min_score=min_score,
            trace_context_lines=trace_context_lines,
            heatmap_engine=heatmap_engine,
            method=method,
        )

    query_lines = [
        {
            "line": index,
            "text": text,
            "tokens": line_tokens(text),
        }
        for index, text in enumerate(split_lines(query_code), start=1)
    ]
    query_lines = [line for line in query_lines if useful_line(line["text"], line["tokens"])]
    if not query_lines:
        return []

    trace_weight_by_target = trace_context_weights(trace_steps, trace_context_lines)
    retrieved_lines = []
    for resolved in files_by_id.values():
        for index, text in enumerate(resolved.lines, start=1):
            tokens = line_tokens(text)
            if not useful_line(text, tokens):
                continue
            retrieved_lines.append(
                {
                    "file_id": resolved.file_id,
                    "path": resolved.display_path,
                    "line": index,
                    "text": text,
                    "tokens": tokens,
                    "trace_weight": trace_weight_by_target.get((resolved.file_id, index), 1.0),
                }
            )
    if not retrieved_lines:
        return []

    candidates = []
    used_targets: set[tuple[str, int]] = set()
    for query_line in query_lines:
        best = None
        for retrieved_line in retrieved_lines:
            if (retrieved_line["file_id"], retrieved_line["line"]) in used_targets:
                continue
            score = lexical_line_score(query_line["tokens"], retrieved_line["tokens"])
            score *= retrieved_line["trace_weight"]
            if best is None or score > best["score"]:
                best = {
                    **retrieved_line,
                    "query_line": query_line["line"],
                    "query_tokens": query_line["tokens"],
                    "score": score,
                }
        if best and best["score"] >= min_score:
            used_targets.add((str(best["file_id"]), int(best["line"])))
            candidates.append(best)

    for item in candidates:
        common_tokens = sorted(set(item["query_tokens"]) & set(item["tokens"]))
        item["common_tokens"] = common_tokens
        item["danger_tokens"] = [token for token in common_tokens if token in DANGER_TOKENS]

    candidates.sort(
        key=lambda item: (
            bool(item["danger_tokens"]),
            item["score"],
            len(item["common_tokens"]),
        ),
        reverse=True,
    )
    matches = []
    for index, item in enumerate(candidates[:max_matches]):
        matches.append(
            {
                "query_line": int(item["query_line"]),
                "query_start": int(item["query_line"]),
                "query_end": int(item["query_line"]),
                "file_id": str(item["file_id"]),
                "retrieved_line": int(item["line"]),
                "retrieved_start": int(item["line"]),
                "retrieved_end": int(item["line"]),
                "retrieved_path": str(item["path"]),
                "score": round(float(item["score"]), 6),
                "color_group": LINE_MATCH_COLORS[index % len(LINE_MATCH_COLORS)],
                "method": "lexical_debug",
                "query_text": query_line_preview(query_code, int(item["query_line"])),
                "retrieved_text": str(item["text"]).strip(),
                "common_tokens": item["common_tokens"][:12],
                "danger_tokens": item["danger_tokens"],
                "has_danger_token": bool(item["danger_tokens"]),
            }
        )
    return matches


def build_embedding_evidence(
    query_code: str,
    files_by_id: dict[str, ResolvedFile],
    trace_steps: list[dict[str, Any]],
    max_matches: int,
    min_score: float,
    trace_context_lines: int,
    heatmap_engine: "HeatmapEngine",
    method: str,
) -> list[dict[str, Any]]:
    query_windows = build_query_windows(query_code)
    retrieved_windows = build_retrieved_windows(files_by_id, trace_steps, trace_context_lines)
    if not query_windows or not retrieved_windows:
        return []

    query_embeddings = [(window, heatmap_engine.embed(window["text"])) for window in query_windows]
    retrieved_embeddings = [(window, heatmap_engine.embed(window["text"])) for window in retrieved_windows]
    pairs = []
    for query_window, query_embedding in query_embeddings:
        for retrieved_window, retrieved_embedding in retrieved_embeddings:
            l2 = l2_distance(query_embedding, retrieved_embedding)
            distance = math.sqrt(max(0.0, l2))
            similarity = 1.0 / (1.0 + distance)
            weighted_similarity = similarity * float(retrieved_window.get("trace_weight", 1.0))
            pairs.append(
                {
                    "query": query_window,
                    "retrieved": retrieved_window,
                    "embedding_similarity": similarity,
                    "embedding_l2_distance": l2,
                    "weighted_similarity": weighted_similarity,
                }
            )
    pairs.sort(key=lambda item: item["weighted_similarity"], reverse=True)

    selected = []
    used_query_lines: set[int] = set()
    used_retrieved_targets: set[tuple[str, int]] = set()
    for pair in pairs:
        query_line = int(pair["query"]["line"])
        retrieved_key = (str(pair["retrieved"]["file_id"]), int(pair["retrieved"]["line"]))
        if query_line in used_query_lines or retrieved_key in used_retrieved_targets:
            continue
        selected.append(pair)
        used_query_lines.add(query_line)
        used_retrieved_targets.add(retrieved_key)
        if len(selected) >= max_matches:
            break

    max_weighted = max((float(item["weighted_similarity"]) for item in selected), default=0.0)
    matches = []
    for index, item in enumerate(selected):
        normalized_score = float(item["weighted_similarity"]) / max_weighted if max_weighted > 0 else 0.0
        if normalized_score < min_score:
            continue
        query_window = item["query"]
        retrieved_window = item["retrieved"]
        matches.append(
            {
                "query_line": int(query_window["line"]),
                "query_start": int(query_window["start"]),
                "query_end": int(query_window["end"]),
                "file_id": str(retrieved_window["file_id"]),
                "retrieved_line": int(retrieved_window["line"]),
                "retrieved_start": int(retrieved_window["start"]),
                "retrieved_end": int(retrieved_window["end"]),
                "retrieved_path": str(retrieved_window["path"]),
                "score": round(normalized_score, 6),
                "embedding_similarity": round(float(item["embedding_similarity"]), 8),
                "embedding_l2_distance": round(float(item["embedding_l2_distance"]), 6),
                "trace_weight": round(float(retrieved_window.get("trace_weight", 1.0)), 4),
                "color_group": LINE_MATCH_COLORS[index % len(LINE_MATCH_COLORS)],
                "method": "embedding",
                "query_text": str(query_window["text"]).strip(),
                "retrieved_text": str(retrieved_window["text"]).strip(),
            }
        )
    return matches


def build_query_windows(query_code: str, radius: int = 1) -> list[dict[str, Any]]:
    lines = split_lines(query_code)
    windows = []
    for index, line in enumerate(lines, start=1):
        if not source_signal_line(line):
            continue
        start = max(1, index - radius)
        end = min(len(lines), index + radius)
        text = "\n".join(lines[start - 1 : end])
        windows.append(
            {
                "line": index,
                "start": start,
                "end": end,
                "text": text,
            }
        )
    return windows


def build_retrieved_windows(
    files_by_id: dict[str, ResolvedFile],
    trace_steps: list[dict[str, Any]],
    trace_context_lines: int,
    radius: int = 1,
    max_windows: int = 240,
) -> list[dict[str, Any]]:
    weights = trace_context_weights(trace_steps, trace_context_lines)
    has_trace_context = bool(weights)
    windows = []
    for resolved in files_by_id.values():
        for index, line in enumerate(resolved.lines, start=1):
            if not source_signal_line(line):
                continue
            trace_weight = weights.get((resolved.file_id, index), 1.0)
            priority = 1 if has_trace_context and (resolved.file_id, index) in weights else 0
            start = max(1, index - radius)
            end = min(len(resolved.lines), index + radius)
            text = "\n".join(resolved.lines[start - 1 : end])
            windows.append(
                {
                    "file_id": resolved.file_id,
                    "path": resolved.display_path,
                    "line": index,
                    "start": start,
                    "end": end,
                    "text": text,
                    "trace_weight": trace_weight,
                    "priority": priority,
                }
            )
    windows.sort(
        key=lambda item: (
            int(item["priority"]),
            float(item["trace_weight"]),
            min(len(str(item["text"])), 240),
        ),
        reverse=True,
    )
    return windows[:max_windows]


def source_signal_line(text: str) -> bool:
    stripped = text.strip()
    if len(stripped) < 4 or stripped in {"{", "}", "};", "break;", "else"}:
        return False
    alpha_count = sum(1 for char in stripped if char.isalpha() or char == "_")
    return alpha_count >= 3


def summarize_query(query_item: dict[str, Any]) -> dict[str, Any]:
    rank_summaries = [
        item.get("summary") or summarize_retrieved(item)
        for item in query_item.get("retrieved", [])
    ]
    distances = [item["faiss_l2_distance"] for item in rank_summaries if item["faiss_l2_distance"] is not None]
    max_scores = [item["line_match_max_score"] for item in rank_summaries]
    return {
        "query_id": query_item.get("id", ""),
        "project": query_item.get("project", ""),
        "label": query_item.get("label", ""),
        "retrieved_count": len(rank_summaries),
        "best_distance": min(distances) if distances else None,
        "avg_distance": sum(distances) / len(distances) if distances else None,
        "best_line_match_score": max(max_scores) if max_scores else 0.0,
        "best_embedding_evidence_score": max(max_scores) if max_scores else 0.0,
        "resolved_count": sum(1 for item in rank_summaries if item["source_resolved"]),
        "rank_summaries": rank_summaries,
    }


def summarize_retrieved(item: dict[str, Any]) -> dict[str, Any]:
    matches = item.get("line_matches", [])
    scores = [float(match.get("score") or 0.0) for match in matches]
    source_resolved = bool(item.get("files")) and not item.get("unresolved")
    trace_step_count = len(item.get("trace_steps", []))
    label_matches = item.get("label") in {"", None} or item.get("label") == item.get("query_label")
    query_metadata = item.get("query_metadata") or {}
    retrieved_metadata = item.get("metadata") or {}
    query_bug_type = str(query_metadata.get("bug_type") or query_metadata.get("cwe") or "")
    retrieved_bug_type = str(item.get("bug_type") or retrieved_metadata.get("bug_type") or retrieved_metadata.get("cwe") or "")
    query_qualifier = str(query_metadata.get("qualifier") or "")
    retrieved_qualifier = str(item.get("qualifier") or retrieved_metadata.get("qualifier") or "")
    bug_type_match = tri_state_match(query_bug_type, retrieved_bug_type)
    qualifier_match = tri_state_match(query_qualifier, retrieved_qualifier)
    truth = normalize_ground_truth(item.get("ground_truth") or {})
    return {
        "rank": item.get("rank"),
        "sample_id": item.get("sample_id", ""),
        "project": item.get("project", ""),
        "label": item.get("label", ""),
        "faiss_l2_distance": item.get("faiss_l2_distance"),
        "lexical_jaccard": item.get("lexical_jaccard"),
        "ground_truth_relevant": truth,
        "bug_type_match": bug_type_match,
        "qualifier_match": qualifier_match,
        "line_match_count": len(matches),
        "line_match_avg_score": sum(scores) / len(scores) if scores else 0.0,
        "line_match_max_score": max(scores) if scores else 0.0,
        "embedding_evidence_count": len(matches),
        "embedding_evidence_avg_score": sum(scores) / len(scores) if scores else 0.0,
        "embedding_evidence_max_score": max(scores) if scores else 0.0,
        "trace_step_count": trace_step_count,
        "trace_category_counts": dict(sorted(Counter(str(step.get("category") or "other") for step in item.get("trace_steps", [])).items())),
        "source_resolved": source_resolved,
        "file_count": len(item.get("files", [])),
        "failure_reasons": failure_reasons(item, source_resolved, scores, trace_step_count, label_matches),
        "confidence_features": {},
        "verdict": "unresolved" if not source_resolved else "partial",
        "rank_gap": None,
        "distance_percentile": None,
    }


def failure_reasons(
    item: dict[str, Any],
    source_resolved: bool,
    scores: list[float],
    trace_step_count: int,
    label_matches: bool,
) -> list[str]:
    reasons = []
    if not source_resolved:
        reasons.append("source unresolved")
    if trace_step_count == 0:
        reasons.append("trace 없음")
    if not scores or max(scores) < 0.18:
        reasons.append("embedding evidence 낮음")
    if not label_matches:
        reasons.append("label mismatch")
    distance = item.get("faiss_l2_distance")
    if isinstance(distance, (int, float)) and distance > 20:
        reasons.append("distance 큼")
    return reasons


def build_overview(queries: list[dict[str, Any]]) -> dict[str, Any]:
    all_ranks = [
        rank
        for query in queries
        for rank in query.get("summary", {}).get("rank_summaries", [])
    ]
    distances = [
        float(rank["faiss_l2_distance"])
        for rank in all_ranks
        if rank.get("faiss_l2_distance") is not None
    ]
    match_scores = [float(rank.get("embedding_evidence_max_score", rank.get("line_match_max_score")) or 0.0) for rank in all_ranks]
    reason_counts: Counter[str] = Counter()
    verdict_counts: Counter[str] = Counter()
    for rank in all_ranks:
        reason_counts.update(rank.get("failure_reasons", []))
        verdict_counts.update([rank.get("verdict") or "partial"])
    best_by_query = []
    for query in queries:
        ranks = query.get("summary", {}).get("rank_summaries", [])
        best = sorted(
            ranks,
            key=lambda item: (
                verdict_rank(item.get("verdict")),
                item.get("faiss_l2_distance") if item.get("faiss_l2_distance") is not None else float("inf"),
            ),
        )[:1]
        if best:
            best_by_query.append(
                {
                    "query_id": query.get("id", ""),
                    "project": query.get("project", ""),
                    "rank": best[0].get("rank"),
                    "verdict": best[0].get("verdict"),
                    "distance": best[0].get("faiss_l2_distance"),
                    "evidence": best[0].get("embedding_evidence_max_score"),
                }
            )
    return {
        "query_count": len(queries),
        "retrieved_count": len(all_ranks),
        "distance_min": min(distances) if distances else None,
        "distance_max": max(distances) if distances else None,
        "distance_avg": sum(distances) / len(distances) if distances else None,
        "match_score_max": max(match_scores) if match_scores else 0.0,
        "resolved_count": sum(1 for rank in all_ranks if rank.get("source_resolved")),
        "reason_counts": dict(sorted(reason_counts.items())),
        "verdict_counts": dict(sorted(verdict_counts.items())),
        "best_by_query": best_by_query,
    }


def enrich_retrieval_summaries(queries: list[dict[str, Any]]) -> None:
    all_summaries = [
        summary
        for query in queries
        for summary in query.get("summary", {}).get("rank_summaries", [])
    ]
    distances = sorted(
        float(summary["faiss_l2_distance"])
        for summary in all_summaries
        if summary.get("faiss_l2_distance") is not None
    )
    for query in queries:
        rank_summaries = query.get("summary", {}).get("rank_summaries", [])
        by_rank = {
            int(summary.get("rank") or index + 1): summary
            for index, summary in enumerate(rank_summaries)
        }
        retrieved_by_rank = {
            int(item.get("rank") or index + 1): item
            for index, item in enumerate(query.get("retrieved", []))
        }
        sorted_ranks = sorted(by_rank)
        for position, rank in enumerate(sorted_ranks):
            summary = by_rank[rank]
            current_distance = summary.get("faiss_l2_distance")
            next_summary = by_rank.get(sorted_ranks[position + 1]) if position + 1 < len(sorted_ranks) else None
            next_distance = next_summary.get("faiss_l2_distance") if next_summary else None
            rank_gap = (
                float(next_distance) - float(current_distance)
                if current_distance is not None and next_distance is not None
                else None
            )
            percentile = distance_percentile(current_distance, distances)
            summary["rank_gap"] = rank_gap
            summary["distance_percentile"] = percentile
            summary["confidence_features"] = confidence_features(summary)
            summary["verdict"] = retrieval_verdict(summary)
            item = retrieved_by_rank.get(rank)
            if item is not None:
                item["summary"] = summary
        query["summary"] = summarize_query(query)
        for summary in query["summary"].get("rank_summaries", []):
            rank = int(summary.get("rank") or 0)
            if rank in by_rank:
                summary.update(by_rank[rank])


def distance_percentile(value: Any, distances: list[float]) -> float | None:
    if value is None or not distances:
        return None
    distance = float(value)
    lower_or_equal = sum(1 for item in distances if item <= distance)
    return lower_or_equal / len(distances)


def confidence_features(summary: dict[str, Any]) -> dict[str, Any]:
    evidence = float(summary.get("embedding_evidence_max_score") or summary.get("line_match_max_score") or 0.0)
    percentile = summary.get("distance_percentile")
    rank_gap = summary.get("rank_gap")
    return {
        "source_resolved": bool(summary.get("source_resolved")),
        "label_matches": "label mismatch" not in set(summary.get("failure_reasons") or []),
        "evidence_strong": evidence >= 0.65,
        "evidence_partial": evidence >= 0.35,
        "distance_close": percentile is not None and float(percentile) <= 0.4,
        "distance_weak": percentile is not None and float(percentile) >= 0.75,
        "rank_gap_clear": rank_gap is not None and float(rank_gap) >= 0.25,
        "bug_type_match": summary.get("bug_type_match"),
        "qualifier_match": summary.get("qualifier_match"),
        "ground_truth_relevant": summary.get("ground_truth_relevant"),
    }


def retrieval_verdict(summary: dict[str, Any]) -> str:
    features = summary.get("confidence_features") or confidence_features(summary)
    if not features.get("source_resolved"):
        return "unresolved"
    label_matches = bool(features.get("label_matches"))
    evidence = float(summary.get("embedding_evidence_max_score") or 0.0)
    percentile = summary.get("distance_percentile")
    truth = summary.get("ground_truth_relevant")
    if truth is False:
        return "suspicious"
    if truth is True and evidence >= 0.35:
        return "strong"
    if label_matches and evidence >= 0.65 and (percentile is None or float(percentile) <= 0.55):
        return "strong"
    if label_matches and (evidence >= 0.35 or (percentile is not None and float(percentile) <= 0.65)):
        return "partial"
    return "suspicious"


def verdict_rank(verdict: Any) -> int:
    return {"strong": 0, "partial": 1, "suspicious": 2, "unresolved": 3}.get(str(verdict), 4)


def line_tokens(text: str) -> Counter[str]:
    lowered = text.lower()
    raw_tokens = re.findall(r'"[^"]*"|\'[^\']*\'|[a-z_][a-z0-9_]*|\d+', lowered)
    tokens: Counter[str] = Counter()
    for token in raw_tokens:
        cleaned = token.strip("\"'")
        if not cleaned or cleaned in {"if", "for", "while", "return", "int", "char", "void", "const", "static"}:
            continue
        weight = 3 if cleaned in DANGER_TOKENS else 1
        tokens[cleaned] += weight
        for part in split_identifier(cleaned):
            if part and part != cleaned:
                tokens[part] += 1
    return tokens


def split_identifier(token: str) -> list[str]:
    parts = re.sub(r"([a-z])([A-Z])", r"\1_\2", token).lower()
    return [part for part in re.split(r"[_\W]+", parts) if len(part) > 2]


def useful_line(text: str, tokens: Counter[str]) -> bool:
    stripped = text.strip()
    if len(stripped) < 3 or stripped in {"{", "}", "};", "break;", "else"}:
        return False
    return bool(tokens)


def lexical_line_score(left: Counter[str], right: Counter[str]) -> float:
    if not left or not right:
        return 0.0
    left_keys = set(left)
    right_keys = set(right)
    intersection = sum(min(left[token], right[token]) for token in left_keys & right_keys)
    union = sum(max(left.get(token, 0), right.get(token, 0)) for token in left_keys | right_keys)
    jaccard = intersection / union if union else 0.0
    coverage = intersection / max(1, sum(left.values()))
    return (0.62 * jaccard) + (0.38 * coverage)


def embedding_line_score(heatmap_engine: "HeatmapEngine | None", left: str, right: str) -> float:
    if heatmap_engine is None:
        return 0.0
    left_embedding = heatmap_engine.embed(left)
    right_embedding = heatmap_engine.embed(right)
    distance = math.sqrt(max(0.0, l2_distance(left_embedding, right_embedding)))
    return 1.0 / (1.0 + distance)


def trace_context_weights(trace_steps: list[dict[str, Any]], context_lines: int) -> dict[tuple[str, int], float]:
    weights: dict[tuple[str, int], float] = {}
    for step in trace_steps:
        file_id = str(step.get("file_id") or "")
        line = safe_int(step.get("line"))
        if not file_id or line is None:
            continue
        for delta in range(-context_lines, context_lines + 1):
            target = line + delta
            if target < 1:
                continue
            distance = abs(delta)
            weight = 1.45 if distance == 0 else max(1.05, 1.3 - (distance * 0.08))
            key = (file_id, target)
            weights[key] = max(weights.get(key, 1.0), weight)
    return weights


def query_line_preview(query_code: str, line_number: int) -> str:
    lines = split_lines(query_code)
    if line_number < 1 or line_number > len(lines):
        return ""
    return lines[line_number - 1].strip()


class HeatmapEngine:
    def __init__(
        self,
        index_dir: Path,
        index_name: str,
        embedding_model_name: str,
        embedding_max_length: int,
        embedding_truncation_side: str,
        cache_dir: Path,
        require: bool,
    ) -> None:
        os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        try:
            import numpy as np
            import torch
            from transformers import AutoModel, AutoTokenizer, logging
        except ModuleNotFoundError:
            if require:
                raise
            raise
        logging.set_verbosity_error()
        self.np = np
        self.torch = torch
        self.max_length = embedding_max_length
        self.truncation_side = embedding_truncation_side
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_path = self.cache_dir / "embeddings.pkl"
        self.cache = self._read_cache()
        self.tokenizer = AutoTokenizer.from_pretrained(embedding_model_name, local_files_only=True)
        self.tokenizer.truncation_side = embedding_truncation_side
        device = "cuda" if torch.cuda.is_available() else "cpu"
        self.device = device
        self.model = AutoModel.from_pretrained(embedding_model_name, local_files_only=True).to(device)
        self.model.eval()
        # Touch index artifacts to catch incorrect CLI values early when required.
        index_path = index_dir / f"{index_name}.index"
        metadata_path = index_dir / f"{index_name}_metadata.pkl"
        if require and (not index_path.exists() or not metadata_path.exists()):
            raise FileNotFoundError(f"Missing index artifacts for {index_name} in {index_dir}")

    def embed(self, code: str):
        key = hashlib.sha256(
            f"{self.max_length}\0{self.truncation_side}\0{code}".encode("utf-8", errors="replace")
        ).hexdigest()
        if key in self.cache:
            return self.cache[key]
        inputs = self.tokenizer(
            [code],
            return_tensors="pt",
            truncation=True,
            padding=True,
            max_length=self.max_length,
        )
        inputs = {name: value.to(self.device) for name, value in inputs.items()}
        with self.torch.no_grad():
            outputs = self.model(**inputs)
        embedding = outputs.last_hidden_state[:, 0, :].detach().cpu().numpy()[0].astype("float32")
        self.cache[key] = embedding
        self._write_cache()
        return embedding

    def _read_cache(self) -> dict[str, Any]:
        if not self.cache_path.exists():
            return {}
        try:
            with self.cache_path.open("rb") as handle:
                return pickle.load(handle)
        except Exception:
            return {}

    def _write_cache(self) -> None:
        with self.cache_path.open("wb") as handle:
            pickle.dump(self.cache, handle)


def tokenizer_window_text(tokenizer, code: str, max_length: int, truncation_side: str) -> str:
    old_side = tokenizer.truncation_side
    tokenizer.truncation_side = truncation_side
    try:
        ids = tokenizer.encode(code, add_special_tokens=True, truncation=True, max_length=max_length)
    finally:
        tokenizer.truncation_side = old_side
    return tokenizer.decode(ids, skip_special_tokens=True)


def l2_distance(left: Any, right: Any) -> float:
    diff = left - right
    return float((diff * diff).sum())


def remove_line_once(code: str, source_line: str) -> str:
    lines = code.splitlines()
    stripped = source_line.strip()
    for idx, line in enumerate(lines):
        if line.strip() == stripped:
            return "\n".join(lines[:idx] + lines[idx + 1 :])
    return code


def write_site(output_dir: Path, site_data: dict[str, Any]) -> None:
    static_dir = SCRIPT_DIR / "static"
    for name in ["style.css", "app.js"]:
        shutil.copyfile(static_dir / name, output_dir / name)
    data_dir = output_dir / "data"
    data_dir.mkdir(exist_ok=True)
    json_text = json.dumps(site_data, ensure_ascii=False, indent=2)
    (data_dir / "site.json").write_text(json_text + "\n", encoding="utf-8")
    template = (static_dir / "index.html").read_text(encoding="utf-8")
    escaped_json = (
        json_text
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    (output_dir / "index.html").write_text(
        template.replace("__SIM_WEB_DATA__", escaped_json),
        encoding="utf-8",
    )


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8", errors="replace") as handle:
        return [{str(k): v or "" for k, v in row.items() if k is not None} for row in csv.DictReader(handle)]


def read_optional_csv(path: Path) -> list[dict[str, str]]:
    if not path or not path.exists():
        return []
    return read_csv_rows(path)


def build_metadata_index(rows: list[dict[str, str]]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for row in rows:
        for key in ["sample_id", "unique_id", "file_name", "project", "cve", "cve_id"]:
            value = str(row.get(key, "")).strip()
            if value:
                index.setdefault(value, row)
                index.setdefault(sample_unique_id(value), row)
    return index


def lookup_metadata(index: dict[str, dict[str, Any]], row: dict[str, Any] | None, fallback_id: str) -> dict[str, Any]:
    candidates = [fallback_id, sample_unique_id(fallback_id)]
    if row:
        candidates.extend(str(row.get(key, "")) for key in ["sample_id", "unique_id", "file_name", "project"])
    for candidate in candidates:
        if candidate and candidate in index:
            return index[candidate]
    return {}


def merge_metadata(base: dict[str, Any] | None, extra: dict[str, Any] | None) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for source in [base or {}, extra or {}]:
        for key in [
            "sample_id",
            "unique_id",
            "file_name",
            "project",
            "cve",
            "cve_id",
            "cwe",
            "cwe_id",
            "bug_type",
            "bug_type_hum",
            "qualifier",
            "procedure",
            "commit_hash",
            "vulnerable_line_numbers",
            "description",
            "affected_function",
        ]:
            value = source.get(key)
            if value not in {None, ""}:
                merged[key] = value
    return merged


def build_ground_truth_index(rows: list[dict[str, str]]) -> dict[tuple[str, str], dict[str, Any]]:
    index: dict[tuple[str, str], dict[str, Any]] = {}
    for row in rows:
        query_id = str(row.get("query_sample_id") or row.get("query_id") or row.get("sample_id") or "").strip()
        retrieved_id = str(row.get("retrieved_sample_id") or row.get("retrieved_id") or row.get("candidate_id") or "").strip()
        if query_id and retrieved_id:
            index[(query_id, retrieved_id)] = row
    return index


def normalize_ground_truth(row: dict[str, Any]) -> bool | None:
    for key in ["relevant", "is_relevant", "match", "correct", "label"]:
        value = str(row.get(key, "")).strip().lower()
        if value in {"1", "true", "yes", "y", "relevant", "correct"}:
            return True
        if value in {"0", "false", "no", "n", "irrelevant", "incorrect"}:
            return False
    return None


def build_projection_points(rows: list[dict[str, str]], selected_rows: list[dict[str, str]]) -> list[dict[str, Any]]:
    if not rows:
        return []
    selected_query_ids = {str(row.get("query_sample_id", "")) for row in selected_rows}
    points = []
    for row in rows:
        query_id = str(row.get("query_sample_id") or row.get("query_id") or "").strip()
        if selected_query_ids and query_id not in selected_query_ids:
            continue
        x = safe_float(row.get("x") or row.get("tsne_x") or row.get("umap_x"))
        y = safe_float(row.get("y") or row.get("tsne_y") or row.get("umap_y"))
        if x is None or y is None:
            continue
        points.append(
            {
                "query_id": query_id,
                "kind": row.get("kind") or row.get("point_type") or "",
                "rank": safe_int(row.get("rank")),
                "sample_id": row.get("sample_id") or row.get("retrieved_sample_id") or "",
                "project": row.get("project") or "",
                "label": row.get("label") or "",
                "distance": safe_float(row.get("distance") or row.get("faiss_l2_distance")),
                "x": x,
                "y": y,
            }
        )
    return points[:2000]


def resolve_existing_path(primary: Path, fallbacks: list[Path]) -> Path:
    if primary.exists():
        return primary
    for fallback in fallbacks:
        if fallback.exists():
            return fallback
    return primary


def select_rows(
    rows: list[dict[str, str]],
    query_id: str | None,
    top_k: int,
    all_queries: bool,
) -> list[dict[str, str]]:
    selected = []
    for row in rows:
        if query_id is not None and str(row.get("query_sample_id", "")) != str(query_id):
            continue
        rank = safe_int(row.get("rank")) or 0
        if rank < 1 or rank > top_k:
            continue
        selected.append(row)
    if query_id is None and not all_queries:
        first_query = selected[0]["query_sample_id"] if selected else None
        selected = [row for row in selected if row.get("query_sample_id") == first_query]
    return selected


def load_real_vul_records(path: Path) -> list[dict[str, Any]]:
    rows = parse_real_vul_csv(path.read_text(encoding="utf-8", errors="replace"))
    records = []
    for row in rows:
        code = row.get("processed_func", "").strip()
        target = row.get("target", "").strip()
        if not code:
            continue
        sample_id = row.get("unique_id") or row.get("file_name") or str(len(records) + 1)
        records.append(
            {
                **row,
                "sample_id": str(sample_id),
                "code": code,
                "label": int(target) if target in {"0", "1"} else None,
                "label_text": "Vulnerable" if target == "1" else "Safe" if target == "0" else "",
            }
        )
    return records


def parse_real_vul_csv(text: str) -> list[dict[str, str]]:
    lines = text.splitlines()
    if not lines:
        return []
    header = lines[0].split(",")
    expected = [
        "file_name",
        "unique_id",
        "target",
        "vulnerable_line_numbers",
        "project",
        "source_signature_path",
        "commit_hash",
        "dataset_type",
        "processed_func",
    ]
    if header[:9] != expected:
        reader = csv.DictReader(text.splitlines())
        return [{str(k): v or "" for k, v in row.items() if k is not None} for row in reader]
    starts = []
    for index, line in enumerate(lines[1:], start=1):
        if re.match(r"^\d+,\d+,[01],", line):
            starts.append(index)
    if not starts:
        reader = csv.DictReader(text.splitlines())
        return [{str(k): v or "" for k, v in row.items() if k is not None} for row in reader]
    starts.append(len(lines))
    records = []
    for current, next_start in zip(starts, starts[1:]):
        raw = "\n".join(lines[current:next_start])
        prefix, code = split_fixed_prefix(raw, expected_commas=8)
        values = parse_prefix_values(prefix)
        if len(values) != 8:
            continue
        code = code.strip()
        if code.startswith('"'):
            code = code[1:]
        if code.endswith('"'):
            code = code[:-1]
        row = dict(zip(header[:8], values))
        row["processed_func"] = code
        records.append(row)
    return records


def split_fixed_prefix(record: str, expected_commas: int) -> tuple[str, str]:
    in_quote = False
    comma_count = 0
    for index, char in enumerate(record):
        if char == '"':
            in_quote = not in_quote
        elif char == "," and not in_quote:
            comma_count += 1
            if comma_count == expected_commas:
                return record[:index], record[index + 1 :]
    raise ValueError("Could not split CSV record prefix.")


def parse_prefix_values(prefix: str) -> list[str]:
    values = []
    current = []
    in_quote = False
    index = 0
    while index < len(prefix):
        char = prefix[index]
        if char == '"':
            if in_quote and index + 1 < len(prefix) and prefix[index + 1] == '"':
                current.append('"')
                index += 2
                continue
            in_quote = not in_quote
        elif char == "," and not in_quote:
            values.append("".join(current))
            current = []
        else:
            current.append(char)
        index += 1
    values.append("".join(current))
    return values


def read_gitmodules(path: Path) -> dict[str, Path]:
    hints = {}
    if not path.exists():
        return hints
    current_path = None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if stripped.startswith("path = "):
            current_path = stripped.split("=", 1)[1].strip()
            hints[Path(current_path).name] = path.parent / current_path
    return hints


def resolve_signature_path(record: dict[str, Any], signature_db_dir: Path) -> Path | None:
    source = str(record.get("source_signature_path", ""))
    marker = "signature-db-ori/"
    if marker in source:
        return signature_db_dir / source.split(marker, 1)[1]
    file_name = str(record.get("file_name", "")).split("#", 1)[0]
    if file_name:
        return signature_db_dir / file_name
    return None


def sample_unique_id(sample_id: str) -> str:
    if "::" in sample_id:
        return sample_id.rsplit("::", 1)[1]
    return sample_id


def parse_trace_index(file_name: str) -> int:
    match = re.search(r"#trace(\d+)", file_name)
    return int(match.group(1)) if match else 1


def trace_step_category(elem: dict[str, Any]) -> str:
    description = str(elem.get("description", "")).lower()
    feature_text = str(elem.get("feature", "")).lower()
    text = f"{description} {feature_text}"
    if any(token in text for token in ["input", "recv", "fgets", "scanf", "read"]):
        return "input"
    if any(token in text for token in ["sink", "bug", "alarm"]):
        return "sink"
    if "librarycall" in text or "library_call" in text:
        return "library_call"
    if "call" in text:
        return "call"
    if "store" in text:
        return "store"
    if "prune" in text:
        return "prune"
    return "other"


def tri_state_match(left: str, right: str) -> bool | None:
    left_norm = normalize_metadata_value(left)
    right_norm = normalize_metadata_value(right)
    if not left_norm or not right_norm:
        return None
    return left_norm == right_norm


def normalize_metadata_value(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(value).lower())


def normalize_bug_traces(signature: dict[str, Any]) -> list[list[dict[str, Any]]]:
    bug_trace = signature.get("bug_trace")
    if not bug_trace:
        return [[]]
    if isinstance(bug_trace, dict):
        return [[bug_trace]]
    if not isinstance(bug_trace, list):
        return [[]]
    if all(isinstance(item, dict) for item in bug_trace):
        return [bug_trace]
    traces = []
    for item in bug_trace:
        if isinstance(item, list):
            traces.append([elem for elem in item if isinstance(elem, dict)])
        elif isinstance(item, dict):
            traces.append([item])
    return traces or [[]]


def trace_location(elem: dict[str, Any]) -> tuple[str | None, int | None]:
    line = elem.get("line_number")
    rel_path = None
    code = elem.get("code")
    if isinstance(code, str):
        parsed = parse_github_code_url(code)
        if parsed:
            rel_path = parsed["path"]
            if line is None:
                line = parsed["line"]
    if rel_path is None:
        rel_path = relative_path_from_filename(str(elem.get("filename", "")))
    try:
        return normalize_relative_path(rel_path or ""), int(line) if line is not None else None
    except (TypeError, ValueError):
        return normalize_relative_path(rel_path or ""), None


def parse_github_code_url(url: str) -> dict[str, Any] | None:
    match = CODE_URL_RE.match(url)
    if not match:
        return None
    line = int(match.group("line")) if match.group("line") else None
    end = int(match.group("end")) if match.group("end") else None
    return {"repo": match.group("repo"), "path": match.group("path"), "line": line, "end": end or line}


def resolve_project_roots(
    package_name: str,
    signature: dict[str, Any],
    roots: list[Path],
    repo_hints: dict[str, Path],
) -> list[Path]:
    candidates: list[Path] = []
    names = [package_name]
    for url in iter_code_urls(signature):
        parsed = parse_github_code_url(url)
        if parsed:
            repo_name = parsed["repo"].split("/")[-1]
            names.append(REPO_ALIASES.get(repo_name, repo_name))
    if package_name.startswith("CWE"):
        names.append("juliet-test-suites-c")
    for name in names:
        if not name:
            continue
        hinted = repo_hints.get(name)
        if hinted:
            candidates.append(hinted)
        for root in roots:
            candidates.append(root / name)
    seen = set()
    existing = []
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if resolved.exists():
            existing.append(resolved)
    return [path for path in existing if has_source_files(path)] or existing or [roots[0] / package_name]


def has_source_files(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        return any(child.is_file() and child.suffix.lower() in SOURCE_EXTENSIONS for child in path.rglob("*"))
    except OSError:
        return False


def iter_code_urls(elem: Any):
    if isinstance(elem, dict):
        for value in elem.values():
            if isinstance(value, str) and CODE_URL_RE.search(value):
                yield value
            else:
                yield from iter_code_urls(value)
    elif isinstance(elem, list):
        for item in elem:
            yield from iter_code_urls(item)


def find_local_file(
    project_root: Path,
    relative_path: str,
    project_cache: dict[Path, list[Path]],
    project_prefix: str | None = None,
) -> Path | None:
    if not relative_path:
        return None
    target = Path(relative_path)
    if target.is_absolute():
        target = Path(*target.parts[1:])
    exact = project_root / target
    if exact.exists() and exact.is_file():
        return exact
    normalized = normalize_relative_path(str(target))
    if normalized:
        normalized_candidate = project_root / normalized
        if normalized_candidate.exists() and normalized_candidate.is_file():
            return normalized_candidate
        parts = normalized.split("/")
        if parts and parts[0] == project_root.name:
            root_relative = project_root / "/".join(parts[1:])
            if root_relative.exists() and root_relative.is_file():
                return root_relative
    candidates = project_files(project_root, project_cache)
    basename = target.name
    for candidate in candidates:
        if candidate.name == basename:
            return candidate
    stem = target.stem
    for ext in SOURCE_EXTENSIONS:
        candidate = project_root / target.with_suffix(ext)
        if candidate.exists() and candidate.is_file():
            return candidate
    if project_prefix:
        for ext in SOURCE_EXTENSIONS:
            name = f"{project_prefix}-{stem}{ext}"
            for candidate in candidates:
                if candidate.name == name:
                    return candidate
    target_norm = normalize_filename(stem)
    for candidate in candidates:
        if normalize_filename(candidate.stem) == target_norm:
            return candidate
    for candidate in candidates:
        if target_norm and target_norm in normalize_filename(candidate.name):
            return candidate
    return None


def project_files(project_root: Path, cache: dict[Path, list[Path]]) -> list[Path]:
    root = project_root.resolve()
    if root not in cache:
        if root.exists():
            cache[root] = [path for path in root.rglob("*") if path.is_file()]
        else:
            cache[root] = []
    return cache[root]


def read_file_lines(path: Path, cache: dict[Path, list[str] | None]) -> list[str] | None:
    resolved = path.resolve()
    if resolved not in cache:
        try:
            cache[resolved] = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            cache[resolved] = None
    return cache[resolved]


def relative_path_from_filename(filename: str) -> str | None:
    if not filename:
        return None
    return normalize_relative_path(filename)


def normalize_relative_path(relative_path: str) -> str:
    path = relative_path.replace("\\", "/")
    if path.startswith("./"):
        path = path[2:]
    parts = [part for part in path.split("/") if part and part != "."]
    if "testcases" in parts:
        parts = parts[parts.index("testcases") + 1 :]
    return "/".join(parts)


def normalize_filename(name: str) -> str:
    return re.sub(r"[\W_]+", "", name.lower())


def parse_feature(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    try:
        parsed = json.loads(value)
        return json.dumps(parsed, ensure_ascii=False)
    except Exception:
        return value


def file_id_for(path: Path) -> str:
    return hashlib.sha1(str(path.resolve()).encode("utf-8", errors="replace")).hexdigest()[:12]


def display_path(path: Path, roots: list[Path]) -> str:
    for root in roots:
        try:
            return str(path.resolve().relative_to(root.resolve()))
        except ValueError:
            continue
    return str(path)


def split_lines(text: str) -> list[str]:
    return text.splitlines() or [""]


def safe_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def safe_float(value: Any) -> float | None:
    try:
        number = float(value)
        return number if math.isfinite(number) else None
    except (TypeError, ValueError):
        return None


def sort_key(value: str) -> tuple[int, Any]:
    return (0, int(value)) if str(value).isdigit() else (1, value)


if __name__ == "__main__":
    main()
