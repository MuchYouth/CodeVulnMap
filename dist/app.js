const dataNode = document.getElementById("sim-data");
const bootError = document.getElementById("bootError");
const siteData = parseSiteData();

const state = {
  queryIndex: 0,
  retrievedIndex: 0,
  fileId: null,
  activeMatchKey: null,
  filters: {
    label: "all",
    verdict: "all",
    project: "all",
    bugType: "all",
    resolved: "all",
    reason: "all",
  },
};

const TRACE_COLORS = [
  "#0f766e",
  "#2563eb",
  "#b45309",
  "#7c3aed",
  "#db2777",
  "#16a34a",
  "#dc2626",
  "#0891b2",
  "#9333ea",
  "#ca8a04",
  "#4f46e5",
  "#be123c",
];

const els = {
  traceTab: document.getElementById("traceTab"),
  overviewTab: document.getElementById("overviewTab"),
  tracePage: document.getElementById("tracePage"),
  overviewPage: document.getElementById("overviewPage"),
  querySelect: document.getElementById("querySelect"),
  rankSelect: document.getElementById("rankSelect"),
  verdictSummary: document.getElementById("verdictSummary"),
  metaList: document.getElementById("metaList"),
  timeline: document.getElementById("timeline"),
  matchList: document.getElementById("matchList"),
  evidenceDetail: document.getElementById("evidenceDetail"),
  queryCode: document.getElementById("queryCode"),
  queryMeta: document.getElementById("queryMeta"),
  matchConnector: document.getElementById("matchConnector"),
  fileTabs: document.getElementById("fileTabs"),
  sourceViewer: document.getElementById("sourceViewer"),
  sourceMinimap: document.getElementById("sourceMinimap"),
  warningsPanel: document.getElementById("warningsPanel"),
  warningsList: document.getElementById("warningsList"),
  overviewStats: document.getElementById("overviewStats"),
  labelFilter: document.getElementById("labelFilter"),
  verdictFilter: document.getElementById("verdictFilter"),
  projectFilter: document.getElementById("projectFilter"),
  bugTypeFilter: document.getElementById("bugTypeFilter"),
  resolvedFilter: document.getElementById("resolvedFilter"),
  reasonFilter: document.getElementById("reasonFilter"),
  bestRankSummary: document.getElementById("bestRankSummary"),
  queryRankTable: document.getElementById("queryRankTable"),
  scatterPlot: document.getElementById("scatterPlot"),
  projectionMap: document.getElementById("projectionMap"),
  resolveMatrix: document.getElementById("resolveMatrix"),
  failureReasons: document.getElementById("failureReasons"),
};

function init() {
  validateRequiredElements();
  if (!siteData.queries || siteData.queries.length === 0) {
    return;
  }
  renderWarnings();
  renderQueryOptions();
  renderOverviewFilters();
  renderOverview();
  selectQuery(0);
  els.traceTab.addEventListener("click", () => showPage("trace"));
  els.overviewTab.addEventListener("click", () => showPage("overview"));
  els.querySelect.addEventListener("change", () => selectQuery(Number(els.querySelect.value)));
  els.rankSelect.addEventListener("change", () => selectRetrieved(Number(els.rankSelect.value)));
  [els.labelFilter, els.verdictFilter, els.projectFilter, els.bugTypeFilter, els.resolvedFilter, els.reasonFilter].forEach((select) => {
    select.addEventListener("change", () => {
      state.filters[select.dataset.filterKey] = select.value;
      renderOverview();
    });
  });
  els.sourceViewer.addEventListener("scroll", syncTimelineToScroll, {passive: true});
  els.sourceViewer.addEventListener("scroll", redrawActiveConnector, {passive: true});
  els.queryCode.addEventListener("scroll", redrawActiveConnector, {passive: true});
  window.addEventListener("resize", redrawActiveConnector);
}

function parseSiteData() {
  try {
    const raw = dataNode?.textContent || "";
    if (!raw || raw.includes("__SIM_WEB_DATA__")) {
      throw new Error("Generated data is missing. Open sim_web/dist/index.html, not sim_web/static/index.html, or rerun build_site.py.");
    }
    const parsed = JSON.parse(raw);
    if (!parsed.queries || parsed.queries.length === 0) {
      throw new Error("Generated data has no queries.");
    }
    return parsed;
  } catch (error) {
    showBootError(error);
    return {queries: [], overview: {}, warnings: [String(error?.message || error)]};
  }
}

function validateRequiredElements() {
  const missing = Object.entries(els)
    .filter(([, value]) => !value)
    .map(([key]) => key);
  if (missing.length) {
    throw new Error(`Missing UI elements: ${missing.join(", ")}`);
  }
}

function showBootError(error) {
  if (!bootError) return;
  bootError.hidden = false;
  bootError.textContent = `sim_web 화면을 초기화하지 못했습니다: ${error?.message || error}`;
}

function showPage(page) {
  const trace = page === "trace";
  els.traceTab.classList.toggle("active", trace);
  els.overviewTab.classList.toggle("active", !trace);
  els.tracePage.classList.toggle("active", trace);
  els.overviewPage.classList.toggle("active", !trace);
}

function currentQuery() {
  return siteData.queries[state.queryIndex];
}

function currentRetrieved() {
  const query = currentQuery();
  return query?.retrieved?.[state.retrievedIndex];
}

function renderWarnings() {
  if (!siteData.warnings || siteData.warnings.length === 0) return;
  els.warningsPanel.hidden = false;
  els.warningsList.innerHTML = "";
  siteData.warnings.slice(0, 80).forEach((warning) => {
    const li = document.createElement("li");
    li.textContent = warning;
    els.warningsList.appendChild(li);
  });
}

function renderOverview() {
  renderOverviewStats();
  renderBestRankSummary();
  renderQueryRankTable();
  renderScatterPlot();
  renderProjectionMap();
  renderResolveMatrix();
  renderFailureReasons();
}

function renderOverviewStats() {
  const overview = siteData.overview || {};
  const stats = [
    ["Queries", overview.query_count ?? siteData.queries.length],
    ["Retrieved", overview.retrieved_count ?? ""],
    ["Avg distance", formatNumber(overview.distance_avg)],
    ["Resolved", `${overview.resolved_count ?? 0}/${overview.retrieved_count ?? 0}`],
    ["Strong", overview.verdict_counts?.strong ?? 0],
    ["Partial", overview.verdict_counts?.partial ?? 0],
    ["Suspicious", overview.verdict_counts?.suspicious ?? 0],
    ["Unresolved", overview.verdict_counts?.unresolved ?? 0],
  ];
  els.overviewStats.innerHTML = "";
  stats.forEach(([label, value]) => {
    const div = document.createElement("div");
    div.className = "stat-card";
    div.innerHTML = `<span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong>`;
    els.overviewStats.appendChild(div);
  });
}

function renderOverviewFilters() {
  const rows = overviewRows(false);
  fillFilter(els.labelFilter, "label", rows.map((row) => row.rank.label).filter(Boolean));
  fillFilter(els.verdictFilter, "verdict", rows.map((row) => verdictOf(row.rank)));
  fillFilter(els.projectFilter, "project", rows.map((row) => row.rank.project || row.query.project).filter(Boolean));
  fillFilter(els.bugTypeFilter, "bugType", rows.map((row) => row.rank.bug_type_hum || row.rank.bug_type).filter(Boolean));
  fillFilter(els.resolvedFilter, "resolved", ["resolved", "unresolved"]);
  const reasons = rows.flatMap((row) => row.rank.summary?.failure_reasons || []);
  fillFilter(els.reasonFilter, "reason", reasons);
}

function fillFilter(select, key, values) {
  const unique = Array.from(new Set(values.map((value) => String(value || "").trim()).filter(Boolean))).sort();
  select.dataset.filterKey = key;
  select.innerHTML = `<option value="all">All</option>${unique.map((value) => `<option value="${escapeHtml(value)}">${escapeHtml(value)}</option>`).join("")}`;
}

function renderBestRankSummary() {
  const rows = filteredOverviewRows();
  const bestByQuery = new Map();
  rows.forEach((row) => {
    const current = bestByQuery.get(row.query.id);
    if (!current || verdictOrder(verdictOf(row.rank)) < verdictOrder(verdictOf(current.rank))) {
      bestByQuery.set(row.query.id, row);
      return;
    }
    if (current && verdictOf(row.rank) === verdictOf(current.rank)) {
      const currentDistance = Number(current.rank.faiss_l2_distance);
      const distance = Number(row.rank.faiss_l2_distance);
      if (Number.isFinite(distance) && (!Number.isFinite(currentDistance) || distance < currentDistance)) {
        bestByQuery.set(row.query.id, row);
      }
    }
  });
  els.bestRankSummary.innerHTML = "";
  if (bestByQuery.size === 0) {
    els.bestRankSummary.append(emptyState("필터에 맞는 query가 없습니다."));
    return;
  }
  Array.from(bestByQuery.values()).forEach((row) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `best-rank-item verdict-${verdictOf(row.rank)}`;
    button.innerHTML = `
      <span><strong>Q${escapeHtml(row.query.id)}</strong><small>${escapeHtml(row.query.project || "")}</small></span>
      <span class="verdict-pill">${escapeHtml(verdictOf(row.rank))}</span>
      <span>R${escapeHtml(row.rank.rank)} · dist ${formatNumber(row.rank.faiss_l2_distance)} · evid ${formatNumber(evidenceScore(row.rank))}</span>
    `;
    button.addEventListener("click", () => jumpToQueryRank(row.queryIndex, row.rankIndex));
    els.bestRankSummary.appendChild(button);
  });
}

function renderQueryRankTable() {
  const rows = filteredOverviewRows();
  const distances = rows.map((row) => Number(row.rank.faiss_l2_distance)).filter(Number.isFinite);
  const min = Math.min(...distances, 0);
  const max = Math.max(...distances, 1);
  els.queryRankTable.innerHTML = "";
  siteData.queries.forEach((query, queryIndex) => {
    const row = document.createElement("div");
    row.className = "rank-table-row";
    row.style.gridTemplateColumns = `minmax(150px, 1.2fr) repeat(${query.retrieved.length}, minmax(100px, 1fr))`;
    const label = document.createElement("div");
    label.className = "rank-query-label";
    label.innerHTML = `<strong>Target ${escapeHtml(query.id)}</strong><span>${escapeHtml(query.project || "")}</span>`;
    row.appendChild(label);
    query.retrieved.forEach((rank, rankIndex) => {
      if (!rowPassesFilters({query, queryIndex, rank, rankIndex})) return;
      const distance = Number(rank.faiss_l2_distance);
      const matchScore = evidenceScore(rank);
      const resolved = Boolean(rank.summary?.source_resolved);
      const normalizedDistance = Number.isFinite(distance)
        ? 1 - ((distance - min) / Math.max(0.0001, max - min))
        : 0;
      const cell = document.createElement("button");
      cell.type = "button";
      cell.className = `rank-metric-cell verdict-${verdictOf(rank)}`;
      cell.style.setProperty("--distance-alpha", String(Math.min(0.92, Math.max(0.08, normalizedDistance))));
      cell.style.setProperty("--match-alpha", String(Math.min(0.92, Math.max(0.08, matchScore))));
      cell.innerHTML = `
        <span class="rank-cell-top"><strong>R${rank.rank}</strong><span>${escapeHtml(verdictOf(rank))}</span></span>
        <span class="metric-row"><span>dist</span><b>${formatNumber(distance)}</b></span>
        <span class="metric-row"><span>evid</span><b>${formatNumber(matchScore)}</b></span>
        <span class="metric-row"><span>gap</span><b>${formatNumber(rank.summary?.rank_gap)}</b></span>
      `;
      cell.addEventListener("click", () => jumpToQueryRank(queryIndex, rankIndex));
      row.appendChild(cell);
    });
    els.queryRankTable.appendChild(row);
  });
}

function renderScatterPlot() {
  const rows = filteredOverviewRows();
  const distances = rows.map((row) => Number(row.rank.faiss_l2_distance)).filter(Number.isFinite);
  const minDistance = Math.min(...distances, 0);
  const maxDistance = Math.max(...distances, 1);
  const width = 720;
  const height = 360;
  const pad = 44;
  const points = rows.map((row) => {
    const distance = Number(row.rank.faiss_l2_distance);
    const match = evidenceScore(row.rank);
    const x = pad + ((distance - minDistance) / Math.max(0.0001, maxDistance - minDistance)) * (width - pad * 2);
    const y = height - pad - Math.min(1, Math.max(0, match)) * (height - pad * 2);
    return {...row, distance, match, x, y};
  });
  els.scatterPlot.innerHTML = `
    <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="distance vs embedding evidence scatter plot">
      <rect x="${pad}" y="${pad}" width="${(width - pad * 2) / 2}" height="${(height - pad * 2) / 2}" class="zone zone-good"></rect>
      <rect x="${pad}" y="${pad + (height - pad * 2) / 2}" width="${(width - pad * 2) / 2}" height="${(height - pad * 2) / 2}" class="zone zone-embedding"></rect>
      <rect x="${pad + (width - pad * 2) / 2}" y="${pad + (height - pad * 2) / 2}" width="${(width - pad * 2) / 2}" height="${(height - pad * 2) / 2}" class="zone zone-weak"></rect>
      <line x1="${pad}" y1="${height - pad}" x2="${width - pad}" y2="${height - pad}" class="axis"></line>
      <line x1="${pad}" y1="${pad}" x2="${pad}" y2="${height - pad}" class="axis"></line>
      <text x="${pad}" y="${height - 10}" class="axis-label">low distance</text>
      <text x="${width - pad - 74}" y="${height - 10}" class="axis-label">high distance</text>
      <text x="8" y="${pad + 8}" class="axis-label">high evidence</text>
      <text x="8" y="${height - pad}" class="axis-label">low evidence</text>
      <text x="${pad + 8}" y="${pad + 18}" class="zone-label">retrieval close + source-window similar</text>
      <text x="${pad + 8}" y="${height - pad - 10}" class="zone-label">retrieval close, weak window evidence</text>
      <text x="${width - pad - 100}" y="${height - pad - 10}" class="zone-label">weak on both</text>
      ${points.map((point, index) => `
        <circle class="scatter-point scatter-${verdictOf(point.rank)} ${point.rank.summary?.source_resolved ? "is-resolved" : "is-unresolved"} ${point.rank.summary?.failure_reasons?.includes("label mismatch") ? "label-mismatch" : "label-match"}"
          data-point-index="${index}" cx="${point.x.toFixed(2)}" cy="${point.y.toFixed(2)}" r="${point.rank.summary?.source_resolved ? 6 : 4}">
          <title>Q${escapeHtml(point.query.id)} R${escapeHtml(point.rank.rank)} verdict=${escapeHtml(verdictOf(point.rank))} label=${escapeHtml(point.rank.label)} bug=${escapeHtml(point.rank.bug_type_hum || point.rank.bug_type || "")} resolved=${point.rank.summary?.source_resolved ? "yes" : "no"} distance=${formatNumber(point.distance)} evidence=${formatNumber(point.match)}</title>
        </circle>
      `).join("")}
    </svg>
  `;
  els.scatterPlot.querySelectorAll(".scatter-point").forEach((point) => {
    const item = points[Number(point.dataset.pointIndex)];
    point.addEventListener("click", () => jumpToQueryRank(item.queryIndex, item.rankIndex));
  });
}

function renderProjectionMap() {
  const points = (siteData.projection_points || []).filter((point) => {
    const query = siteData.queries.find((item) => String(item.id) === String(point.query_id));
    if (!query) return false;
    const rank = query.retrieved.find((item) => String(item.rank) === String(point.rank) || String(item.sample_id) === String(point.sample_id));
    if (!rank && point.kind !== "query" && state.filters.verdict !== "all") return false;
    return !rank || rowPassesFilters({
      query,
      queryIndex: siteData.queries.indexOf(query),
      rank,
      rankIndex: query.retrieved.indexOf(rank),
    });
  });
  if (!points.length) {
    els.projectionMap.innerHTML = "";
    els.projectionMap.append(emptyState("projection point CSV가 없거나 필터에 맞는 점이 없습니다."));
    return;
  }
  const width = 720;
  const height = 360;
  const pad = 28;
  const xs = points.map((point) => Number(point.x)).filter(Number.isFinite);
  const ys = points.map((point) => Number(point.y)).filter(Number.isFinite);
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs);
  const minY = Math.min(...ys);
  const maxY = Math.max(...ys);
  const mapped = points.map((point) => ({
    ...point,
    px: pad + ((Number(point.x) - minX) / Math.max(0.0001, maxX - minX)) * (width - pad * 2),
    py: height - pad - ((Number(point.y) - minY) / Math.max(0.0001, maxY - minY)) * (height - pad * 2),
  }));
  els.projectionMap.innerHTML = `
    <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="embedding projection map">
      <rect x="${pad}" y="${pad}" width="${width - pad * 2}" height="${height - pad * 2}" class="plot-frame"></rect>
      ${mapped.map((point, index) => `
        <circle class="projection-point projection-${escapeHtml(point.kind || "candidate")}" data-projection-index="${index}"
          cx="${point.px.toFixed(2)}" cy="${point.py.toFixed(2)}" r="${point.kind === "query" ? 7 : point.rank ? 5 : 3}">
          <title>Q${escapeHtml(point.query_id)} ${escapeHtml(point.kind || "")} R${escapeHtml(point.rank || "")} ${escapeHtml(point.project || "")} distance=${formatNumber(point.distance)}</title>
        </circle>
      `).join("")}
    </svg>
  `;
  els.projectionMap.querySelectorAll(".projection-point").forEach((node) => {
    const point = mapped[Number(node.dataset.projectionIndex)];
    const queryIndex = siteData.queries.findIndex((query) => String(query.id) === String(point.query_id));
    if (queryIndex < 0 || !point.rank) return;
    const rankIndex = siteData.queries[queryIndex].retrieved.findIndex((rank) => String(rank.rank) === String(point.rank));
    if (rankIndex >= 0) node.addEventListener("click", () => jumpToQueryRank(queryIndex, rankIndex));
  });
}

function renderResolveMatrix() {
  els.resolveMatrix.innerHTML = "";
  siteData.queries.forEach((query, queryIndex) => {
    const row = document.createElement("div");
    row.className = "matrix-row";
    row.style.gridTemplateColumns = `54px repeat(${query.retrieved.length}, minmax(38px, 1fr))`;
    row.appendChild(matrixLabel(`Q${query.id}`));
    query.retrieved.forEach((rank, rankIndex) => {
      if (!rowPassesFilters({query, queryIndex, rank, rankIndex})) return;
      const resolved = Boolean(rank.summary?.source_resolved ?? (rank.files && rank.files.length > 0 && !rank.unresolved));
      const cell = matrixCell(resolved ? 0.85 : 0.05, resolved ? "ok" : "miss", () => jumpToQueryRank(queryIndex, rankIndex));
      cell.classList.toggle("unresolved-cell", !resolved);
      row.appendChild(cell);
    });
    els.resolveMatrix.appendChild(row);
  });
}

function renderFailureReasons() {
  const reasons = {};
  filteredOverviewRows().forEach((row) => {
    (row.rank.summary?.failure_reasons || []).forEach((reason) => {
      reasons[reason] = (reasons[reason] || 0) + 1;
    });
  });
  els.failureReasons.innerHTML = "";
  if (Object.keys(reasons).length === 0) {
    els.failureReasons.append(emptyState("요약된 실패 이유가 없습니다."));
    return;
  }
  Object.entries(reasons).forEach(([reason, count]) => {
    const div = document.createElement("div");
    div.className = "reason-item";
    div.innerHTML = `<span>${escapeHtml(reason)}</span><strong>${escapeHtml(count)}</strong>`;
    div.addEventListener("click", () => {
      state.filters.reason = reason;
      els.reasonFilter.value = reason;
      renderOverview();
    });
    els.failureReasons.appendChild(div);
  });
}

function overviewRows() {
  const rows = [];
  siteData.queries.forEach((query, queryIndex) => {
    query.retrieved.forEach((rank, rankIndex) => {
      rows.push({query, queryIndex, rank, rankIndex});
    });
  });
  return rows;
}

function filteredOverviewRows() {
  return overviewRows().filter(rowPassesFilters);
}

function rowPassesFilters(row) {
  const filters = state.filters;
  const rank = row.rank;
  const resolved = rank.summary?.source_resolved ? "resolved" : "unresolved";
  const bugType = rank.bug_type_hum || rank.bug_type || "";
  const reasons = rank.summary?.failure_reasons || [];
  return (
    (filters.label === "all" || rank.label === filters.label) &&
    (filters.verdict === "all" || verdictOf(rank) === filters.verdict) &&
    (filters.project === "all" || rank.project === filters.project || row.query.project === filters.project) &&
    (filters.bugType === "all" || bugType === filters.bugType) &&
    (filters.resolved === "all" || resolved === filters.resolved) &&
    (filters.reason === "all" || reasons.includes(filters.reason))
  );
}

function matrixLabel(text) {
  const span = document.createElement("span");
  span.className = "matrix-label";
  span.textContent = text;
  return span;
}

function matrixCell(score, text, onClick) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "matrix-cell";
  button.style.backgroundColor = `rgba(37, 99, 235, ${Math.min(0.9, Math.max(0.08, score))})`;
  button.textContent = text;
  button.addEventListener("click", onClick);
  return button;
}

function renderQueryOptions() {
  els.querySelect.innerHTML = "";
  siteData.queries.forEach((query, index) => {
    const option = document.createElement("option");
    option.value = String(index);
    option.textContent = `Q${query.id} · ${query.project || "unknown project"}`;
    els.querySelect.appendChild(option);
  });
}

function selectQuery(index) {
  state.queryIndex = index;
  state.retrievedIndex = 0;
  els.querySelect.value = String(index);
  renderRankOptions();
  selectRetrieved(0);
}

function renderQuery() {
  const query = currentQuery();
  const item = currentRetrieved();
  const matchesByQueryLine = new Map();
  currentEvidence(item).forEach((match) => {
    for (let lineNo = Number(match.query_start || match.query_line); lineNo <= Number(match.query_end || match.query_line); lineNo += 1) {
      matchesByQueryLine.set(String(lineNo), match);
    }
  });
  els.queryCode.innerHTML = "";
  (query.code || [""]).forEach((line, offset) => {
    const lineNo = offset + 1;
    const match = matchesByQueryLine.get(String(lineNo));
    const div = document.createElement("div");
    div.className = "code-line query-line";
    div.dataset.queryLine = String(lineNo);
    if (match) {
      div.classList.add("matched-line", match.color_group);
      div.dataset.matchKey = matchKey(match);
      div.title = `embedding evidence to ${match.retrieved_path}:${lineRange(match, "retrieved")} · score ${formatNumber(match.score)}`;
      div.addEventListener("click", () => jumpToMatch(match));
    }

    const no = document.createElement("span");
    no.className = "line-no";
    no.textContent = String(lineNo);

    const marker = document.createElement("span");
    marker.className = "trace-pins";
    if (match) {
      const pin = document.createElement("span");
      pin.className = "pin match-pin";
      pin.textContent = String((currentEvidence(item).indexOf(match)) + 1);
      marker.appendChild(pin);
    }

    const code = document.createElement("span");
    code.className = "line-code";
    code.textContent = line || " ";

    div.append(no, marker, code);
    els.queryCode.appendChild(div);
  });
  els.queryMeta.textContent = `${query.label || ""} ${query.project ? "· " + query.project : ""}`;
}

function renderRankOptions() {
  const query = currentQuery();
  els.rankSelect.innerHTML = "";
  query.retrieved.forEach((item, index) => {
    const option = document.createElement("option");
    option.value = String(index);
    option.textContent = `RAG Rank ${item.rank} · ${item.sample_id}`;
    els.rankSelect.appendChild(option);
  });
}

function selectRetrieved(index) {
  state.retrievedIndex = index;
  state.activeMatchKey = null;
  els.rankSelect.value = String(index);
  const item = currentRetrieved();
  state.fileId = item?.files?.[0]?.id || null;
  renderVerdictSummary();
  renderMeta();
  renderTimeline();
  renderMatchList();
  renderEvidenceDetail(null);
  renderFileTabs();
  renderQuery();
  renderSource();
  if (els.matchConnector) els.matchConnector.innerHTML = "";
}

function jumpToQueryRank(queryIndex, rankIndex) {
  showPage("trace");
  selectQuery(queryIndex);
  selectRetrieved(rankIndex);
}

function renderVerdictSummary() {
  const item = currentRetrieved();
  const summary = item?.summary || {};
  const features = summary.confidence_features || {};
  const verdict = verdictOf(item);
  const featureRows = [
    ["source", features.source_resolved ? "resolved" : "unresolved"],
    ["label", features.label_matches ? "match" : "mismatch"],
    ["distance pct", formatPercent(summary.distance_percentile)],
    ["rank gap", formatNumber(summary.rank_gap)],
    ["bug type", matchText(summary.bug_type_match)],
    ["qualifier", matchText(summary.qualifier_match)],
  ];
  els.verdictSummary.innerHTML = `
    <div class="verdict-card verdict-${escapeHtml(verdict)}">
      <span class="verdict-label">${escapeHtml(verdict)}</span>
      <strong>${verdictCopy(verdict)}</strong>
      <small>evidence ${formatNumber(evidenceScore(item))} · distance ${formatNumber(item?.faiss_l2_distance)}</small>
    </div>
    <div class="feature-grid">
      ${featureRows.map(([key, value]) => `<span>${escapeHtml(key)}</span><b>${escapeHtml(value)}</b>`).join("")}
    </div>
  `;
}

function renderMeta() {
  const item = currentRetrieved();
  const rows = [
    ["Rank", item.rank],
    ["Sample", item.sample_id],
    ["Project", item.project],
    ["Bug", item.bug_type_hum || item.bug_type],
    ["Qualifier", item.qualifier],
    ["Distance", formatNumber(item.faiss_l2_distance)],
    ["Evidence max", formatNumber(evidenceScore(item))],
    ["Trace", `#${item.trace_index}`],
  ];
  els.metaList.innerHTML = "";
  rows.forEach(([key, value]) => {
    const dt = document.createElement("dt");
    const dd = document.createElement("dd");
    dt.textContent = key;
    dd.textContent = value ?? "";
    els.metaList.append(dt, dd);
  });
}

function renderTimeline() {
  const item = currentRetrieved();
  els.timeline.innerHTML = "";
  if (!item.trace_steps || item.trace_steps.length === 0) {
    els.timeline.append(emptyState("trace step이 없습니다."));
    return;
  }
  groupTraceSteps(item.trace_steps).forEach((group) => {
    const step = group.steps[0];
    const button = document.createElement("button");
    button.type = "button";
    button.className = `step trace-${step.category || "other"}${step.resolved ? "" : " unresolved"}`;
    button.style.setProperty("--trace-step-color", traceColor(step.index));
    button.dataset.stepIndex = String(step.index);
    button.dataset.fileId = step.file_id || "";
    button.dataset.line = String(step.line || "");
    button.innerHTML = `
      <div><span class="step-index">${step.index}</span><span class="step-category">${escapeHtml(step.category || "other")}</span><span class="step-title">${escapeHtml(step.description || "trace step")}</span></div>
      <div class="step-detail">${escapeHtml(step.display_path || "unresolved")} ${step.line ? ":" + step.line : ""}${group.steps.length > 1 ? ` · ${group.steps.length} repeated steps` : ""}</div>
    `;
    button.addEventListener("click", () => jumpToStep(step));
    els.timeline.appendChild(button);
  });
}

function groupTraceSteps(steps) {
  const groups = [];
  steps.forEach((step) => {
    const key = `${step.file_id || ""}:${step.line || ""}:${step.category || "other"}:${step.description || ""}`;
    const last = groups[groups.length - 1];
    if (last && last.key === key) {
      last.steps.push(step);
    } else {
      groups.push({key, steps: [step]});
    }
  });
  return groups;
}

function renderMatchList() {
  const item = currentRetrieved();
  els.matchList.innerHTML = "";
  const matches = currentEvidence(item);
  if (matches.length === 0) {
    els.matchList.append(emptyState("Embedding evidence가 없습니다."));
    return;
  }
  matches.forEach((match, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `match-item ${match.color_group}`;
    button.dataset.matchKey = matchKey(match);
    const l2 = match.embedding_l2_distance;
    const similarity = match.embedding_similarity;
    const traceWeight = match.trace_weight;
    button.innerHTML = `
      <span class="match-chip">${index + 1}</span>
      <span class="match-copy">
        <span>Q${lineRange(match, "query")} ↔ ${escapeHtml(match.retrieved_path)}:${lineRange(match, "retrieved")}</span>
        <small>CodeBERT window · sim ${formatNumber(similarity)} · L2 ${formatNumber(l2)}${traceWeight ? ` · trace x${formatNumber(traceWeight)}` : ""}</small>
      </span>
      <span class="match-score">${formatNumber(match.score)}</span>
    `;
    button.addEventListener("click", () => jumpToMatch(match));
    els.matchList.appendChild(button);
  });
}

function renderEvidenceDetail(match) {
  const item = currentRetrieved();
  const selected = match || currentEvidence(item)[0];
  if (!selected) {
    els.evidenceDetail.innerHTML = "";
    els.evidenceDetail.append(emptyState("선택된 evidence가 없습니다."));
    return;
  }
  const features = [
    ["score", formatNumber(selected.score)],
    ["sim", formatNumber(selected.embedding_similarity)],
    ["L2", formatNumber(selected.embedding_l2_distance)],
    ["trace", selected.trace_weight ? `x${formatNumber(selected.trace_weight)}` : ""],
  ];
  els.evidenceDetail.innerHTML = `
    <div class="evidence-metrics">${features.map(([k, v]) => `<span>${escapeHtml(k)} <b>${escapeHtml(v)}</b></span>`).join("")}</div>
    <div class="compare-card">
      <div>
        <h3>Query Q${lineRange(selected, "query")}</h3>
        <pre>${highlightDanger(selected.query_text || "")}</pre>
      </div>
      <div>
        <h3>${escapeHtml(selected.retrieved_path || "Retrieved")} ${lineRange(selected, "retrieved")}</h3>
        <pre>${highlightDanger(selected.retrieved_text || "")}</pre>
      </div>
    </div>
  `;
}

function renderFileTabs() {
  const item = currentRetrieved();
  els.fileTabs.innerHTML = "";
  if (!item.files || item.files.length === 0) return;
  item.files.forEach((file) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `file-tab${file.id === state.fileId ? " active" : ""}`;
    button.title = file.path;
    button.textContent = file.path;
    button.addEventListener("click", () => {
      state.fileId = file.id;
      renderFileTabs();
      renderSource();
    });
    els.fileTabs.appendChild(button);
  });
}

function renderSource() {
  const item = currentRetrieved();
  const file = (item.files || []).find((candidate) => candidate.id === state.fileId);
  els.sourceViewer.innerHTML = "";
  if (!file) {
    els.sourceViewer.append(emptyState("원본 소스를 찾지 못했습니다. warnings를 확인하세요."));
    return;
  }

  const stepsByLine = new Map();
  const matchesByLine = new Map();
  item.trace_steps
    .filter((step) => step.file_id === file.id && step.line)
    .forEach((step) => {
      const key = String(step.line);
      if (!stepsByLine.has(key)) stepsByLine.set(key, []);
      stepsByLine.get(key).push(step);
    });
  currentEvidence(item)
    .filter((match) => match.file_id === file.id)
    .forEach((match) => {
      for (let lineNo = Number(match.retrieved_start || match.retrieved_line); lineNo <= Number(match.retrieved_end || match.retrieved_line); lineNo += 1) {
        matchesByLine.set(String(lineNo), match);
      }
    });
  const embedded = new Set((file.embedded_lines || []).map(String));
  const heatmap = file.heatmap || {};

  file.lines.forEach((line, offset) => {
    const lineNo = offset + 1;
    const steps = stepsByLine.get(String(lineNo)) || [];
    const match = matchesByLine.get(String(lineNo));
    const score = Number(heatmap[String(lineNo)] || 0);
    const div = document.createElement("div");
    div.className = "code-line";
    div.dataset.fileId = file.id;
    div.dataset.line = String(lineNo);
    if (steps.length) {
      div.classList.add("trace-line");
      div.style.setProperty("--trace-step-color", traceColor(steps[0].index));
    }
    if (match) {
      div.classList.add("matched-line", match.color_group);
      div.dataset.matchKey = matchKey(match);
      div.title = `embedding evidence to query lines ${lineRange(match, "query")} · score ${formatNumber(match.score)}`;
      div.addEventListener("click", () => focusMatch(match));
    }
    if (embedded.size && !embedded.has(String(lineNo))) div.classList.add("not-embedded");
    if (score > 0) {
      div.style.backgroundColor = `rgba(var(--heat), ${Math.min(0.72, 0.12 + score * 0.58)})`;
      div.title = `embedding similarity score ${score.toFixed(4)}`;
    }

    const no = document.createElement("span");
    no.className = "line-no";
    no.textContent = String(lineNo);

    const pins = document.createElement("span");
    pins.className = "trace-pins";
    steps.forEach((step) => {
      const pin = document.createElement("span");
      pin.className = "pin";
      pin.style.setProperty("--trace-step-color", traceColor(step.index));
      pin.textContent = String(step.index);
      pin.title = step.description || "";
      pins.appendChild(pin);
    });
    if (match) {
      const pin = document.createElement("span");
      pin.className = "pin match-pin";
      pin.textContent = "M";
      pin.title = `Q${lineRange(match, "query")}`;
      pins.appendChild(pin);
    }

    const code = document.createElement("span");
    code.className = "line-code";
    code.textContent = line || " ";

    div.append(no, pins, code);
    els.sourceViewer.appendChild(div);
  });
  renderSourceMinimap(file, stepsByLine, matchesByLine);
}

function jumpToStep(step) {
  if (!step.resolved || !step.file_id) return;
  if (state.fileId !== step.file_id) {
    state.fileId = step.file_id;
    renderFileTabs();
    renderSource();
  }
  requestAnimationFrame(() => {
    const line = els.sourceViewer.querySelector(`.code-line[data-file-id="${cssEscape(step.file_id)}"][data-line="${step.line}"]`);
    if (!line) return;
    line.scrollIntoView({block: "center"});
    setActiveStep(step.index);
    setActiveLine(step.file_id, step.line);
  });
}

function jumpToMatch(match) {
  if (state.fileId !== match.file_id) {
    state.fileId = match.file_id;
    renderFileTabs();
    renderSource();
  }
  renderQuery();
  requestAnimationFrame(() => {
    const retrievedLine = els.sourceViewer.querySelector(`.code-line[data-file-id="${cssEscape(match.file_id)}"][data-line="${match.retrieved_line}"]`);
    if (retrievedLine) retrievedLine.scrollIntoView({block: "center"});
    focusMatch(match);
  });
}

function focusMatch(match) {
  const key = matchKey(match);
  document.querySelectorAll(".active-match").forEach((node) => node.classList.remove("active-match"));
  document.querySelectorAll(`[data-match-key="${cssEscape(key)}"]`).forEach((node) => node.classList.add("active-match"));
  const queryLine = els.queryCode.querySelector(`.query-line[data-query-line="${match.query_line}"]`);
  if (queryLine) queryLine.scrollIntoView({block: "center"});
  state.activeMatchKey = key;
  renderEvidenceDetail(match);
  redrawActiveConnector();
}

function renderSourceMinimap(file, stepsByLine, matchesByLine) {
  els.sourceMinimap.innerHTML = "";
  const lineCount = Math.max(1, Number(file.line_count || file.lines?.length || 1));
  const markers = [];
  stepsByLine.forEach((steps, line) => {
    markers.push({
      line: Number(line),
      kind: "trace",
      color: traceColor(steps[0]?.index || 1),
      title: steps.map((step) => `${step.index}: ${step.description}`).join("\n"),
    });
  });
  matchesByLine.forEach((match, line) => {
    markers.push({line: Number(line), kind: "match", title: `Evidence Q${lineRange(match, "query")}`});
  });
  markers.forEach((marker) => {
    if (!Number.isFinite(marker.line)) return;
    const button = document.createElement("button");
    button.type = "button";
    button.className = `minimap-marker ${marker.kind}`;
    button.title = marker.title;
    if (marker.color) button.style.setProperty("--trace-step-color", marker.color);
    button.style.top = `${Math.max(0, Math.min(98, (marker.line / lineCount) * 100))}%`;
    button.addEventListener("click", () => {
      const line = els.sourceViewer.querySelector(`.code-line[data-file-id="${cssEscape(file.id)}"][data-line="${marker.line}"]`);
      if (line) line.scrollIntoView({block: "center"});
    });
    els.sourceMinimap.appendChild(button);
  });
}

function redrawActiveConnector() {
  if (!state.activeMatchKey || !els.matchConnector) return;
  const queryLine = els.queryCode.querySelector(`.query-line[data-match-key="${cssEscape(state.activeMatchKey)}"]`);
  const sourceLine = els.sourceViewer.querySelector(`.code-line[data-match-key="${cssEscape(state.activeMatchKey)}"]`);
  if (!queryLine || !sourceLine) {
    els.matchConnector.innerHTML = "";
    return;
  }
  const pageRect = els.tracePage.getBoundingClientRect();
  const qRect = queryLine.getBoundingClientRect();
  const sRect = sourceLine.getBoundingClientRect();
  const startX = qRect.right - pageRect.left;
  const startY = qRect.top + qRect.height / 2 - pageRect.top;
  const endX = sRect.left - pageRect.left;
  const endY = sRect.top + sRect.height / 2 - pageRect.top;
  const minX = Math.min(startX, endX);
  const maxX = Math.max(startX, endX);
  const minY = Math.min(startY, endY);
  const maxY = Math.max(startY, endY);
  els.matchConnector.style.left = `${minX}px`;
  els.matchConnector.style.top = `${minY - 18}px`;
  els.matchConnector.style.width = `${Math.max(24, maxX - minX)}px`;
  els.matchConnector.style.height = `${Math.max(36, maxY - minY + 36)}px`;
  const localStartX = startX - minX;
  const localStartY = startY - (minY - 18);
  const localEndX = endX - minX;
  const localEndY = endY - (minY - 18);
  const midX = (localStartX + localEndX) / 2;
  els.matchConnector.innerHTML = `
    <path d="M ${localStartX} ${localStartY} C ${midX} ${localStartY}, ${midX} ${localEndY}, ${localEndX} ${localEndY}" />
  `;
}

function syncTimelineToScroll() {
  const item = currentRetrieved();
  if (!item) return;
  const viewerRect = els.sourceViewer.getBoundingClientRect();
  const lines = Array.from(els.sourceViewer.querySelectorAll(".code-line.trace-line"));
  let best = null;
  let bestDistance = Number.POSITIVE_INFINITY;
  lines.forEach((line) => {
    const rect = line.getBoundingClientRect();
    if (rect.bottom < viewerRect.top || rect.top > viewerRect.bottom) return;
    const distance = Math.abs(rect.top - (viewerRect.top + viewerRect.height * 0.32));
    if (distance < bestDistance) {
      bestDistance = distance;
      best = line;
    }
  });
  if (!best) return;
  const step = item.trace_steps.find((candidate) => candidate.file_id === best.dataset.fileId && String(candidate.line) === best.dataset.line);
  if (!step) return;
  setActiveStep(step.index);
  setActiveLine(step.file_id, step.line);
}

function setActiveStep(stepIndex) {
  els.timeline.querySelectorAll(".step").forEach((button) => {
    button.classList.toggle("active", button.dataset.stepIndex === String(stepIndex));
  });
}

function setActiveLine(fileId, lineNumber) {
  els.sourceViewer.querySelectorAll(".code-line.active-line").forEach((line) => line.classList.remove("active-line"));
  const line = els.sourceViewer.querySelector(`.code-line[data-file-id="${cssEscape(fileId)}"][data-line="${lineNumber}"]`);
  if (line) line.classList.add("active-line");
}

function currentEvidence(item = currentRetrieved()) {
  return item?.embedding_evidence || item?.line_matches || [];
}

function evidenceScore(rank) {
  return Number(rank?.summary?.embedding_evidence_max_score ?? rank?.summary?.line_match_max_score ?? 0);
}

function traceColor(index) {
  const number = Math.max(1, Number(index) || 1);
  return TRACE_COLORS[(number - 1) % TRACE_COLORS.length];
}

function verdictOf(rank) {
  return rank?.summary?.verdict || "partial";
}

function verdictOrder(verdict) {
  return {strong: 0, partial: 1, suspicious: 2, unresolved: 3}[verdict] ?? 4;
}

function verdictCopy(verdict) {
  return {
    strong: "근거가 강한 검색 결과",
    partial: "일부 근거가 맞는 후보",
    suspicious: "검토가 필요한 후보",
    unresolved: "소스/trace 확인 불가",
  }[verdict] || "검토가 필요한 후보";
}

function matchText(value) {
  if (value === true) return "match";
  if (value === false) return "mismatch";
  return "unknown";
}

function formatPercent(value) {
  const number = Number(value);
  return Number.isFinite(number) ? `${Math.round(number * 100)}%` : "";
}

function highlightDanger(text) {
  const danger = new Set([
    "alloca", "atoi", "calloc", "execl", "execle", "execlp", "execv", "execve", "execvp",
    "fgets", "fprintf", "fscanf", "free", "gets", "malloc", "memcpy", "memmove", "popen",
    "printf", "recv", "scanf", "snprintf", "sprintf", "strcat", "strcpy", "strlen",
    "strncat", "strncpy", "system", "vfprintf", "vprintf", "vsnprintf", "vsprintf",
  ]);
  return escapeHtml(text).replace(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g, (token) => (
    danger.has(token.toLowerCase()) ? `<mark>${token}</mark>` : token
  ));
}

function lineRange(match, side) {
  const prefix = side === "query" ? "query" : "retrieved";
  const center = Number(match[`${prefix}_line`]);
  const start = Number(match[`${prefix}_start`] || center);
  const end = Number(match[`${prefix}_end`] || center);
  return start === end ? String(center) : `${start}-${end}`;
}

function matchKey(match) {
  return `${match.query_line}:${match.query_start || match.query_line}:${match.query_end || match.query_line}:${match.file_id}:${match.retrieved_line}:${match.retrieved_start || match.retrieved_line}:${match.retrieved_end || match.retrieved_line}`;
}

function emptyState(text) {
  const div = document.createElement("div");
  div.className = "empty-state";
  div.textContent = text;
  return div;
}

function formatNumber(value) {
  if (value === null || value === undefined || value === "") return "";
  const number = Number(value);
  return Number.isFinite(number) ? number.toFixed(4) : String(value);
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function cssEscape(value) {
  if (window.CSS && CSS.escape) return CSS.escape(value);
  return String(value).replaceAll('"', '\\"');
}

try {
  init();
} catch (error) {
  showBootError(error);
  console.error(error);
}
