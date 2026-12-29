import { memo, useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { diagnoseEvent, hasSensitiveData, redactSecrets } from "./eventKnowledge";
import "./App.css";

interface LogEntry {
  record_id: number;
  timestamp: string;
  level: number;
  event_id: string;
  provider: string;
  message?: string;
  raw_json: string;
}

interface IndexedLog {
  entry: LogEntry;
  lvl: { text: string; cls: string; rowCls: string };
  ts: { time: string; date: string; full: string };
  searchBlob: string;
  preview: string;
}

interface LogRowProps {
  row: IndexedLog;
  isSelected: boolean;
  isNew: boolean;
  onSelect: (entry: LogEntry) => void;
}

type LevelFilter = "all" | "errors" | "warnings" | "info";

const CHANNELS = [
  { id: "System", label: "\u0421истема" },
  { id: "Application", label: "\u041Fриложения" },
  { id: "Security", label: "\u0411езопасность" },
];

function getLevelMeta(level: number) {
  if (level === 1) return { text: "\u041A\u0420\u0418\u0422", cls: "crit", rowCls: "row-err" };
  if (level === 2) return { text: "\u041E\u0428\u0418\u0411", cls: "err", rowCls: "row-err" };
  if (level === 3) return { text: "\u041F\u0420\u0415\u0414", cls: "warn", rowCls: "row-warn" };
  return { text: "\u0418\u041D\u0424\u041E", cls: "info", rowCls: "" };
}

function formatTs(ts: string) {
  const d = new Date(ts);
  if (!isNaN(d.getTime())) {
    const time = d.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    const date = d.toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit" });
    return { time, date, full: `${date}.${d.getFullYear()} ${time}` };
  }
  const clean = ts.replace("T", " ").slice(0, 19);
  return { time: clean.slice(11, 19) || clean, date: clean.slice(5, 10), full: clean };
}

function riskLabel(risk: "safe" | "attention" | "critical") {
  if (risk === "critical") return "\u041Aритично";
  if (risk === "attention") return "\u0412нимание";
  return "\u0428татно";
}

function channelDisplayName(name: string) {
  const found = CHANNELS.find((ch) => ch.id === name);
  if (found) return found.label;
  if (name.toLowerCase().endsWith(".evtx")) {
    const parts = name.split(/[/\\]/);
    return parts[parts.length - 1] || name;
  }
  return name;
}

const LogRow = memo(function LogRow({ row, isSelected, isNew, onSelect }: LogRowProps) {
  const { entry, lvl, ts, preview } = row;
  return (
    <tr
      className={`log-row ${lvl.rowCls} ${isSelected ? "selected" : ""} ${isNew ? "row-new" : ""}`}
      onClick={() => onSelect(entry)}
    >
      <td className="cell-time">
        {ts.time}
        <span className="cell-date">{ts.date}</span>
      </td>
      <td><span className={`lvl-tag ${lvl.cls}`}>{lvl.text}</span></td>
      <td className="cell-id">#{entry.event_id}</td>
      <td className="cell-prov" title={entry.provider}>{entry.provider}</td>
      <td className="cell-msg" title={preview}>{preview}</td>
    </tr>
  );
});

export default function App() {
  const [logName, setLogName] = useState("System");
  const [limit, setLimit] = useState(200);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [search, setSearch] = useState("");
  const [levelFilter, setLevelFilter] = useState<LevelFilter>("all");
  const [selected, setSelected] = useState<LogEntry | null>(null);
  const [tab, setTab] = useState<"message" | "xml">("message");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [summaryCopied, setSummaryCopied] = useState(false);
  const [live, setLive] = useState(false);
  const [privacy, setPrivacy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [lastSync, setLastSync] = useState("");
  const [newIds, setNewIds] = useState<Set<number>>(new Set());

  const knownIdsRef = useRef<Set<number>>(new Set());
  const requestSeqRef = useRef(0);
  const flashTimerRef = useRef<number | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const summaryTimerRef = useRef<number | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  const deferredSearch = useDeferredValue(search);
  const isEvtxFile = logName.toLowerCase().endsWith(".evtx");
  const activeLabel = channelDisplayName(logName);
  const isAccessDenied =
    error.toLowerCase().includes("\u043Eтказано в доступе") ||
    error.toLowerCase().includes("access is denied");

  const fetchLogs = useCallback(async (channel: string, count: number, silent = false) => {
    const seq = ++requestSeqRef.current;
    if (!silent) {
      setLoading(true);
      setError("");
      setSelected(null);
    }
    try {
      const data = await invoke<LogEntry[]>("load_logs", { logName: channel, limit: count });
      if (seq !== requestSeqRef.current) return;

      if (silent && knownIdsRef.current.size > 0) {
        const fresh = new Set<number>();
        for (const item of data) {
          if (!knownIdsRef.current.has(item.record_id)) fresh.add(item.record_id);
        }
        if (fresh.size > 0) {
          setNewIds(fresh);
          if (flashTimerRef.current) window.clearTimeout(flashTimerRef.current);
          flashTimerRef.current = window.setTimeout(() => setNewIds(new Set()), 2500);
        }
      }
      knownIdsRef.current = new Set(data.map((d) => d.record_id));
      setLogs(data);
      setError("");
      setLastSync(new Date().toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit", second: "2-digit" }));
    } catch (e) {
      if (seq !== requestSeqRef.current) return;
      if (!silent) setLogs([]);
      setError(String(e));
    } finally {
      if (seq === requestSeqRef.current && !silent) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    knownIdsRef.current = new Set();
    fetchLogs(logName, limit, false);
  }, [logName, limit, fetchLogs]);

  useEffect(() => {
    if (!live || isEvtxFile || isAccessDenied) { if (isAccessDenied) setLive(false); return; }
    let cancelled = false;
    let timerId: number | null = null;

    const schedule = () => {
      timerId = window.setTimeout(async () => {
        if (cancelled) return;
        await fetchLogs(logName, limit, true);
        if (!cancelled) schedule();
      }, 5000);
    };

    schedule();
    return () => {
      cancelled = true;
      if (timerId !== null) window.clearTimeout(timerId);
    };
  }, [live, isEvtxFile, isAccessDenied, logName, limit, fetchLogs]);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | null = null;
    getCurrentWebview()
      .onDragDropEvent((event) => {
        if (!active) return;
        const t = event.payload.type;
        if (t === "enter" || t === "over") {
          setDragging(true);
        } else if (t === "drop") {
          setDragging(false);
          const evtx = event.payload.paths.find((p) => p.toLowerCase().endsWith(".evtx"));
          if (evtx) {
            setLive(false);
            setLogName(evtx);
          } else {
            setError("\u041Fоддерживаются только файлы .evtx");
          }
        } else {
          setDragging(false);
        }
      })
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch((e) => {
        if (active) console.warn("DragDrop init failed:", e);
      });
    return () => {
      active = false;
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    return () => {
      if (flashTimerRef.current) window.clearTimeout(flashTimerRef.current);
      if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
      if (summaryTimerRef.current) window.clearTimeout(summaryTimerRef.current);
    };
  }, []);

  const baseLogs = useMemo(() => {
    return logs.map((entry) => {
      const flatMsg = (entry.message || "-").replace(/\s+/g, " ").trim();
      return {
        entry,
        lvl: getLevelMeta(entry.level),
        ts: formatTs(entry.timestamp),
        flatMsg,
        rawSlice: flatMsg.slice(0, 420),
        searchBlob: `${entry.provider}\n${entry.event_id}\n${entry.message || ""}\n${entry.raw_json}`.toLowerCase(),
      };
    });
  }, [logs]);

  const indexedLogs = useMemo<IndexedLog[]>(() => {
    return baseLogs.map((item) => {
      const redacted = privacy ? redactSecrets(item.rawSlice) : item.rawSlice;
      const clipped = redacted.length > 220 ? `${redacted.slice(0, 220)}...` : redacted;
      const preview = item.flatMsg.length > 420 && !clipped.endsWith("...") ? `${clipped}...` : clipped;
      return {
        entry: item.entry,
        lvl: item.lvl,
        ts: item.ts,
        searchBlob: item.searchBlob,
        preview,
      };
    });
  }, [baseLogs, privacy]);

  const counts = useMemo(() => {
    let errors = 0;
    let warnings = 0;
    let info = 0;
    for (const l of logs) {
      if (l.level === 1 || l.level === 2) errors++;
      else if (l.level === 3) warnings++;
      else info++;
    }
    return { total: logs.length, errors, warnings, info };
  }, [logs]);

  const filtered = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase();
    return indexedLogs.filter((row) => {
      const lvlNum = row.entry.level;
      if (levelFilter === "errors" && lvlNum !== 1 && lvlNum !== 2) return false;
      if (levelFilter === "warnings" && lvlNum !== 3) return false;
      if (levelFilter === "info" && (lvlNum === 1 || lvlNum === 2 || lvlNum === 3)) return false;
      if (!q) return true;
      return row.searchBlob.includes(q);
    });
  }, [indexedLogs, levelFilter, deferredSearch]);

  const selectedView = useMemo(() => {
    if (!selected) return null;
    const rawMsg = selected.message || "";
    const leakFound = !privacy && (hasSensitiveData(rawMsg) || hasSensitiveData(selected.raw_json));
    return {
      lvl: getLevelMeta(selected.level),
      ts: formatTs(selected.timestamp),
      diag: diagnoseEvent(selected.event_id, selected.provider, selected.level),
      rawMsg,
      shownMsg: rawMsg ? (privacy ? redactSecrets(rawMsg) : rawMsg) : "",
      shownXml: privacy ? redactSecrets(selected.raw_json) : selected.raw_json,
      leakFound,
    };
  }, [selected, privacy]);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const inSearch = document.activeElement === searchRef.current;
      if ((e.ctrlKey && e.key.toLowerCase() === "f") || (e.key === "/" && !inSearch)) {
        e.preventDefault();
        searchRef.current?.focus();
        return;
      }
      if (e.key === "F5") {
        e.preventDefault();
        fetchLogs(logName, limit, false);
        return;
      }
      if (e.key === "Escape") {
        if (inSearch) searchRef.current?.blur();
        else setSelected(null);
        return;
      }
      if (!inSearch && (e.key === "ArrowDown" || e.key === "ArrowUp") && filtered.length > 0) {
        e.preventDefault();
        const idx = selected ? filtered.findIndex((item) => item.entry.record_id === selected.record_id) : -1;
        const nextIdx =
          e.key === "ArrowDown"
            ? idx < filtered.length - 1 ? idx + 1 : 0
            : idx > 0 ? idx - 1 : filtered.length - 1;
        setSelected(filtered[nextIdx].entry);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [filtered, selected, fetchLogs, logName, limit]);

  useEffect(() => {
    if (!selected) return;
    const row = document.querySelector("tr.log-row.selected");
    row?.scrollIntoView({ block: "nearest", behavior: "auto" });
  }, [selected]);

  const displayText = useCallback((text: string) => (privacy ? redactSecrets(text) : text), [privacy]);

  async function handlePickFile() {
    try {
      const path = await invoke<string | null>("pick_evtx_file");
      if (path) {
        setLive(false);
        setLogName(path);
      }
    } catch (e) {
      setError(String(e));
    }
  }

  async function handleRestartAdmin() {
    try {
      await invoke("restart_as_admin");
    } catch (e) {
      setError(String(e));
    }
  }

  function handleCopy() {
    if (!selected) return;
    const raw = tab === "message" && selected.message ? selected.message : selected.raw_json;
    navigator.clipboard
      .writeText(displayText(raw))
      .then(() => {
        setCopied(true);
        if (copyTimerRef.current) window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = window.setTimeout(() => setCopied(false), 1400);
      })
      .catch(() => setError("\u041Dе удалось скопировать в буфер обмена"));
  }

  function handleExportSummary() {
    if (filtered.length === 0) return;
    const slice = filtered.slice(0, 50);
    const lines = [
      `## \u041Eтчёт Event Radar (${activeLabel})`,
      `\u0412сего: ${counts.total} | \u041Eшибок: ${counts.errors} | \u041Fредупреждений: ${counts.warnings} | \u041Fоказано: ${filtered.length}`,
      "",
    ];
    for (const item of slice) {
      const diag = diagnoseEvent(item.entry.event_id, item.entry.provider, item.entry.level);
      const msg = displayText((item.entry.message || "-").replace(/\s+/g, " ").trim()).slice(0, 300);
      lines.push(`- **[${item.lvl.text}] #${item.entry.event_id}** \`${item.ts.full}\` — **${item.entry.provider}**`);
      if (diag) lines.push(`  - \u0414иагноз: ${diag.title}`);
      lines.push(`  - ${msg}`);
    }
    navigator.clipboard
      .writeText(lines.join("\n"))
      .then(() => {
        setSummaryCopied(true);
        if (summaryTimerRef.current) window.clearTimeout(summaryTimerRef.current);
        summaryTimerRef.current = window.setTimeout(() => setSummaryCopied(false), 1600);
      })
      .catch(() => setError("\u041Dе удалось скопировать в буфер обмена"));
  }

  const errPct = counts.total ? (counts.errors / counts.total) * 100 : 0;
  const warnPct = counts.total ? (counts.warnings / counts.total) * 100 : 0;
  const infoPct = counts.total ? (counts.info / counts.total) * 100 : 0;

  return (
    <div className="shell">
      {dragging && (
        <div className="drop-overlay">{"\u041Eтпустите .evtx файл для открытия"}</div>
      )}

      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
              <circle cx="12" cy="12" r="9" />
              <circle cx="12" cy="12" r="3" />
              <path d="M12 12l6-6" />
            </svg>
          </div>
          <span className="brand-name">Event Radar</span>
          <span className="brand-tag">0.4</span>
        </div>

        <div className="nav-wrap">
          <div className="nav-group">
            <div className="nav-head">{"\u0416урналы"}</div>
            {CHANNELS.map((ch) => (
              <button
                key={ch.id}
                className={`nav-item ${logName === ch.id ? "active" : ""}`}
                onClick={() => setLogName(ch.id)}
              >
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
                  {ch.id === "System" && <><rect x="4" y="4" width="16" height="16" rx="2" /><rect x="9" y="9" width="6" height="6" /></>}
                  {ch.id === "Application" && <><rect x="3" y="3" width="7" height="7" rx="1" /><rect x="14" y="3" width="7" height="7" rx="1" /><rect x="3" y="14" width="7" height="7" rx="1" /><rect x="14" y="14" width="7" height="7" rx="1" /></>}
                  {ch.id === "Security" && <path d="M12 3l7 4v5c0 5-3.5 8-7 9-3.5-1-7-4-7-9V7l7-4z" />}
                </svg>
                <span>{ch.label}</span>
              </button>
            ))}
            {isEvtxFile && (
              <button className="nav-item active" title={logName}>
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
                  <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                  <polyline points="14 2 14 8 20 8" />
                </svg>
                <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{activeLabel}</span>
              </button>
            )}
          </div>

          <div className="nav-group">
            <div className="nav-head">{"\u0424ильтр"}</div>
            <button className={`nav-item ${levelFilter === "all" ? "active" : ""}`} onClick={() => setLevelFilter("all")}>
              <span className="sev-dot all" />
              <span>{"\u0412се события"}</span>
              <span className="nav-num">{counts.total}</span>
            </button>
            <button className={`nav-item ${levelFilter === "errors" ? "active" : ""}`} onClick={() => setLevelFilter("errors")}>
              <span className="sev-dot err" />
              <span>{"\u041Eшибки"}</span>
              <span className={`nav-num ${counts.errors > 0 ? "has-err" : ""}`}>{counts.errors}</span>
            </button>
            <button className={`nav-item ${levelFilter === "warnings" ? "active" : ""}`} onClick={() => setLevelFilter("warnings")}>
              <span className="sev-dot warn" />
              <span>{"\u041Fредупреждения"}</span>
              <span className={`nav-num ${counts.warnings > 0 ? "has-warn" : ""}`}>{counts.warnings}</span>
            </button>
            <button className={`nav-item ${levelFilter === "info" ? "active" : ""}`} onClick={() => setLevelFilter("info")}>
              <span className="sev-dot info" />
              <span>{"\u0418нформация"}</span>
              <span className="nav-num">{counts.info}</span>
            </button>
          </div>
        </div>

        <div className="sidebar-foot">
          <span className={`status-dot ${loading ? "busy" : live && !isEvtxFile ? "live" : ""}`} />
          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {live && !isEvtxFile ? "\u0410\u0412\u0422\u041E 5с" : activeLabel}
          </span>
          {lastSync && <span style={{ marginLeft: "auto", flexShrink: 0 }}>{lastSync}</span>}
        </div>
      </aside>

      <main className="main">
        <header className="toolbar">
          <div className="search-box">
            <svg className="search-ico" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <circle cx="11" cy="11" r="8" />
              <path d="M21 21l-4.35-4.35" />
            </svg>
            <input
              ref={searchRef}
              className="search-in"
              placeholder={"\u041Fоиск по коду, источнику или тексту..."}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            {search ? (
              <button className="search-clr" onClick={() => setSearch("")}>x</button>
            ) : (
              <span className="search-kbd">/</span>
            )}
          </div>

          <button
            className="tool-btn"
            onClick={handlePickFile}
            title={"\u041Eткрыть локальный файл журнала (.evtx)"}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
            </svg>
            <span>{"\u041Eткрыть .evtx"}</span>
          </button>

          <button
            className={`tool-btn ${live && !isEvtxFile ? "live-on" : ""}`}
            onClick={() => setLive((v) => !v)}
            disabled={isEvtxFile}
            title={"\u0410втообновление каждые 5 секунд"}
          >
            <span className={`status-dot ${live && !isEvtxFile ? "live" : ""}`} />
            <span>{"\u0410вто"}</span>
          </button>

          <button
            className={`tool-btn ${privacy ? "priv-on" : ""}`}
            onClick={() => setPrivacy((v) => !v)}
            title={"\u0421крыть ключи, токены, пароли и IP"}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 3l7 4v5c0 5-3.5 8-7 9-3.5-1-7-4-7-9V7l7-4z" />
            </svg>
            <span>{privacy ? "\u0421крытие: \u0412\u041A\u041B" : "\u0421крытие"}</span>
          </button>

          <button
            className="tool-btn"
            onClick={handleExportSummary}
            disabled={filtered.length === 0}
            title={"\u0421копировать сводку отфильтрованных событий"}
          >
            <span>{summaryCopied ? "\u0421копировано" : "\u0421водка"}</span>
          </button>

          <div className="seg">
            {[100, 200, 500].map((n) => (
              <button key={n} className={`seg-item ${limit === n ? "active" : ""}`} onClick={() => setLimit(n)}>
                {n}
              </button>
            ))}
          </div>

          <button className="tool-btn" onClick={() => fetchLogs(logName, limit, false)} disabled={loading}>
            <svg className={loading ? "spin" : ""} width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M21 12a9 9 0 1 1-2.64-6.36" />
              <polyline points="21 3 21 9 15 9" />
            </svg>
            <span>{"\u041Eбновить"}</span>
          </button>
        </header>

        <div className="subbar">
          <span className="sub-mono" title={logName}>{activeLabel}</span>
          <span>{"\u041Fоказано "}<strong className="sub-mono" style={{ color: "var(--text)" }}>{filtered.length}</strong> / <span className="sub-mono">{counts.total}</span></span>
          <div className="dist-bar" title={`\u041Eшибки: ${counts.errors} | \u041Fредупреждения: ${counts.warnings} | \u0418нформация: ${counts.info}`}>
            <div className="dist-err" style={{ width: `${errPct}%` }} />
            <div className="dist-warn" style={{ width: `${warnPct}%` }} />
            <div className="dist-info" style={{ width: `${infoPct}%` }} />
          </div>
          <div className="sub-right">
            {newIds.size > 0 && <span className="pill-new">+{newIds.size} новых</span>}
            {privacy && <span style={{ color: "#f5c04e" }}>{"\u0414анные скрыты"}</span>}
          </div>
        </div>

        {error && (
          <div className="err-strip">
            <span>{error}</span>
            {isAccessDenied && (
              <button className="err-action" onClick={handleRestartAdmin}>
                {"\u041Fерезапустить от администратора"}
              </button>
            )}
          </div>
        )}

        <div className="workspace">
          <div className="grid-pane">
            {loading && logs.length === 0 ? (
              <div className="empty">{"\u0427итаю журнал "}{activeLabel}...</div>
            ) : filtered.length === 0 ? (
              <div className="empty">{"\u041Dет событий по текущему фильтру"}</div>
            ) : (
              <table className="log-table">
                <colgroup>
                  <col style={{ width: "118px" }} />
                  <col style={{ width: "68px" }} />
                  <col style={{ width: "68px" }} />
                  <col style={{ width: "190px" }} />
                  <col />
                </colgroup>
                <thead>
                  <tr>
                    <th>{"\u0412ремя"}</th>
                    <th>{"\u0422ип"}</th>
                    <th>{"\u041Aод"}</th>
                    <th>{"\u0418сточник"}</th>
                    <th>{"\u0421ообщение"}</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((row) => (
                    <LogRow
                      key={row.entry.record_id}
                      row={row}
                      isSelected={selected?.record_id === row.entry.record_id}
                      isNew={newIds.has(row.entry.record_id)}
                      onSelect={setSelected}
                    />
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {selected && selectedView && (
            <aside className="inspector">
              <div className="insp-head">
                <div style={{ minWidth: 0 }}>
                  <h3 className="insp-title">{selected.provider}</h3>
                  <div className="insp-meta">
                    <span className={`lvl-tag ${selectedView.lvl.cls}`}>{selectedView.lvl.text}</span>
                    <span className="insp-sep">/</span>
                    <span>#{selected.event_id}</span>
                    <span className="insp-sep">/</span>
                    <span>{selectedView.ts.full}</span>
                  </div>
                </div>
                <button className="close-btn" onClick={() => setSelected(null)} title={"\u0417акрыть (Esc)"}>x</button>
              </div>

              {selectedView.diag && (
                <div className={`diag-box ${selectedView.diag.risk}`}>
                  <div className="diag-top">
                    <span className="diag-title">{selectedView.diag.title}</span>
                    <span className={`diag-risk ${selectedView.diag.risk}`}>{riskLabel(selectedView.diag.risk)}</span>
                  </div>
                  <p className="diag-text">{selectedView.diag.summary}</p>
                  <p className="diag-act"><strong>{"\u0427то делать: "}</strong>{selectedView.diag.action}</p>
                </div>
              )}

              {selectedView.leakFound && (
                <div className="secret-warn">
                  <span>{"\u0412 тексте найдены ключи или токены"}</span>
                  <button className="secret-btn" onClick={() => setPrivacy(true)}>{"\u0421крыть"}</button>
                </div>
              )}

              <div className="insp-tabs">
                <div className="seg">
                  <button className={`seg-item ${tab === "message" ? "active" : ""}`} onClick={() => setTab("message")}>
                    {"\u041Eписание"}
                  </button>
                  <button className={`seg-item ${tab === "xml" ? "active" : ""}`} onClick={() => setTab("xml")}>
                    {"\u0418сходный XML"}
                  </button>
                </div>
                <button className="tool-btn" onClick={handleCopy}>
                  {copied ? "\u0421копировано" : "\u041Aопировать"}
                </button>
              </div>

              <div className="insp-body">
                {tab === "message" ? (
                  <pre className="msg-pre">
                    {selectedView.shownMsg || "\u041Eписание отсутствует — откройте вкладку «\u0418сходный XML»."}
                  </pre>
                ) : (
                  <pre className="xml-pre">{selectedView.shownXml}</pre>
                )}
              </div>
            </aside>
          )}
        </div>
      </main>
    </div>
  );
}