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
type TimeRange = number | null;

const CHANNELS = [
  { id: "System", label: "Система" },
  { id: "Application", label: "Приложения" },
  { id: "Security", label: "Безопасность" },
];

const EXTRA_CHANNELS = [
  { id: "Microsoft-Windows-Windows Defender/Operational", label: "Defender" },
  { id: "Microsoft-Windows-TaskScheduler/Operational", label: "Планировщик" },
  { id: "Microsoft-Windows-PowerShell/Operational", label: "PowerShell" },
  { id: "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", label: "RDP-сеансы" },
];

const TIME_RANGES: { value: TimeRange; label: string }[] = [
  { value: 1, label: "1ч" },
  { value: 24, label: "24ч" },
  { value: 168, label: "7д" },
  { value: null, label: "Всё" },
];

function getLevelMeta(level: number) {
  if (level === 1) return { text: "КРИТ", cls: "crit", rowCls: "row-err" };
  if (level === 2) return { text: "ОШИБ", cls: "err", rowCls: "row-err" };
  if (level === 3) return { text: "ПРЕД", cls: "warn", rowCls: "row-warn" };
  return { text: "ИНФО", cls: "info", rowCls: "" };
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
  if (risk === "critical") return "Критично";
  if (risk === "attention") return "Внимание";
  return "Штатно";
}

function timeRangeLabel(hours: TimeRange) {
  const found = TIME_RANGES.find((t) => t.value === hours);
  return found ? found.label : "Всё";
}

function channelDisplayName(name: string) {
  const base = CHANNELS.find((ch) => ch.id === name);
  if (base) return base.label;
  const extra = EXTRA_CHANNELS.find((ch) => ch.id === name);
  if (extra) return extra.label;
  if (name.toLowerCase().endsWith(".evtx")) {
    const parts = name.split(/[/\\]/);
    return parts[parts.length - 1] || name;
  }
  return name.replace(/^Microsoft-Windows-/i, "");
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
  const [sinceHours, setSinceHours] = useState<TimeRange>(null);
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

  const [channelModalOpen, setChannelModalOpen] = useState(false);
  const [allChannels, setAllChannels] = useState<string[]>([]);
  const [channelsLoading, setChannelsLoading] = useState(false);
  const [channelsError, setChannelsError] = useState("");
  const [channelQuery, setChannelQuery] = useState("");

  const knownIdsRef = useRef<Set<number>>(new Set());
  const requestSeqRef = useRef(0);
  const flashTimerRef = useRef<number | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const summaryTimerRef = useRef<number | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const channelSearchRef = useRef<HTMLInputElement>(null);

  const deferredSearch = useDeferredValue(search);
  const deferredChannelQuery = useDeferredValue(channelQuery);
  const isEvtxFile = logName.toLowerCase().endsWith(".evtx");
  const isPresetChannel =
    CHANNELS.some((ch) => ch.id === logName) || EXTRA_CHANNELS.some((ch) => ch.id === logName);
  const isCustomChannel = !isEvtxFile && !isPresetChannel;
  const activeLabel = channelDisplayName(logName);
  const isAccessDenied =
    error.toLowerCase().includes("отказано в доступе") ||
    error.toLowerCase().includes("access is denied");

  const fetchLogs = useCallback(
    async (channel: string, count: number, hours: TimeRange, silent = false) => {
      const seq = ++requestSeqRef.current;
      if (!silent) {
        setLoading(true);
        setError("");
        setSelected(null);
      }
      try {
        const data = await invoke<LogEntry[]>("load_logs", {
          logName: channel,
          limit: count,
          sinceHours: hours,
        });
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
        setLastSync(
          new Date().toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit", second: "2-digit" })
        );
      } catch (e) {
        if (seq !== requestSeqRef.current) return;
        if (!silent) setLogs([]);
        setError(String(e));
      } finally {
        if (seq === requestSeqRef.current && !silent) {
          setLoading(false);
        }
      }
    },
    []
  );

  const loadAllChannels = useCallback(async (force = false) => {
    if (!force && allChannels.length > 0) return;
    setChannelsLoading(true);
    setChannelsError("");
    try {
      const list = await invoke<string[]>("list_channels");
      setAllChannels(list);
    } catch (e) {
      setChannelsError(String(e));
    } finally {
      setChannelsLoading(false);
    }
  }, [allChannels.length]);

  useEffect(() => {
    knownIdsRef.current = new Set();
    fetchLogs(logName, limit, sinceHours, false);
  }, [logName, limit, sinceHours, fetchLogs]);

  useEffect(() => {
    if (!live || isEvtxFile || isAccessDenied) {
      if (isAccessDenied) setLive(false);
      return;
    }
    let cancelled = false;
    let timerId: number | null = null;

    const schedule = () => {
      timerId = window.setTimeout(async () => {
        if (cancelled) return;
        await fetchLogs(logName, limit, sinceHours, true);
        if (!cancelled) schedule();
      }, 5000);
    };

    schedule();
    return () => {
      cancelled = true;
      if (timerId !== null) window.clearTimeout(timerId);
    };
  }, [live, isEvtxFile, isAccessDenied, logName, limit, sinceHours, fetchLogs]);

  useEffect(() => {
    if (!channelModalOpen) return;
    loadAllChannels(false);
    const id = window.setTimeout(() => channelSearchRef.current?.focus(), 20);
    return () => window.clearTimeout(id);
  }, [channelModalOpen, loadAllChannels]);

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
            setSinceHours(null);
            setLogName(evtx);
          } else {
            setError("Поддерживаются только файлы .evtx");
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

  const filteredChannels = useMemo(() => {
    const q = deferredChannelQuery.trim().toLowerCase();
    if (!q) return allChannels;
    return allChannels.filter((ch) => ch.toLowerCase().includes(q));
  }, [allChannels, deferredChannelQuery]);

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
      if (channelModalOpen) {
        if (e.key === "Escape") {
          e.preventDefault();
          setChannelModalOpen(false);
        }
        return;
      }
      const activeEl = document.activeElement as HTMLElement | null;
      const inInput = activeEl?.tagName === "INPUT" || activeEl?.tagName === "TEXTAREA";
      if ((e.ctrlKey && e.key.toLowerCase() === "f") || (e.key === "/" && !inInput)) {
        e.preventDefault();
        searchRef.current?.focus();
        return;
      }
      if (e.key === "F5") {
        e.preventDefault();
        fetchLogs(logName, limit, sinceHours, false);
        return;
      }
      if (e.key === "Escape") {
        if (inInput) activeEl?.blur();
        else setSelected(null);
        return;
      }
      if (!inInput && (e.key === "ArrowDown" || e.key === "ArrowUp") && filtered.length > 0) {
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
  }, [channelModalOpen, filtered, selected, fetchLogs, logName, limit, sinceHours]);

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
        setSinceHours(null);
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

  function handleSelectChannel(channel: string) {
    setChannelModalOpen(false);
    setChannelQuery("");
    setLogName(channel);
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
      .catch(() => setError("Не удалось скопировать в буфер обмена"));
  }

  function handleExportSummary() {
    if (filtered.length === 0) return;
    const slice = filtered.slice(0, 50);
    const metaFlags = [`Период: ${timeRangeLabel(sinceHours)}`];
    if (privacy) metaFlags.push("Скрытие: ВКЛ");
    const lines = [
      `## Отчёт Event Radar (${activeLabel})`,
      `Всего: ${counts.total} | Ошибок: ${counts.errors} | Предупреждений: ${counts.warnings} | В отчёте: ${slice.length} из ${filtered.length} | ${metaFlags.join(" | ")}`,
      "",
    ];
    for (const item of slice) {
      const diag = diagnoseEvent(item.entry.event_id, item.entry.provider, item.entry.level);
      const msg = displayText((item.entry.message || "-").replace(/\s+/g, " ").trim()).slice(0, 300);
      lines.push(`- **[${item.lvl.text}] #${item.entry.event_id}** \`${item.ts.full}\` — **${item.entry.provider}**`);
      if (diag) lines.push(`  - Диагноз: ${diag.title}`);
      lines.push(`  - ${msg}`);
    }
    navigator.clipboard
      .writeText(lines.join("\n"))
      .then(() => {
        setSummaryCopied(true);
        if (summaryTimerRef.current) window.clearTimeout(summaryTimerRef.current);
        summaryTimerRef.current = window.setTimeout(() => setSummaryCopied(false), 1600);
      })
      .catch(() => setError("Не удалось скопировать в буфер обмена"));
  }

  const errPct = counts.total ? (counts.errors / counts.total) * 100 : 0;
  const warnPct = counts.total ? (counts.warnings / counts.total) * 100 : 0;
  const infoPct = counts.total ? (counts.info / counts.total) * 100 : 0;
  const visibleChannels = filteredChannels.slice(0, 200);

  return (
    <div className="shell">
      {dragging && (
        <div className="drop-overlay">Отпустите .evtx файл для открытия</div>
      )}

      {channelModalOpen && (
        <div className="modal-backdrop" onClick={() => setChannelModalOpen(false)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-head">
              <div>
                <h3 className="modal-title">Все каналы Windows</h3>
                <div className="modal-sub">
                  {channelsLoading
                    ? "Загружаю список через wevtutil..."
                    : `Найдено ${filteredChannels.length} из ${allChannels.length}`}
                </div>
              </div>
              <div className="modal-actions">
                <button
                  className="tool-btn"
                  onClick={() => loadAllChannels(true)}
                  disabled={channelsLoading}
                >
                  Обновить
                </button>
                <button
                  className="close-btn"
                  onClick={() => setChannelModalOpen(false)}
                  title="Закрыть (Esc)"
                >
                  x
                </button>
              </div>
            </div>

            <div className="modal-search">
              <input
                ref={channelSearchRef}
                className="search-in"
                placeholder="Поиск канала (например: Defender, DNS, USB, PowerShell)..."
                value={channelQuery}
                onChange={(e) => setChannelQuery(e.target.value)}
              />
            </div>

            {channelsError && <div className="err-strip">{channelsError}</div>}

            <div className="channel-list">
              {channelsLoading && allChannels.length === 0 ? (
                <div className="empty">Читаю список каналов...</div>
              ) : visibleChannels.length === 0 ? (
                <div className="empty">Каналы по запросу не найдены</div>
              ) : (
                <>
                  {visibleChannels.map((ch) => (
                    <button
                      key={ch}
                      className={`channel-item ${logName === ch ? "active" : ""}`}
                      onClick={() => handleSelectChannel(ch)}
                      title={ch}
                    >
                      {ch}
                    </button>
                  ))}
                  {filteredChannels.length > visibleChannels.length && (
                    <div className="channel-more">
                      Показаны первые {visibleChannels.length} из {filteredChannels.length} — уточните поиск
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        </div>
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
          <span className="brand-tag">0.5</span>
        </div>

        <div className="nav-wrap">
          <div className="nav-group">
            <div className="nav-head">Журналы</div>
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
                <span className="nav-ellipsis">{activeLabel}</span>
              </button>
            )}
            {isCustomChannel && (
              <button className="nav-item active" title={logName}>
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
                  <polyline points="4 17 10 11 4 5" />
                  <line x1="12" y1="19" x2="20" y2="19" />
                </svg>
                <span className="nav-ellipsis">{activeLabel}</span>
              </button>
            )}
          </div>

          <div className="nav-group">
            <div className="nav-head">Диагностика</div>
            {EXTRA_CHANNELS.map((ch) => (
              <button
                key={ch.id}
                className={`nav-item ${logName === ch.id ? "active" : ""}`}
                onClick={() => setLogName(ch.id)}
                title={ch.id}
              >
                <span className="chan-dot" />
                <span className="nav-ellipsis">{ch.label}</span>
              </button>
            ))}
            <button className="nav-item nav-more" onClick={() => setChannelModalOpen(true)}>
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8">
                <circle cx="11" cy="11" r="7" />
                <path d="M20 20l-3.5-3.5" />
              </svg>
              <span>Все каналы...</span>
            </button>
          </div>

          <div className="nav-group">
            <div className="nav-head">Фильтр</div>
            <button className={`nav-item ${levelFilter === "all" ? "active" : ""}`} onClick={() => setLevelFilter("all")}>
              <span className="sev-dot all" />
              <span>Все события</span>
              <span className="nav-num">{counts.total}</span>
            </button>
            <button className={`nav-item ${levelFilter === "errors" ? "active" : ""}`} onClick={() => setLevelFilter("errors")}>
              <span className="sev-dot err" />
              <span>Ошибки</span>
              <span className={`nav-num ${counts.errors > 0 ? "has-err" : ""}`}>{counts.errors}</span>
            </button>
            <button className={`nav-item ${levelFilter === "warnings" ? "active" : ""}`} onClick={() => setLevelFilter("warnings")}>
              <span className="sev-dot warn" />
              <span>Предупреждения</span>
              <span className={`nav-num ${counts.warnings > 0 ? "has-warn" : ""}`}>{counts.warnings}</span>
            </button>
            <button className={`nav-item ${levelFilter === "info" ? "active" : ""}`} onClick={() => setLevelFilter("info")}>
              <span className="sev-dot info" />
              <span>Информация</span>
              <span className="nav-num">{counts.info}</span>
            </button>
          </div>
        </div>

        <div className="sidebar-foot">
          <span className={`status-dot ${loading ? "busy" : live && !isEvtxFile ? "live" : ""}`} />
          <span className="nav-ellipsis">
            {live && !isEvtxFile ? "АВТО 5с" : activeLabel}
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
              placeholder="Поиск по коду, источнику или тексту..."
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
            title="Открыть локальный файл журнала (.evtx)"
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z" />
            </svg>
            <span>Открыть .evtx</span>
          </button>

          <button
            className={`tool-btn ${live && !isEvtxFile ? "live-on" : ""}`}
            onClick={() => setLive((v) => !v)}
            disabled={isEvtxFile}
            title="Автообновление каждые 5 секунд"
          >
            <span className={`status-dot ${live && !isEvtxFile ? "live" : ""}`} />
            <span>Авто</span>
          </button>

          <button
            className={`tool-btn ${privacy ? "priv-on" : ""}`}
            onClick={() => setPrivacy((v) => !v)}
            title="Скрыть ключи, токены, пароли и IP"
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 3l7 4v5c0 5-3.5 8-7 9-3.5-1-7-4-7-9V7l7-4z" />
            </svg>
            <span>{privacy ? "Скрытие: ВКЛ" : "Скрытие"}</span>
          </button>

          <button
            className="tool-btn"
            onClick={handleExportSummary}
            disabled={filtered.length === 0}
            title="Скопировать сводку отфильтрованных событий"
          >
            <span>{summaryCopied ? "Скопировано" : "Сводка"}</span>
          </button>

          <div className="seg">
            {[100, 200, 500].map((n) => (
              <button key={n} className={`seg-item ${limit === n ? "active" : ""}`} onClick={() => setLimit(n)}>
                {n}
              </button>
            ))}
          </div>

          <button className="tool-btn" onClick={() => fetchLogs(logName, limit, sinceHours, false)} disabled={loading}>
            <svg className={loading ? "spin" : ""} width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M21 12a9 9 0 1 1-2.64-6.36" />
              <polyline points="21 3 21 9 15 9" />
            </svg>
            <span>Обновить</span>
          </button>
        </header>

        <div className="subbar">
          <span className="sub-mono sub-chan" title={logName}>{activeLabel}</span>
          <span>Показано <strong className="sub-mono" style={{ color: "var(--text)" }}>{filtered.length}</strong> / <span className="sub-mono">{counts.total}</span></span>
          <div className="dist-bar" title={`Ошибки: ${counts.errors} | Предупреждения: ${counts.warnings} | Информация: ${counts.info}`}>
            <div className="dist-err" style={{ width: `${errPct}%` }} />
            <div className="dist-warn" style={{ width: `${warnPct}%` }} />
            <div className="dist-info" style={{ width: `${infoPct}%` }} />
          </div>
          <div className="seg seg-compact" title="Фильтр по времени создания события">
            {TIME_RANGES.map((tr) => (
              <button
                key={tr.label}
                className={`seg-item ${sinceHours === tr.value ? "active" : ""}`}
                onClick={() => setSinceHours(tr.value)}
              >
                {tr.label}
              </button>
            ))}
          </div>
          <div className="sub-right">
            {newIds.size > 0 && <span className="pill-new">+{newIds.size} новых</span>}
            {privacy && <span style={{ color: "#f5c04e" }}>Данные скрыты</span>}
          </div>
        </div>

        {error && (
          <div className="err-strip">
            <span>{error}</span>
            {isAccessDenied && (
              <button className="err-action" onClick={handleRestartAdmin}>
                Перезапустить от администратора
              </button>
            )}
          </div>
        )}

        <div className="workspace">
          <div className="grid-pane">
            {loading && logs.length === 0 ? (
              <div className="empty">Читаю журнал {activeLabel}...</div>
            ) : filtered.length === 0 ? (
              <div className="empty">Нет событий по текущему фильтру</div>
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
                    <th>Время</th>
                    <th>Тип</th>
                    <th>Код</th>
                    <th>Источник</th>
                    <th>Сообщение</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((row, idx) => (
                    <LogRow
                      key={row.entry.record_id ? row.entry.record_id : `row-${idx}`}
                      row={row}
                      isSelected={selected?.record_id === row.entry.record_id && selected?.timestamp === row.entry.timestamp}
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
                <button className="close-btn" onClick={() => setSelected(null)} title="Закрыть (Esc)">x</button>
              </div>

              {selectedView.diag && (
                <div className={`diag-box ${selectedView.diag.risk}`}>
                  <div className="diag-top">
                    <span className="diag-title">{selectedView.diag.title}</span>
                    <span className={`diag-risk ${selectedView.diag.risk}`}>{riskLabel(selectedView.diag.risk)}</span>
                  </div>
                  <p className="diag-text">{selectedView.diag.summary}</p>
                  <p className="diag-act"><strong>Что делать: </strong>{selectedView.diag.action}</p>
                </div>
              )}

              {selectedView.leakFound && (
                <div className="secret-warn">
                  <span>В тексте найдены ключи или токены</span>
                  <button className="secret-btn" onClick={() => setPrivacy(true)}>Скрыть</button>
                </div>
              )}

              <div className="insp-tabs">
                <div className="seg">
                  <button className={`seg-item ${tab === "message" ? "active" : ""}`} onClick={() => setTab("message")}>
                    Описание
                  </button>
                  <button className={`seg-item ${tab === "xml" ? "active" : ""}`} onClick={() => setTab("xml")}>
                    Исходный XML
                  </button>
                </div>
                <button className="tool-btn" onClick={handleCopy}>
                  {copied ? "Скопировано" : "Копировать"}
                </button>
              </div>

              <div className="insp-body">
                {tab === "message" ? (
                  <pre className="msg-pre">
                    {selectedView.shownMsg || "Описание отсутствует — откройте вкладку «Исходный XML»."}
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