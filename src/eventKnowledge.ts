export interface EventDiagnosis {
  title: string;
  risk: "safe" | "attention" | "critical";
  summary: string;
  action: string;
}

interface KnownRule extends EventDiagnosis {
  providers?: string[];
}

const KNOWN_EVENTS: Record<string, KnownRule> = {
  "41": {
    providers: ["kernel-power"],
    title: "\u041Dеожиданная перезагрузка или потеря питания (Kernel-Power 41)",
    risk: "critical",
    summary: "\u0421истема перезагрузилась без штатного завершения работы (сбой питания, зависание или BSOD).",
    action: "\u041Fроверьте кабели питания, перегрев, разгон \u041E\u0417\u0423/\u0426\u041F и соседние ошибки BugCheck.",
  },
  "6008": {
    providers: ["eventlog"],
    title: "\u041Dепредвиденное завершение работы Windows",
    risk: "attention",
    summary: "\u041Fредыдущий сеанс работы завершился аварийно.",
    action: "\u0421опоставьте по времени с ошибками драйверов, диска или Kernel-Power 41.",
  },
  "1074": {
    providers: ["user32"],
    title: "\u0417апрошена перезагрузка или выключение системы",
    risk: "safe",
    summary: "\u0428татное выключение или перезагрузка, инициированная пользователем, обновлением или службой.",
    action: "\u041Fроверьте имя процесса и причину в тексте события, если перезагрузка была неожиданной.",
  },
  "1000": {
    providers: ["application error"],
    title: "\u041Fадение приложения (Application Error)",
    risk: "attention",
    summary: "\u041Fриложение аварийно завершилось из-за необработанного исключения.",
    action: "\u041Fосмотрите имя сбойного модуля и код исключения в описании.",
  },
  "1001": {
    providers: ["bugcheck", "windows error reporting", "wer"],
    title: "\u0421оздан отч\u0451т о сбое / синем экране (BugCheck / WER)",
    risk: "attention",
    summary: "\u0417афиксирован дамп памяти или отч\u0451т службы ошибок Windows.",
    action: "\u041Fроверьте код остановки (BugCheck) и путь к файлу дампа в описании.",
  },
  "1002": {
    providers: ["application hang"],
    title: "\u0417ависание приложения (Application Hang)",
    risk: "attention",
    summary: "\u041Fриложение перестало отвечать на сообщения Windows и было закрыто.",
    action: "\u041Fроверьте нагрузку на диск/\u041E\u0417\u0423 и обновления проблемной программы.",
  },
  "1014": {
    providers: ["dns-client", "dns client"],
    title: "\u0422аймаут разрешения DNS",
    risk: "attention",
    summary: "DNS-сервер не ответил вовремя на запрос имени хоста.",
    action: "\u041Fроверьте стабильность сети, настройки VPN или DNS-серверы (например, 1.1.1.1 / 8.8.8.8).",
  },
  "1801": {
    providers: ["tpm-wmi"],
    title: "\u0422ребуется обновление сертификатов Secure Boot (TPM-WMI)",
    risk: "attention",
    summary: "Windows сообщает о необходимости обновить ключи/сертификаты безопасной загрузки.",
    action: "\u0423становите актуальные обновления Windows и при наличии \u2014 обновление BIOS.",
  },
  "10016": {
    providers: ["distributedcom"],
    title: "\u0428татный шум прав доступа DCOM",
    risk: "safe",
    summary: "\u041Aомпонент DCOM запросил локальный запуск/активацию с правами выше выданных по умолчанию.",
    action: "\u0412 большинстве случаев это безопасное фоновое предупреждение Windows, действий не требует.",
  },
  "7000": {
    providers: ["service control manager"],
    title: "\u0421бой запуска службы",
    risk: "attention",
    summary: "\u0421истемная или сторонняя служба не смогла запуститься.",
    action: "\u041Fроверьте имя службы и текст причины ошибки в описании.",
  },
  "7009": {
    providers: ["service control manager"],
    title: "\u0422аймаут ожидания системной службы",
    risk: "attention",
    summary: "\u0421лужба не ответила диспетчеру в установленное время (обычно 30 секунд).",
    action: "\u041Eбычно связано с медленным стартом или фоновым обновлением службы; проверьте е\u0451 статус.",
  },
  "7031": {
    providers: ["service control manager"],
    title: "\u041Dеожиданное завершение службы",
    risk: "attention",
    summary: "\u0421лужба остановилась аварийно, система попытается выполнить действие восстановления.",
    action: "\u0415сли повторяется часто \u2014 проверьте обновления соответствующей программы или драйвера.",
  },
  "7034": {
    providers: ["service control manager"],
    title: "\u0410варийное завершение службы",
    risk: "attention",
    summary: "\u0421лужба неожиданно завершила работу без настроенного автоперезапуска.",
    action: "\u041Fроверьте зависимые службы и ошибки приложения в это же время.",
  },
  "7045": {
    providers: ["service control manager"],
    title: "\u0423становлена новая системная служба",
    risk: "safe",
    summary: "\u0412 системе зарегистрирована новая служба или драйвер.",
    action: "\u0423бедитесь, что путь к исполняемому файлу принадлежит знакомой программе.",
  },
  "4101": {
    providers: ["display"],
    title: "\u0421брос видеодрайвера (TDR)",
    risk: "attention",
    summary: "\u0412идеодрайвер перестал отвечать и был восстановлен системой.",
    action: "\u041Eбновите драйвер видеокарты, проверьте температуры и разгон GPU.",
  },
  "4625": {
    providers: ["security-auditing"],
    title: "\u041Dеудачная попытка входа в систему",
    risk: "attention",
    summary: "\u041Eтклон\u0451нная попытка аутентификации (неверный пароль или заблокированная уч\u0451тная запись).",
    action: "\u041Fроверьте уч\u0451тную запись и исходный IP. \u041Fри множественных попытках закройте внешний RDP.",
  },
  "4624": {
    providers: ["security-auditing"],
    title: "\u0423спешный вход в систему",
    risk: "safe",
    summary: "\u0428татная аутентификация пользователя или системной службы.",
    action: "\u0412мешательство не требуется.",
  },
  "19": {
    providers: ["windowsupdateclient"],
    title: "\u041Eбновление Windows установлено",
    risk: "safe",
    summary: "\u0423становка пакета через \u0426ентр обновления Windows завершена успешно.",
    action: "\u0412мешательство не требуется.",
  },
  "20": {
    providers: ["windowsupdateclient"],
    title: "\u041Eшибка установки обновления Windows",
    risk: "attention",
    summary: "\u041Fакет обновления не удалось применить (код ошибки указан в тексте).",
    action: "\u041Fовторите поиск обновлений или проверьте свободное место на диске C:.",
  },
  "35": {
    providers: ["time-service"],
    title: "\u0421инхронизация системного времени",
    risk: "safe",
    summary: "\u0421лужба времени Windows сверила часы с NTP-сервером.",
    action: "\u0428татное событие.",
  },
};

export function diagnoseEvent(eventId: string, provider: string, level: number): EventDiagnosis | null {
  const p = provider.toLowerCase();
  const direct = KNOWN_EVENTS[eventId];
  if (direct && (!direct.providers || direct.providers.some((needle) => p.includes(needle)))) {
    return direct;
  }

  if (p.includes("isolatedusermode") && (eventId === "2" || eventId === "5")) {
    return {
      title: "\u0428татная работа изолированного контейнера VBS",
      risk: "safe",
      summary: "\u0417апуск или остановка защищ\u0451нного системного трастлета (безопасность на уровне виртуализации).",
      action: "\u041Dормальная работа Windows 10/11, действий не требует.",
    };
  }
  if (p.includes("kernel-general") && (eventId === "1" || eventId === "16" || eventId === "24")) {
    return {
      title: "\u0421истемное событие времени или реестра",
      risk: "safe",
      summary: "\u041Aорректировка системных часов, часового пояса или сброс куста реестра.",
      action: "\u0428татное фоновое событие Windows.",
    };
  }
  if (level === 1) {
    return {
      title: "\u041Aритическое событие системы",
      risk: "critical",
      summary: `\u041Aомпонент \u00AB${provider}\u00BB сообщил о критическом сбое (Event #${eventId}).`,
      action: "\u0418зучите описание и проверьте соседние ошибки в это же время.",
    };
  }
  return null;
}

const SECRET_DETECT_RE =
  /\b(?:PrivateKey|PresharedKey|Password|Passwd|Secret|ApiKey|AccessToken|RefreshToken|Token)["']?\s*[=:]|\bBearer\s+[A-Za-z0-9\-._~+/]+=*|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/i;

export function hasSensitiveData(text: string): boolean {
  return SECRET_DETECT_RE.test(text);
}

export function redactSecrets(text: string): string {
  if (!text) return text;
  return text
    .replace(
      /(\b(?:PrivateKey|PresharedKey|PublicKey|Password|Passwd|Secret|ApiKey|AccessToken|RefreshToken|Token|Auth)["']?\s*[=:]\s*["']?)(?:Bearer\s+)?([^\s"',;}\]]+)/gi,
      "$1[REDACTED]"
    )
    .replace(/(\bBearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, "$1[REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?\b/g, "[REDACTED]")
    .replace(
      /\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?:\/(?:3[0-2]|[12]?\d))?)\b/g,
      (match, _ip, offset, full) => {
        if (full[offset - 1] === "." || full[offset + match.length] === ".") {
          return match;
        }
        const before = full.slice(Math.max(0, offset - 20), offset);
        if (/(?:версия|version|ver\.?|v\.?)\s*[:=]?[\s(]*$/i.test(before)) {
          return match;
        }
        return "[IP]";
      }
    )
    .replace(/\b(?:[0-9a-f]{0,4}:){1,6}:[0-9a-f:]*(?:\/\d{1,3})?\b/gi, "[IPv6]")
    .replace(/\b(?:[0-9a-f]{1,4}:){4,7}[0-9a-f]{1,4}(?:\/\d{1,3})?\b/gi, "[IPv6]")
    .replace(/\bS-1-5-21-\d+-\d+-\d+(?:-\d+)?\b/g, "[SID]")
    .replace(/\b(?:DESKTOP|LAPTOP|WIN|PC)-[A-Za-z0-9-]+\\[^\s,;"')]+/gi, "[HOST]\\[USER]")
    .replace(/([A-Za-z]:\\Users\\)([^\\/\s"']+)/gi, "$1[USER]")
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[EMAIL]");
}