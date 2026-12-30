export interface EventDiagnosis {
  title: string;
  risk: "safe" | "attention" | "critical";
  summary: string;
  action: string;
}

interface KnownRule extends EventDiagnosis {
  eventId: string;
  providers: string[];
}

const KNOWN_RULES: KnownRule[] = [
  {
    eventId: "41",
    providers: ["kernel-power"],
    title: "Неожиданная перезагрузка или потеря питания (Kernel-Power 41)",
    risk: "critical",
    summary: "Система перезагрузилась без штатного завершения работы (сбой питания, зависание или BSOD).",
    action: "Проверьте кабели питания, перегрев, разгон ОЗУ/ЦП и соседние ошибки BugCheck.",
  },
  {
    eventId: "6008",
    providers: ["eventlog"],
    title: "Непредвиденное завершение работы Windows",
    risk: "attention",
    summary: "Предыдущий сеанс работы завершился аварийно.",
    action: "Сопоставьте по времени с ошибками драйверов, диска или Kernel-Power 41.",
  },
  {
    eventId: "1102",
    providers: ["eventlog"],
    title: "Журнал аудита безопасности очищен",
    risk: "critical",
    summary: "История событий безопасности была полностью удалена.",
    action: "Убедитесь, что очистку выполнил администратор; проверьте учётную запись инициатора в описании.",
  },
  {
    eventId: "1074",
    providers: ["user32"],
    title: "Запрошена перезагрузка или выключение системы",
    risk: "safe",
    summary: "Штатное выключение или перезагрузка, инициированная пользователем, обновлением или службой.",
    action: "Проверьте имя процесса и причину в тексте события, если перезагрузка была неожиданной.",
  },
  {
    eventId: "7",
    providers: ["disk"],
    title: "Повреждённый блок на диске",
    risk: "critical",
    summary: "Обнаружен сбойный сектор при обращении к накопителю.",
    action: "Сделайте резервную копию важных данных и проверьте SMART-статус диска.",
  },
  {
    eventId: "51",
    providers: ["disk"],
    title: "Ошибка операции ввода-вывода на диске",
    risk: "attention",
    summary: "Во время подкачки или чтения возникла ошибка устройства хранения.",
    action: "Проверьте кабель SATA/NVMe, SMART-показатели и стабильность питания накопителя.",
  },
  {
    eventId: "1000",
    providers: ["application error"],
    title: "Падение приложения (Application Error)",
    risk: "attention",
    summary: "Приложение аварийно завершилось из-за необработанного исключения.",
    action: "Посмотрите имя сбойного модуля и код исключения в описании.",
  },
  {
    eventId: "1001",
    providers: ["bugcheck", "windows error reporting", "wer"],
    title: "Создан отчёт о сбое / синем экране (BugCheck / WER)",
    risk: "attention",
    summary: "Зафиксирован дамп памяти или отчёт службы ошибок Windows.",
    action: "Проверьте код остановки (BugCheck) и путь к файлу дампа в описании.",
  },
  {
    eventId: "1002",
    providers: ["application hang"],
    title: "Зависание приложения (Application Hang)",
    risk: "attention",
    summary: "Приложение перестало отвечать на сообщения Windows и было закрыто.",
    action: "Проверьте нагрузку на диск/ОЗУ и обновления проблемной программы.",
  },
  {
    eventId: "1014",
    providers: ["dns-client", "dns client"],
    title: "Таймаут разрешения DNS",
    risk: "attention",
    summary: "DNS-сервер не ответил вовремя на запрос имени хоста.",
    action: "Проверьте стабильность сети, настройки VPN или DNS-серверы (например, 1.1.1.1 / 8.8.8.8).",
  },
  {
    eventId: "1801",
    providers: ["tpm-wmi"],
    title: "Требуется обновление сертификатов Secure Boot (TPM-WMI)",
    risk: "attention",
    summary: "Windows сообщает о необходимости обновить ключи/сертификаты безопасной загрузки.",
    action: "Установите актуальные обновления Windows и при наличии — обновление BIOS.",
  },
  {
    eventId: "10016",
    providers: ["distributedcom"],
    title: "Штатный шум прав доступа DCOM",
    risk: "safe",
    summary: "Компонент DCOM запросил локальный запуск/активацию с правами выше выданных по умолчанию.",
    action: "В большинстве случаев это безопасное фоновое предупреждение Windows, действий не требует.",
  },
  {
    eventId: "7000",
    providers: ["service control manager"],
    title: "Сбой запуска службы",
    risk: "attention",
    summary: "Системная или сторонняя служба не смогла запуститься.",
    action: "Проверьте имя службы и текст причины ошибки в описании.",
  },
  {
    eventId: "7009",
    providers: ["service control manager"],
    title: "Таймаут ожидания системной службы",
    risk: "attention",
    summary: "Служба не ответила диспетчеру в установленное время (обычно 30 секунд).",
    action: "Обычно связано с медленным стартом или фоновым обновлением службы; проверьте её статус.",
  },
  {
    eventId: "7031",
    providers: ["service control manager"],
    title: "Неожиданное завершение службы",
    risk: "attention",
    summary: "Служба остановилась аварийно, система попытается выполнить действие восстановления.",
    action: "Если повторяется часто — проверьте обновления соответствующей программы или драйвера.",
  },
  {
    eventId: "7034",
    providers: ["service control manager"],
    title: "Аварийное завершение службы",
    risk: "attention",
    summary: "Служба неожиданно завершила работу без настроенного автоперезапуска.",
    action: "Проверьте зависимые службы и ошибки приложения в это же время.",
  },
  {
    eventId: "7045",
    providers: ["service control manager"],
    title: "Установлена новая системная служба",
    risk: "safe",
    summary: "В системе зарегистрирована новая служба или драйвер.",
    action: "Убедитесь, что путь к исполняемому файлу принадлежит знакомой программе.",
  },
  {
    eventId: "4101",
    providers: ["display"],
    title: "Сброс видеодрайвера (TDR)",
    risk: "attention",
    summary: "Видеодрайвер перестал отвечать и был восстановлен системой.",
    action: "Обновите драйвер видеокарты, проверьте температуры и разгон GPU.",
  },
  {
    eventId: "4625",
    providers: ["security-auditing"],
    title: "Неудачная попытка входа в систему",
    risk: "attention",
    summary: "Отклонённая попытка аутентификации (неверный пароль или заблокированная учётная запись).",
    action: "Проверьте учётную запись и исходный IP. При множественных попытках закройте внешний RDP.",
  },
  {
    eventId: "4624",
    providers: ["security-auditing"],
    title: "Успешный вход в систему",
    risk: "safe",
    summary: "Штатная аутентификация пользователя или системной службы.",
    action: "Вмешательство не требуется.",
  },
  {
    eventId: "4720",
    providers: ["security-auditing"],
    title: "Создана новая учётная запись пользователя",
    risk: "attention",
    summary: "В системе добавлен новый локальный или доменный пользователь.",
    action: "Подтвердите, что создание учётной записи было запланированным.",
  },
  {
    eventId: "19",
    providers: ["windowsupdateclient"],
    title: "Обновление Windows установлено",
    risk: "safe",
    summary: "Установка пакета через Центр обновления Windows завершена успешно.",
    action: "Вмешательство не требуется.",
  },
  {
    eventId: "20",
    providers: ["windowsupdateclient"],
    title: "Ошибка установки обновления Windows",
    risk: "attention",
    summary: "Пакет обновления не удалось применить (код ошибки указан в тексте).",
    action: "Повторите поиск обновлений или проверьте свободное место на диске C:.",
  },
  {
    eventId: "35",
    providers: ["time-service"],
    title: "Синхронизация системного времени",
    risk: "safe",
    summary: "Служба времени Windows сверила часы с NTP-сервером.",
    action: "Штатное событие.",
  },
  {
    eventId: "1116",
    providers: ["windows defender"],
    title: "Windows Defender обнаружил угрозу",
    risk: "critical",
    summary: "Защитник Windows зафиксировал вредоносное или потенциально нежелательное ПО.",
    action: "Проверьте путь к файлу в описании и убедитесь, что угроза удалена или в карантине.",
  },
  {
    eventId: "1117",
    providers: ["windows defender"],
    title: "Windows Defender выполнил действие с угрозой",
    risk: "attention",
    summary: "Обнаруженный объект заблокирован, помещён в карантин или удалён.",
    action: "Проверьте журнал карантина и при необходимости выполните полную проверку системы.",
  },
  {
    eventId: "5001",
    providers: ["windows defender"],
    title: "Защита в реальном времени Defender отключена",
    risk: "critical",
    summary: "Мониторинг угроз в реальном времени был остановлен.",
    action: "Включите защиту обратно, если отключение не было намеренным.",
  },
  {
    eventId: "5007",
    providers: ["windows defender"],
    title: "Изменены настройки Windows Defender",
    risk: "attention",
    summary: "Изменена конфигурация защитника или список исключений.",
    action: "Проверьте изменённый параметр реестра в тексте события (особенно новые исключения).",
  },
  {
    eventId: "101",
    providers: ["taskscheduler"],
    title: "Ошибка запуска задачи Планировщика",
    risk: "attention",
    summary: "Планировщик заданий не смог запустить запланированную задачу.",
    action: "Проверьте путь к исполняемому файлу, права учётной записи и код ошибки в описании.",
  },
  {
    eventId: "103",
    providers: ["taskscheduler"],
    title: "Сбой выполнения действия задачи Планировщика",
    risk: "attention",
    summary: "Запуск действия внутри задачи завершился ошибкой.",
    action: "Проверьте аргументы запуска и права доступа для указанного действия.",
  },
  {
    eventId: "106",
    providers: ["taskscheduler"],
    title: "Зарегистрирована новая задача Планировщика",
    risk: "safe",
    summary: "В Планировщике заданий добавлена новая задача.",
    action: "Убедитесь, что имя задачи и её автор относятся к знакомому приложению.",
  },
  {
    eventId: "201",
    providers: ["taskscheduler"],
    title: "Выполнение задачи Планировщика завершено",
    risk: "safe",
    summary: "Задача завершила работу и вернула код возврата.",
    action: "Ненулевой код возврата (ResultCode) указывает на ошибку самого скрипта или программы.",
  },
  {
    eventId: "4104",
    providers: ["powershell"],
    title: "Выполнен блок сценария PowerShell",
    risk: "safe",
    summary: "Зафиксировано выполнение блока кода PowerShell (Script Block Logging).",
    action: "Проверьте содержимое скрипта, если запуск не ожидался или текст выглядит обфусцированным.",
  },
  {
    eventId: "4103",
    providers: ["powershell"],
    title: "Выполнена команда модуля PowerShell",
    risk: "safe",
    summary: "Зарегистрирован вызов командлета или пайплайна PowerShell.",
    action: "Штатное событие аудита PowerShell.",
  },
  {
    eventId: "21",
    providers: ["terminalservices-localsessionmanager"],
    title: "Успешный вход в сеанс RDP",
    risk: "safe",
    summary: "Пользователь успешно вошёл в сеанс удалённого рабочего стола.",
    action: "Проверьте имя пользователя и исходный IP-адрес в описании.",
  },
  {
    eventId: "24",
    providers: ["terminalservices-localsessionmanager"],
    title: "Отключение сеанса RDP",
    risk: "safe",
    summary: "Сеанс удалённого рабочего стола был отключён.",
    action: "Штатное событие удалённого подключения.",
  },
  {
    eventId: "25",
    providers: ["terminalservices-localsessionmanager"],
    title: "Повторное подключение к сеансу RDP",
    risk: "safe",
    summary: "Пользователь переподключился к активному сеансу удалённого рабочего стола.",
    action: "Проверьте исходный адрес, если подключение не ожидалось.",
  },
  {
    eventId: "1149",
    providers: ["terminalservices-remoteconnectionmanager"],
    title: "Сетевая аутентификация RDP",
    risk: "attention",
    summary: "Зафиксирована сетевая аутентификация подключения по протоколу RDP.",
    action: "Сверьте IP-адрес и имя учётной записи с ожидаемыми административными подключениями.",
  },
];

export function diagnoseEvent(eventId: string, provider: string, level: number): EventDiagnosis | null {
  const p = provider.toLowerCase();
  const matched = KNOWN_RULES.find(
    (rule) => rule.eventId === eventId && rule.providers.some((needle) => p.includes(needle))
  );
  if (matched) {
    return matched;
  }

  if (p.includes("isolatedusermode") && (eventId === "2" || eventId === "5")) {
    return {
      title: "Штатная работа изолированного контейнера VBS",
      risk: "safe",
      summary: "Запуск или остановка защищённого системного трастлета (безопасность на уровне виртуализации).",
      action: "Нормальная работа Windows 10/11, действий не требует.",
    };
  }
  if (p.includes("kernel-general") && (eventId === "1" || eventId === "16" || eventId === "24")) {
    return {
      title: "Системное событие времени или реестра",
      risk: "safe",
      summary: "Корректировка системных часов, часового пояса или сброс куста реестра.",
      action: "Штатное фоновое событие Windows.",
    };
  }
  if (level === 1) {
    return {
      title: "Критическое событие системы",
      risk: "critical",
      summary: `Компонент «${provider}» сообщил о критическом сбое (Event #${eventId}).`,
      action: "Изучите описание и проверьте соседние ошибки в это же время.",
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
    .replace(
      /(?<![A-Za-z0-9_:])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?:%[A-Za-z0-9._-]+)?(?:\/\d{1,3})?(?![A-Za-z0-9_:])/gi,
      "[IPv6]"
    )
    .replace(
      /(?<![A-Za-z0-9_:])(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?(?:%[A-Za-z0-9._-]+)?(?:\/\d{1,3})?(?![A-Za-z0-9_:])/gi,
      "[IPv6]"
    )
    .replace(
      /(?<![A-Za-z0-9_:])::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}(?:%[A-Za-z0-9._-]+)?(?:\/\d{1,3})?(?![A-Za-z0-9_:])/gi,
      "[IPv6]"
    )
    .replace(/\bS-1-5-21-\d+-\d+-\d+(?:-\d+)?\b/g, "[SID]")
    .replace(/\b(?:DESKTOP|LAPTOP|WIN|PC)-[A-Za-z0-9-]+\\[^\s,;"')]+/gi, "[HOST]\\[USER]")
    .replace(/([A-Za-z]:\\Users\\)([^\\/\s"']+)/gi, "$1[USER]")
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[EMAIL]");
}