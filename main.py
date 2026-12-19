"""Учебный мониторинг Suricata + VirusTotal. Реальных блокировок нет."""
import argparse
import ipaddress
import json
import logging
import os
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests
from dotenv import load_dotenv

from virustotal import VirusTotal

BASE_DIR = Path(__file__).resolve().parent
logger = logging.getLogger(__name__)
LEVELS = ["low", "medium", "high", "critical"]
LEVEL_NAMES = ["Низкий", "Средний", "Высокий", "Критический"]
COLUMNS = [
    "ip", "source", "total_events", "alert_count", "dns_count",
    "vt_status", "vt_malicious", "vt_suspicious",
    "risk_score", "risk_level", "action", "notification", "mode",
]


def load_logs(path):
    """Читаем EVE JSON Lines. Пропускаем битые строки, не теряя остальные."""
    events = []
    errors = 0
    try:
        with Path(path).open("rb") as file:
            for number, line in enumerate(file, 1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line.decode("utf-8-sig"))
                    if not isinstance(event, dict):
                        raise ValueError("not object")
                    ip = str(ipaddress.ip_address(event["src_ip"]))
                    kind = event["event_type"]
                    if not isinstance(kind, str):
                        raise ValueError("invalid event_type")
                    dns = event.get("dns")
                    is_query = kind == "dns" and isinstance(dns, dict) and dns.get("type") == "query"
                    events.append({"ip": ip, "alert": int(kind == "alert"), "dns": int(is_query)})
                except (ValueError, TypeError, KeyError, UnicodeError):
                    errors += 1
                    logger.warning("Пропущена некорректная строка %s", number)
    except OSError:
        logger.warning("Не удалось прочитать лог: %s", path)
        return events, "partial" if events else "unavailable"

    if errors:
        return events, "partial" if events else "invalid"
    return events, "success"


def analyze_logs(events, threshold):
    """Pandas: группировка по IP, обнаружение alert и серии DNS-запросов."""
    if not events:
        return []
    table = pd.DataFrame(events)
    grouped = table.groupby("ip").agg(
        total_events=("ip", "size"),
        alert_count=("alert", "sum"),
        dns_count=("dns", "sum"),
    ).reset_index()
    candidates = grouped[(grouped.alert_count > 0) | (grouped.dns_count >= threshold)]
    return candidates.sort_values("total_events", ascending=False).to_dict("records")


def risk_score(alerts, dns, malicious, suspicious, weights):
    """Три ограниченных компонента риска; неизвестная репутация не считается чистой."""
    return (
        min(weights["alerts_cap"], weights["alert"] * alerts)
        + min(weights["dns_cap"], weights["dns"] * dns)
        + min(weights["vt_cap"], weights["malicious"] * (malicious or 0)
              + weights["suspicious"] * (suspicious or 0))
    )


def risk_level(score, thresholds):
    for level in reversed(LEVELS[1:]):
        if score >= thresholds[level]:
            return level
    return "low"


def notify(message, demo, timeout):
    """Уведомление в консоли; Telegram опционален, в демо только имитация."""
    logger.warning("[УВЕДОМЛЕНИЕ] %s", message)
    token = os.getenv("TELEGRAM_BOT_TOKEN")
    chat_id = os.getenv("TELEGRAM_CHAT_ID")
    if demo or not token or not chat_id:
        return "console_only"
    try:
        response = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": message},
            timeout=timeout,
            allow_redirects=False,
        )
        if response.status_code == 200 and response.json().get("ok") is True:
            return "telegram_sent"
        logger.warning("Telegram: не удалось отправить уведомление (HTTP %s)", response.status_code)
    except (requests.exceptions.RequestException, ValueError, TypeError, AttributeError):
        # Не выводим URL исключения: он может содержать токен.
        logger.warning("Telegram: ошибка отправки")
    return "telegram_failed_console"


def react(ip, score, level, demo, timeout):
    message = f"{ip}: риск {score}/100 ({level})"
    if level == "critical":
        logger.warning("[ИМИТАЦИЯ БЛОКИРОВКИ] %s", message)
        return "simulated_block_and_notify", notify(message, demo, timeout)
    if level == "high":
        return "notify", notify(message, demo, timeout)
    if level == "medium":
        logger.warning("[ПРЕДУПРЕЖДЕНИЕ] %s", message)
        return "warning", "not_required"
    logger.info("[ЖУРНАЛ] %s", message)
    return "log_only", "not_required"


def correlate(candidates, config, client, demo_data=None):
    """Общий признак двух источников — один IP; сохраняем результат даже при сбое VT."""
    rows = []
    for candidate in candidates:
        ip = candidate["ip"]
        if demo_data is None:
            vt = client.check_ip(ip)
        elif ip in demo_data:
            vt = {"vt_status": "demo_fixture", **demo_data[ip]}
        else:
            vt = {"vt_status": "demo_no_data"}
        malicious = vt.get("vt_malicious")
        suspicious = vt.get("vt_suspicious")
        score = risk_score(
            candidate["alert_count"], candidate["dns_count"], malicious, suspicious,
            config["risk_weights"],
        )
        level = risk_level(score, config["risk_thresholds"])
        action, notification = react(
            ip, score, level, demo_data is not None, config["request_timeout"]
        )
        rows.append({
            **candidate,
            "source": candidate.get("source", "suricata"),
            "vt_status": vt["vt_status"],
            "vt_malicious": malicious,
            "vt_suspicious": suspicious,
            "risk_score": score,
            "risk_level": level,
            "action": action,
            "notification": notification,
            "mode": "demo" if demo_data is not None else "live",
        })
    return sorted(rows, key=lambda row: row["risk_score"], reverse=True)


def save_results(rows, metadata, output, report_format):
    output.mkdir(parents=True, exist_ok=True)
    frame = pd.DataFrame(rows, columns=COLUMNS)
    if report_format in ("json", "both"):
        report = {"metadata": metadata, "threats": rows}
        (output / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False), encoding="utf-8"
        )
    if report_format in ("csv", "both"):
        frame.to_csv(output / "report.csv", index=False, encoding="utf-8-sig")

    # Пустой отчёт тоже обрабатывается корректно.
    suffix = " (демо)" if metadata["mode"] == "demo" else ""
    top = frame.nlargest(5, "total_events") if not frame.empty else frame
    fig, ax = plt.subplots(figsize=(9, 4.8))
    if top.empty:
        ax.text(0.5, 0.5, "Нет подозрительных событий", ha="center", va="center", transform=ax.transAxes)
    else:
        ax.barh(top["ip"], top["total_events"], color="#2c718c")
        ax.invert_yaxis()
    ax.set_xlabel("Количество событий")
    ax.set_title("Топ-5 IP по числу событий" + suffix)
    fig.tight_layout()
    fig.savefig(output / "threats.png", dpi=150)
    plt.close(fig)

    counts = frame["risk_level"].value_counts().reindex(LEVELS, fill_value=0)
    fig, ax = plt.subplots(figsize=(8, 4.8))
    bars = ax.bar(LEVEL_NAMES, counts, color=["#3a9369", "#d5a137", "#df7938", "#bc4650"])
    for bar, count in zip(bars, counts):
        ax.text(bar.get_x() + bar.get_width() / 2, count + 0.04, str(count), ha="center")
    ax.set_ylim(0, max(1, int(counts.max())) + 0.5)
    ax.set_ylabel("Количество IP")
    ax.set_title("Распределение уровней риска" + suffix)
    fig.tight_layout()
    fig.savefig(output / "risk_levels.png", dpi=150)
    plt.close(fig)


def positive_int(value):
    result = int(value)
    if result < 1:
        raise argparse.ArgumentTypeError("Требуется целое число больше нуля")
    return result


def main():
    parser = argparse.ArgumentParser(description="Анализ логов Suricata и репутации IP")
    parser.add_argument("--log", type=Path, help="Путь к eve.json")
    parser.add_argument("--threshold", type=positive_int, help="Порог DNS-запросов")
    parser.add_argument("--format", choices=["json", "csv", "both"], default="both")
    parser.add_argument("--output-dir", type=Path, help="Папка отчётов")
    parser.add_argument("--demo", action="store_true", help="Тестовые данные VT без сетевых запросов")
    args = parser.parse_args()

    config_path = BASE_DIR / "config.json"
    if not config_path.exists():
        config_path = BASE_DIR / "config.example.json"
    try:
        config = json.loads(config_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        parser.error("Не удалось прочитать файл настроек: " + str(config_path))
    log_file = BASE_DIR / config["log_path"]
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.StreamHandler(), logging.FileHandler(log_file, encoding="utf-8")],
    )
    load_dotenv(BASE_DIR / ".env")
    source = args.log or BASE_DIR / config["suricata_log"]
    threshold = args.threshold or config["suspicious_event_threshold"]
    output = args.output_dir or BASE_DIR / config["output_dir"]
    demo_data = None
    if args.demo:
        demo_data = json.loads((BASE_DIR / "data" / "vt_demo.json").read_text(encoding="utf-8"))
        logger.warning("ДЕМО: статистика VT искусственная, запросы не выполняются")
    events, log_status = load_logs(source)
    candidates = analyze_logs(events, threshold)
    logger.info("Suricata: %s событий, %s подозрительных IP; статус: %s",
                len(events), len(candidates), log_status)
    # Если логи недоступны, проверяем отдельно настроенные контрольные IP.
    if log_status in ("unavailable", "invalid"):
        for ip in config["fallback_ips"]:
            candidates.append({"ip": ip, "total_events": 0, "alert_count": 0,
                               "dns_count": 0, "source": "api_only"})
        logger.warning("Логи недоступны; контрольные IP проверяются отдельно")

    client = VirusTotal(
        os.getenv("VIRUSTOTAL_API_KEY"), config["request_timeout"],
        config["vt_requests_per_minute"],
    )
    rows = correlate(candidates, config, client, demo_data)
    metadata = {
        "mode": "demo" if args.demo else "live",
        "log_file": str(source.name),
        "log_status": log_status,
        "event_count": len(events),
        "candidate_count": len(rows),
        "dns_threshold": threshold,
        "vt_success_count": sum(row["vt_status"] == "success" for row in rows),
        "note": "Логи из поставки искусственные. Оценка риска эвристическая, не доказательство вредоносности.",
    }
    save_results(rows, metadata, output, args.format)
    for row in rows:
        print(f"{row['ip']:>15} | {row['risk_score']:>3}/100 | {row['risk_level']:>8} | {row['vt_status']}")
    logger.info("Отчёты и графики сохранены в %s", output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
