"""Получение репутации IP через публичный API VirusTotal.

Адаптировано из check_ip проекта kkkarmo/AI-power-IDS (MIT, 2024).
Источник: https://github.com/kkkarmo/AI-power-IDS
"""
import ipaddress
import logging
import time

import requests

API_URL = "https://www.virustotal.com/api/v3/ip_addresses"
logger = logging.getLogger(__name__)


class VirusTotal:
    """Клиент с тайм-аутом, ограничением частоты и безопасным отказом."""

    def __init__(self, api_key, timeout, requests_per_minute):
        self.api_key = api_key
        self.timeout = timeout
        self.interval = 60 / requests_per_minute
        self.last_request = None
        self.rate_limited = False
        self.auth_failed = False

    def check_ip(self, ip):
        # Непубличные и документальные IP не отправляем внешнему сервису.
        address = ipaddress.ip_address(ip)
        if not address.is_global or address.is_multicast:
            return {"vt_status": "non_public_ip"}
        if not self.api_key or self.api_key == "your_api_key_here":
            logger.warning("VirusTotal: API-ключ не задан")
            return {"vt_status": "missing_key"}
        if self.rate_limited:
            return {"vt_status": "rate_limited"}
        if self.auth_failed:
            return {"vt_status": "auth_failed"}

        if self.last_request is not None:
            time.sleep(max(0, self.interval - (time.monotonic() - self.last_request)))
        self.last_request = time.monotonic()

        # Сохраняем принцип оригинального проекта: IP -> API -> статистика.
        try:
            response = requests.get(
                f"{API_URL}/{ip}",
                headers={"accept": "application/json", "x-apikey": self.api_key},
                timeout=self.timeout,
                allow_redirects=False,
            )
            if response.status_code == 429:
                self.rate_limited = True
                logger.warning("VirusTotal: лимит запросов (429); дальнейшие запросы пропущены")
                return {"vt_status": "rate_limited"}
            if response.status_code in (401, 403):
                self.auth_failed = True
                logger.warning("VirusTotal: ошибка авторизации (%s)", response.status_code)
                return {"vt_status": "auth_failed"}
            if response.status_code != 200:
                logger.warning("VirusTotal: HTTP %s для %s", response.status_code, ip)
                return {"vt_status": f"http_{response.status_code}"}
            attributes = response.json()["data"]["attributes"]
            stats = attributes["last_analysis_stats"]
            malicious = int(stats["malicious"])
            suspicious = int(stats["suspicious"])
            if min(malicious, suspicious) < 0:
                raise ValueError("negative count")
            logger.info("VirusTotal: данные для %s получены", ip)
            return {
                "vt_status": "success",
                "vt_malicious": malicious,
                "vt_suspicious": suspicious,
            }
        except requests.exceptions.Timeout:
            logger.warning("VirusTotal: тайм-аут для %s", ip)
            return {"vt_status": "timeout"}
        except requests.exceptions.RequestException:
            logger.warning("VirusTotal: ошибка соединения для %s", ip)
            return {"vt_status": "unavailable"}
        except (KeyError, TypeError, ValueError):
            logger.warning("VirusTotal: некорректный ответ для %s", ip)
            return {"vt_status": "invalid_response"}
