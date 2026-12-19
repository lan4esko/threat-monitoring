import json
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
import requests

from main import BASE_DIR, analyze_logs, correlate, load_logs, risk_level, risk_score, save_results
from virustotal import VirusTotal


@pytest.fixture
def config():
    return json.loads((BASE_DIR / "config.example.json").read_text(encoding="utf-8"))


def test_group_and_detect():
    events = [
        {"ip": "192.0.2.1", "alert": 1, "dns": 0},
        {"ip": "192.0.2.1", "alert": 0, "dns": 1},
        {"ip": "192.0.2.2", "alert": 0, "dns": 1},
        {"ip": "192.0.2.2", "alert": 0, "dns": 1},
        {"ip": "192.0.2.3", "alert": 0, "dns": 1},
    ]
    results = {entry["ip"]: entry for entry in analyze_logs(events, 2)}
    assert set(results) == {"192.0.2.1", "192.0.2.2"}
    assert results["192.0.2.1"]["total_events"] == 2


@pytest.mark.parametrize("score,level", [(0, "low"), (25, "medium"), (50, "high"), (75, "critical")])
def test_risk_levels(score, level, config):
    assert risk_level(score, config["risk_thresholds"]) == level


def test_score_weights_and_limits(config):
    weights = config["risk_weights"]
    assert risk_score(1, 2, 3, 1, weights) == 44
    assert risk_score(100, 100, 100, 100, weights) == 100
    assert risk_score(1, 2, None, None, weights) == 16


def test_corrupt_log(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text('invalid json\n{"src_ip":"192.0.2.1","event_type":"alert"}\n42\n',
                    encoding="utf-8")
    events, status = load_logs(path)
    assert status == "partial"
    assert len(events) == 1
    assert events[0]["alert"] == 1


def test_missing_log(tmp_path):
    assert load_logs(tmp_path / "missing.json") == ([], "unavailable")


def test_virustotal_success():
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"attributes": {"last_analysis_stats": {
        "malicious": 2, "suspicious": 1}}}}
    with patch("virustotal.requests.get", return_value=response) as get:
        result = VirusTotal("test-key", 1, 4).check_ip("8.8.8.8")
    assert result == {"vt_status": "success", "vt_malicious": 2, "vt_suspicious": 1}
    assert get.call_args.kwargs["timeout"] == 1


def test_virustotal_rate_limit():
    response = Mock(status_code=429)
    client = VirusTotal("test-key", 1, 4)
    with patch("virustotal.requests.get", return_value=response) as get:
        assert client.check_ip("8.8.8.8")["vt_status"] == "rate_limited"
        assert client.check_ip("1.1.1.1")["vt_status"] == "rate_limited"
        assert get.call_count == 1


def test_virustotal_timeout():
    with patch("virustotal.requests.get", side_effect=requests.exceptions.Timeout):
        assert VirusTotal("test-key", 1, 4).check_ip("8.8.8.8")["vt_status"] == "timeout"


def test_correlation_with_missing_vt(config):
    client = Mock()
    client.check_ip.return_value = {"vt_status": "timeout"}
    rows = correlate([{"ip": "8.8.8.8", "total_events": 3, "alert_count": 3,
                       "dns_count": 0}], config, client)
    assert rows[0]["vt_malicious"] is None
    assert rows[0]["risk_score"] == 24
    assert rows[0]["vt_status"] == "timeout"


def test_empty_report(tmp_path):
    save_results([], {"mode": "demo"}, tmp_path, "both")
    assert json.loads((tmp_path / "report.json").read_text())["threats"] == []
    for name in ("report.csv", "risk_levels.png", "threats.png"):
        assert (tmp_path / name).stat().st_size > 0
