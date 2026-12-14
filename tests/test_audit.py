import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from audit import check_host, classify_software, parse_software_output


def test_parse_single_and_empty():
    assert parse_software_output("NOT_INSTALLED") == []
    items = parse_software_output('{"DisplayName":"Kaspersky Endpoint Security","DisplayVersion":"12.0"}')
    assert items[0]["DisplayVersion"] == "12.0"


def test_classify_versions():
    found = classify_software([
        {"DisplayName": "Kaspersky Network Agent", "DisplayVersion": "15.0"},
        {"DisplayName": "Kaspersky Endpoint Security", "DisplayVersion": "12.0"}])
    assert found["agent"] and found["agent_version"] == "15.0"
    assert found["antivirus"] and found["antivirus_version"] == "12.0"


def test_check_host_windows():
    result = check_host(
        "ws-01", "user", "pass",
        ping=lambda host: {"success": True, "estimated_os": "Windows", "ip": "192.0.2.10"},
        search=lambda ip, u, p, name: [
            {"DisplayName": "Kaspersky Endpoint Security", "DisplayVersion": "12.0"}])
    assert result.success and result.antivirus and not result.agent
