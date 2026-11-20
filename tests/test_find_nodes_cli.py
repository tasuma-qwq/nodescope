"""Region search stays local on cache hits and preserves the normal workflow."""
from datetime import datetime, timedelta, timezone
import asyncio
import json
from pathlib import Path

import pytest

import one_click_check as cli
from core.node_recommendations import load_cached_results, profile_fingerprint, save_cached_results


def result(ip="8.8.8.8"):
    return {
        "ip": ip, "source": "ippure", "pure_score": "4%", "geo": "Singapore, SG",
        "multi_sources": ["ipapi", "dnsbl"], "dnsbl_blacklisted": False,
        "dnsbl_status": "clear", "dnsbl_checked_zones": ["one.test", "two.test"],
    }


def setup_profile(monkeypatch, tmp_path):
    proxies = [
        {"name": "新加坡 01", "type": "ss", "server": "private.test", "password": "PRIVATE_TEST_ONLY"},
        {"name": "Japan 01", "type": "ss", "server": "private.test", "password": "PRIVATE_TEST_ONLY"},
    ]
    profile = {"proxies": proxies, "mixed-port": 7897, "external-controller": "127.0.0.1:9097"}
    monkeypatch.setattr(cli, "EXPORTS_DIR", tmp_path / "exports")
    monkeypatch.setattr(cli, "current_profile_path", lambda: (Path("profile.yaml"), "Local profile", {}))
    monkeypatch.setattr(cli, "load_yaml", lambda path: {"mode": "rule"} if path.name == "clash-verge.yaml" else profile)
    return proxies


def test_cache_hit_avoids_controller_and_subscription_import(monkeypatch, tmp_path):
    proxies = setup_profile(monkeypatch, tmp_path)
    path = cli.EXPORTS_DIR / "node_recommendations.json"
    save_cached_results(path, profile_fingerprint(proxies), {"新加坡 01": result()})

    def forbidden(*args, **kwargs):
        raise AssertionError("A cached recommendation must not touch Clash or import subscriptions")

    monkeypatch.setattr(cli, "ClashController", forbidden)
    monkeypatch.setattr(cli, "ensure_latest_server", forbidden)
    monkeypatch.setattr(cli, "export_checked_config", forbidden)
    assert asyncio.run(cli.main("SG")) == 0
    assert "新加坡 01" in (cli.EXPORTS_DIR / "推荐节点.txt").read_text(encoding="utf-8")
    assert "PRIVATE_TEST_ONLY" not in path.read_text(encoding="utf-8")


def test_unmatched_region_does_not_connect_controller(monkeypatch, tmp_path):
    setup_profile(monkeypatch, tmp_path)
    monkeypatch.setattr(cli, "ClashController", lambda *args: pytest.fail("must not connect"))
    assert asyncio.run(cli.main("US")) == 2


def test_cache_expires_and_cannot_cross_profiles_or_future_timestamps(tmp_path):
    path = tmp_path / "cache.json"
    save_cached_results(path, "fingerprint", {"SG": result()})
    assert load_cached_results(path, "different-profile", ["SG"]) is None
    assert load_cached_results(path, "fingerprint", ["missing"]) is None
    future = datetime.now(timezone.utc) + timedelta(hours=7)
    assert load_cached_results(path, "fingerprint", ["SG"], now=future) is None
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    assert load_cached_results(path, "fingerprint", ["SG"], now=past) is None


def test_latest_failed_measurement_overwrites_good_cached_result(tmp_path):
    path = tmp_path / "cache.json"
    save_cached_results(path, "fingerprint", {"SG": result()})
    save_cached_results(path, "fingerprint", {"SG": {"source": "failed"}})
    loaded = load_cached_results(path, "fingerprint", ["SG"])
    assert loaded["results"]["SG"] == {"source": "failed"}


def test_live_search_checks_only_region_and_does_not_import(monkeypatch, tmp_path):
    setup_profile(monkeypatch, tmp_path)
    captured = []

    class Controller:
        def __init__(self, *_args):
            pass

        async def get_configs(self):
            return {"mode": "rule"}

        async def get_proxies(self):
            return {"GLOBAL": {"type": "Selector", "now": "Japan 01", "all": ["新加坡 01", "Japan 01"]}}

        async def get_running_port(self):
            return 7897

    async def check(*args, **kwargs):
        captured.extend(row["name"] for row in args[4])
        assert kwargs["strict_restore"] is True
        kwargs["results_out"]["新加坡 01"] = result()
        return True

    monkeypatch.setattr(cli, "ClashController", Controller)
    monkeypatch.setattr(cli, "run_parallel_check", check)
    monkeypatch.setattr(cli, "export_checked_config", lambda *a: pytest.fail("must not export a subscription"))
    assert asyncio.run(cli.main("SG", refresh=True)) == 0
    assert captured == ["新加坡 01"]
    saved = json.loads((cli.EXPORTS_DIR / "node_recommendations.json").read_text(encoding="utf-8"))
    assert list(saved["nodes"]) == ["新加坡 01"]


def test_failed_restoration_does_not_fall_back_or_publish_recommendations(monkeypatch, tmp_path):
    setup_profile(monkeypatch, tmp_path)

    class Controller:
        def __init__(self, *_args):
            pass

        async def get_configs(self):
            return {"mode": "rule"}

        async def get_proxies(self):
            return {"GLOBAL": {"type": "Selector", "now": "Japan 01", "all": ["新加坡 01"]}}

        async def get_running_port(self):
            return 7897

    async def failure(*args, **kwargs):
        raise cli.ClashRestoreError("simulated restore failure")

    monkeypatch.setattr(cli, "ClashController", Controller)
    monkeypatch.setattr(cli, "run_parallel_check", failure)
    with pytest.raises(cli.ClashRestoreError):
        asyncio.run(cli.main("SG", refresh=True))
    assert not cli.EXPORTS_DIR.exists()


def test_strict_parallel_reload_failure_is_not_success(monkeypatch):
    class Controller:
        def __init__(self):
            self.reloads = 0

        async def get_proxies(self):
            return {"SG": {"type": "ss"}}

        async def get_delay(self, _name):
            return 20

        async def reload_config(self, _config):
            self.reloads += 1
            return self.reloads == 1

    class Checker:
        async def check_fast(self, *args, **kwargs):
            return result()

    monkeypatch.setattr(cli, "find_free_ports", lambda _count: [17801])
    base = {"proxies": [{"name": "SG", "type": "ss"}], "mixed-port": 7897}
    controller = Controller()
    with pytest.raises(cli.ClashRestoreError):
        asyncio.run(cli.run_parallel_check(
            controller, Checker(), base, base, base["proxies"], {}, [], strict_restore=True,
        ))
    assert controller.reloads == 2


def test_verification_rejects_missing_selection_or_wrong_mode():
    class Controller:
        async def get_proxies(self):
            return {"GLOBAL": {"now": "Original"}}

        async def get_configs(self):
            return {"mode": "global"}

    with pytest.raises(cli.ClashRestoreError):
        asyncio.run(cli.verify_restored_state(Controller(), {"GLOBAL": "Original"}, "rule"))
    with pytest.raises(cli.ClashRestoreError):
        asyncio.run(cli.verify_restored_state(Controller(), {"Missing group": "Original"}))


def test_normal_console_prompt_shows_recommendations_without_another_scan(capsys):
    rows = {"新加坡干净 01": result(), "Japan": {**result(), "geo": "Tokyo, JP"}}
    cli.prompt_region_recommendations(rows, "2026-10-19T03:00:00+00:00", input_fn=lambda _prompt: "新加坡")
    output = capsys.readouterr().out
    assert "1. 新加坡干净 01" in output
    assert "2. Japan" not in output
    assert "4%" in output


def test_console_prompt_allows_skip_and_retries_unknown_country(capsys):
    cli.prompt_region_recommendations({}, "now", input_fn=lambda _prompt: "")
    assert capsys.readouterr().out == ""
    queries = iter(["unrecognized", "SG"])
    cli.prompt_region_recommendations({}, "now", input_fn=lambda _prompt: next(queries))
    output = capsys.readouterr().out
    assert "未识别这个地区" in output
    assert "新加坡低风险节点推荐" in output


def test_automation_does_not_wait_for_console_input(monkeypatch):
    from io import StringIO
    import builtins

    monkeypatch.setattr(cli.sys, "stdin", StringIO(""))
    monkeypatch.setattr(builtins, "input", lambda *_: pytest.fail("must not prompt"))
    cli.prompt_region_recommendations({}, "now")


def test_normal_one_click_finishes_with_same_console_region_prompt(monkeypatch, tmp_path):
    setup_profile(monkeypatch, tmp_path)
    prompted = []

    class Controller:
        def __init__(self, *_args):
            pass

        async def get_configs(self):
            return {"mode": "rule"}

        async def get_proxies(self):
            return {"GLOBAL": {"type": "Selector", "now": "Japan 01", "all": ["新加坡 01", "Japan 01"]}}

        async def get_running_port(self):
            return 7897

    async def check(*args, **kwargs):
        kwargs["results_out"]["新加坡 01"] = result()
        args[5]["新加坡 01"] = "【4%】"
        assert kwargs["strict_restore"] is True
        return True

    monkeypatch.setattr(cli, "ClashController", Controller)
    monkeypatch.setattr(cli, "run_parallel_check", check)
    monkeypatch.setattr(cli, "save_run_history", lambda *_: None)
    monkeypatch.setattr(cli, "ensure_latest_server", lambda: True)
    monkeypatch.setattr(cli, "stable_profile_imported", lambda: True)
    monkeypatch.setattr(cli, "prompt_region_recommendations", lambda results, _time: prompted.append(results))
    assert asyncio.run(cli.main()) == 0
    assert prompted[0]["新加坡 01"]["pure_score"] == "4%"
