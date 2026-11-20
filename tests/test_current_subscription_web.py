"""Offline HTTP coverage for starting checks from the active local profile."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import routers.api as api
import web
from state import AppState
from tests.fakes import DEMO_YAML, DemoChecker, DemoController


CONTROLLER_SECRET = "TEST-ONLY-CONTROLLER-SECRET"
ATTACKER_SECRET = "TEST-ONLY-ATTACKER-SECRET"
LOCAL_CONNECTION = {
    "clash_api_url": "http://127.0.0.1:17890",
    "clash_api_secret": CONTROLLER_SECRET,
}


def _install_current_profile(monkeypatch, *, proxies_state=None):
    app_state = AppState()
    app_state.checker = DemoChecker()
    controller = DemoController()
    controller_args = []

    def controller_factory(url, secret):
        controller_args.append((url, secret))
        return controller

    data = api._load_subscription(DEMO_YAML)
    monkeypatch.setattr(api, "state", app_state)
    monkeypatch.setattr(web, "state", app_state)
    monkeypatch.setattr(api, "_read_current_subscription", lambda: (data, dict(LOCAL_CONNECTION)))
    monkeypatch.setattr(api, "_load_verge_runtime_config", lambda: None)
    monkeypatch.setattr(api, "ClashController", controller_factory)
    if proxies_state is not None:
        async def get_proxies():
            return proxies_state

        controller.get_proxies = get_proxies
    return app_state, controller, controller_args


def test_current_profile_get_and_start_sse_are_sanitized_and_restore_state(monkeypatch):
    app_state, controller, controller_args = _install_current_profile(monkeypatch)
    runner_configs = []
    original_runner = api._run_check_with_parallel

    async def capture_runner(proxies, config):
        runner_configs.append(dict(config))
        await original_runner(proxies, config)

    monkeypatch.setattr(api, "_run_check_with_parallel", capture_runner)

    with TestClient(web.app, base_url="http://127.0.0.1:8080") as client:
        info = client.get("/api/current-subscription")
        assert info.status_code == 200
        assert info.json() == {"available": True, "node_count": 2}

        started = client.post(
            "/api/start-current",
            json={
                "config": {
                    "parallel_check": False,
                    "history_enabled": False,
                    "history_auto_commit": True,
                    "clash_api_url": "http://attacker.invalid:9999",
                    "clash_api_secret": ATTACKER_SECRET,
                }
            },
        )
        assert started.status_code == 200
        assert started.json()["total"] == 2

        stream = client.get("/api/progress")
        assert stream.status_code == 200
        assert '"type": "complete"' in stream.text
        nodes_response = client.get("/api/nodes")
        assert nodes_response.status_code == 200
        rechecked = client.post("/api/nodes/0/recheck", json={"config": {"clash_api_secret": ""}})
        assert rechecked.status_code == 200

    exposed = "\n".join(
        [info.text, started.text, stream.text, nodes_response.text]
    )
    for secret in ("demo-only-not-a-real-proxy", CONTROLLER_SECRET, ATTACKER_SECRET):
        assert secret not in exposed
    for public_response in (info.text, started.text, stream.text, nodes_response.text):
        assert "proxy_config" not in public_response

    assert runner_configs and runner_configs[0]["history_auto_commit"] is False
    assert runner_configs[0]["clash_api_url"] == LOCAL_CONNECTION["clash_api_url"]
    assert runner_configs[0]["clash_api_secret"] == CONTROLLER_SECRET
    assert runner_configs[0]["selector_name"] == "Demo"
    assert controller_args
    assert all(args == (LOCAL_CONNECTION["clash_api_url"], CONTROLLER_SECRET) for args in controller_args)
    assert app_state.is_running is False
    assert controller.mode == "rule"
    assert controller.selections == {"GLOBAL": "Demo", "Demo": "Demo-B"}


def test_missing_current_profile_returns_generic_error_without_secret(monkeypatch):
    app_state = AppState()
    app_state.checker = DemoChecker()
    monkeypatch.setattr(api, "state", app_state)
    monkeypatch.setattr(web, "state", app_state)
    monkeypatch.setattr(
        api,
        "_read_current_subscription",
        lambda: (_ for _ in ()).throw(RuntimeError(f"bad local config: {CONTROLLER_SECRET}")),
    )

    with TestClient(web.app, base_url="http://127.0.0.1:8080") as client:
        for response in (
            client.get("/api/current-subscription"),
            client.post("/api/start-current", json={"config": {}}),
        ):
            assert response.status_code == 400
            assert CONTROLLER_SECRET not in response.text
            assert "无法读取当前订阅" in response.text


def test_busy_task_still_restoring_rejects_both_starts_without_reading_profile(monkeypatch):
    app_state = AppState()
    app_state.checker = DemoChecker()

    class PendingRestore:
        def done(self):
            return False

        async def _wait(self):
            return None

        def __await__(self):
            return self._wait().__await__()

    app_state.task = PendingRestore()
    read_count = 0

    def forbidden_read():
        nonlocal read_count
        read_count += 1
        raise AssertionError("busy start must not read the local subscription")

    monkeypatch.setattr(api, "state", app_state)
    monkeypatch.setattr(web, "state", app_state)
    monkeypatch.setattr(api, "_read_current_subscription", forbidden_read)

    with TestClient(web.app, base_url="http://127.0.0.1:8080") as client:
        current = client.post("/api/start-current", json={"config": {}})
        uploaded = client.post(
            "/api/start",
            json={"yaml_content": DEMO_YAML, "config": {}},
        )

    assert current.status_code == 409
    assert uploaded.status_code == 409
    assert read_count == 0
    assert app_state.task is not None


def test_profile_nodes_must_match_active_controller_before_queuing(monkeypatch):
    app_state, _controller, _args = _install_current_profile(
        monkeypatch,
        proxies_state={
            "GLOBAL": {"type": "Selector", "now": "Demo", "all": ["Demo"]},
            "Demo": {"type": "Selector", "now": "Demo-A", "all": ["Demo-A", "DIRECT"]},
            "Demo-A": {"type": "ss"},
        },
    )

    with TestClient(web.app, base_url="http://127.0.0.1:8080") as client:
        response = client.post("/api/start-current", json={"config": {"history_enabled": False}})

    assert response.status_code == 409
    assert "不同步" in response.text
    assert app_state.task is None
    assert app_state.is_running is False


def test_shared_cli_discovery_reads_selected_profile_and_keeps_credentials_server_side(monkeypatch, tmp_path):
    import one_click_check as cli

    (tmp_path / "profiles").mkdir()
    (tmp_path / "profiles.yaml").write_text(
        "current: active\nitems:\n  - uid: active\n    type: remote\n    file: subscription.yaml\n", encoding="utf-8"
    )
    (tmp_path / "profiles" / "subscription.yaml").write_text(
        DEMO_YAML + "\n", encoding="utf-8"
    )
    (tmp_path / "clash-verge.yaml").write_text(
        f"external-controller: 0.0.0.0:9097\nsecret: {CONTROLLER_SECRET}\n", encoding="utf-8"
    )
    monkeypatch.setattr(cli, "APP_ROOT", tmp_path)
    data, connection = api._read_current_subscription()
    assert len(data["proxies"]) == 2
    assert connection == {"clash_api_url": "http://127.0.0.1:9097", "clash_api_secret": CONTROLLER_SECRET}


@pytest.mark.parametrize("address", ["attacker.invalid:8080", "127.0.0.1:9097/path", "user:password@127.0.0.1:9097"])
def test_local_discovery_will_not_send_controller_credentials_to_another_destination(monkeypatch, tmp_path, address):
    import one_click_check as cli

    (tmp_path / "clash-verge.yaml").write_text(f"external-controller: {address}\nsecret: TEST\n", encoding="utf-8")
    profile = tmp_path / "subscription.yaml"
    profile.write_text(DEMO_YAML, encoding="utf-8")
    monkeypatch.setattr(cli, "APP_ROOT", tmp_path)
    monkeypatch.setattr(cli, "current_profile_path", lambda: (profile, "Demo", {}))
    with pytest.raises(ValueError):
        api._read_current_subscription()


def test_unexpected_server_failure_is_json_without_private_exception_text(monkeypatch):
    app_state, _controller, _args = _install_current_profile(monkeypatch)

    def failure(*_args):
        raise ValueError(CONTROLLER_SECRET)

    monkeypatch.setattr(api, "_resolve_selector", failure)
    with TestClient(web.app, base_url="http://127.0.0.1:8080", raise_server_exceptions=False) as client:
        response = client.post("/api/start-current", json={"config": {}})
    assert response.status_code == 500
    assert response.headers["content-type"].startswith("application/json")
    assert response.headers["cache-control"] == "no-store"
    assert CONTROLLER_SECRET not in response.text
    assert "内部错误" in response.json()["detail"]
    assert not app_state.is_running
