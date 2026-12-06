from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from ruamel.yaml import YAML, YAMLError
import asyncio
import inspect
import re
import uuid
import json
import copy
import io
import os
from datetime import datetime
from typing import Dict, List, Any, Optional
from urllib.parse import quote, urlsplit

# Local imports
from state import state
from schemas import (
    StartRequest,
    SubscriptionUrlRequest,
    CurrentSubscriptionRequest,
    CheckMyIpRequest,
    UpdateNodeRequest,
    ExportRequest,
    RecheckRequest,
    ClaudeIpCheckRequest,
    ClaudeAuditNodesRequest,
)
import core.batch_runner as _batch_runner
import core.sub_fetcher as _sub_fetcher
from core.clash_api import ClashController
from core.batch_runner import (
    build_failed_node_data,
    build_node_data,
    enrich_nodes_for_claude,
    gather_cancellable,
    load_local_blocked_cidrs,
    parse_zones,
    run_listener_batches,
)
from core.daily_grade import compute_daily_grade
from core.claude_purity import (
    ClaudePurityChecker,
    UNSUPPORTED_CLAUDE_REGIONS,
    evaluate_claude_audit,
    is_public_ipv4,
)
from core.sub_fetcher import fetch_and_parse_subscription
from core.ephemeral_mihomo import EphemeralMihomoRunner, find_mihomo_binary
from core.paths import runtime_root
from core.privacy import public_data
from core.report import build_report
from core.labels import FAIL_LABEL, strip_existing_label
from core.subscription import (
    build_userinfo_header,
    content_disposition_header,
    parse_traffic_nodes,
    userinfo_from_extra,
    userinfo_from_traffic,
)
from core.parallel import (
    is_real_proxy,
    build_parallel_config,
    find_free_ports,
    plan_batches,
    reapply_selections,
    select_parallel_base,
    snapshot_selections,
)

router = APIRouter(prefix="/api")
yaml = YAML()
yaml.preserve_quotes = True

EXPORTS_DIR = str(runtime_root() / "exports")

# Stable "latest checked subscription" backing GET /api/export/subscribe.
LATEST_EXPORT = "checked_latest.yaml"
LATEST_META = "checked_latest.meta.json"


_parse_zones = parse_zones


def _resolve_selector(proxies_state: Dict[str, Dict], requested: str, node_names: List[str]) -> str:
    """Pick a selectable group that actually contains the submitted nodes."""
    selector_groups = {
        name: proxy for name, proxy in (proxies_state or {}).items()
        if proxy.get("type", "").lower() == "selector"
    }
    if not selector_groups:
        raise RuntimeError("Clash 中未找到可切换的 Selector 代理组")

    target_names = set(node_names)

    def coverage(name: str) -> int:
        return len(target_names.intersection(selector_groups[name].get("all", [])))

    # Keep an explicitly supplied group when it is compatible with this YAML.
    if requested in selector_groups and coverage(requested):
        return requested

    # A stale group name is common after switching subscriptions. Prefer a
    # non-GLOBAL selector containing the largest subset of submitted nodes.
    candidates = [(coverage(name), name) for name in selector_groups if name != "GLOBAL"]
    matched, selector = max(candidates, default=(0, ""))
    if matched:
        print(f"[Web] Selector '{requested}' does not match this subscription; using '{selector}'.")
        return selector

    if coverage("GLOBAL"):
        print(f"[Web] Selector '{requested}' does not match this subscription; using 'GLOBAL'.")
        return "GLOBAL"

    available = ", ".join(selector_groups)
    raise RuntimeError(f"没有包含待测节点的 Selector 代理组。可用组: {available}")


def _as_float_score(value):
    """Parse a pure_score/risk value; skip placeholders like ❓."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().replace("%", "")
    if not text or text in ("❓", "?", "N/A", "—", "-", "Error"):
        return None
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


_local_blocked_cidrs = load_local_blocked_cidrs

_URL_CRED_RE = re.compile(
    r"\b(https?|socks5h?|socks4a?|socks|vmess|vless|trojan|ss|ssr|hy2|hysteria2?|tuic)://([^\s\"'<>]+)",
    re.IGNORECASE,
)
_KV_SECRET_RE = re.compile(
    r"\b(token|password|passwd|secret|auth|api[_-]?key|access[_-]?token)\s*=\s*[^\s&;,\"']+",
    re.IGNORECASE,
)
_PORT_CAST_RE = re.compile(r"Port could not be cast to integer value.*", re.IGNORECASE)
_USERINFO_KEYS = ("upload", "download", "total", "expire")


def _redact_matched_url(match: re.Match) -> str:
    scheme = match.group(1).lower()
    rest = match.group(2)
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    if authority.startswith("["):
        end = authority.find("]")
        host_part = authority[: end + 1] if end != -1 else "[redacted]"
        after = authority[end + 1 :] if end != -1 else ""
        port_part = after if re.fullmatch(r":\d{1,5}", after) else ""
        return f"{scheme}://{host_part}{port_part}/***"
    host_only = authority.split(":", 1)[0]
    after = authority[len(host_only) :]
    port_part = after if re.fullmatch(r":\d{1,5}", after) else ""
    return f"{scheme}://{host_only or 'redacted'}{port_part}/***"


def _sanitize_error_text(err: Any, max_len: int = 240) -> str:
    """Strip URLs, tokens, credentials and control chars from error messages."""
    if err is None:
        return ""
    upstream = getattr(_batch_runner, "sanitize_error_message", None)
    text = str(upstream(err) if callable(upstream) else err)
    text = re.sub(r"[\r\n\t\x00]+", " ", text).strip()
    if _PORT_CAST_RE.search(text):
        return "订阅链接端口格式无效"
    text = _URL_CRED_RE.sub(_redact_matched_url, text)
    text = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}=***", text)
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text


def _clean_userinfo_header(raw: Any) -> Optional[str]:
    """Whitelist ASCII non-negative integer keys upload/download/total/expire."""
    if not raw or not isinstance(raw, str):
        return None
    upstream = getattr(_sub_fetcher, "sanitize_userinfo_header", None)
    candidate = upstream(raw) if callable(upstream) else raw
    if not candidate or not isinstance(candidate, str):
        return None
    values: Dict[str, int] = {}
    for part in re.split(r"[;,]", candidate):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        key = k.strip().lower()
        val_str = v.strip()
        if key in _USERINFO_KEYS and re.fullmatch(r"\d+", val_str):
            values[key] = int(val_str)
    return build_userinfo_header(values)


def _make_ephemeral_runner(
    all_proxies: List[Dict[str, Any]],
    target_names: List[str],
    *,
    binary=None,
    proxy_groups=None,
):
    """Instantiate EphemeralMihomoRunner passing proxy_groups when supported."""
    kwargs: Dict[str, Any] = {}
    if binary is not None:
        kwargs["binary"] = binary
    if proxy_groups:
        try:
            params = inspect.signature(EphemeralMihomoRunner).parameters
            if "proxy_groups" in params or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            ):
                kwargs["proxy_groups"] = proxy_groups
        except (TypeError, ValueError):
            pass
    return EphemeralMihomoRunner(all_proxies, target_names, **kwargs)


def _make_failed_node_data(index: int, name: str, proxy: Optional[Dict] = None, error: Any = None) -> Dict:
    clean_err = _sanitize_error_text(error) if error is not None else None
    return build_failed_node_data(index, name, proxy, clean_err)


def _make_node_data(i, name, proxy, result, *, delay_ms: Optional[int] = None) -> Dict:
    """Delegate to canonical core.batch_runner.build_node_data with error sanitization."""
    node = build_node_data(i, name, proxy, result, delay_ms=delay_ms)
    if isinstance(node, dict) and node.get("error"):
        node["error"] = _sanitize_error_text(node["error"])
    return node


def _history_summary(nodes: List[Dict]) -> Dict[str, Any]:
    scores = []
    blacklisted = 0
    dns_leak = 0
    for node in nodes or []:
        if not isinstance(node, dict):
            continue
        score = _as_float_score(node.get("pure_score", node.get("risk")))
        if score is not None:
            scores.append(score)
        if node.get("dnsbl_blacklisted"):
            blacklisted += 1
        if node.get("dns_leak_state") == "leak":
            dns_leak += 1
    avg_pure = round(sum(scores) / len(scores), 2) if scores else None
    return {"avg_pure": avg_pure, "blacklisted": blacklisted, "dns_leak": dns_leak}


# --- Helper Function to run check in background ---
async def _run_check(proxies: List[Dict], config: Dict):
    """Background task: check all nodes using Clash API"""
    api_url = config.get("clash_api_url", "http://127.0.0.1:9097")
    api_secret = config.get("clash_api_secret", "")
    selector = config.get("selector_name", "GLOBAL")
    fast_mode = config.get("fast_mode", True)
    source = config.get("source", "ping0")
    fallback = config.get("fallback", True)
    headless = config.get("headless", True)

    state.checker.headless = headless

    if not proxies:
        _finalize_check(config, state, save_history=False, complete_total=0)
        return

    state.total = len(proxies)
    controller = ClashController(api_url, api_secret)

    original_mode = None
    original_selections: Dict[str, str] = {}
    restored = False
    setup_failed = False

    try:
        try:
            # Snapshot state so a detection run is reversible.
            configs = await controller.get_configs()
            proxies_state = await controller.get_proxies()
            original_mode = configs.get("mode") if configs else None
            original_selections = snapshot_selections(proxies_state)
            selector = _resolve_selector(
                proxies_state,
                selector,
                [proxy.get("name", "") for proxy in proxies],
            )

            # Set Global mode for testing and route GLOBAL through the requested selector.
            if not await controller.set_mode("global"):
                raise RuntimeError("无法切换 Clash 到全局模式")
            if selector != "GLOBAL" and not await controller.switch_proxy("GLOBAL", selector):
                raise RuntimeError("无法切换 GLOBAL 到目标代理组")

            port = await controller.get_running_port()
            proxy_url = f"http://127.0.0.1:{port}"
            print(f"[Web] Using Clash proxy: {proxy_url}")
        except Exception as e:
            setup_failed = True
            restored = True
            try:
                await reapply_selections(controller, original_selections)
                if original_mode:
                    await controller.set_mode(original_mode)
            except Exception:
                pass
            state.events.append({
                "type": "error",
                "node_name": "Clash API",
                "error": f"无法连接到 Clash API: {_sanitize_error_text(e)}",
            })
            _finalize_check(config, state, save_history=False, complete_total=0)
            return

        checked_count = 0

        for i, proxy in enumerate(proxies):
            if not state.is_running:
                break

            name = proxy.get("name", f"Node {i}")
            state.current_node = name

            try:
                print(f"[Web] Switching to: {name}")
                switched = await controller.switch_proxy(selector, name)

                if not switched:
                    node_data = _make_failed_node_data(i, name, proxy, "切换节点失败")
                    node_data["status"] = "❌ 切换失败"
                    state.nodes[i] = node_data
                    checked_count += 1
                    state.progress = checked_count
                    state.events.append({
                        "type": "progress",
                        "progress": checked_count,
                        "total": state.total,
                        "node": node_data,
                    })
                    continue

                # Cancellable post-switch wait (~1.0s total)
                for _ in range(5):
                    if not state.is_running:
                        break
                    await asyncio.sleep(0.2)
                if not state.is_running:
                    break

                get_delay = getattr(controller, "get_delay", None)
                delay_task = asyncio.create_task(get_delay(name)) if get_delay else None

                if fast_mode:
                    check_coro = state.checker.check_fast(
                        proxy_url,
                        source=source,
                        document_sources=True,
                        fallback=fallback,
                        enable_multi=config.get("enable_multi_source", True),
                        api_keys={k: config.get(k, "") for k in ("abuseipdb_key", "ip2location_key", "ipqs_key")},
                        dnsbl_enabled=config.get("dnsbl_enabled", True),
                        dnsbl_zones=_parse_zones(config.get("dnsbl_zones") or config.get("dnsbl_zones_str", "")),
                        dns_leak_enabled=config.get("dns_leak_enabled", True),
                        unlock_enabled=config.get("unlock_enabled", False),
                        ipv6_enabled=config.get("ipv6_enabled", False),
                    )
                else:
                    check_coro = state.checker.check_browser(proxy=proxy_url, document_sources=True)

                batch_res = await _gather_batch([check_coro], lambda: state.is_running)
                item_res = batch_res[0]
                if isinstance(item_res, asyncio.CancelledError):
                    if delay_task is not None and not delay_task.done():
                        delay_task.cancel()
                    break
                if isinstance(item_res, Exception):
                    if delay_task is not None and not delay_task.done():
                        delay_task.cancel()
                    raise item_res
                result = item_res

                delay_ms: Optional[int] = None
                if delay_task is not None:
                    try:
                        delay = await asyncio.wait_for(delay_task, timeout=8)
                        delay_ms = delay if isinstance(delay, int) else None
                    except Exception:
                        pass

                node_data = _make_node_data(i, name, proxy, result, delay_ms=delay_ms)
                state.nodes[i] = node_data

                checked_count += 1
                state.events.append({
                    "type": "progress",
                    "progress": checked_count,
                    "total": state.total,
                    "node": node_data,
                })

            except Exception as e:
                clean_err = _sanitize_error_text(e)
                node_data = _make_failed_node_data(i, name, proxy, clean_err)
                state.nodes[i] = node_data
                checked_count += 1
                state.events.append({
                    "type": "error",
                    "node_name": name,
                    "error": clean_err,
                })

            state.progress = checked_count

        restored = True
        try:
            await reapply_selections(controller, original_selections)
            if original_mode:
                await controller.set_mode(original_mode)
        except Exception as restore_err:
            print(f"[Web] Failed to restore Clash state after serial check: {restore_err}")

        if state.is_running and _should_run_claude_deep(config):
            try:
                await _enrich_claude_nodes(state.nodes, app_state=state)
            except Exception as enrich_err:
                print(f"[Web] Claude deep enrich failed in serial mode: {enrich_err}")
    finally:
        if not restored:
            try:
                await reapply_selections(controller, original_selections)
                if original_mode:
                    await controller.set_mode(original_mode)
            except Exception:
                pass
        if not setup_failed:
            _finalize_check(config, state)


def _finalize_check(
    config: Dict,
    app_state,
    *,
    save_history: bool = True,
    complete_total: Optional[int] = None,
) -> None:
    """History snapshot + state reset + complete event. Failures must not raise."""
    if save_history and config.get("history_enabled", True) and getattr(app_state, "nodes", None):
        try:
            from core.history import save_with_git
            for n in app_state.nodes:
                if isinstance(n, dict) and n.get("error"):
                    n["error"] = _sanitize_error_text(n["error"])
            summary = _history_summary(app_state.nodes)
            save_with_git(
                app_state.nodes,
                batch_id=str(getattr(app_state, "task_id", None) or ""),
                summary=summary,
                auto_commit=config.get("history_auto_commit", False),
            )
        except Exception:
            pass
    app_state.is_running = False
    app_state.is_stopping = False
    if hasattr(app_state, "current_node"):
        app_state.current_node = ""
    try:
        app_state.checker.clear_cache()
    except Exception:
        pass
    events = getattr(app_state, "events", None)
    if isinstance(events, list):
        if not events or events[-1].get("type") != "complete":
            total_val = complete_total if complete_total is not None else len(getattr(app_state, "nodes", None) or [])
            events.append({"type": "complete", "total": total_val})


def _load_verge_runtime_config():
    """Load Clash Verge's generated runtime YAML (full proxies+dns+controller). Never raises."""
    try:
        appdata = os.environ.get("APPDATA") or ""
        path = os.path.join(
            appdata,
            "io.github.clash-verge-rev.clash-verge-rev",
            "clash-verge.yaml",
        )
        if not appdata or not os.path.isfile(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


async def _gather_batch(coros, should_continue) -> List[Any]:
    """Run one batch's check coroutines, cancelling them once should_continue() is False.

    Finished tasks keep their real result/exception; tasks cancelled by the
    stop flag come back as asyncio.CancelledError so the caller can skip them.
    """
    tasks = [asyncio.ensure_future(c) for c in coros]
    pending = set(tasks)
    try:
        while pending:
            done, pending = await asyncio.wait(
                pending, timeout=0.2, return_when=asyncio.FIRST_COMPLETED
            )
            if pending and not should_continue():
                break
    finally:
        stragglers = [t for t in tasks if not t.done()]
        for t in stragglers:
            t.cancel()
        if stragglers:
            await asyncio.wait(stragglers)
    results: List[Any] = []
    for t in tasks:
        if t.cancelled():
            results.append(asyncio.CancelledError())
        elif t.exception() is not None:
            results.append(t.exception())
        else:
            results.append(t.result())
    return results


async def _run_check_parallel(proxies, config, state, controller, source, fallback, fast_mode) -> bool:
    """Try parallel mode. Returns True if handled (or already started measuring), False to fall back."""
    restored = False
    base = None
    selections_before = {}
    checked_count = 0
    try:
        if not config.get("parallel_check", True):
            return False
        if not fast_mode or not proxies or len(proxies) < 2:
            return False
        if state is None or getattr(state, "nodes", None) is None:
            return False

        proxies_state = await controller.get_proxies()
        if not isinstance(proxies_state, dict) or not proxies_state:
            return False
        selections_before = snapshot_selections(proxies_state)
        real_names = {
            name for name, p in proxies_state.items() if is_real_proxy(p)
        }
        names = [p.get("name", "") for p in proxies]
        if any(name not in real_names for name in names):
            return False

        base = select_parallel_base(
            getattr(state, "original_yaml", None),
            _load_verge_runtime_config(),
            names,
        )
        if not base:
            print("[Web] Parallel check skipped: no full Clash config with proxies")
            return False
        get_configs = getattr(controller, "get_configs", None)
        if get_configs is not None:
            running = await get_configs()
            if not running or not running.get("mode"):
                return False
            base = copy.deepcopy(base)
            base["mode"] = running["mode"]

        ports = find_free_ports(len(names))
        if len(ports) < len(names):
            return False

        new_cfg = build_parallel_config(base, names, ports)
        if not new_cfg:
            return False

        ok = await controller.reload_config(new_cfg)
        if not ok:
            return False

        try:
            offset = 0
            batches = plan_batches(names)
            print(f"[Web] Parallel check: {len(names)} nodes in {len(batches)} batch(es)")
            for batch_names in batches:
                if not state.is_running:
                    break
                batch_items = []
                for j, name in enumerate(batch_names):
                    i = offset + j
                    batch_items.append((i, name, ports[i], proxies[i]))
                offset += len(batch_names)

                coros = [
                    state.checker.check_fast(
                        f"http://127.0.0.1:{port}",
                        source=source,
                        document_sources=True,
                        fallback=fallback,
                        enable_multi=config.get("enable_multi_source", True),
                        api_keys={k: config.get(k, "") for k in ("abuseipdb_key", "ip2location_key", "ipqs_key")},
                        dnsbl_enabled=config.get("dnsbl_enabled", True),
                        dnsbl_zones=_parse_zones(config.get("dnsbl_zones") or config.get("dnsbl_zones_str", "")),
                        dns_leak_enabled=config.get("dns_leak_enabled", True),
                        unlock_enabled=config.get("unlock_enabled", False),
                        ipv6_enabled=config.get("ipv6_enabled", False),
                    )
                    for i, name, port, proxy in batch_items
                ]
                results = await _gather_batch(coros, lambda: state.is_running)
                delay_by_name = {}
                if state.is_running:
                    delay_results = await asyncio.gather(
                        *(controller.get_delay(name) for i, name, port, proxy in batch_items),
                        return_exceptions=True,
                    )
                    delay_by_name = {
                        name: (d if isinstance(d, int) else None)
                        for (i, name, port, proxy), d in zip(batch_items, delay_results)
                    }
                for (i, name, port, proxy), result in zip(batch_items, results):
                    if isinstance(result, asyncio.CancelledError):
                        continue
                    delay_val = delay_by_name.get(name)
                    if isinstance(result, Exception):
                        node_data = _make_failed_node_data(i, name, proxy, result)
                        node_data["delay_ms"] = delay_val
                    else:
                        try:
                            node_data = _make_node_data(i, name, proxy, result, delay_ms=delay_val)
                        except Exception as e:
                            node_data = _make_failed_node_data(i, name, proxy, e)
                            node_data["delay_ms"] = delay_val
                    node_data["daily_grade"] = compute_daily_grade(node_data)
                    state.nodes[i] = node_data
                    checked_count += 1
                    state.events.append({
                        "type": "progress",
                        "progress": checked_count,
                        "total": state.total,
                        "node": node_data,
                    })
                state.progress = checked_count
            if state.is_running and _should_run_claude_deep(config):
                try:
                    await _enrich_claude_nodes(
                        state.nodes,
                        port_by_name={name: port for name, port in zip(names, ports)},
                        app_state=state,
                    )
                except Exception as enrich_err:
                    print(f"[Web] Parallel Claude enrich failed: {enrich_err}")
        finally:
            restored = True
            try:
                restored_ok = await controller.reload_config(base)
                if not restored_ok:
                    print("[Web] Failed to restore Clash config after parallel check")
                await reapply_selections(controller, selections_before)
            except Exception as restore_err:
                print(f"[Web] Failed to restore Clash config after parallel check: {restore_err}")

        _finalize_check(config, state)
        return True
    except BaseException as e:
        if not restored and base is not None:
            try:
                restored_ok = await controller.reload_config(base)
                if not restored_ok:
                    print("[Web] Failed to restore Clash config after parallel check")
                await reapply_selections(controller, selections_before)
            except Exception as restore_err:
                print(f"[Web] Failed to restore Clash config after parallel check: {restore_err}")
        has_measured = checked_count > 0 or any(
            isinstance(n, dict) and n.get("status") != "pending"
            for n in (getattr(state, "nodes", None) or [])
        )
        if isinstance(e, asyncio.CancelledError) or not getattr(state, "is_running", True) or has_measured:
            _finalize_check(config, state)
            if isinstance(e, asyncio.CancelledError):
                raise
            return True
        print(f"[Web] Parallel check failed before batches, will fall back to serial: {e}")
        return False


def _should_run_claude_deep(config: Dict) -> bool:
    return bool(config.get("claude_deep_enabled") or config.get("test_mode") == "claude")


async def _enrich_claude_nodes(
    nodes: List[Dict],
    *,
    port_by_name: Optional[Dict[str, int]] = None,
    blocked_cidrs=None,
    app_state=None,
) -> List[Dict]:
    def _push(node: Dict) -> None:
        if app_state is not None:
            app_state.events.append({"type": "update", "node": node})

    return await enrich_nodes_for_claude(
        nodes, port_by_name=port_by_name, blocked_cidrs=blocked_cidrs, on_node_update=_push
    )


async def _run_batch_via_listeners(
    proxies: List[Dict],
    port_by_name: Dict[str, int],
    controller: ClashController,
    config: Dict,
    app_state,
) -> None:
    def _on_node_done(i: int, node_data: Dict, checked_count: int) -> None:
        if isinstance(node_data, dict) and node_data.get("error"):
            node_data["error"] = _sanitize_error_text(node_data["error"])
        app_state.nodes[i] = node_data
        app_state.progress = checked_count
        app_state.events.append({
            "type": "progress",
            "progress": checked_count,
            "total": app_state.total,
            "node": node_data,
        })

    run_cfg = {"source": "ping0", "dns_leak_enabled": True, **config}
    await run_listener_batches(
        proxies,
        port_by_name,
        controller,
        app_state.checker,
        run_cfg,
        should_continue=lambda: app_state.is_running,
        on_node_done=_on_node_done,
    )


async def _run_check_ephemeral(proxies: List[Dict], config: Dict, app_state) -> bool:
    """Run checks in an isolated loopback-only Mihomo child without touching live Clash."""
    if not proxies:
        return False
    binary = find_mihomo_binary()
    if binary is None and EphemeralMihomoRunner.__module__ == "core.ephemeral_mihomo":
        return False
    orig_yaml = getattr(app_state, "original_yaml", None) or {}
    all_proxies = orig_yaml.get("proxies") or proxies
    proxy_groups = orig_yaml.get("proxy-groups")
    target_names = [p.get("name", "") for p in proxies]
    batch_completed = False
    try:
        async with _make_ephemeral_runner(
            all_proxies, target_names, binary=binary, proxy_groups=proxy_groups
        ) as runner:
            await _run_batch_via_listeners(
                proxies, runner.port_by_name, runner.controller, config, app_state
            )
            batch_completed = True
            if app_state.is_running and _should_run_claude_deep(config):
                try:
                    await _enrich_claude_nodes(
                        app_state.nodes, port_by_name=runner.port_by_name, app_state=app_state
                    )
                except Exception as enrich_err:
                    print(f"[Web] Ephemeral Claude enrich failed: {enrich_err}")
        if isinstance(getattr(app_state, "run_config", None), dict):
            app_state.run_config["_ephemeral_used"] = True
        _finalize_check(config, app_state)
        return True
    except BaseException as exc:
        has_measured = (
            batch_completed
            or getattr(app_state, "progress", 0) > 0
            or any(
                isinstance(n, dict) and n.get("status") != "pending"
                for n in (getattr(app_state, "nodes", None) or [])
            )
        )
        if isinstance(exc, asyncio.CancelledError) or not getattr(app_state, "is_running", True) or has_measured:
            if isinstance(getattr(app_state, "run_config", None), dict):
                app_state.run_config["_ephemeral_used"] = True
            _finalize_check(config, app_state)
            if isinstance(exc, asyncio.CancelledError):
                raise
            return True
        print(f"[Web] Ephemeral Mihomo run unavailable: {exc}")
        return False


async def _run_check_isolated_subscription(proxies: List[Dict], config: Dict):
    """Test an arbitrary URL/pasted subscription without requiring it to be active in Verge."""
    try:
        if await _run_check_ephemeral(proxies, config, state):
            return

        # Fallback: temporarily inject proxies + listeners into the local Clash controller and restore.
        api_url = config.get("clash_api_url", "http://127.0.0.1:9097")
        api_secret = config.get("clash_api_secret", "")
        runtime = _load_verge_runtime_config()
        if runtime:
            ext = str(runtime.get("external-controller") or "").strip()
            if ext and not config.get("clash_api_url"):
                api_url = f"http://{ext}"
            if runtime.get("secret") and not api_secret:
                api_secret = str(runtime.get("secret"))
        controller = ClashController(api_url, api_secret)
        restored = False
        base = None
        selections_before = {}
        try:
            proxies_state = await controller.get_proxies()
            running = await controller.get_configs()
            if not runtime or not proxies_state or not running:
                raise RuntimeError("未找到本机 mihomo 内核且无法连接本机 Clash 控制器，请安装/打开 Clash Verge 或在配置中指定 mihomo_path")
            selections_before = snapshot_selections(proxies_state)
            base = copy.deepcopy(runtime)
            if running.get("mode"):
                base["mode"] = running["mode"]
            all_proxies = (getattr(state, "original_yaml", None) or {}).get("proxies") or proxies
            names = [p.get("name", "") for p in proxies]
            ports = find_free_ports(len(names))
            if len(ports) < len(names):
                raise RuntimeError("本机空闲端口不足")
            injected = copy.deepcopy(base)
            injected["proxies"] = copy.deepcopy(all_proxies)
            new_cfg = build_parallel_config(injected, names, ports)
            if not new_cfg or not await controller.reload_config(new_cfg):
                raise RuntimeError("临时注入订阅配置失败，已放弃切换以保护原配置")
            port_by_name = dict(zip(names, ports))
            try:
                await _run_batch_via_listeners(proxies, port_by_name, controller, config, state)
                if state.is_running and _should_run_claude_deep(config):
                    try:
                        await _enrich_claude_nodes(
                            state.nodes, port_by_name=port_by_name, app_state=state
                        )
                    except Exception as enrich_err:
                        print(f"[Web] Isolated fallback Claude enrich failed: {enrich_err}")
            finally:
                restored = True
                try:
                    await controller.reload_config(base)
                    await reapply_selections(controller, selections_before)
                except Exception:
                    pass
            _finalize_check(config, state)
        except Exception as exc:
            if not restored and base is not None:
                try:
                    await controller.reload_config(base)
                    await reapply_selections(controller, selections_before)
                except Exception:
                    pass
            state.events.append({
                "type": "error",
                "node_name": "订阅检测",
                "error": _sanitize_error_text(exc),
            })
            _finalize_check(config, state, save_history=False, complete_total=0)
    finally:
        if getattr(state, "is_running", False) or getattr(state, "is_stopping", False):
            _finalize_check(config, state)


async def _run_check_with_parallel(proxies: List[Dict], config: Dict):
    """Prefer parallel detection; pre-batch failures fall back to isolated Mihomo or serial."""
    try:
        try:
            api_url = config.get("clash_api_url", "http://127.0.0.1:9097")
            api_secret = config.get("clash_api_secret", "")
            controller = ClashController(api_url, api_secret)
            source = config.get("source", "ping0")
            fallback = config.get("fallback", True)
            fast_mode = config.get("fast_mode", True)
            if await _run_check_parallel(proxies, config, state, controller, source, fallback, fast_mode):
                return
        except asyncio.CancelledError:
            raise
        except Exception as e:
            print(f"[Web] Parallel mode unavailable, falling back: {e}")
        if not config.get("_current_subscription") and config.get("fast_mode", True):
            try:
                api_url = config.get("clash_api_url", "http://127.0.0.1:9097")
                api_secret = config.get("clash_api_secret", "")
                controller = ClashController(api_url, api_secret)
                proxies_state = await controller.get_proxies()
                real_names = {
                    name for name, p in (proxies_state or {}).items() if is_real_proxy(p)
                }
                if any(p.get("name", "") not in real_names for p in proxies):
                    if await _run_check_ephemeral(proxies, config, state):
                        return
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
        await _run_check(proxies, config)
    finally:
        if getattr(state, "is_running", False) or getattr(state, "is_stopping", False):
            _finalize_check(config, state)


# --- Routes ---

def _busy(*, ignore_starting: bool = False) -> bool:
    task = getattr(state, "task", None)
    task_active = task is not None and not task.done()
    if task is not None and task.done() and getattr(state, "is_stopping", False):
        state.is_stopping = False
    return bool(
        getattr(state, "is_running", False)
        or (not ignore_starting and getattr(state, "is_starting", False))
        or getattr(state, "is_rechecking", False)
        or getattr(state, "is_auditing", False)
        or getattr(state, "is_stopping", False)
        or task_active
    )


def _validate_options(config):
    boolean_keys = ("fast_mode", "fallback", "headless", "enable_multi_source",
                    "dnsbl_enabled", "dns_leak_enabled", "unlock_enabled", "ipv6_enabled",
                    "parallel_check", "history_enabled", "history_auto_commit",
                    "claude_deep_enabled")
    string_keys = ("clash_api_url", "clash_api_secret", "selector_name", "source",
                   "skip_keywords_str", "abuseipdb_key", "ip2location_key", "ipqs_key",
                   "test_mode")
    if (any(key in config and not isinstance(config[key], bool) for key in boolean_keys)
            or any(key in config and not isinstance(config[key], str) for key in string_keys)
            or config.get("source", "ping0") not in ("ping0", "ippure")
            or config.get("test_mode", "daily") not in ("daily", "claude")):
        raise HTTPException(status_code=400, detail="检测选项格式无效")


def _load_subscription(content):
    data = yaml.load(content)
    return _validate_subscription_data(data)


def _validate_subscription_data(data):
    if not isinstance(data, dict):
        raise ValueError("YAML 顶层必须是包含 proxies 的对象")
    proxies = data.get("proxies")
    if not isinstance(proxies, list) or not proxies:
        raise ValueError("proxies 必须是非空节点列表")
    names = set()
    for proxy in proxies:
        if not isinstance(proxy, dict):
            raise ValueError("每个节点必须是对象")
        name = proxy.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("每个节点必须有非空名称")
        if name in names:
            raise ValueError("节点名称不能重复")
        names.add(name)
    groups = data.get("proxy-groups", [])
    if not isinstance(groups, list) or any(not isinstance(group, dict) for group in groups):
        raise ValueError("proxy-groups 必须是对象列表")
    return data

@router.post("/webrtc-report")
async def webrtc_report(request: Request):
    """Judge WebRTC ICE candidates against the HTTP/proxy exit IP."""
    from core.webrtc import parse_webrtc_report
    http_ip = ""
    candidates = []
    try:
        body = await request.json()
        if isinstance(body, dict):
            raw_ip = body.get("http_ip")
            http_ip = "" if raw_ip is None else str(raw_ip)
            raw_cands = body.get("candidates")
            if isinstance(raw_cands, list):
                candidates = raw_cands
    except Exception:
        pass
    try:
        return parse_webrtc_report(http_ip, candidates)
    except Exception:
        return parse_webrtc_report("", [])


@router.post("/validate")
async def validate_yaml(request: StartRequest):
    """Validate YAML format"""
    try:
        data = _load_subscription(request.yaml_content)
        proxies = data["proxies"]
        
        return {"valid": True, "node_count": len(proxies)}
    
    except (YAMLError, ValueError):
        return JSONResponse({"valid": False, "error": "订阅格式无效：请检查 YAML、节点列表和名称"}, status_code=400)


@router.post("/start")
async def start_check(request: StartRequest):
    """Start node checking task"""
    if _busy():
        raise HTTPException(status_code=409, detail="任务正在运行中")
    _validate_options(request.config)
    
    try:
        data = _load_subscription(request.yaml_content)
        return _queue_check(data, request.config)
    except (YAMLError, ValueError):
        raise HTTPException(status_code=400, detail="订阅格式无效：请检查 YAML、节点列表和名称")


@router.post("/start-url")
async def start_url_check(request: SubscriptionUrlRequest):
    """Fetch a subscription URL server-side and check nodes in isolated mode."""
    if _busy():
        raise HTTPException(status_code=409, detail="任务正在运行中")
    _validate_options(request.config)
    sub_val_err = getattr(_sub_fetcher, "SubscriptionValidationError", ValueError)
    state.is_starting = True
    try:
        try:
            fetched = await fetch_and_parse_subscription(request.subscription_url)
        except sub_val_err as err:
            raise HTTPException(status_code=400, detail=_sanitize_error_text(err) or "订阅链接无效") from None
        except ValueError as err:
            raise HTTPException(status_code=400, detail=_sanitize_error_text(err) or "订阅格式无效") from None
        except Exception as err:
            raise HTTPException(status_code=400, detail=_sanitize_error_text(err) or "拉取订阅失败") from None

        if isinstance(fetched, dict):
            sub_data = fetched.get("data") or {}
            raw_userinfo = fetched.get("userinfo")
            extra_groups = fetched.get("proxy_groups")
        else:
            sub_data = getattr(fetched, "data", None) or {
                "proxies": getattr(fetched, "proxies", []),
            }
            raw_userinfo = getattr(fetched, "userinfo", None)
            extra_groups = getattr(fetched, "proxy_groups", None)

        if isinstance(sub_data, dict) and extra_groups and not sub_data.get("proxy-groups"):
            sub_data = {**sub_data, "proxy-groups": extra_groups}

        config = {**request.config, "history_auto_commit": False, "_url_subscription": True}
        if not config.get("skip_keywords_str"):
            config["skip_keywords_str"] = "剩余,重置,到期,有效期,官网,网址,更新,公告,建议,expire,traffic,remain"
        return _queue_check(
            sub_data,
            config,
            runner=_run_check_isolated_subscription,
            subscription_userinfo=_clean_userinfo_header(raw_userinfo),
            _from_starting=True,
        )
    finally:
        state.is_starting = False


def _merge_my_ip_claude_audit(
    ip_val: str,
    node: Dict[str, Any],
    standalone_res: Dict[str, Any],
    trace_dict: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Merge passive node purity signals with deep standalone Claude audit & live trace."""
    base_audit = node.get("claude_audit") if isinstance(node.get("claude_audit"), dict) else {}
    pending_warn = "尚未执行同 /24 邻居连坐、RDAP 与跨库时区深度复核"

    vetoes: List[str] = []
    for msg in [*(base_audit.get("veto_reasons") or []), *(standalone_res.get("veto_reasons") or [])]:
        if msg and msg not in vetoes:
            vetoes.append(msg)

    warnings: List[str] = []
    for msg in base_audit.get("warnings") or []:
        if msg and msg != pending_warn and msg not in warnings:
            warnings.append(msg)
    for msg in standalone_res.get("warnings") or []:
        if msg and msg not in warnings:
            warnings.append(msg)

    endpoint = {
        **(base_audit.get("claude_endpoint") or {}),
        **(standalone_res.get("claude_endpoint") or {}),
    }
    if isinstance(trace_dict, dict) and trace_dict:
        trace_ip = str(trace_dict.get("ip") or "").strip()
        trace_loc = str(trace_dict.get("loc") or "").strip().upper()
        ip_match: Optional[bool] = None
        if trace_ip and is_public_ipv4(trace_ip):
            ip_match = trace_ip == ip_val
            if not ip_match:
                mismatch_msg = f"claude.ai 实测出口 IP（{trace_ip}）与检测 IP（{ip_val}）不一致"
                if mismatch_msg not in vetoes:
                    vetoes.append(mismatch_msg)
        if trace_loc and trace_loc in UNSUPPORTED_CLAUDE_REGIONS:
            region_msg = f"claude.ai 识别出口地区为不支持区域（{trace_loc}）"
            if region_msg not in vetoes:
                vetoes.append(region_msg)
        endpoint.update({"trace_ip": trace_ip, "trace_loc": trace_loc, "ip_match": ip_match})

    existing_qs = [r for r in (node.get("quality_sources") or []) if isinstance(r, dict)]
    seen_src = {str(r.get("source") or "") for r in existing_qs}
    for extra_row in standalone_res.get("quality_sources") or []:
        if isinstance(extra_row, dict) and str(extra_row.get("source") or "") not in seen_src:
            existing_qs.append(extra_row)
            seen_src.add(str(extra_row.get("source") or ""))
    if existing_qs:
        node["quality_sources"] = existing_qs

    for meta_key in ("geo", "isp", "asn"):
        if not node.get(meta_key) and standalone_res.get(meta_key):
            node[meta_key] = standalone_res[meta_key]

    merged = {
        **base_audit,
        **{
            k: v
            for k, v in standalone_res.items()
            if k
            not in {
                "geo",
                "isp",
                "asn",
                "pure_score",
                "ip_attr",
                "type",
                "ip_src",
                "native",
                "is_datacenter",
                "dnsbl_hits",
                "dnsbl_blacklisted",
                "dnsbl_status",
                "dnsbl_checked_zones",
                "daily_grade",
                "quality_sources",
            }
        },
        "ip": ip_val,
        "veto_reasons": vetoes,
        "warnings": warnings,
        "claude_endpoint": endpoint,
        "quality_sources": existing_qs,
    }

    if vetoes or standalone_res.get("verdict") == "veto":
        merged["verdict"] = "veto"
        merged["label"] = "❌ 一票否决"
    elif standalone_res.get("deep_checked") or standalone_res.get("verdict") == "pass":
        if warnings:
            merged["verdict"] = "warn"
            merged["label"] = "⚠️ 需人工复核"
        else:
            merged["verdict"] = "pass"
            merged["label"] = "✅ 初筛通过"
    else:
        v = standalone_res.get("verdict") or "warn"
        merged["verdict"] = v
        merged["label"] = standalone_res.get("label") or (
            "⚠️ 需人工复核" if v == "warn" else "❔ 待深度复核"
        )
    return merged


@router.post("/check-my-ip")
async def check_my_ip(request: Optional[CheckMyIpRequest] = Body(default=None)):
    """Check current active host / TUN egress IP purity in one click (zero subscription needed)."""
    cfg = dict((request.config if request is not None else None) or {})
    if cfg:
        _validate_options(cfg)
        if "blocked_cidrs" in cfg and (
            not isinstance(cfg["blocked_cidrs"], list)
            or any(not isinstance(item, str) for item in cfg["blocked_cidrs"])
        ):
            raise HTTPException(status_code=400, detail="检测选项格式无效")

    key_names = ("abuseipdb_key", "ip2location_key", "ipqs_key")
    provided_keys = {k: str(cfg.get(k) or "").strip() for k in key_names}
    api_keys_arg: Optional[Dict[str, str]] = provided_keys if any(provided_keys.values()) else None

    if not _busy() and callable(getattr(state.checker, "clear_cache", None)):
        state.checker.clear_cache()

    try:
        result = await state.checker.check_fast(
            None,
            source=cfg.get("source", "ippure"),
            document_sources=True,
            fallback=cfg.get("fallback", True),
            enable_multi=cfg.get("enable_multi_source", True),
            api_keys=api_keys_arg,
            dnsbl_enabled=cfg.get("dnsbl_enabled", True),
            dnsbl_zones=_parse_zones(cfg.get("dnsbl_zones") or cfg.get("dnsbl_zones_str", "")),
            dns_leak_enabled=cfg.get("dns_leak_enabled", True),
            unlock_enabled=cfg.get("unlock_enabled", False),
            ipv6_enabled=cfg.get("ipv6_enabled", False),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"当前网络出口检测失败：{_sanitize_error_text(exc) or '请检查网络连接'}",
        ) from None

    node = _make_node_data(0, "当前本机出口", {}, result)
    if isinstance(result, dict):
        node["ip_attr"] = result.get("ip_attr") or node.get("type") or ""
        node["ip_src"] = result.get("ip_src") or node.get("native") or ""

    ip_val = str(node.get("ip") or "").strip()
    if is_public_ipv4(ip_val):
        claude_checker = ClaudePurityChecker()
        cidrs = _local_blocked_cidrs(cfg.get("blocked_cidrs"))
        trace_fn = getattr(claude_checker, "fetch_claude_trace", None)
        try:
            standalone_coro = claude_checker.check_standalone_ip(
                ip_val,
                blocked_cidrs=cidrs,
                include_quality_sources=False,
            )
            if callable(trace_fn):
                standalone_res, trace_res = await asyncio.gather(
                    standalone_coro, trace_fn(proxy=None), return_exceptions=True
                )
            else:
                standalone_res, trace_res = await standalone_coro, None
            if isinstance(standalone_res, dict):
                trace_dict = trace_res if isinstance(trace_res, dict) else None
                node["claude_audit"] = _merge_my_ip_claude_audit(
                    ip_val, node, standalone_res, trace_dict
                )
        except Exception as enrich_err:
            print(f"[Web] check-my-ip Claude enrichment warning: {enrich_err}")

    return public_data(node)


@router.post("/claude/check-ip")
async def claude_check_single_ip(request: ClaudeIpCheckRequest):
    """Run standalone 9-point Claude strict IP preflight without requiring a proxy."""
    checker = ClaudePurityChecker()
    cidrs = _local_blocked_cidrs(request.blocked_cidrs)
    try:
        report = await checker.check_standalone_ip(request.ip, blocked_cidrs=cidrs)
        return public_data(report)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=_sanitize_error_text(err) or "IP 地址格式无效") from None


@router.post("/claude/audit-nodes")
async def claude_audit_nodes(request: ClaudeAuditNodesRequest):
    """Run deep Claude screening (/24 neighbors + ipapi.is + RDAP + timezone) on measured nodes."""
    if _busy():
        raise HTTPException(status_code=409, detail="检测任务进行中，请等待当前批次完成后再执行 Claude 深度复核")
    targets = state.nodes
    if request.node_ids:
        wanted = set(request.node_ids)
        targets = [node for node in state.nodes if node.get("id") in wanted]
    if not targets:
        raise HTTPException(status_code=400, detail="暂无可复核的已检测节点")
    state.is_auditing = True
    try:
        await _enrich_claude_nodes(targets, blocked_cidrs=request.blocked_cidrs, app_state=None)
        return {"status": "ok", "nodes": public_data(state.nodes)}
    finally:
        state.is_auditing = False


def _queue_check(
    data,
    config,
    *,
    runner=None,
    subscription_userinfo=None,
    _from_starting: bool = False,
):
    """All start paths share one busy guard, state initialization and SSE workflow."""
    if _busy(ignore_starting=_from_starting):
        raise HTTPException(status_code=409, detail="任务正在运行中")
    extracted_userinfo = data.pop("_userinfo", None) if isinstance(data, dict) else None
    clean_userinfo = _clean_userinfo_header(subscription_userinfo or extracted_userinfo)

    skip_keywords = [kw.strip().lower() for kw in config.get("skip_keywords_str", "").split(",") if kw.strip()]
    active_proxies = [
        p for p in data["proxies"]
        if not any(kw in str(p["name"]).lower() for kw in skip_keywords)
    ]
    if not active_proxies:
        raise HTTPException(status_code=400, detail="没有可检测节点，请检查订阅和跳过关键词")

    state.task_id = str(uuid.uuid4())
    state.is_running = True
    state.is_stopping = False
    try:
        state.original_yaml = data
        state.run_config = copy.deepcopy(config)
        state.subscription_userinfo = clean_userinfo
        state.nodes = []
        state.events = []
        state.progress = 0
        state.current_node = ""
        for index, p in enumerate(active_proxies):
            name = p["name"]
            pending_node = {
                "id": index,
                "original_name": name,
                "name": name,
                "ip": "...",
                "pure_score": "",
                "risk": "",
                "shared": "",
                "type": "",
                "native": "",
                "source": "",
                "geo": "",
                "isp": "",
                "asn": "",
                "ip_type": "",
                "multi_native": "",
                "multi_native_reason": "",
                "multi_sources": [],
                "ipqs_fraud_score": None,
                "ipqs_veto": False,
                "abuse_score": None,
                "dnsbl_hits": [],
                "dnsbl_blacklisted": False,
                "dns_leak": None,
                "dns_leak_state": "unknown",
                "dns_ip": "",
                "unlock_summary": "",
                "ipv6": "",
                "delay_ms": None,
                "risk_score": None,
                "risk_level": "未知",
                "status": "pending",
                "proxy_config": p,
            }
            pending_node["daily_grade"] = compute_daily_grade(pending_node)
            pending_node["claude_audit"] = evaluate_claude_audit("", node=pending_node)
            state.nodes.append(pending_node)

        state.total = len(active_proxies)
        chosen_runner = runner or _run_check_with_parallel
        state.task = asyncio.create_task(chosen_runner(active_proxies, config))
        return {"task_id": state.task_id, "total": state.total}
    except BaseException:
        state.is_running = False
        state.is_stopping = False
        raise


def _read_current_subscription():
    # Reuse the exact local discovery used by the one-click CLI. No YAML or
    # controller credentials need to pass through browser requests/responses.
    from one_click_check import APP_ROOT, current_profile_path, is_status_node, load_yaml

    runtime = load_yaml(APP_ROOT / "clash-verge.yaml")
    path, _name, _item = current_profile_path()
    loaded = load_yaml(path)
    raw_proxies = list(loaded.get("proxies") or []) if isinstance(loaded, dict) else []
    data = _validate_subscription_data(loaded)

    extra_meta = (_item or {}).get("extra") if isinstance(_item, dict) else None
    userinfo = build_userinfo_header(
        userinfo_from_extra(extra_meta) or userinfo_from_traffic(parse_traffic_nodes(raw_proxies))
    )

    removed_status_names = {
        p["name"] for p in data["proxies"] if is_status_node(p["name"])
    }
    data["proxies"] = [p for p in data["proxies"] if p["name"] not in removed_status_names]
    if not data["proxies"]:
        raise ValueError("no detectable proxies")
    if removed_status_names and isinstance(data.get("proxy-groups"), list):
        for group in data["proxy-groups"]:
            if isinstance(group, dict) and isinstance(group.get("proxies"), list):
                group["proxies"] = [n for n in group["proxies"] if n not in removed_status_names]
    if userinfo:
        data["_userinfo"] = userinfo

    address = runtime.get("external-controller", "127.0.0.1:9097")
    parsed = urlsplit("http://" + address)
    if (parsed.hostname not in {"127.0.0.1", "localhost", "::1", "0.0.0.0", "::"}
            or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment
            or parsed.port is None):
        raise ValueError("local controller address unavailable")
    host = "[::1]" if parsed.hostname in {"::1", "::"} else "127.0.0.1"
    secret = runtime.get("secret", "")
    if not isinstance(secret, str):
        raise ValueError("local controller secret is invalid")
    connection = {"clash_api_url": f"http://{host}:{parsed.port}", "clash_api_secret": secret}
    return data, connection


async def _current_subscription_or_error():
    try:
        return await asyncio.to_thread(_read_current_subscription)
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="无法读取当前订阅，请确认 Clash Verge Rev 已选中订阅并应用配置",
        ) from None


@router.get("/current-subscription")
async def current_subscription_info():
    data, _connection = await _current_subscription_or_error()
    return {"available": True, "node_count": len(data["proxies"])}


@router.post("/start-current")
async def start_current_subscription(request: CurrentSubscriptionRequest):
    if _busy():
        raise HTTPException(status_code=409, detail="任务正在运行中，请等待配置恢复后再试")
    _validate_options(request.config)
    state.is_starting = True
    try:
        data, connection = await _current_subscription_or_error()
        # Browser-supplied controller settings never override local discovery.
        config = {**request.config, **connection, "history_auto_commit": False, "_current_subscription": True}
        controller = ClashController(connection["clash_api_url"], connection["clash_api_secret"])
        configs, proxies_state = await asyncio.gather(controller.get_configs(), controller.get_proxies())
        if not configs or not proxies_state:
            raise HTTPException(status_code=400, detail="无法连接本机 Clash 控制器，请确认 Clash Verge 正在运行")
        names = [p["name"] for p in data["proxies"]]
        if any(name not in proxies_state or not is_real_proxy(proxies_state[name]) for name in names):
            raise HTTPException(status_code=409, detail="订阅与运行配置不同步，请在 Clash Verge 应用当前订阅后重试")
        try:
            config["selector_name"] = _resolve_selector(proxies_state, "", names)
        except RuntimeError:
            raise HTTPException(status_code=400, detail="当前订阅没有可切换的代理组，请在 Clash Verge 应用配置后重试") from None
        return _queue_check(data, config, _from_starting=True)
    finally:
        state.is_starting = False


@router.get("/progress")
async def progress_stream():
    """SSE endpoint for progress updates"""
    async def event_generator():
        last_sent = 0
        while True:
            while last_sent < len(state.events):
                event = state.events[last_sent]
                yield f"data: {json.dumps(public_data(event), ensure_ascii=False)}\n\n"
                last_sent += 1

            task = getattr(state, "task", None)
            task_active = task is not None and not task.done()
            if task is not None and task.done() and getattr(state, "is_stopping", False):
                state.is_stopping = False
            still_active = (
                getattr(state, "is_running", False)
                or getattr(state, "is_stopping", False)
                or task_active
            )
            if not still_active and last_sent >= len(state.events):
                break

            await asyncio.sleep(0.1)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
    )


@router.post("/stop")
async def stop_check():
    """Stop running task and hold stopping guard until cleanup completes."""
    if not getattr(state, "is_running", False) and not getattr(state, "is_stopping", False):
        raise HTTPException(status_code=400, detail="没有正在运行的任务")

    state.is_running = False
    task = getattr(state, "task", None)
    if task is not None and not task.done():
        state.is_stopping = True
        if callable(getattr(task, "add_done_callback", None)):
            task.add_done_callback(lambda _t: setattr(state, "is_stopping", False))
    else:
        state.is_stopping = False
    if hasattr(state, "current_node"):
        state.current_node = "正在停止并恢复配置…"
    state.events.append({"type": "stopped"})
    return {"status": "stopped", "is_stopping": bool(getattr(state, "is_stopping", False))}


@router.get("/status")
async def get_status():
    """Get current concurrency lock and progress status."""
    busy = _busy()
    return {
        "busy": busy,
        "is_running": bool(getattr(state, "is_running", False)),
        "is_starting": bool(getattr(state, "is_starting", False)),
        "is_rechecking": bool(getattr(state, "is_rechecking", False)),
        "is_auditing": bool(getattr(state, "is_auditing", False)),
        "is_stopping": bool(getattr(state, "is_stopping", False)),
        "progress": getattr(state, "progress", 0),
        "total": getattr(state, "total", 0),
        "current_node": getattr(state, "current_node", ""),
        "task_id": getattr(state, "task_id", None),
    }


@router.get("/nodes")
async def get_nodes():
    """Get all nodes"""
    busy = _busy()
    return {
        "nodes": public_data(state.nodes),
        "is_running": bool(getattr(state, "is_running", False)),
        "is_stopping": bool(getattr(state, "is_stopping", False)),
        "busy": busy,
    }


@router.get("/report")
async def download_report():
    """Download an anonymous metrics-only JSON report, separate from YAML export."""
    return JSONResponse(build_report(state.nodes), headers={
        "Content-Disposition": 'attachment; filename="nodescope-report.json"',
    })


@router.get("/history")
async def get_history():
    """List saved detection snapshots (newest first)."""
    try:
        from core.history import list_snapshots
        return {"items": list_snapshots()}
    except Exception:
        return {"items": []}


@router.get("/history/trend")
async def get_history_trend(node: str = ""):
    """Aggregate one node's trend across snapshots. Never raises."""
    if not node:
        return {"node": node, "items": []}
    try:
        from core.history import trend_for_node
        return {"node": node, "items": trend_for_node(node)}
    except Exception:
        return {"node": node, "items": []}


@router.get("/history/{name}")
async def get_history_item(name: str):
    """Load one snapshot by filename. 404 if missing or path is unsafe."""
    try:
        from core.history import load_snapshot
        data = load_snapshot(name)
    except Exception:
        data = None
    if data is None:
        raise HTTPException(status_code=404, detail="快照不存在")
    return data


@router.put("/nodes/{node_id}")
async def update_node(node_id: int, request: UpdateNodeRequest):
    """Update node name"""
    if _busy():
        raise HTTPException(status_code=409, detail="请等待检测和配置恢复完成")
    for node in state.nodes:
        if node["id"] == node_id:
            node["name"] = request.name
            return {"status": "updated", "node": public_data(node)}
    
    raise HTTPException(status_code=404, detail="节点不存在")


@router.delete("/nodes/{node_id}")
async def delete_node(node_id: int):
    """Delete node"""
    if _busy():
        raise HTTPException(status_code=409, detail="请等待检测和配置恢复完成")
    for i, node in enumerate(state.nodes):
        if node["id"] == node_id:
            state.nodes.pop(i)
            return {"status": "deleted"}
    
    raise HTTPException(status_code=404, detail="节点不存在")


@router.post("/nodes/{node_id}/recheck")
async def recheck_node(node_id: int, request: RecheckRequest):
    """Recheck a specific node"""
    if _busy():
        raise HTTPException(status_code=409, detail="请等待检测和配置恢复完成")
    state.is_rechecking = True
    try:
        _validate_options(request.config)
        return await _recheck_node(node_id, request)
    finally:
        state.is_rechecking = False


async def _recheck_node(node_id: int, request: RecheckRequest):
    target_node = None
    target_index = -1
    for i, node in enumerate(state.nodes):
        if node["id"] == node_id:
            target_node = node
            target_index = i
            break

    if not target_node:
        raise HTTPException(status_code=404, detail="节点不存在")

    name = target_node.get("name", "")
    original_name = target_node.get("original_name") or strip_existing_label(name) or name
    target_proxy = copy.deepcopy(target_node.get("proxy_config") or {})
    proxy_name = target_proxy.get("name") or original_name
    if proxy_name and not target_proxy.get("name"):
        target_proxy["name"] = proxy_name

    # Keep automatically discovered controller credentials server-side when
    # a user rechecks a node from the current-subscription workflow.
    saved = getattr(state, "run_config", {}) or {}
    config = {**saved, **request.config}
    if saved.get("_current_subscription"):
        for key in ("clash_api_url", "clash_api_secret", "selector_name"):
            if key in saved:
                config[key] = saved[key]
    state.checker.clear_cache()

    api_url = config.get("clash_api_url", "http://127.0.0.1:9097")
    api_secret = config.get("clash_api_secret", "")
    selector = config.get("selector_name", "GLOBAL")
    fast_mode = config.get("fast_mode", True)
    source = config.get("source", "ping0")
    fallback = config.get("fallback", True)
    headless = config.get("headless", True)

    state.checker.headless = headless

    async def _probe_and_commit(
        proxy_url: str,
        delay_coro,
        port_map: Dict[str, int],
    ) -> Dict[str, Any]:
        delay_task = asyncio.create_task(delay_coro) if delay_coro is not None else None
        try:
            if fast_mode:
                result = await state.checker.check_fast(
                    proxy_url,
                    source=source,
                    document_sources=True,
                    fallback=fallback,
                    enable_multi=config.get("enable_multi_source", True),
                    api_keys={k: config.get(k, "") for k in ("abuseipdb_key", "ip2location_key", "ipqs_key")},
                    dnsbl_enabled=config.get("dnsbl_enabled", True),
                    dnsbl_zones=_parse_zones(config.get("dnsbl_zones") or config.get("dnsbl_zones_str", "")),
                    dns_leak_enabled=config.get("dns_leak_enabled", True),
                    unlock_enabled=config.get("unlock_enabled", False),
                    ipv6_enabled=config.get("ipv6_enabled", False),
                )
            else:
                result = await state.checker.check_browser(proxy=proxy_url, document_sources=True)
        except Exception:
            if delay_task is not None and not delay_task.done():
                delay_task.cancel()
            raise

        delay_ms: Optional[int] = None
        if delay_task is not None:
            try:
                delay = await asyncio.wait_for(delay_task, timeout=8)
                if isinstance(delay, int):
                    delay_ms = delay
            except Exception:
                pass

        raw_proxy = target_node.get("proxy_config") or target_proxy
        node_data = _make_node_data(node_id, original_name, raw_proxy, result, delay_ms=delay_ms)

        prev_deep = bool((target_node.get("claude_audit") or {}).get("deep_checked"))
        if _should_run_claude_deep(config) or prev_deep:
            try:
                await _enrich_claude_nodes([node_data], port_by_name=port_map, app_state=None)
            except Exception as enrich_err:
                print(f"[Recheck] Claude deep refresh warning: {enrich_err}")

        state.nodes[target_index] = node_data
        state.events.append({"type": "update", "node": node_data})
        return {"status": "success", "node": public_data(node_data)}

    async def _recheck_via_ephemeral() -> Dict[str, Any]:
        if not target_proxy or not target_proxy.get("type"):
            raise HTTPException(
                status_code=400,
                detail="缺少节点底层代理配置，无法使用隔离内核重测",
            )
        orig_yaml = getattr(state, "original_yaml", None) or {}
        yaml_proxies = orig_yaml.get("proxies")
        if isinstance(yaml_proxies, list) and yaml_proxies:
            if any(isinstance(p, dict) and p.get("name") == proxy_name for p in yaml_proxies):
                all_proxies = yaml_proxies
            else:
                all_proxies = [*yaml_proxies, target_proxy]
        else:
            all_proxies = [target_proxy]
        proxy_groups = orig_yaml.get("proxy-groups")
        binary = find_mihomo_binary()
        if binary is None and EphemeralMihomoRunner.__module__ == "core.ephemeral_mihomo":
            raise HTTPException(
                status_code=400,
                detail="未找到本地 mihomo 隔离检测内核，无法重测非当前激活订阅节点",
            )
        try:
            async with _make_ephemeral_runner(
                all_proxies, [proxy_name], binary=binary, proxy_groups=proxy_groups
            ) as runner:
                port = runner.port_by_name[proxy_name]
                proxy_url = f"http://127.0.0.1:{port}"
                get_delay = getattr(runner.controller, "get_delay", None) if runner.controller else None
                delay_coro = get_delay(proxy_name) if callable(get_delay) else None
                port_map = {**runner.port_by_name, original_name: port}
                return await _probe_and_commit(proxy_url, delay_coro, port_map)
        except HTTPException:
            raise
        except Exception as exc:
            msg = _sanitize_error_text(exc)
            if "未找到本地 mihomo" in msg:
                raise HTTPException(
                    status_code=400,
                    detail="未找到本地 mihomo 隔离检测内核，无法重测非当前激活订阅节点",
                ) from None
            raise HTTPException(
                status_code=502,
                detail=f"隔离内核重测失败：{msg or '请检查节点协议与网络连接'}",
            ) from None

    # External URL subscriptions and ephemeral runs NEVER touch live Clash (127.0.0.1:9097).
    if saved.get("_url_subscription") or saved.get("_ephemeral_used"):
        return await _recheck_via_ephemeral()

    controller = ClashController(api_url, api_secret)
    try:
        configs, proxies_state = await asyncio.gather(
            controller.get_configs(), controller.get_proxies()
        )
    except Exception:
        configs, proxies_state = None, None

    if saved.get("_current_subscription"):
        if not configs or not isinstance(proxies_state, dict) or not proxies_state:
            raise HTTPException(status_code=502, detail="无法连接本机 Clash 控制器，请确认 Clash Verge 正在运行")
        real_names = {n for n, p in proxies_state.items() if is_real_proxy(p)}
        if proxy_name not in real_names:
            raise HTTPException(status_code=409, detail="当前订阅与 Clash 运行配置不同步，请重新应用订阅后再试")
        try:
            resolved_selector = _resolve_selector(proxies_state, selector, [proxy_name])
        except RuntimeError:
            raise HTTPException(status_code=409, detail="当前订阅未找到包含该节点的可切换代理组，请重新应用配置后再试") from None
    else:
        matched_live = False
        resolved_selector = selector
        if configs and isinstance(proxies_state, dict) and proxies_state:
            real_names = {n for n, p in proxies_state.items() if is_real_proxy(p)}
            yaml_proxies = [
                p for p in ((getattr(state, "original_yaml", None) or {}).get("proxies") or [])
                if isinstance(p, dict) and p.get("name")
            ]
            expected_names = [p["name"] for p in yaml_proxies] if yaml_proxies else [proxy_name]
            live_proxy = proxies_state.get(proxy_name) or {}
            type_matches = (
                not target_proxy.get("type")
                or not live_proxy.get("type")
                or str(live_proxy.get("type")).lower() == str(target_proxy.get("type")).lower()
            )
            if proxy_name in real_names and all(n in real_names for n in expected_names) and type_matches:
                try:
                    resolved_selector = _resolve_selector(proxies_state, selector, [proxy_name])
                    matched_live = True
                except RuntimeError:
                    matched_live = False
        if not matched_live:
            return await _recheck_via_ephemeral()

    original_mode = configs.get("mode") if configs else None
    original_selections = snapshot_selections(proxies_state)
    try:
        print(f"[Recheck] Switching to: {proxy_name}")
        if not await controller.set_mode("global"):
            raise HTTPException(status_code=502, detail="无法切换 Clash 到全局模式，请检查控制器状态")
        if resolved_selector != "GLOBAL" and not await controller.switch_proxy("GLOBAL", resolved_selector):
            raise HTTPException(status_code=502, detail="无法切换 Clash 全局代理组，请检查配置后重试")
        if not await controller.switch_proxy(resolved_selector, proxy_name):
            raise HTTPException(status_code=502, detail="切换待测节点失败，请检查 Clash 状态后重试")

        await asyncio.sleep(1)

        get_delay = getattr(controller, "get_delay", None)
        delay_coro = get_delay(proxy_name) if callable(get_delay) else None
        port = await controller.get_running_port()
        proxy_url = f"http://127.0.0.1:{port}"
        return await _probe_and_commit(proxy_url, delay_coro, {proxy_name: port, original_name: port})
    except HTTPException:
        raise
    except Exception as e:
        print(f"[Recheck] Error: {e}")
        raise HTTPException(
            status_code=502,
            detail=f"节点重测失败：{_sanitize_error_text(e) or '请检查 Clash 状态后重试'}",
        ) from None
    finally:
        try:
            await reapply_selections(controller, original_selections)
            if original_mode:
                await controller.set_mode(original_mode)
        except Exception:
            pass


@router.post("/export")
async def export_yaml(request: ExportRequest):
    """Export selected nodes as YAML"""
    if _busy():
        raise HTTPException(status_code=409, detail="检测或复核任务正在运行中，请等待完成后再导出")

    selected_nodes = [n for n in state.nodes if n["id"] in request.node_ids]

    if not selected_nodes:
        raise HTTPException(status_code=400, detail="请选择要导出的节点")

    # Build name mapping for proxy-groups sync
    name_map = {n["original_name"]: n["name"] for n in selected_nodes}
    original_proxy_names = {
        proxy.get("name") for proxy in state.original_yaml.get("proxies", [])
    }

    # Clone original YAML (Deep Copy to avoid mutating state)
    export_data = copy.deepcopy(state.original_yaml)
    if isinstance(export_data, dict):
        export_data.pop("_userinfo", None)
        export_data.pop("_proxy_groups", None)

    # Replace proxies with updated config and name
    new_proxies = []
    for node in selected_nodes:
        proxy = node["proxy_config"].copy()
        proxy["name"] = node["name"]
        new_proxies.append(proxy)

    export_data["proxies"] = new_proxies

    # Update proxy-groups
    for group in export_data.get("proxy-groups", []):
        new_group_proxies = []
        for proxy_name in group.get("proxies", []):
            if proxy_name in name_map:
                new_group_proxies.append(name_map[proxy_name])
            elif proxy_name in original_proxy_names:
                continue  # Omit every original proxy that was not selected.
            else:
                new_group_proxies.append(proxy_name)  # Keep DIRECT, REJECT, etc.
        group["proxies"] = new_group_proxies

    # Generate YAML
    stream = io.StringIO()
    yaml.dump(export_data, stream)
    yaml_content = stream.getvalue()

    os.makedirs(EXPORTS_DIR, exist_ok=True)
    task_id = state.task_id or str(uuid.uuid4())
    now = datetime.now()
    filename = f"已检测_{now:%m%d-%H%M}_{len(selected_nodes)}节点.yaml"
    filepath = os.path.join(EXPORTS_DIR, filename)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(yaml_content)

    userinfo = _clean_userinfo_header(getattr(state, "subscription_userinfo", None)) or build_userinfo_header(
        userinfo_from_traffic(parse_traffic_nodes(state.original_yaml.get("proxies")))
    )
    meta = {
        "userinfo": userinfo,
        "filename": filename,
        "task_id": task_id,
    }
    with open(os.path.join(EXPORTS_DIR, LATEST_EXPORT), "w", encoding="utf-8") as f:
        f.write(yaml_content)
    try:
        with open(os.path.join(EXPORTS_DIR, LATEST_META), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False)
    except OSError:
        pass  # header-less subscribe still works

    return {
        "yaml": yaml_content,
        "filename": filename,
        "url": f"/exports/{quote(filename)}",
        "subscribe_url": "/api/export/subscribe",
    }


@router.get("/export/subscribe")
async def export_subscribe():
    """Serve the newest export with traffic headers, so one Verge profile
    can be updated in place (更新) instead of re-importing every run."""
    latest_path = os.path.join(EXPORTS_DIR, LATEST_EXPORT)
    if not os.path.isfile(latest_path):
        raise HTTPException(status_code=404, detail="尚无已检测配置：请先在页面导出一次")
    try:
        with open(latest_path, "rb") as f:
            content = f.read()
    except OSError:
        raise HTTPException(status_code=404, detail="已检测配置读取失败")
    if not content:
        raise HTTPException(status_code=404, detail="已检测配置为空")

    try:
        with open(os.path.join(EXPORTS_DIR, LATEST_META), "r", encoding="utf-8") as f:
            meta = json.load(f) or {}
    except Exception:
        meta = {}
    display_name = str(meta.get("filename") or LATEST_EXPORT)
    headers = {"Content-Disposition": content_disposition_header(display_name)}
    userinfo = _clean_userinfo_header(meta.get("userinfo"))
    if not userinfo:
        try:
            data = yaml.load(io.StringIO(content.decode("utf-8"))) or {}
            userinfo = build_userinfo_header(
                userinfo_from_traffic(parse_traffic_nodes(data.get("proxies")))
            )
        except Exception:
            userinfo = None
    if userinfo:
        headers["subscription-userinfo"] = str(userinfo)
    return Response(content=content, media_type="text/yaml; charset=utf-8", headers=headers)
