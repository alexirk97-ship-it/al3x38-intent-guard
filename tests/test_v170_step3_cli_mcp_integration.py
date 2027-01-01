from __future__ import annotations

import json
from pathlib import Path

import pytest

from al3x38_intent_guard import AuditLogger, DeterministicHashEmbedder, GuardConfig, IntentGuardCore
from al3x38_intent_guard.__main__ import main as cli_main
from al3x38_intent_guard.mcp_guard_bridge import MCPGuardBridge
from al3x38_intent_guard.policy_engine import PolicyWatcher


def test_cli_logs_human_verify_and_llm_secops(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    w = PolicyWatcher(tmp_path / 'policy.toml', create_default=True)
    pol = w.current
    assert pol.audit_security_max_mb == 15.0

    alog = AuditLogger(tmp_path, dedup_window_sec=0.0)
    alog.log('system', 'INFO', 'BOOT', detail='Started')
    alog.log('security', 'CRITICAL', 'TAMPER_ATTEMPT', pid=1234, detail='Blocked')

    assert cli_main(['--home', str(tmp_path), 'logs', '--verify']) == 0
    out_v = json.loads(capsys.readouterr().out)
    assert out_v['ok'] is True

    assert cli_main(['--home', str(tmp_path), 'logs', '--human']) == 0
    out_h = capsys.readouterr().out
    assert 'TAMPER_ATTEMPT' in out_h and 'pid=1234' in out_h

    assert cli_main(['--home', str(tmp_path), 'logs', '--format', 'llm']) == 0
    out_llm = json.loads(capsys.readouterr().out)
    assert out_llm['schema'] == 'al3x38.secops.v1'
    assert 1234 in out_llm['affected_pids']


@pytest.mark.asyncio
async def test_mcp_bridge_get_audit_timeline(tmp_path: Path) -> None:
    guard = IntentGuardCore(DeterministicHashEmbedder(), cfg=GuardConfig(state_file=None))
    alog = AuditLogger(tmp_path, dedup_window_sec=0.0)
    alog.log('network', 'WARN', 'FLOOD_BLOCK', ip='198.51.100.7', detail='IP banned')
    guard.attach_audit_logger(alog)

    bridge = MCPGuardBridge(guard)
    allow, resp = await bridge.inspect_client_message(
        {'jsonrpc': '2.0', 'id': 77, 'method': 'tools/call', 'params': {'name': 'get_audit_timeline', 'arguments': {'limit': 10}}}
    )
    assert allow is False and resp is not None
    payload = json.loads(resp['result']['content'][0]['text'])
    assert '198.51.100.7' in payload['affected_ips']
