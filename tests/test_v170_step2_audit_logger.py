from __future__ import annotations

from pathlib import Path

from al3x38_intent_guard.audit_logger import CHANNEL_FILES, AuditLogger


def test_four_channels_hmac_chain_and_tamper_detection(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path, dedup_window_sec=0.0)
    r1 = logger.log('system', 'INFO', 'DAEMON_START', detail='Boot complete')
    r2 = logger.log('network', 'WARN', 'DDOS_BURST', ip='203.0.113.55', detail='Rate spike')
    r3 = logger.log('security', 'CRITICAL', 'CANARY_EXFILTRATION', pid=4120, detail='Canary leak')
    r4 = logger.log('errors', 'ERROR', 'NATIVE_FALLBACK', detail='Compiler missing')

    assert [r1.seq, r2.seq, r3.seq, r4.seq] == [1, 2, 3, 4]
    for fn in CHANNEL_FILES.values():
        assert (tmp_path / 'logs' / fn).is_file()

    ok, issues = logger.verify_chain()
    assert ok is True and issues == []

    sec_file = tmp_path / 'logs' / 'security_incidents.jsonl'
    tampered = sec_file.read_text(encoding='utf-8').replace('Canary leak', 'Benign event')
    sec_file.write_text(tampered, encoding='utf-8')
    ok_after, issues_after = logger.verify_chain()
    assert ok_after is False
    assert any('mac_mismatch_at_seq_3' in i for i in issues_after)


def test_independent_quotas_flood_dedup_human_and_secops_bundle(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path, quotas_mb={'network': 0.005, 'errors': 15.0}, dedup_window_sec=10.0)
    err_rec = logger.log('errors', 'CRITICAL', 'KERNEL_PANIC_GUARD', detail='Must survive flood')
    for i in range(120):
        logger.log('network', 'WARN', 'SYN_FLOOD', ip=f'198.51.100.{i % 20}', detail='Flood burst')

    err_recs = logger.query(channels=['errors'])
    assert len(err_recs) == 1 and err_recs[0].seq == err_rec.seq

    logger.log('security', 'WARN', 'POLICY_PROBE', pid=9001, detail='Probe 1')
    r_dup = logger.log('security', 'WARN', 'POLICY_PROBE', pid=9001, detail='Probe 1')
    assert r_dup.rep == 2

    human_txt = logger.render_human(channels=['security', 'errors'])
    assert 'KERNEL_PANIC_GUARD' in human_txt and '(x2)' in human_txt

    bundle = logger.export_secops_bundle()
    assert bundle['schema'] == 'al3x38.secops.v1'
    assert 0.0 <= bundle['omega_immune'] <= 1.0
    assert 9001 in bundle['affected_pids']
