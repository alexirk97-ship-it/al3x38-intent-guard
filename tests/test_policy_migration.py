from pathlib import Path
from al3x38_intent_guard.policy_engine import PolicyWatcher


def test_policy_watcher_auto_migrates_missing_keys_preserving_user_values(tmp_path: Path) -> None:
    p = tmp_path / "policy.toml"
    # Старый конфиг без max_tracked_ips и с кастомными настройками пользователя
    p.write_text(
        '[general]\n'
        'mode = "enforce"\n'
        'poll_interval_sec = 5.0\n\n'
        '[hardware_limits]\n'
        'cpu_throttle_threshold = 0.77\n\n'
        '[whitelist]\n'
        'hosts = ["127.0.0.1", "10.0.0.5"]\n',
        encoding="utf-8",
    )

    watcher = PolicyWatcher(p, create_default=True)
    # 1. Пользовательские значения сохранились нетронутыми
    assert watcher.current.mode == "enforce"
    assert watcher.current.poll_interval_sec == 5.0
    assert watcher.current.cpu_throttle_threshold == 0.77
    assert "10.0.0.5" in watcher.current.whitelist_hosts

    # 2. Недостающие ключи (включая max_tracked_ips = 16384) автоматически вписаны на диск и загружены
    assert watcher.current.max_tracked_ips == 16384
    migrated_txt = p.read_text(encoding="utf-8")
    assert "max_tracked_ips = 16384" in migrated_txt
    assert "[widget]" in migrated_txt
