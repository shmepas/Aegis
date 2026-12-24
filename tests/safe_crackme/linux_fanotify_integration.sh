#!/usr/bin/env bash
set -euo pipefail

if [[ $(id -u) -ne 0 ]]; then
    echo "Запусти этот сценарий от root в одноразовой Linux VM." >&2
    exit 2
fi

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
guard=${AEGIS_GUARD:-"$repo_root/platform/linux/aegis-fanotify-guard"}
work=$(mktemp -d)
mount_point="$work/mount"
guard_pid=""

cleanup() {
    if [[ -n "$guard_pid" ]]; then
        kill "$guard_pid" 2>/dev/null || true
        wait "$guard_pid" 2>/dev/null || true
    fi
    if mountpoint -q "$mount_point"; then
        umount "$mount_point"
    fi
    rm -rf "$work"
}
trap cleanup EXIT

mkdir "$mount_point"
mount -t tmpfs -o size=16M aegis-safe-test "$mount_point"
cc -O2 -DTEST_LABEL='"clean"' "$repo_root/tests/safe_crackme/safe_crackme.c" -o "$mount_point/clean-sample"
cc -O2 -DTEST_LABEL='"blocked-safe-fixture"' "$repo_root/tests/safe_crackme/safe_crackme.c" -o "$mount_point/blocked-sample"
chmod 700 "$mount_point/clean-sample" "$mount_point/blocked-sample"

blocked_hash=$(sha256sum "$mount_point/blocked-sample" | cut -d ' ' -f 1)
printf '%s safe-local-fixture\n' "$blocked_hash" > "$work/signatures.txt"

"$guard" "$mount_point" "$work/signatures.txt" > "$work/guard.log" 2>&1 &
guard_pid=$!
sleep 1
if ! kill -0 "$guard_pid" 2>/dev/null; then
    cat "$work/guard.log" >&2
    echo "Aegis fanotify не запустился на тестовом mount." >&2
    exit 1
fi

[[ $("$mount_point/clean-sample") == "clean" ]]
if "$mount_point/blocked-sample" > "$work/blocked.out" 2>&1; then
    echo "Файл из локальной тестовой базы не был заблокирован." >&2
    exit 1
fi
grep -q "заблокирован файл" "$work/guard.log"
echo "Безопасная интеграционная проверка fanotify пройдена."
