#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
release_dir="$repo_root/release"
version="0.2.0-preview"
package_name="aegis-fanotify-guard"
portable_name="Aegis-Linux-amd64-${version}"
package_root="$(mktemp -d "${TMPDIR:-/tmp}/aegis-deb.XXXXXX")"
trap 'rm -rf -- "$package_root"' EXIT

make -C "$repo_root/platform/linux" clean all self-test
mkdir -p "$release_dir/$portable_name"
mkdir -p "$package_root/DEBIAN"
mkdir -p "$package_root/usr/local/sbin"
mkdir -p "$package_root/var/lib/aegis"
mkdir -p "$package_root/etc/systemd/system"
mkdir -p "$package_root/usr/share/doc/$package_name"

install -m 0755 "$repo_root/platform/linux/aegis-fanotify-guard" \
    "$release_dir/$portable_name/aegis-fanotify-guard"
install -m 0644 "$repo_root/detection/signatures/sha256.txt" \
    "$release_dir/$portable_name/sha256.txt"
install -m 0644 "$repo_root/detection/signatures/THREAT-SIGNATURES-LICENSE.txt" \
    "$release_dir/$portable_name/THREAT-SIGNATURES-LICENSE.txt"
install -m 0644 "$repo_root/detection/signatures/THREAT-SIGNATURES-NOTICE.md" \
    "$release_dir/$portable_name/THREAT-SIGNATURES-NOTICE.md"
install -m 0644 "$repo_root/platform/linux/aegis-fanotify@.service" \
    "$release_dir/$portable_name/aegis-fanotify@.service"
install -m 0644 "$repo_root/README.md" "$release_dir/$portable_name/README.md"
install -m 0644 "$repo_root/LICENSE" "$release_dir/$portable_name/LICENSE"
install -m 0644 "$repo_root/docs/architecture/ЛИЦЕНЗИЯ.md" \
    "$release_dir/$portable_name/ЛИЦЕНЗИЯ.md"
cat > "$release_dir/$portable_name/УСТАНОВКА.md" <<'EOF'
# Aegis для Linux — предварительная сборка

В архив включён fanotify-демон и база SHA-256. Для работы нужны Linux с поддержкой fanotify и права администратора. Демон проверяет совпадения по хешам; это не полный антивирус.

Проверка сборки:

```sh
./aegis-fanotify-guard --self-test
```

Для ручного запуска укажи точку монтирования и базу хешей:

```sh
sudo ./aegis-fanotify-guard /путь/к/каталогу sha256.txt
```

Служба systemd поставляется как шаблон. Перед её включением прочитай unit-файл и выбери конкретную точку монтирования. Не запускай permission-монитор на рабочей системе без проверки в отдельной VM.
EOF

install -m 0755 "$repo_root/platform/linux/aegis-fanotify-guard" \
    "$package_root/usr/local/sbin/aegis-fanotify-guard"
install -m 0644 "$repo_root/detection/signatures/sha256.txt" \
    "$package_root/var/lib/aegis/sha256.txt"
install -m 0644 "$repo_root/platform/linux/aegis-fanotify@.service" \
    "$package_root/etc/systemd/system/aegis-fanotify@.service"
install -m 0644 "$repo_root/README.md" "$package_root/usr/share/doc/$package_name/README.md"
install -m 0644 "$repo_root/LICENSE" "$package_root/usr/share/doc/$package_name/LICENSE"
install -m 0644 "$repo_root/docs/architecture/ЛИЦЕНЗИЯ.md" \
    "$package_root/usr/share/doc/$package_name/ЛИЦЕНЗИЯ.md"
install -m 0644 "$repo_root/detection/signatures/THREAT-SIGNATURES-LICENSE.txt" \
    "$package_root/usr/share/doc/$package_name/THREAT-SIGNATURES-LICENSE.txt"
install -m 0644 "$repo_root/detection/signatures/THREAT-SIGNATURES-NOTICE.md" \
    "$package_root/usr/share/doc/$package_name/THREAT-SIGNATURES-NOTICE.md"

cat > "$package_root/DEBIAN/control" <<'EOF'
Package: aegis-fanotify-guard
Version: 0.2.0~preview1
Section: utils
Priority: optional
Architecture: amd64
Depends: libc6 (>= 2.35)
Maintainer: Aegis contributors
Description: Защита файлов Linux на основе fanotify и базы SHA-256
 Предварительный компонент наблюдения и проверки файлов Aegis.
EOF

dpkg-deb --build --root-owner-group "$package_root" \
    "$release_dir/${package_name}_0.2.0~preview1_amd64.deb"
tar -C "$release_dir" -czf "$release_dir/${portable_name}.tar.gz" "$portable_name"

binary="$repo_root/platform/linux/aegis-fanotify-guard"
readelf -h "$binary" | grep -Eq 'Type:[[:space:]]+DYN'
readelf -l "$binary" | grep -q 'GNU_RELRO'
readelf -l "$binary" | grep 'GNU_STACK' | grep -qv 'RWE'
readelf -d "$binary" | grep -Eq 'BIND_NOW|FLAGS_1.*NOW'
if nm "$binary" 2>/dev/null | grep -q .; then
    echo 'В Release-файле остались таблицы символов.' >&2
    exit 1
fi

mkdir -p "$package_root/check-deb" "$package_root/check-tar"
dpkg-deb --extract "$release_dir/${package_name}_0.2.0~preview1_amd64.deb" "$package_root/check-deb"
"$package_root/check-deb/usr/local/sbin/aegis-fanotify-guard" --self-test
tar -xzf "$release_dir/${portable_name}.tar.gz" -C "$package_root/check-tar"
"$package_root/check-tar/$portable_name/aegis-fanotify-guard" --self-test

(
    cd "$release_dir"
    for artifact in \
        Aegis-Setup-0.2.0-preview.exe \
        Aegis-Windows-amd64-0.2.0-preview.zip \
        aegis-fanotify-guard_0.2.0~preview1_amd64.deb \
        "${portable_name}.tar.gz"; do
        if [[ -f "$artifact" ]]; then sha256sum "$artifact"; fi
    done
) > "$release_dir/SHA256SUMS.txt"
