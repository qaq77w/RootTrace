#!/system/bin/sh
# RootTrace root-side scanner. Everything is local and read-only: this script
# prints facts, module metadata and text candidates. Rule matching happens in
# the app, and deletion is a separate, confirmed operation.
FULL=__FULL__
TAB=$(printf '\t')
emit() { printf '%s\n' "$*"; }

if [ "$(id -u 2>/dev/null)" != "0" ]; then
  printf 'ERR\tnot_root\n'
  exit 1
fi
printf 'FACT\tuid\t0\n'

# ---------- system facts ----------
for p in ro.boot.verifiedbootstate ro.boot.flash.locked ro.boot.vbmeta.device_state ro.debuggable ro.secure ro.adb.secure ro.kernel.qemu ro.hardware ro.product.model ro.build.tags ro.build.type ro.build.version.release; do
  v=$(getprop "$p" 2>/dev/null)
  [ -n "$v" ] && printf 'FACT\t%s\t%s\n' "$p" "$(printf '%s' "$v" | tr '\t\r' '  ')"
done
selinux=$(getenforce 2>/dev/null)
[ -n "$selinux" ] && printf 'FACT\tselinux\t%s\n' "$selinux"
adb=$(settings get global adb_enabled 2>/dev/null)
[ -n "$adb" ] && printf 'FACT\tadb_enabled\t%s\n' "$adb"

# ---------- known locations ----------
for x in \
  /system/bin/su /system/xbin/su /sbin/su /su/bin/su /magisk/.core/bin/su \
  /data/adb/magisk /data/adb/magisk/magisk /data/adb/magisk/magisk64 /data/adb/magisk/magisk32 /data/adb/magisk/magiskpolicy \
  /data/adb/ksu /data/adb/ksu/ksud /data/adb/ksud /data/adb/ap /data/adb/ap/apd /data/adb/apd \
  /data/adb/modules /data/adb/modules_update /data/adb/ksu/modules /data/adb/ap/modules \
  /data/adb/lspd /data/adb/lspd/config /data/misc/lspd \
  /data/adb/service.d /data/adb/post-fs-data.d /system/etc/init.d \
  /data/local/tmp/frida-server /data/local/tmp/frida-server-16 /data/local/tmp/frida-agent \
  /data/local/tmp/re.frida.server; do
  [ -e "$x" ] && printf 'EXIST\t%s\n' "$x"
done

# ---------- module metadata ----------
propval() {
  [ -f "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" 2>/dev/null | head -n 1 | tr '\t\r' '  ' | cut -c1-160
}
emit_modules() {
  base="$1"
  [ -d "$base" ] || return 0
  for dir in "$base"/*; do
    [ -d "$dir" ] || continue
    name="${dir##*/}"
    prop="$dir/module.prop"
    id=$(propval "$prop" id)
    [ -n "$id" ] || id="$name"
    mname=$(propval "$prop" name)
    [ -n "$mname" ] || mname="$id"
    version=$(propval "$prop" version)
    author=$(propval "$prop" author)
    flags="module"
    if grep -q '^zygisk=1' "$prop" 2>/dev/null || [ -d "$dir/zygisk" ]; then flags="$flags,zygisk"; fi
    if find "$dir" -path '*/META-INF/xposed/*' -type f 2>/dev/null | head -n 1 | grep -q .; then flags="$flags,lsp"; fi
    [ -f "$dir/service.sh" ] && flags="$flags,service"
    [ -f "$dir/post-fs-data.sh" ] && flags="$flags,postfs"
    [ -d "$dir/webroot" ] && flags="$flags,webui"
    [ -f "$dir/disable" ] && flags="$flags,disabled"
    [ -f "$dir/remove" ] && flags="$flags,remove"
    printf 'MODULE\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$base" "$id" "$dir" "$mname" "$version" "$author" "$flags"
  done
}
for base in /data/adb/modules /data/adb/modules_update /data/adb/ksu/modules /data/adb/ap/modules; do
  emit_modules "$base"
done

# ---------- process and mount hints ----------
ps -A 2>/dev/null | grep -Ei '(magiskd|ksud|/apd|apd |frida-server|lspd|zygiskd)' | grep -vi grep | head -n 24 |
while IFS= read -r line; do
  printf 'PROC\t%s\n' "$(printf '%s' "$line" | tr '\t\r' '  ' | cut -c1-240)"
done
grep -Ei '(/system|/vendor|/product|/odm).*(overlay)|(magisk|KernelSU|ksud|APatch|/data/adb/modules)' /proc/mounts 2>/dev/null | head -n 12 |
while IFS= read -r line; do
  printf 'MOUNT\t%s\n' "$(printf '%s' "$line" | tr '\t\r' '  ' | cut -c1-240)"
done

# ---------- optional whole-root name scan ----------
if [ "$FULL" = "1" ]; then
  printf 'SCAN_BEGIN\tfull_root\n'
  for root in /system /system_ext /vendor /product /odm /sbin /su /magisk /data/adb /data/local /data/unencrypted /metadata; do
    [ -d "$root" ] || continue
    find "$root" -type f \( -name su -o -name magisk -o -name magiskd -o -name magiskinit -o -name magiskpolicy -o -name ksud -o -name apd -o -name lspd -o -name 'liblspd.so' -o -name 'libxposed.so' -o -name 'libzygisk.so' -o -name 'frida-server*' -o -name 'frida-agent*' -o -name 'libfrida-*' -o -name 'libinject*' -o -name 'libdobby*' -o -name 'libsubstrate*' -o -name 'libhook*.so' \) -print 2>/dev/null
  done | head -n 3000 | while IFS= read -r f; do
    printf 'EXIST\t%s\n' "$f"
  done
  printf 'SCAN_END\tfull_root\n'
else
  printf 'SCAN_SKIP\tfull_root\n'
fi


# ---------- text candidates ----------
is_candidate() {
  case "$1" in
    *.sh|*.rc|*.prop|*.list|*.conf|*.cfg|*.json|*.txt|*.js|*.lua|*.py) return 0 ;;
  esac
  case "$1" in
    */service.d/*|*/post-fs-data.d/*|*/system/etc/init.d/*|*/system/bin/*|*/system/xbin/*|*/bin/*)
      head -n 1 "$1" 2>/dev/null | grep -q '^#!' && return 0 ;;
  esac
  return 1
}

scan_file() {
  group="$1"
  f="$2"
  printf 'FSTART\t%s\t%s\ttext\n' "$group" "$f"
  sed -n '1,360p' "$f" 2>/dev/null | head -c 131072 | sed 's/^/D /'
  printf '\nFEND\n'
}

scan_cves_in_file() {
  group="$1"
  f="$2"
  ids=$(grep -a -o -i -E 'CVE-[0-9]{4}-[0-9]{4,}' "$f" 2>/dev/null | tr '[:lower:]' '[:upper:]' | sort -u | head -n 16)
  [ -n "$ids" ] || return 0
  printf '%s\n' "$ids" | while IFS= read -r id; do
    [ -n "$id" ] && printf 'CVE\t%s\t%s\t%s\n' "$group" "$f" "$id"
  done
}

scan_module_dir() {
  dir="$1"
  # Scripts and metadata first, so the 24-file budget never misses service.sh
  # behind a large asset directory.
  find "$dir" -type f -size -257k \( -name '*.sh' -o -name '*.rc' -o -name '*.prop' -o -name '*.list' -o -name '*.conf' -o -name '*.cfg' \) 2>/dev/null | head -n 18 |
  while IFS= read -r f; do
    [ "$f" = "$dir/module.prop" ] && continue
    is_candidate "$f" && scan_file "module:$dir" "$f"
  done
  find "$dir" -type f -size -257k \( -name '*.json' -o -name '*.txt' -o -name '*.js' -o -name '*.lua' -o -name '*.py' \) 2>/dev/null | head -n 8 |
  while IFS= read -r f; do
    is_candidate "$f" && scan_file "module:$dir" "$f"
  done
  find "$dir" -type f -size -257k \( -path '*/service.d/*' -o -path '*/post-fs-data.d/*' -o -path '*/system/bin/*' -o -path '*/system/xbin/*' -o -path '*/bin/*' \) 2>/dev/null | head -n 12 |
  while IFS= read -r f; do
    case "$f" in
      *.sh) continue ;;
    esac
    is_candidate "$f" && scan_file "module:$dir" "$f"
  done
  # CVE identifiers can live in kernel modules, native libs, firmware or
  # no-extension exploit binaries; scan a bounded binary set too.
  for pat in '*.ko' '*.so' '*.bin' '*.img' '*.dex' 'lib*' '*exploit*' '*poc*' '*cve*'; do
    find "$dir" -type f -size -8M -name "$pat" 2>/dev/null | head -n 8
  done | sort -u | head -n 24 | while IFS= read -r f; do
    case "$f" in
      *.sh|*.rc|*.txt|*.prop|*.json|*.conf|*.cfg|*.list|*.js|*.lua|*.py) continue ;;
    esac
    scan_cves_in_file "module:$dir" "$f"
  done
}

# Scan each module's text scripts as one target. The module root is the group,
# never an individual script.
for base in /data/adb/modules /data/adb/modules_update /data/adb/ksu/modules /data/adb/ap/modules; do
  [ -d "$base" ] || continue
  for dir in "$base"/*; do
    [ -d "$dir" ] || continue
    scan_module_dir "$dir"
  done
done

# Loose root-side scripts outside any module.
for d in /data/adb /data/adb/service.d /data/adb/post-fs-data.d /data/local/tmp /system/etc/init.d; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 1 -type f -size -257k 2>/dev/null | head -n 20 | while IFS= read -r f; do
    is_candidate "$f" && scan_file "root:$d" "$f"
  done
done

# CVE identifiers in loose root-side binaries (kernel modules, payloads, etc.).
for d in /data/adb /data/adb/service.d /data/adb/post-fs-data.d /data/local/tmp /system/etc/init.d; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 1 -type f -size -8M \( -name '*.ko' -o -name '*.so' -o -name '*.bin' -o -name '*.img' -o -name '*.dex' \) 2>/dev/null |
  head -n 16 | while IFS= read -r f; do
    scan_cves_in_file "root:$d" "$f"
  done
done

printf 'DONE\troot_scan\n'

