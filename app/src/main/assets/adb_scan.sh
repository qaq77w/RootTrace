#!/system/bin/sh
# RootTrace local ADB-privilege scan. Runs through Shizuku's UserService with
# the shell UID. Read-only: it prints facts, processes, mounts and script text.
uid=$(id -u 2>/dev/null)
if [ "$uid" != "2000" ] && [ "$uid" != "0" ]; then
  printf 'ERR\tunexpected_uid:%s\n' "$uid"
  exit 1
fi
printf 'FACT\tuid\t%s\n' "$uid"

for p in ro.boot.verifiedbootstate ro.boot.flash.locked ro.boot.vbmeta.device_state ro.debuggable ro.secure ro.kernel.qemu ro.hardware ro.product.model ro.build.tags ro.build.version.release; do
  v=$(getprop "$p" 2>/dev/null)
  [ -n "$v" ] && printf 'FACT\t%s\t%s\n' "$p" "$(printf '%s' "$v" | tr '\t\r' '  ')"
done
selinux=$(getenforce 2>/dev/null)
[ -n "$selinux" ] && printf 'FACT\tselinux\t%s\n' "$selinux"
adb=$(settings get global adb_enabled 2>/dev/null)
[ -n "$adb" ] && printf 'FACT\tadb_enabled\t%s\n' "$adb"

for x in /system/bin/su /system/xbin/su /sbin/su /su/bin/su \
  /data/local/tmp/frida-server /data/local/tmp/frida-server-16 /data/local/tmp/frida-agent /data/local/tmp/re.frida.server \
  /data/local/tmp/lspd /data/adb/lspd /data/adb/modules /data/adb/magisk /data/adb/ksu /data/adb/ksud /data/adb/ap /data/adb/apd; do
  [ -e "$x" ] && printf 'EXIST\t%s\n' "$x"
done

ps -A 2>/dev/null | grep -Ei '(magiskd|ksud|apd |frida-server|lspd|zygiskd)' | grep -vi grep | head -n 24 |
while IFS= read -r line; do
  printf 'PROC\t%s\n' "$(printf '%s' "$line" | tr '\t\r' '  ' | cut -c1-240)"
done
grep -Ei '(/system|/vendor|/product|/odm).*(overlay)|(magisk|KernelSU|ksud|APatch|/data/adb/modules)' /proc/mounts 2>/dev/null | head -n 12 |
while IFS= read -r line; do
  printf 'MOUNT\t%s\n' "$(printf '%s' "$line" | tr '\t\r' '  ' | cut -c1-240)"
done


find /data/local/tmp -maxdepth 2 -type f -size -257k 2>/dev/null | head -n 30 |
while IFS= read -r f; do
  printf 'TMPFILE\t%s\n' "$f"
  case "$f" in
    *.sh|*.rc)
      printf 'FSTART\troot:/data/local/tmp\t%s\ttext\n' "$f"
      sed -n '1,360p' "$f" 2>/dev/null | head -c 131072 | sed 's/^/D /'
      printf '\nFEND\n'
      ;;
  esac
done

printf 'DONE\tadbshell\n'
