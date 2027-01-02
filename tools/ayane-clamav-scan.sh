#!/bin/bash
# Daily ClamAV scan for web roots + MCSM plugins; log to /var/log/ayane-clamav/scan.log
set -u
LOG_DIR=/var/log/ayane-clamav
QUAR_DIR=/var/lib/ayane-script-guard/clamav-quarantine
mkdir -p "$LOG_DIR" "$QUAR_DIR"
LOG="$LOG_DIR/scan.log"
TARGETS=("/sas-ubuntu2/网站")
for d in /sas-ubuntu1/mcsmanager/daemon/data/InstanceData/*/plugins; do
  [ -d "$d" ] && TARGETS+=("$d")
done
{
  echo "===== ayane-clamav-scan $(date '+%F %T') ====="
  clamscan -r -i --move="$QUAR_DIR" --max-filesize=25M --max-scansize=200M \
    --exclude-dir='node_modules|\.git|__pycache__|\.venv|venv' \
    --include='\.(php|phtml|php[0-9]|jsp|jspx|asp|aspx|cgi|pl|py|sh|bash|js|mjs|html?|hta|svg|conf|ini|json|xml)$' \
    -l "$LOG.$$" "${TARGETS[@]}" >/dev/null 2>&1
  rc=$?
  cat "$LOG.$$" >> "$LOG" 2>/dev/null
  rm -f "$LOG.$$"
  echo "exit=$rc (0=clean 1=infected found) targets=${#TARGETS[@]} $(date '+%F %T')"
} >> "$LOG" 2>&1
