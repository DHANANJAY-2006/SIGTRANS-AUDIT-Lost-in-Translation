#!/usr/bin/env bash
# Optional secondary E9 telemetry capture on Kali/Linux with auditd.
set -euo pipefail

OUT_DIR="${HOME}/sigtrans_e9_linux"
mkdir -p "${OUT_DIR}"

if ! command -v auditctl >/dev/null 2>&1; then
  echo "[!] auditd not installed. Install with: sudo apt-get update && sudo apt-get install -y auditd"
  exit 1
fi

sudo systemctl start auditd || sudo service auditd start
sudo auditctl -a always,exit -F arch=b64 -S execve -k sigtrans_e9 || true

# Benign test commands generating real auditd EXECVE/SYSCALL records
/bin/bash -c "echo sigtrans_auditd_probe" >/dev/null
python3 -c "print('sigtrans_py_probe')" >/dev/null

sleep 2
sudo ausearch -k sigtrans_e9 --format text > "${OUT_DIR}/auditd_text.log" || true
sudo cp /var/log/audit/audit.log "${OUT_DIR}/audit_raw.log"
sudo chown "$(id -u):$(id -g)" "${OUT_DIR}/audit_raw.log"
auditctl -l > "${OUT_DIR}/audit_rules.txt" || true

echo "[+] Saved auditd logs to ${OUT_DIR}/. Copy to IEEE_RP_2/data/real_telemetry/linux/ if using 2nd telemetry source."
