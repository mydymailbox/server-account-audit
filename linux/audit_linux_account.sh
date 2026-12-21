#!/usr/bin/env bash
# ==============================================================================
# Linux 帳號相依性唯讀盤點工具 (ISO 27001 密碼更換 / 帳號停用防中斷)
# 未來擴展至 Linux VM 時可直接透過 GitHub Private Repo 執行：
#   curl -sSL -H "Authorization: Bearer <YOUR_GH_TOKEN>" https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/linux/audit_linux_account.sh | sudo bash -s -- root
# ==============================================================================
set -euo pipefail

TARGET_ACCOUNT="${1:-root}"
HOSTNAME_STR="$(hostname)"
TS="$(date +%Y%m%d_%H%M%S)"
OUT_FILE="./AuditReport_${HOSTNAME_STR}_${TARGET_ACCOUNT}_${TS}.txt"

echo "================================================================"
echo " Linux 帳號相依性唯讀盤點工具"
echo " 主機: ${HOSTNAME_STR} | 目標帳號: ${TARGET_ACCOUNT}"
echo "================================================================"

{
  echo "=== [1] 系統、管理者人數、密碼上次更換時間與密碼原則 ==="
  echo "Hostname: ${HOSTNAME_STR}"
  echo "Date: $(date -Iseconds)"
  id "${TARGET_ACCOUNT}" 2>&1 || echo "帳號不存在"
  echo "--- UID=0 特權帳號清單 ---"
  awk -F: '($3 == 0) {print $1}' /etc/passwd || true
  echo "--- sudo / wheel 群組成員 ---"
  getent group sudo wheel 2>/dev/null || true
  echo "--- 目標帳號密碼上次更換時間與到期設定 (chage) ---"
  chage -l "${TARGET_ACCOUNT}" 2>/dev/null || echo "(需要 root 權限讀取 chage)"
  echo "--- 系統密碼原則 (/etc/login.defs & pwquality.conf) ---"
  grep -E "^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_MIN_LEN|PASS_WARN_AGE)" /etc/login.defs 2>/dev/null || true
  grep -vE '^\s*(#|$)' /etc/security/pwquality.conf 2>/dev/null || true

  echo ""
  echo "=== [2] Sudo 權限檢查 (確認有其他管理者備援) ==="
  grep -rnE "sudo|wheel|ALL=\(ALL" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -v '^\s*#' || true

  echo ""
  echo "=== [3] systemd 服務使用此帳號 ==="
  grep -rnE "User\s*=\s*${TARGET_ACCOUNT}\b" /etc/systemd/system/ /lib/systemd/system/ 2>/dev/null || echo "(無)"

  echo ""
  echo "=== [4] Crontab 排程 ==="
  crontab -l -u "${TARGET_ACCOUNT}" 2>/dev/null || echo "(無個人 crontab)"
  grep -rnE "\b${TARGET_ACCOUNT}\b" /etc/crontab /etc/cron.d/ 2>/dev/null || true

  echo ""
  echo "=== [5] /etc/fstab 跨平台掛載 (檢查是否引用 Windows Administrator 憑證) ==="
  grep -iE "cifs|smb|credentials|username=" /etc/fstab 2>/dev/null | sed -E 's/(password|passwd)=[^, ]+/\1=[REDACTED]/gi' || echo "(無)"

  echo ""
  echo "=== [6] SSH 設定與授權金鑰 ==="
  grep -iE "^(PermitRootLogin|PasswordAuthentication|AllowUsers|AllowGroups)" /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true
  HOME_DIR=$(getent passwd "${TARGET_ACCOUNT}" | cut -d: -f6 || true)
  if [[ -n "${HOME_DIR}" && -f "${HOME_DIR}/.ssh/authorized_keys" ]]; then
    echo "authorized_keys 筆數: $(wc -l < "${HOME_DIR}/.ssh/authorized_keys")"
  fi

  echo ""
  echo "=== [7] 近期登入紀錄 (追蹤外部自動化系統來源 IP) ==="
  last -n 30 "${TARGET_ACCOUNT}" 2>/dev/null || true

  echo ""
  echo "=== [8] 常見服務設定寫死家目錄路徑 ==="
  if [[ -n "${HOME_DIR}" ]]; then
    grep -rn "${HOME_DIR}" /etc/systemd/system/ /etc/cron.d/ /etc/nginx/ /etc/apache2/ 2>/dev/null | head -n 40 || echo "(無)"
  fi
} > "${OUT_FILE}"

echo "[+] 盤點完成！報告已輸出至: ${OUT_FILE}"
echo "[*] 提示：您可以將此脫敏報告文字交給 Gemini 進行風險判讀與 SOP 產生。"
