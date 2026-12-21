#!/usr/bin/env bash
set -Eeuo pipefail

if [[ ! -r /etc/os-release ]]; then
  echo 'Cannot identify this Linux distribution.' >&2
  exit 1
fi
# shellcheck disable=SC1091
source /etc/os-release
if [[ "${ID:-}" != kali ]]; then
  echo "This installer is for Kali Linux (detected: ${ID:-unknown})." >&2
  exit 1
fi

packages=(
  python3 python3-tk xdg-utils python3-reportlab file poppler-utils qpdf pdfid pdf-parser
  clamav clamav-freshclam libimage-exiftool-perl xfce4-terminal oletools yara
)

echo 'Installing Athena Defense dependencies from Kali repositories...'
sudo apt-get update
sudo apt-get install -y "${packages[@]}"
for optional in python3-pyside6.qtwidgets tesseract-ocr tesseract-ocr-ita tesseract-ocr-eng zbar-tools libemail-outlook-message-perl; do
  sudo apt-get install -y "$optional" || echo "Optional package unavailable: $optional"
done
if [[ "$(dpkg --print-architecture)" == amd64 || "$(dpkg --print-architecture)" == arm64 ]]; then
  sudo apt-get install -y binwalk3 || echo 'Optional binwalk3 could not be installed; other checks remain available.'
fi

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -f "$project_dir/Athenadef.py" ]]; then
  echo 'Athenadef.py is missing from this repository.' >&2
  exit 1
fi
printf '#!/usr/bin/env bash\nexec python3 %q "$@"\n' "$project_dir/Athenadef.py" |
  sudo tee /usr/local/bin/Athenadef >/dev/null
sudo chmod 755 /usr/local/bin/Athenadef

echo
echo 'Checking commands:'
for command in python3 file pdfinfo pdfid qpdf clamscan pdftotext pdf-parser pdfdetach pdfsig exiftool pdfimages xfce4-terminal binwalk3 oleid olevba mraptor msodde yara yarac; do
  if command -v "$command" >/dev/null 2>&1; then
    printf '  OK      %s\n' "$command"
  else
    printf '  MISSING %s\n' "$command"
  fi
done

echo
if python3 -c 'from PySide6.QtWidgets import QApplication' 2>/dev/null; then
  echo 'Qt desktop available. Run: Athenadef gui --qt'
else
  echo 'Qt unavailable. Check python3-pyside6.qtwidgets or run: Athenadef gui --classic'
fi
echo 'ClamAV requires current signatures; check freshclam/service status before relying on its result.'
