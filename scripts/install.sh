#!/bin/sh
set -e
[ "$(id -u)" = 0 ] || { echo "run: sudo sh install.sh"; exit 1; }
cd "$(dirname "$0")/.."
command -v aria2c >/dev/null || { apt-get install -y aria2 || dnf install -y aria2 || pacman -S --noconfirm aria2 || zypper install -y aria2; } || echo "install aria2 manually"
command -v zbarimg >/dev/null || apt-get install -y zbar-tools || dnf install -y zbar || pacman -S --noconfirm zbar || zypper install -y zbar || echo "install zbar manually"
getent group rahaaspeed >/dev/null || groupadd -r rahaaspeed
mkdir -p /opt/rahaaspeed
cp -r manage.py config panel engines network collector scripts third_party LICENSE README.md CHANGELOG.md VERSION /opt/rahaaspeed/
python3 -m venv /opt/rahaaspeed/venv
/opt/rahaaspeed/venv/bin/pip install 'django>=4.2,<6' segno 'h2>=4.1' brotli zstandard certifi 'cryptography>=42'
printf '#!/bin/sh\nexec /opt/rahaaspeed/venv/bin/python /opt/rahaaspeed/scripts/launcher.py "$@"\n' > /usr/local/bin/rahaaspeed
chmod -R a+rX /opt/rahaaspeed; chmod 755 /usr/local/bin/rahaaspeed
