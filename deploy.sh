#!/usr/bin/env bash
set -euo pipefail

DOMAIN="play.twinkly.life"
WEB_ROOT="/var/www/${DOMAIN}"
NGINX_AVAIL="/etc/nginx/sites-available/${DOMAIN}"
NGINX_ENABLED="/etc/nginx/sites-enabled/${DOMAIN}"

echo "==> 1. 정적 파일 복사: ${WEB_ROOT}"
sudo mkdir -p "${WEB_ROOT}"
sudo cp -r ./public/* "${WEB_ROOT}/"
sudo chown -R www-data:www-data "${WEB_ROOT}"

echo "==> 2. Nginx 설정 적용"
sudo cp "./nginx/${DOMAIN}.conf" "${NGINX_AVAIL}"
sudo ln -sf "${NGINX_AVAIL}" "${NGINX_ENABLED}"
sudo nginx -t
sudo systemctl reload nginx

echo "==> 3. HTTPS 인증서 발급 (Certbot)"
if command -v certbot >/dev/null 2>&1; then
  sudo certbot --nginx -d "${DOMAIN}" --non-interactive --agree-tos --register-unsafely-without-email --redirect || \
    echo "※ Certbot 자동 발급에 실패했습니다. DNS A 레코드가 서버 IP를 가리키는지 확인 후 'sudo certbot --nginx -d ${DOMAIN}'을 직접 실행해 주세요."
else
  echo "※ certbot이 설치되어 있지 않습니다. 'sudo apt install -y certbot python3-certbot-nginx' 후 실행해 주세요."
fi

echo "==> 완료! 브라우저에서 https://${DOMAIN} 으로 접속해 보세요."
