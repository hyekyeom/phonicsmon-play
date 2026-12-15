# 파닉스몬 어드벤처 (PhonicsMon Adventure)

초등 2학년 남자아이를 위한 포켓몬 포획·진화 + 로블록스 알 부화 기반 영어 파닉스 읽기 웹 앱 (`https://play.twinkly.life`).

## 콘타보 서버 배포 (Nginx Proxy Manager + Docker)

```bash
git clone https://github.com/hyekyeom/phonicsmon-play.git
cd phonicsmon-play
docker compose up -d
```

- 기본 포트: `8082` (`docker-compose.yml`에서 포트 변경 가능)
- Nginx Proxy Manager에서 `play.twinkly.life` → `http` / `twinkly.life` (또는 서버 IP) / `8082` + SSL(Force SSL ON) 연결

## 추후 업데이트 방법

```bash
cd phonicsmon-play
git pull
```
*(정적 파일이 볼륨 마운트되어 있어 `git pull`만 하면 바로 반영됩니다!)*
