# npm-go

Nginx Proxy Manager benzeri bir ters proxy yönetim panelinin Go + JavaScript + HTML tabanlı, gömülü UI ve tek binary yaklaşımıyla geliştirilmiş sürümü.

> Bu proje Nginx Proxy Manager'ın bağımsız bir yeniden uygulamasıdır; Nginx, Inc. veya Nginx Proxy Manager projesi tarafından desteklenmemektedir.

## Mevcut kapsam

- Tek Go binary içine gömülmüş web paneli
- Yönetici girişi ve cookie tabanlı oturum
- SQLite'da proxy host kayıtları
- Proxy host oluşturma, listeleme, güncelleme ve silme
- Nginx yapılandırmasının üretilmesi
- `nginx -t` ile doğrulama ve kontrollü reload
- Vanilla HTML/CSS/JavaScript arayüz

Detaylı dokümanlar:

- [Mimari](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)

## Gereksinimler

- Go 1.25+
- Yerel Nginx modu için Nginx
- Geçici geliştirme için Nginx olmadan da API/UI çalıştırılabilir

## Hızlı başlangıç

```bash
go run ./cmd/npm-go --data-dir ./data --manage-nginx=false
```

Ardından `http://localhost:8090` adresini açın. İlk çalıştırmada oluşturulan yönetici parolası terminalde gösterilir.

Belirli bir ilk yönetici parolası vermek için:

```bash
NPM_GO_ADMIN_EMAIL=admin@example.com \
NPM_GO_ADMIN_PASSWORD='guclu-parola' \
go run ./cmd/npm-go --data-dir ./data --manage-nginx=false
```

## Derleme

```bash
make build
./dist/npm-go serve --data-dir ./data
```

Statik Linux binary örneği:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags='-s -w' \
  -o dist/npm-go-linux-amd64 ./cmd/npm-go
```

## Yapılandırma

| Ortam değişkeni | Varsayılan | Açıklama |
|---|---:|---|
| `NPM_GO_LISTEN` | `:8090` | API ve UI dinleme adresi |
| `NPM_GO_DATA_DIR` | kullanıcı config dizini | SQLite ve çalışma zamanı verileri |
| `NPM_GO_ADMIN_EMAIL` | `admin@example.com` | İlk yönetici e-postası |
| `NPM_GO_ADMIN_PASSWORD` | rastgele | İlk yönetici parolası |
| `NPM_GO_NGINX_BINARY` | `nginx` | Nginx çalıştırılabilir dosyası |
| `NPM_GO_NGINX_CONFIG` | `/etc/nginx/nginx.conf` | Ana Nginx yapılandırması |
| `NPM_GO_NGINX_INCLUDE_DIR` | `/etc/nginx/conf.d` | Üretilen include dizini |
| `NPM_GO_MANAGE_NGINX` | `true` | Nginx config üretme/reload etkinliği |
| `NPM_GO_SESSION_TTL` | `24h` | Oturum geçerlilik süresi |
| `NPM_GO_SECURE_COOKIE` | `false` | Yalnızca HTTPS üzerinden çalışırken `true` yapın |

Aynı ayarların çoğu CLI flag'i olarak da verilebilir.

## Mimari özeti

```text
Browser → Go API → SQLite
             └────→ Nginx config renderer → nginx -t → reload
```

Web varlıkları `go:embed` ile binary içine gömülür. Uygulamayı çalıştırmak için Node.js veya ayrı web sunucusu gerekmez.
