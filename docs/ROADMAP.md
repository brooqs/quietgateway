# Ürün roadmap'u

## Faz 0 — Temel iskelet (tamamlanan başlangıç)

- Go modülü ve Makefile
- Gömülü HTML/CSS/JS paneli
- API ve UI health endpoint'i
- Konfigürasyon katmanı
- Temiz mimari ve dokümantasyon

## Faz 1 — Proxy host yönetimi (MVP)

- SQLite şeması ve migration'ları
- Yönetici kullanıcısı, login/logout, oturumlar
- Proxy host CRUD
- Domain ve hedef doğrulaması
- Nginx config render + atomik yazma
- `nginx -t` ve reload
- Proxy host listeleme/oluşturma/silme arayüzü

## Faz 2 — TLS / Let's Encrypt

- HTTP-01 challenge için Nginx server block
- `lego` ile ACME/Let's Encrypt sertifika üretimi
- Certbot alternatifi değil, doğrudan ACME istemcisi
- Otomatik yenileme zamanlayıcısı
- Domain doğrulama durumu ve hata raporu
- DNS-01 için ilk provider (Cloudflare)
- DNS provider eklenti arayüzü

## Faz 3 — Proxy yönetim özellikleri

- Access list / IP allowlist / basic auth
- Redirection host (301/302)
- 404 host
- WebSocket ve SSE
- Basic auth veya forward auth upstream
- Host/path bazlı ileri yönlendirme
- Advanced config / custom snippets
- Upstream health check

## Faz 4 — Operasyon

- Audit log
- Yapılandırma yedekleme/geri yükleme
- Nginx log viewer
- Sistem kaynak metrikleri
- Prometheus endpoint'i
- Prometheus/PostgreSQL opsiyonu
- API token'ları ve RBAC

## Faz 5 — Dağıtım seçenekleri

- Docker Compose
- Container içinde Nginx yönetimi
- systemd paketi
- Debian/RPM paketleme
- GoReleaser ile çok platformlu dağıtım
- Nginx binary'nin platform paketi olarak gömülmesi

## Kalite kapıları

- Go unit ve integration testleri
- API sözleşme testleri
- Playwright ile temel UI akış testleri
- `go vet`, `staticcheck` ve `govulncheck`
- Frontend lint ve format kontrolü
