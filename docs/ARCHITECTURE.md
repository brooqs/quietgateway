# npm-go mimari tasarımı

## 1. Hedef

`npm-go`, Nginx Proxy Manager benzeri bir ters proxy yönetim panelini Go, JavaScript, HTML ve CSS kullanarak tek bir yürütülebilir dosya olarak sunar.

Çekirdek hedefler:

- UI, API, iş mantığı ve Nginx yapılandırma üreticisinin tek binary içinde bulunması.
- Harici Node.js, npm veya web sunucusu gerektirmemesi.
- Yapılandırmanın, kullanıcıların ve oturumların kalıcı depoda tutulması.
- Değişikliklerin doğrulanmış Nginx yapılandırmasına dönüştürülmesi.
- Linux, macOS ve Windows için kolay çapraz derleme.

> Not: Nginx Proxy Manager açık kaynaklı bir projedir ve AGPL lisansı kullanır. Bu proje mevcut NPM kodunu veya arayüz varlıklarını kopyalamadan bağımsız olarak geliştirilir. NPM kodu yeniden kullanılırsa AGPL yükümlülükleri ayrıca değerlendirilmelidir.

## 2. “Tek binary” sınırı

Tek binary şu bileşenleri içerir:

- HTTP API
- Web paneli (HTML/CSS/JS)
- Go yönetim mantığı
- SQLite veri tabanı sürücüsü
- Nginx yapılandırma şablonları

Nginx çalışma zamanı iki farklı modelde yönetilebilir:

1. **Yerel Nginx modu:** Uygulama sistemde kurulu Nginx ile çalışır ve `nginx -t` / `nginx -s reload` kullanır. Nginx ayrı bir sistem bağımlılığıdır.
2. **Container modu (ileriki aşama):** Uygulama Docker API üzerinden Nginx container'ını yönetir. Docker yine ayrı bir sistem bağımlılığıdır.

Bir işletim sistemine özel Nginx binary'sini Go binary'sinin içine gömmek mümkündür; ancak bu binary artık taşınabilir değildir. Bu nedenle MVP'de Nginx ayrı bağımlılık olarak bırakılmıştır.

## 3. Yüksek seviye akış

```text
Browser
   │  JSON / static assets
   ▼
Go HTTP API (:8090)
   ├── Kimlik doğrulama / oturum yönetimi
   ├── ProxyHost CRUD
   ├── AccessList / Certificate servisleri
   ├── Nginx configuration renderer
   └── SQLite repository
             │
             ▼
      proxy-hosts.conf
             │
             ▼
       nginx -t && reload
```

Yazma işlemleri şu sırayla yürütülür:

1. Girdi doğrulanır.
2. Veritabanına yazılır.
3. Tüm aktif proxy host'ları yeniden render edilir.
4. Nginx yapılandırması geçici dosyaya yazılıp atomik olarak taşınır.
5. `nginx -t` çalıştırılır.
6. Test başarılıysa reload yapılır.

Veritabanı yazımı Nginx hatasından bağımsız olarak kalıcıdır. UI, Nginx testinin başarısız olması halinde kaydın kaydedildiğini ve reload için uyarı döndürür.

## 4. Bileşenler

### 4.1 Go backend

- `cmd/npm-go`: giriş noktası, sinyal yönetimi, açılış görevleri.
- `internal/config`: environment, flag ve varsayılan ayarlar.
- `internal/model`: alan modelleri.
- `internal/store`: depolama arayüzü.
- `internal/store/sqlite`: saf Go SQLite uygulaması.
- `internal/nginx`: doğrulama, render, atomik yazma, test ve reload.
- `internal/server`: HTTP handler'ları, oturum ve CSRF koruması.
- `internal/ui`: `go:embed` ile gömülü statik web arayüzü.

Harici framework kullanılmadan Go 1.22+ `net/http` yönlendirmesi kullanılır. Bu yaklaşım binary boyutunu ve bağımlılık sayısını azaltır.

### 4.2 Web arayüzü

MVP'de derleme adımı olmayan vanilla HTML/CSS/JavaScript kullanılır. Dosyalar `internal/ui/assets` altında tutulur ve `go:embed` ile binary içine gömülür.

Frontend yalnızca aynı origin üzerindeki `/api` uç noktalarını çağırır. CDN, dış font veya harici asset kullanılmaz.

İleride React/Vite gibi bir yapıya geçilirse yalnızca build çıktısı embed edilir; Go backend değişmez.

### 4.3 Depolama

SQLite varsayılan olarak `data/npm-go.db` dosyasında tutulur.

Temel tablolar:

- `users`
- `sessions`
- `proxy_hosts`
- `proxy_host_domains`

Saf Go sürücü `modernc.org/sqlite` kullanır; böylece `CGO_ENABLED=0` ile statik ve kolay çapraz derlenebilir binary üretilir.

## 5. API tasarımı

### Kimlik

- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/auth/me`

### Proxy host'ları

- `GET /api/proxy-hosts`
- `POST /api/proxy-hosts`
- `GET /api/proxy-hosts/{id}`
- `PUT /api/proxy-hosts/{id}`
- `DELETE /api/proxy-hosts/{id}`

### Nginx

- `GET /api/nginx/status`
- `POST /api/nginx/reload`

Tüm hatalar tek biçimdedir:

```json
{
  "error": {
    "code": "validation_error",
    "message": "Alan doğrulanamadı."
  }
}
```

## 6. Güvenlik

- Parolalar `bcrypt` ile hash'lenir; düz metin parola veritabanında tutulmaz.
- Oturum token'ı yalnızca SHA-256 hash'i olarak veritabanında saklanır.
- Oturum cookie'si `HttpOnly`, `SameSite=Strict` ve yapılandırılabilir `Secure` özelliklerine sahiptir.
- Durum değiştiren isteklerde `Origin` kontrolü yapılır.
- Nginx reload komutları shell üzerinden çalıştırılmaz; `exec.CommandContext` kullanılır.
- Proxy host alanları beyaz liste doğrulamasından geçer.
- Yapılandırma dosyası atomik yazılır.
- Nginx reload öncesinde mutlaka `nginx -t` çalıştırılır.
- Hassas değerler loglara yazılmaz.

## 7. Dağıtım

Linux systemd örneği:

```ini
[Unit]
Description=npm-go proxy manager
After=network-online.target nginx.service

[Service]
Type=simple
User=npm-go
Group=npm-go
ExecStart=/opt/npm-go/npm-go serve --data-dir /var/lib/npm-go
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Uygulama varsayılan olarak `:8090` üzerinde dinler. TLS sonlandırma ve public erişim için Nginx'in önüne yerleştirilmesi önerilir.

## 8. Ölçeklenebilirlik sınırları

Bu MVP tek instance, düşük-orta trafik ve yerel Nginx yönetimi içindir. Çok instance kullanımı, dağıtık lock, merkezi audit log ve yüksek trafik senaryoları için ek tasarım gerekir.
