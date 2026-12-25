(() => {
  const translations = {
    tr: {
      "a11y.skip": "İçeriğe geç",
      "nav.features": "Özellikler",
      "nav.highlights": "Yenilikler",
      "nav.security": "Güvenlik",
      "nav.install": "Kurulum",
      "nav.roadmap": "Yol haritası",
      "nav.github": "GitHub",
      "nav.releases": "Sürümler",
      "nav.architecture": "Mimari",
      "hero.pill": "Tek ikili · Kendi sunucunuzda · Apache-2.0",
      "hero.title": "Ağ geçidiniz,<br><em>sessizce</em> kontrolünüzde.",
      "hero.lead": "Tüm özel ağ geçidiniz tek bir Go ikilisinde. Ters vekil, otomatik HTTPS, Headscale/Tailscale mesh, tek adımda VPS kurulumlu edge node'lar, Tailscale öncelikli firewall, PPPoE WAN ve 7 günlük geçmişli canlı operasyon panosu — açık veya koyu temada.",
      "hero.download": "Sürümü indir",
      "hero.source": "Kaynak kodu",
      "hero.factBinary": "taşınacak ikili",
      "hero.factNode": "runtime Node.js",
      "hero.factHistory": "gün telemetri geçmişi",
      "hero.factLang": "arayüz dili + otomatik koyu tema",
      "highlights.eyebrow": "v0.10.0 yenilikleri",
      "highlights.title": "İlk açılıştan çalışan ağ geçidine, kilitlenmeden",
      "highlights.lead": "İlk kurulum sihirbazı ana makineyi algılar, bir dağıtım profili önerir ve her değişikliği uygulamadan önce önizler; uygulama panelin geri kalanıyla aynı doğrulanmış servisler üzerinden yapılır.",
      "hl1.tag": "Kurulum sihirbazı",
      "hl1.title": "Rehberli ilk kurulum",
      "hl1.text": "QuietGateway'nin nerede çalışacağını seçin — CGNAT laboratuvarı, genel VPS, LAN veya mevcut bir tailnet — ve yönetici erişimi, TLS ayarları, Headscale/Tailscale mesh, firewall/NAT ile isteğe bağlı WireGuard için güvenli ön ayarlar alın.",
      "hl2.tag": "Ön kontrol",
      "hl2.title": "Salt okunur ana makine algılama",
      "hl2.text": "Arayüzler, WAN/CGNAT sınıflandırması, panel dinleyicisi, Nginx hazırlığı, firewall durumu, Tailscale/Headscale bağlantısı, WireGuard ve PPPoE WAN hiçbir şey değişmeden önce denetlenir.",
      "hl3.tag": "Güvenlik",
      "hl3.title": "Önce önizleme, kilitlenme korumalı",
      "hl3.text": "Uygulamadan önce planlanan her işlemi inceleyin. WAN/varsayılan rota arayüzleri asla güvenilir yapılamaz, güvensiz private mod yönetici yolları engellenir ve private mod 5 dakikalık onay ve geri alma penceresini korur.",
      "hl4.tag": "Tekrarlanabilir",
      "hl4.title": "Ayarlar'dan güvenle yeniden çalıştırın",
      "hl4.text": "Aynı seçimler yeniden uygulanırken değişmeyen bölümler 'değişmedi' olarak raporlanır, mevcut Headscale kimlik bilgileri ve firewall ayarları korunur; sihirbaz atlanabilir ve Ayarlar'dan her zaman yeniden açılabilir.",
      "features.eyebrow": "Hepsi tek yerde",
      "features.title": "Yalnızca bir vekil paneli değil, eksiksiz bir ağ geçidi kontrol düzlemi",
      "features.lead": "Sıfırdan Go ile yazıldı; deterministik yapılandırma, açık doğrulama, filo genelinde edge node'lar, mesh politikası ve sunucudan asla çıkmayan sırlar gibi altyapı yazılımı disiplinleriyle.",
      "f1.title": "Gömülü web paneli",
      "f1.text": "Saf HTML, CSS ve JavaScript go:embed ile ikilinin içinde. Node.js yok, derleme adımı yok, harici CDN yok. Türkçe ve İngilizce dahil; otomatik veya manuel koyu tema desteklenir.",
      "f2.title": "Güvenli Nginx üretimi",
      "f2.text": "Her host için deterministik yapılandırma; nginx -t ve include doğrulaması, ardından atomik reload. Özel direktifler sıkı bir beyaz listeyle sınırlı.",
      "f3.title": "Otomatik HTTPS ve özel sertifikalar",
      "f3.text": "Cloudflare DNS-01 ile Let's Encrypt sertifikaları, wildcard dahil; ayrıca custom PEM / birleşik PEM yükleme. Arka planda yenileme, HTTP→HTTPS yönlendirme ve HTTPS upstream'ler için SNI doğrulaması.",
      "f4.title": "İsteğe bağlı WireGuard VPN",
      "f4.text": "Tailscale istemcisi olmayan cihazlar veya yedek erişim için standalone WireGuard'ı tutun. QR kodlu tek kullanımlık istemci config'leri, ephemeral dışı rastgele dinleme portu, canlı handshake ve trafik sayaçları; devre dışı WireGuard firewall portu açmaz.",
      "f5.title": "nftables firewall ve port knocking",
      "f5.text": "local, private ve public modlu ayrı bir inet tablosu. Tailscale/Headscale erişimi güvenilen tailscale0 arayüzüyle çalışır; private modda SSH üç aşamalı UDP port knocking arkasına saklanır ve zamanlı geri alma güvenlik penceresi vardır.",
      "f6.title": "PPPoE WAN bağlantısı",
      "f6.text": "PPPoE oturumunu panelden açıp izleyin. Arayüz seçici, peer dosyası üretimi, yönetilen chap-secrets bloğu ve SQLite'a hiç yazılmayan 0600 parola sırrı.",
      "f7.title": "Access List'ler",
      "f7.text": "Sıralı IPv4/IPv6 izin ve engelleme kuralları, bcrypt hash'li HTTP Basic Auth. İsteğe bağlı satisfy-any modu; kimlik bilgileri varsayılan olarak upstream'e iletilmez.",
      "f8.title": "Edge node'lar ve tek adımda VPS kurulumu",
      "f8.text": "Public IP ile VPS ekleyin; QuietGateway SSH ön kontrolünü yapar, Headscale preauth key üretir, nginx ve Tailscale kurar, node'u kaydeder, token ve systemd agent'ını yükler ve doğrular — ardından host, sertifika ve access list'leri otomatik olarak node'a iter.",
      "f9.title": "Headscale mesh ve ACL politikası",
      "f9.text": "Headscale kullanıcılarını, node'ları, rotaları, preauth key'leri ve HuJSON korumalı ACL politikasını panelden yönetin. Edge kurulumu API, DNS ve lab subnet'leri için grup ve kabul kurallarını otomatik korur.",
      "f10.title": "Canlı operasyon panosu ve geçmiş",
      "f10.text": "Arka planda toplanan anlık görüntüler; hub ve edge node'ların CPU, bellek, disk, çalışma süresi ve servis sağlığını anında açar. 7 günlük SQLite geçmişi her host için 1 sa / 6 sa / 24 sa / 7 gün eğilimlerini, sertifika takvimi ve öncelikli uyarılarla birlikte çizer.",
      "f11.title": "Filo SSH yönetim anahtarı",
      "f11.text": "Hub'da tek sabit Ed25519 yönetim anahtarı üretilir; kopyalanabilir public key ve kurulum komutu olarak gösterilir, SSH dağıtımı, kurulum ve pano telemetrisinde kullanılır. Private key hub'da 0600 olarak kalır.",
      "f12.title": "İsteğe bağlı NPM göçü",
      "f12.text": "Eski proxy host'larınız mı var? Nginx Proxy Manager SQLite veritabanından web arayüzü veya CLI ile seçmeli olarak içe aktarın. Salt okunur işlenir; kullanıcılar ve DNS token'ları aktarılmaz.",
      "security.eyebrow": "Güvenlik modeli",
      "security.title": "Bilerek sıkıcı",
      "security.lead": "Ağ geçidi yazılımı ağınızdaki her isteğe ve her sırra dokunur. QuietGateway ikisini de tarayıcıdan uzak, sisteme yakın tutar.",
      "sec1": "İlk girişte ve sıfırlamadan sonra zorunlu parola değişimi, oturum rotasyonu",
      "sec2": "Durum değiştiren isteklerde CSRF ve Origin doğrulaması, giriş denemesi sınırlama",
      "sec3": "Her yerde parametreli SQL; WAL modunda SQLite ve işlemsel yazmalar",
      "sec4": "Sırlar — sertifika anahtarları, WireGuard anahtarları, PPPoE parolası, token'lar — API'den asla dönmez",
      "sec5": "Tüm gömülü varlıklar Cache-Control: no-store ile sunulur; sürüme kilitli arayüz ve sıkı aynı-köken CSP",
      "sec6": "Her sürüm; paketler ve sağlama toplamları yayınlanmadan önce testler, govulncheck ve Remedify SAST politika kapısından geçer",
      "arch.eyebrow": "Mimari",
      "arch.title": "İnce panel, gerçek sistem araçları",
      "arch.lead": "QuietGateway Nginx'in, çekirdeğin, Tailscale'in veya pppd'nin yerini almaz. Yapılandırmalarını üretir, doğrular, canlı telemetri toplar, değişiklikleri atomik uygular ve kenara çekilir.",
      "arch.browserTag": "Tarayıcı",
      "arch.browser": "Gömülü panel",
      "arch.browserText": "HTML / CSS / JS · otomatik koyu tema · TR / EN",
      "arch.core": "Go servis + SQLite",
      "arch.coreText": "Doğrulama, üretim, durum, API, arka plan toplayıcı",
      "arch.nginx": "Doğrulanmış include",
      "arch.nft": "inet quietgateway",
      "arch.edge": "Tailnet + edge node agent'ları",
      "arch.wg": "İsteğe bağlı WireGuard + PPP",
      "install.eyebrow": "Başlayın",
      "install.title": "Birkaç dakikada çalışır",
      "install.lead": "Her sürümde amd64 ve arm64 için Debian/Ubuntu paketleri ve sağlama toplamları yayınlanır. Tek statik ikiliyle de doğrudan çalıştırabilirsiniz.",
      "install.debTitle": "Debian / Ubuntu paketi",
      "install.copy": "Kopyala",
      "install.buildTitle": "Kaynaktan derle",
      "install.buildNote": "Go 1.26+ gerekir. Paneli LAN'a açmak için QUIETGATEWAY_LISTEN=0.0.0.0:8090 ayarlayın.",
      "install.releases": "Tüm sürümler ve sağlama toplamları →",
      "install.docs": "Dokümantasyon dizini →",
      "install.guide": "Kullanım kılavuzu →",
      "road.eyebrow": "Yol haritası",
      "road.title": "Nereye gidiyor",
      "road.lead": "Ağ geçidi yol haritasının büyük kısmı v0.9.3 ile yayında: vekil, firewall, WAN, mesh, edge filosu, pano ve geçmiş. v0.10.0 ile ilk kurulum sihirbazı MVP'si geldi: profil tabanlı CGNAT/VPS/tailnet kurulumu, mevcut Headscale bağlantısı, laboratuvar alt ağı duyurma ve güvenli firewall ön ayarları. Sıradaki adım API token'ları, RBAC ve denetim iziyle 1.0 cilası; yeni VPS'te rehberli Headscale kurulumu, Proxmox VE izleme, odaklı bir Docker uygulama kurulum aracı ve filo bakımı için ortak reçete kütüphanesi.",
      "road.m1.title": "Vekil çekirdeği",
      "road.m1.text": "Proxy host'ları, Cloudflare DNS-01 ve özel sertifikalarla TLS, access list'ler, özel direktifler, isteğe bağlı NPM göçü, iki dilli gömülü arayüz.",
      "road.m2.title": "İsteğe bağlı WireGuard VPN",
      "road.m2.text": "Kernel arayüzü yönetimi, tek kullanımlık config ve QR'lı peer'lar, ephemeral dışı rastgele dinleme portu, canlı durum — etkinleştirilmedikçe firewall portu açmaz.",
      "road.m3.title": "Tailscale öncelikli firewall ve port knocking",
      "road.m3.text": "nftables modları, 3 aşamalı UDP knocking, geri alma penceresi, güvenilen tailscale0/LAN arayüzleri üzerinden ağ geçidi host izinleri ve NAT masquerade.",
      "road.m4w.title": "PPPoE WAN yönetimi",
      "road.m4w.text": "Peer dosyası üretimi, yönetilen chap-secrets bloğu, arayüz keşfi, bağlan/kes, açılışta kalıcılık ve canlı bağlantı durumu.",
      "road.m5.title": "Headscale/Tailscale mesh ve ACL politikası",
      "road.m5.text": "Headscale kullanıcıları, node'lar, rotalar, preauth key'ler, HuJSON korumalı ACL politika düzenleyicisi ve otomatik onaylı subnet-router sihirbazı.",
      "road.m6.title": "Edge node filosu ve tek adımda VPS kurulumu",
      "road.m6.text": "Yönetilen Ed25519 SSH anahtarı, SSH ön kontrolü, otomatik Headscale kaydı ve ACL'ler, agent kurulumu, token yükleme ve host/sertifika/access list senkronizasyonu.",
      "road.m7.title": "Canlı pano, 7 günlük geçmiş ve koyu tema",
      "road.m7.text": "Arka planda toplanan pano anlık görüntüleri, canlı edge node SSH metrikleri, 1 sa–7 gün grafikli SQLite kaynak geçmişi, öncelikli uyarılar, otomatik/manuel koyu tema ve Remedify kapılı sürümler.",
      "road.m4.title": "API token'ları, RBAC ve 1.0",
      "road.m4.text": "Kapsamlı API token'ları, rol tabanlı erişim, denetim izi ve ilk kararlı 1.0 sürümü.",
      "road.m8.title": "Proxmox VE izleme",
      "road.m8.text": "0600 API token'ı ile salt okunur Proxmox API entegrasyonu: cluster/node, VM ve LXC envanteri, canlı CPU/RAM/disk durumu, pano kartları, çevrimdışı uyarıları, 7 günlük geçmiş ve tek tıkla proxy host bağlantısı.",
      "road.m9.title": "Docker uygulama kurulum aracı (Portainer-lite)",
      "road.m9.text": "Önce container envanteri, loglar ve sağlık durumu; ardından şablonlu compose stack'leri, 0600 sırlar, geri alma, kaynak limitleri ve tek tıkla Nginx proxy host'ları. Dağıtımlar node agent üzerinden çalışır — Docker socket'i TCP'ye asla açılmaz.",
      "road.m10.title": "Reçete kütüphanesi ve filo bakımı",
      "road.m10.text": "Filo genelinde bekleyen güncellemeleri ve reboot ihtiyacını izleyin; güncelleme, kurulum, yedek ve bakım için paylaşılabilir, sürümlenmiş reçeteler (check / apply / verify) çalıştırın. Sağlama toplamlı, kuru çalıştırmalı, denetim kayıtlı ve isteğe bağlı zamanlanabilen topluluk reçete galerisi web sitesinde yer alır.",
      "road.m11.title": "İlk kurulum sihirbazı",
      "road.m11.text": "QuietGateway'nin nerede çalışacağını söyleyin — CGNAT arkasındaki homelab, public VPS, port yönlendirmeli LAN veya mevcut bir tailnet — ve yönetici erişimi, TLS, Headscale/Tailscale mesh, firewall/NAT ile isteğe bağlı WireGuard için güvenli profil ön ayarları alın. Host ön kontrolü, uygulamadan önce önizleme, kilitlenme korumaları, tekrarlanabilir uygulama ve Ayarlar'dan yeniden açma yayında; yeni VPS'te rehberli Headscale kurulumu sonraki aşamada.",
      "cta.title": "Unutulacak kadar sessiz, güvenilecek kadar sağlam.",
      "cta.lead": "Projeye yıldız verin, ev sunucunuzda veya VPS'te bir sürümü deneyin, yol haritasını izleyin.",
      "cta.github": "GitHub'da aç",
      "cta.design": "Tasarımı oku",
      "footer.tagline": "Bağımsız, sıfırdan yazılmış proje. Nginx, Inc. veya herhangi bir proxy-manager projesiyle bağlantılı değildir."
    }
  };

  const originals = new Map();
  const htmlOriginals = new Map();

  function applyLanguage(lang) {
    const isTr = lang === "tr";
    document.documentElement.lang = isTr ? "tr" : "en";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (!originals.has(key)) originals.set(key, el.innerHTML);
      if (isTr && translations.tr[key]) {
        el.innerHTML = translations.tr[key];
      } else {
        el.innerHTML = originals.get(key);
      }
    });
    document.querySelectorAll("[data-i18n-html]").forEach((el) => {
      const key = el.getAttribute("data-i18n-html");
      if (!htmlOriginals.has(key)) htmlOriginals.set(key, el.innerHTML);
      if (isTr && translations.tr[key]) {
        el.innerHTML = translations.tr[key];
      } else {
        el.innerHTML = htmlOriginals.get(key);
      }
    });
    const toggle = document.getElementById("langToggle");
    if (toggle) toggle.textContent = isTr ? "EN" : "TR";
    try { localStorage.setItem("qg-site-lang", isTr ? "tr" : "en"); } catch (_) {}
  }

  function initLanguage() {
    let saved = null;
    try { saved = localStorage.getItem("qg-site-lang"); } catch (_) {}
    const params = new URLSearchParams(window.location.search);
    const queryLang = params.get("lang");
    const browser = (navigator.language || "en").toLowerCase().startsWith("tr") ? "tr" : "en";
    const initial = queryLang === "tr" || queryLang === "en" ? queryLang : (saved || browser);
    applyLanguage(initial);
    document.getElementById("langToggle").addEventListener("click", () => {
      const next = document.documentElement.lang === "tr" ? "en" : "tr";
      applyLanguage(next);
    });
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem("qg-site-theme"); } catch (_) {}
    const initial = saved || (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
    document.documentElement.setAttribute("data-theme", initial);
    document.getElementById("themeToggle").addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem("qg-site-theme", next); } catch (_) {}
    });
  }

  function initMenu() {
    const nav = document.getElementById("siteNav");
    const btn = document.getElementById("menuToggle");
    btn.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    nav.querySelectorAll("a").forEach((a) => {
      a.addEventListener("click", () => {
        nav.classList.remove("open");
        btn.setAttribute("aria-expanded", "false");
      });
    });
  }

  function initCopyButtons() {
    document.querySelectorAll(".copy-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const target = document.querySelector(btn.getAttribute("data-copy"));
        if (!target) return;
        const text = target.textContent;
        try {
          await navigator.clipboard.writeText(text);
        } catch (_) {
          const area = document.createElement("textarea");
          area.value = text;
          document.body.appendChild(area);
          area.select();
          try { document.execCommand("copy"); } catch (_) {}
          area.remove();
        }
        const previous = btn.textContent;
        btn.textContent = document.documentElement.lang === "tr" ? "Kopyalandı" : "Copied";
        setTimeout(() => { btn.textContent = previous; }, 1600);
      });
    });
  }

  function initReveal() {
    const nodes = document.querySelectorAll(".feature, .flow-node, .tl-item, .code-card");
    if (!("IntersectionObserver" in window) || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      return;
    }
    nodes.forEach((node) => node.classList.add("reveal"));
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -30px 0px" });
    nodes.forEach((node) => observer.observe(node));
  }

  initLanguage();
  initTheme();
  initMenu();
  initCopyButtons();
  initReveal();
  const year = document.getElementById("year");
  if (year) year.textContent = String(new Date().getFullYear());
})();
