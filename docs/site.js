(() => {
  const translations = {
    tr: {
      "a11y.skip": "İçeriğe geç",
      "nav.features": "Özellikler",
      "nav.security": "Güvenlik",
      "nav.install": "Kurulum",
      "nav.roadmap": "Yol haritası",
      "nav.github": "GitHub",
      "nav.releases": "Sürümler",
      "nav.architecture": "Mimari",
      "hero.pill": "Tek ikili · Kendi sunucunuzda · Apache-2.0",
      "hero.title": "Ağ geçidiniz,<br><em>sessizce</em> kontrolünüzde.",
      "hero.lead": "Tüm özel ağ geçidiniz tek bir Go ikilisinde. Ters vekil, otomatik HTTPS, Headscale/Tailscale mesh, tek adımda VPS kurulumlu edge node'lar, WireGuard VPN, port knocking'li gerçek bir firewall, PPPoE WAN yönetimi ve canlı operasyon panosu.",
      "hero.download": "Sürümü indir",
      "hero.source": "Kaynak kodu",
      "hero.factBinary": "taşınacak ikili",
      "hero.factNode": "runtime Node.js",
      "hero.factLang": "arayüz dili (TR / EN)",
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
      "f10.title": "Canlı operasyon panosu",
      "f10.text": "Hub ve edge node'ların CPU, bellek, disk, çalışma süresi ve servis sağlığı tek bakışta. Yönetilen SSH üzerinden canlı telemetri toplar, sertifika takvimini gösterir ve otomatik yenilenen öncelikli uyarılar sunar.",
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
      "sec5": "Tüm gömülü varlıklar Cache-Control: no-store ile sunulur; sürüme kilitli arayüz",
      "sec6": "CI'da govulncheck ve iç hatta Remedify SAST sürüm kapısı",
      "arch.eyebrow": "Mimari",
      "arch.title": "İnce panel, gerçek sistem araçları",
      "arch.lead": "QuietGateway Nginx'in, çekirdeğin veya pppd'nin yerini almaz. Yapılandırmalarını üretir, doğrular, atomik uygular ve kenara çekilir.",
      "arch.browserTag": "Tarayıcı",
      "arch.browser": "Gömülü panel",
      "arch.browserText": "İkiliden sunulan HTML / CSS / JS",
      "arch.core": "Go servis + SQLite",
      "arch.coreText": "Doğrulama, üretim, durum, API",
      "arch.nginx": "Doğrulanmış include",
      "arch.nft": "inet quietgateway",
      "arch.wg": "WireGuard + PPP",
      "install.eyebrow": "Başlayın",
      "install.title": "Birkaç dakikada çalışır",
      "install.lead": "Her sürümde amd64 ve arm64 için Debian/Ubuntu paketleri ve sağlama toplamları yayınlanır. Tek statik ikiliyle de doğrudan çalıştırabilirsiniz.",
      "install.debTitle": "Debian / Ubuntu paketi",
      "install.copy": "Kopyala",
      "install.buildTitle": "Kaynaktan derle",
      "install.buildNote": "Go 1.25+ gerekir. Paneli LAN'a açmak için QUIETGATEWAY_LISTEN=0.0.0.0:8090 ayarlayın.",
      "install.releases": "Tüm sürümler ve sağlama toplamları →",
      "install.docs": "Tam dokümantasyon →",
      "road.eyebrow": "Yol haritası",
      "road.title": "Nereye gidiyor",
      "road.lead": "VPN öncelikli ağ geçidi tasarımı herkese açık. Tamamlanan özellikler sürümlerde; sıradaki adım VPS kurulumlarını tamamlıyor.",
      "road.m1.title": "Vekil çekirdeği",
      "road.m1.text": "Proxy host'ları, Cloudflare DNS-01 ile TLS, access list'ler, özel direktifler, NPM göçü, iki dilli gömülü arayüz.",
      "road.m2.title": "WireGuard VPN",
      "road.m2.text": "Kernel arayüzü yönetimi, tek kullanımlık config ve QR'lı peer'lar, ephemeral dışı rastgele dinleme portu, canlı durum.",
      "road.m3.title": "Firewall ve port knocking",
      "road.m3.text": "nftables modları, 3 aşamalı UDP knocking, geri alma penceresi, ağ geçidi host izinleri ve NAT masquerade.",
      "road.m4w.title": "PPPoE WAN yönetimi",
      "road.m4w.text": "Peer dosyası üretimi, yönetilen chap-secrets bloğu, arayüz keşfi, bağlan/kes ve canlı bağlantı durumu.",
      "road.m4.title": "VPS kurulumu ve mod bağlama",
      "road.m4.text": "Tek komutla VPS kurulumu, firewall moduna göre dinleme adresi bağlama ve ilk kararlı 1.0 sürümü.",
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
