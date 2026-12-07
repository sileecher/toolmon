# Toolwatch — hızlı başlangıç

Linux ve Python 3.11+ gerekir. Proje Kali/WSL üzerinde çalıştırıldı; Ubuntu yerel
kurulum testi yapılmış gibi sunulmaz. Uygulama güvenlik aracı kurmaz, otomatik
tarama başlatmaz ve sudo çalıştırmaz.

Repository içinde, uv kuruluysa:

```bash
uv sync --locked
uv run --locked toolwatch demo
```

Demo internet veya kurulu güvenlik araçları gerektirmez. REPLAY etiketi görünür;
gerçek process kontrolleri kapalıdır. Normal uygulama:

```bash
uv run --locked toolwatch
```

- **Otomatik keşif (`o` / Auto: ON):** Canlı modda başka terminallerde çalışan
  tanınan araçlar (Kali, Red Hat/RHEL ve güncel 160+ araç: `amass`, `nmap`,
  `ffuf`, `nuclei`, `hashcat`, `sqlmap`, `hydra`, `nikto`, `wpscan`, `netexec`,
  `oscap`, `trivy`, `dnf`, `ansible-playbook` vb. + custom tool'lar) her 3
  saniyede bir otomatik olarak tabloya eklenir; Python (`-m` dahil), Ruby, Perl,
  Java `-jar`, shell wrapper ve alias'ları tanır, `-o` gibi log bayraklarını
  otomatik bağlar. `o` ile açıp kapatabilir, `x` ile çıkardığın sürecin tekrar
  eklenmesini engelleyebilirsin.
- `d`: tüm çalışan process'leri manuel gör ve seç (tanınan tool'lar ve kendi
  kullanıcın üstte listelenir). Başka terminaldeki mevcut stdout/stderr sonradan
  alınmış gibi gösterilmez.
- `r` / `n`: normal komut satırı veya JSON argüman listesiyle komut başlat (shell
  kullanılmaz, isteğe bağlı çalışma dizini ve satır tamponlama ile) / bitmiş işi
  tekrar çalıştır.
- `x` / `X`: seçili işi panelden kaldır (attach edilmiş canlı süreç durdurulmaz) /
  tüm bitmiş işleri temizle.
- `c`: custom tool ekle. Yol, alias, parser alanları ve zorunlu sayaç birimi gir;
  örnek logu önizle; TOML içe/dışa aktar.
- `f`: yalnız log görünümünü dondur. Process çalışmaya devam eder.
- `p` / `u`: suspend / resume. Bunlar checkpoint değildir.
- `t` / `k`: hedefi gösteren onayla terminate / force kill (attach edilen süreçlerde
  isteğe bağlı olarak görünür alt süreçler de seçilebilir).
- `h`: geçmiş; `?`: yardım; `q`: TUI’den çık.

**Managed işler TUI kapandığında çalışmaya devam eder.** Aynı state diziniyle
tekrar açıp bağlan. İşi bitirmek için ayrıca Terminate kullan.

```bash
uv run --locked toolwatch attach 12345 --log /tmp/my-tool.jsonl
uv run --locked toolwatch run --name local-demo -- python3 -u scripts/dummy_tool.py
uv run --locked toolwatch -addtool oneforall --git https://github.com/shmilylty/OneForAll --info "Subdomain aracı"
uv run --locked toolwatch list-tools
uv run --locked toolwatch demo --headless --duration 3
```

`12345` yerine kendi PID’ini yaz. Adapter kullanacaksan doğruladığın sürümü
`--adapter nuclei --tool-version 3.4.10` gibi seç; aynı major.minor patch
sürümleri veya `--best-effort-adapter` seçeneği uyarıyla parser'ı dener, diğer
bilinmeyen sürümler generic moda düşer. Bir eşleşme bulunması doğrulanmış
güvenlik açığı anlamına gelmez.

Ayarlar `~/.config/toolwatch/settings.toml`, custom tanımlar
`~/.config/toolwatch/tools/`, geçmiş ve managed kayıtları
`~/.local/state/toolwatch/` içindedir. XDG değişkenleri desteklenir. Görünen adı
`TOOLWATCH_NAME=BenimAracim uv run --locked toolwatch` ile değiştirebilirsin.

Loglar maskelenir; tüm sırları yakalama garantisi yoktur. stderr otomatik hata
sayılmaz. Log kaynağı yoksa metrikler izlenmeye devam eder. PTY, GPU backend’i ve
araca özgü checkpoint yönetimi bu sürümde yoktur.

Test: `uv run --locked pytest -q`. [README](../README.md),
[destek matrisi](support-matrix.md), [ölçüm raporu](performance.md).
