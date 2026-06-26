# 🔍 find-duplicates-rs

Bir klasör ağacındaki tekrarlanan (birebir aynı içerikli) dosyaları
bulan hızlı, paralel bir araç, Rust ile sıfırdan yazılmıştır. SHA-256
hash algoritması **harici bir crate kullanmadan** implemente
edilmiştir.

## Özellikler

- ⚡ **İki kademeli strateji**: önce dosya boyutuna göre gruplama
  (farklı boyuttaki dosyalar asla tekrar olamaz, ucuz bir eleme),
  sonra sadece boyutu eşleşen dosyaların SHA-256 hash'ini hesaplayıp
  gerçek içerik eşitliğini doğrulama — bu, çoğu dosyanın hash
  hesaplamasını tamamen atlamasını sağlayarak büyük klasörlerde
  önemli bir hız avantajı sağlar
- 🧵 **Paralel hash hesaplama** — mevcut CPU çekirdek sayısına göre
  otomatik iş parçacığı dağılımı
- 📏 `--min-size` ile küçük dosyaları (genelde önemsiz) eleme
- 🗑️ `--delete-duplicates` ile her grupta birini koruyup gerisini
  otomatik silme
- 💾 Boşa harcanan toplam disk alanını raporlama
- 🪶 Sıfır harici bağımlılık

## Kurulum

```bash
cargo build --release
```

## Kullanım

```bash
# Klasördeki tekrarlanan dosyaları bul (sadece raporla, silme)
find-duplicates-rs ./fotograflar

# Sadece 1KB'tan büyük dosyalara bak
find-duplicates-rs ./fotograflar --min-size 1KB

# Tekrarları otomatik sil (her grupta ilk dosya korunur)
find-duplicates-rs ./fotograflar --delete-duplicates
```

| Parametre | Açıklama |
|---|---|
| `--min-size` | Bu boyuttan küçük dosyaları tarama dışı tut (örn. `1KB`, `1MB`) |
| `--delete-duplicates` | Bulunan kopyaları otomatik sil (her grupta ilkini koru) |

## Örnek çıktı

```
🔍 find-duplicates-rs — './fotograflar' taranıyor...

Taranan dosya sayısı: 5
Boyut eşleşen aday dosya sayısı: 3 (hash hesaplanacak)

⚠ 1 grup tekrarlanan dosya bulundu:

Hash: 14720c029062... (3 kopya, her biri 2.4MB)
  [korunacak] ./fotograflar/tatil/plaj.jpg
  [kopya] ./fotograflar/plaj_kopya.jpg
  [kopya] ./fotograflar/yedek/plaj.jpg

Toplam boşa harcanan alan: 4.8MB
```

## Doğruluk doğrulaması

SHA-256 implementasyonu, sistemin `sha256sum` komutuyla **küçük (40
byte) ve büyük (1MB) dosyalarda** test edilmiş ve **tam olarak
eşleştiği** doğrulanmıştır. Gerçek tekrarlanan dosya senaryolarında
(alt klasörlerde dağılmış kopyalar dahil) doğru gruplama ve
`--delete-duplicates` ile doğru silme davranışı da doğrulanmıştır.

## Lisans

MIT


---

> Made in [discord.gg/codeshare](https://discord.gg/codeshare) · [astra-dev.com.tr](https://astra-dev.com.tr)
