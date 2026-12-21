# ion-waf-feed

ION WAF için imzalı CVE kural akışı. Bu depo yalnız yayın içindir. Kurallar `ion-waf` deposunda üretilir, insan onayından geçer ve buraya yayınlanır.

## Dosyalar

| Dosya | Görev |
|---|---|
| `cve-feed.json` | Güncel akış: `{ "version": N, "entries": [...] }` |
| `cve-feed.json.sig` | `cve-feed.json` için ayrık Ed25519 imzası (base64, 64 bayt) |
| `history/` | Önceki sürümler ve imzaları |
| `scripts/validate.js` | Şema, desen, yanlış pozitif ve imza denetimi |
| `testdata/benign.txt` | Temiz istek örnekleri. Etkin hiçbir kural bunlarla eşleşmemeli |

## Girdi biçimi

| Alan | Kural |
|---|---|
| `key` | Benzersiz. Küçük harf, rakam, `.`, `_`, `-`. 3-64 karakter |
| `cve_ids` | En az bir `CVE-YYYY-NNNN` |
| `name`, `description` | Boş olmayan metin |
| `severity` | `critical`, `high`, `medium` veya `low` |
| `target` | `path`, `query`, `body`, `cookie` veya `header`. İsteğe bağlı `:ad` eki (ör. `header:user-agent`) |
| `pattern` | Go (RE2) uyumlu düzenli ifade. En çok 2000 karakter. Başta `(?i)` gibi bayrak olabilir |
| `enabled` | `true` veya `false` |

RE2 şunları desteklemez: lookahead, lookbehind, geri başvuru. Doğrulayıcı bunları reddeder.

## Yerel doğrulama

1. Depoyu klonlayın.
2. Genel anahtarı ayarlayın: `export ION_CVE_FEED_PUBKEY=<base64>`
3. Çalıştırın: `node scripts/validate.js`

Genel anahtar yoksa imza doğrulanmaz. Çıktıda `UYARI` görünür.

## Denetimler

- Şema ve alan kuralları (yukarıdaki tablo).
- `key` tekrarı.
- Desen derlenir. RE2 dışı yapılar reddedilir. Boş metinle eşleşen desen reddedilir.
- Etkin desenler `testdata/benign.txt` ile sınanır. Eşleşme varsa yayın başarısız olur.
- `version`, bir önceki commit'teki sürümden büyük olmalı (geri alma koruması).
- İmza, genel anahtarla doğrulanır.

GitHub Actions bu denetimleri her push ve pull request için çalıştırır. İmza denetimi için `ION_CVE_FEED_PUBKEY` değerini repo değişkeni olarak tanımlayın (Settings, Secrets and variables, Variables).

## Yayın

Yayını `ion-waf` deposundaki `scripts/publish-feed.sh` yapar. Betik imzayı doğrular, sürümü denetler ve özel anahtar sızıntısını arar. Özel anahtar bu depoya hiç girmez.

## Tüketici ayarı

ION WAF middleware şu değişkenlerle akışı çeker:

- `KORU_CVE_FEED_URL`: `cve-feed.json` adresi. Boşsa özellik kapalıdır.
- `ION_CVE_FEED_PUBKEY`: genel anahtar. Virgülle birden fazla anahtar verilebilir.

Sunucu, mevcut sürümden düşük sürümü reddeder.

## Anahtar döndürme

1. Yeni anahtar çifti üretin (`ion-waf/scripts/cve-feed-sign.js keygen`).
2. Yeni genel anahtarı `ION_CVE_FEED_PUBKEY` listesine virgülle ekleyin.
3. Akışı yeni anahtarla imzalayıp yayınlayın.
4. Tüm müşteriler güncellenince eski anahtarı listeden çıkarın.

## Güvenlik notu

Bu depo herkese açıktır. Kural desenleri herkesçe okunabilir. Desenlere gizli bilgi koymayın.
