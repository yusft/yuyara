# yuyara

YARA tarzı kurallarla dosya ve klasör tarar: web shell, PowerShell indir-çalıştır, gizlenmiş komutlar, ters kabuk, otomatik makro, Mimikatz, UPX paketleme, yüksek entropili çalıştırılabilirler ve kripto madenciler. Her eşleşmede dosyanın SHA-256 özeti ve hangi string'in hangi ofsette bulunduğu yazılır.

Kural motoru (string tanımları, koşul dili, entropi) sıfırdan yazıldı; Python 3.10+ standart kütüphanesi dışında bağımlılık yok. Dosyaları yalnızca okur, hiçbir şeyi silmez veya karantinaya almaz.

## Kural biçimi

Her `.json` dosyası tek kural ya da kural listesi içerir:

```json
{
  "id": "php-webshell",
  "title": "PHP web shell izi",
  "severity": "high",
  "strings": {
    "$php":  {"text": "<?php", "nocase": true},
    "$exec": {"regex": "(system|eval)\\s*\\(\\s*\\$_(GET|POST)"},
    "$mz":   {"hex": "4D 5A ?? 00", "offset": 0}
  },
  "condition": "$php and $exec",
  "entropy_min": 7.2
}
```

- `text`: düz metin; `nocase` büyük/küçük harf duyarsız, `wide` UTF-16LE.
- `hex`: bayt dizisi; `??` herhangi bir bayt.
- `regex`: bayt üzerinde regex.
- `offset`: string yalnızca bu konumda aranır (ör. dosya başındaki `MZ`).
- `condition`: `and`, `or`, `not`, parantez, `any of them`, `all of them`, `2 of them`, `1 of ($a, $b*)`. Varsayılanı `any of them`.
- `entropy_min`: dosya entropisi (0–8 bit/bayt) bu değerin altındaysa kural tetiklenmez.

Hazır kurallar `rules/` altında.

## Kullanım

```bash
python -m yuyara C:\Users\Public\Downloads
python -m yuyara supheli.php --json
python -m yuyara . --rules kurallarim/ --max-mb 100
```

Eşleşme varsa çıkış kodu `1` olur; betiklerde ve CI'de kullanılabilir. Kural klasörü taramadan otomatik çıkarılır, yoksa kurallar kendi kendini bulurdu.

## Test

Testler örnek zararlıları diske yazmaz, bellekte eşler; böylece antivirüs devreye girmez.

```bash
pip install pytest
python -m pytest
```

## Yapı

```
yuyara/
  condition.py   koşul dili ayrıştırıcısı (özyinelemeli iniş)
  rules.py       JSON kural yükleme, text/hex/regex -> bayt regex
  scan.py        bayt ve klasör tarama, entropi, SHA-256
  cli.py         komut satırı
rules/           hazır kurallar
tests/           pytest
```

## Sınırlar

Gerçek YARA'nın modüllerini (pe, elf, math) ve `#a`, `@a[i]` gibi sayım/konum ifadelerini desteklemez. Office dosyalarındaki makrolar sıkıştırılmış olduğundan makro kuralı yalnızca açık metin kalan kısımları yakalar. Bir eşleşme dosyanın zararlı olduğunun kanıtı değildir; inceleme gerektirir.

## Lisans

MIT
