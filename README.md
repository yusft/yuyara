# yuyara

YARA benzeri kurallarla dosya ve klasör tarar. Kural motoru sıfırdan yazıldı.

## Özellikler

- 9 hazır kural: PHP web shell, PowerShell indir-çalıştır, gizlenmiş PowerShell, ters kabuk, otomatik makro, Mimikatz, UPX paketleme, yüksek entropili EXE, kripto madenci
- Metin, hex (`4D 5A ?? 00`) ve regex desenleri
- Koşullar: `and`, `or`, `not`, `2 of them`, `any of ($a*)`
- Her eşleşmede dosyanın SHA-256 özeti
- Sadece okur, dosya silmez

## Kurulum

Python 3.10 veya üstü gerekir. Harici paket kullanmaz.

```bash
git clone https://github.com/yusft/yuyara.git
cd yuyara
```

## Kullanım

```bash
python -m yuyara C:\Users\Public\Downloads
python -m yuyara supheli.php --json
python -m yuyara . --rules kurallarim/ --max-mb 100
```

Eşleşme varsa çıkış kodu `1` olur.

## Kural yazmak

`rules/` klasörüne bir `.json` dosyası ekle:

```json
{
  "id": "php-webshell",
  "title": "PHP web shell izi",
  "severity": "high",
  "strings": {
    "$php":  {"text": "<?php", "nocase": true},
    "$exec": {"regex": "(system|eval)\\s*\\(\\s*\\$_(GET|POST)"}
  },
  "condition": "$php and $exec"
}
```

Desen türleri: `text` (`nocase`, `wide` seçenekleriyle), `hex`, `regex`. `offset` verilirse desen sadece o konumda aranır. `entropy_min` ile şifreli veya paketlenmiş dosyalar seçilebilir.

## Test

```bash
pip install pytest
python -m pytest
```

Testler örnek zararlıları diske yazmaz, antivirüs tetiklenmez.

## Sorumluluk Reddi

Bu araç eğitim ve savunma amaçlı geliştirilmiştir. Yalnızca sahibi olduğun ya da test etmek için açık izin aldığın sistemlerde kullan. Aracın kullanımından doğan tüm sorumluluk kullanıcıya aittir; geliştirici, yanlış kullanım veya ortaya çıkabilecek herhangi bir zarardan sorumlu tutulamaz.

## Lisans

MIT
