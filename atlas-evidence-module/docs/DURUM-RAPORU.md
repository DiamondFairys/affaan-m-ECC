# Durum raporu (29 Aralık 2026)

**Hedef uygulama henüz incelenmedi.** Üç hedef dosya, Atlas Studio / Atlas Evidence kaynağı, önceki raporlar ve Windows günlükleri çalışma ortamında yoktu. Aşağıdaki test sonuçları yalnızca yeni modüle aittir.

## Bulgular

| Konu | Durum | Bulgu | Kanıt |
|---|---|---|---|
| Hedef dosyalar | [ERİŞİLEMİYOR] | Üç dosya da bulunamadı | Tüm dosya sisteminde ad araması |
| Atlas kaynağı ve raporlar | [ERİŞİLEMİYOR] | Depo boştu; dal ve commit yoktu | `git ls-remote`, GitHub API dal listesi |
| Windows günlükleri, canlı ağ | [ERİŞİLEMİYOR] | Bağlı Windows bilgisayar yok | Bilgisayar klasör listesi boş |
| Ağ trafiği, veri kategorileri | [KANIT YETERSİZ] | Kayıt yok, çıkarım yapılmadı | – |
| Lisans belgeleri | [KANIT YETERSİZ] | İki web aramasında bu ürüne ait üretici belgesi çıkmadı; belge olmadığı kanıtlanmış değildir | "Byte Software" + "ByteLevelBot" aramaları |
| Resmî kaynak kodu | [KANIT YETERSİZ] | Aynı aramalarda resmî depo çıkmadı | Aynı aramalar |
| PDB / hata ayıklama bilgisi | [ERİŞİLEMİYOR] | Dosyalar olmadan denetlenemez | – |

## Modülün yapısı

```mermaid
flowchart LR
  subgraph W[Windows bilgisayar]
    L[Olay günlükleri] --> K[Collect-AtlasEvidence.ps1]
    P[Süreç ve TCP tablosu] --> K
    D[Hedef klasör] --> K
    K --> J[(atlas-kanit JSON)]
    J --> C[core.js: oturum, ağ, bulgu, fark]
    X[EXE / DLL] -->|çalıştırılmadan okunur| C
    C --> G[charts.js: grafikler]
    C --> U[app.js: panel]
    G --> U
    U <-->|isteğe bağlı| O[Yerel Ollama]
    U --> E[HTML / JSON / PNG]
  end
```

Bu şema modülü gösterir; Byte Software'in mimarisi değildir.

## Test sonuçları

| Test | Sonuç | Sınırı |
|---|---|---|
| Çekirdek ve panel (Node 22, Chromium) | 16/16 geçti | Uydurma demo verisi, sahte Ollama yanıtı |
| Toplayıcı (PowerShell 7.6, Linux) | 12/12 geçti | Windows komutları taklit edildi |
| PE okuyucu | 3 gerçek dosyada mimari, işlev sayısı ve entropi `pefile` ile aynı | Hedef dosyalar denenmedi |

Denenmedi: gerçek Windows'ta PowerShell 5.1, gerçek Sysmon kayıtları, gerçek Ollama modeli.

## Bilinen sınırlar

- Bağlantı başına bayt ölçülmez; panel "ölçülmedi" yazar. Bunun için ETW tabanlı bir ölçüm gerekir.
- Örnekleme aralığından kısa bağlantılar kaçabilir. UDP (QUIC dahil) canlı örneklemede görünmez.
- Statik içe aktarma listesi çalışma anında yüklenen işlevleri göstermez. Tek tek işlevler arasındaki çağrı ilişkileri çıkarılmaz.
- CPU ve bellek performans kayıtları toplanmaz.

## Eksik gereksinimler

1. Üç hedef dosya ve kurulu oldukları klasör (panelde yerel olarak açılır).
2. Atlas Studio / Atlas Evidence kaynak kodu ve önceki analiz raporları.
3. Toplayıcının Windows'ta üreteceği JSON dosyası; tercihen yönetici yetkisiyle.
4. Geçmişe dönük süreç ve ağ kaydı için önceden açık denetim veya kurulu Sysmon.
