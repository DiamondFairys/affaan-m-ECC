# Atlas Kanıt Modülü

Windows uygulamalarının ağ, yaşam döngüsü ve bağımlılık kanıtlarını yerelde toplayıp gösteren bağımsız modül.
Mevcut Atlas Studio kaynağına erişilemediği için ona **bağlanmamıştır** ve onu değiştirmez.

## Kullanım

1. Windows'ta PowerShell'i yönetici olarak açın, uygulamanın klasörünü verin. Örnekleme sürerken uygulamayı normal biçimde kullanın.

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\collector\Collect-AtlasEvidence.ps1 -TargetDir "C:\UYGULAMA\KLASORU" -SampleMinutes 15
   ```

2. `panel\index.html` dosyasını Chrome veya Edge ile açın. **Kanıt dosyası aç** ile `atlas-kanit-*.json` dosyasını seçin.
3. **EXE / DLL ekle** ile üç hedef dosyayı seçin. Dosyalar çalıştırılmaz ve bilgisayardan çıkmaz.
4. Sonucu JSON, HTML veya PNG olarak kaydedin. Eski bir kayıtla fark için **Karşılaştırma** sekmesini kullanın.

Kanıt dosyası IP adresleri, dosya yolları ve kullanım saatleri içerir. Paylaşmadan önce gözden geçirin; herkese açık depoya eklemeyin.

## Toplanan kaynaklar

| Kaynak | Verdiği kanıt | Gereksinim |
|---|---|---|
| Dosya sistemi, Authenticode | Boyut, SHA-256, sürüm, imza | Yok |
| Application 1000/1002/1026 | Çökme, yanıt vermeme, .NET hatası | Yok |
| Security 4688/4689 | Başlatma, kapanma, üst süreç | Yönetici; süreç denetimi önceden açık olmalı |
| Sysmon 1/3/5/7 | Süreç, bağlantı, modül geçmişi | Sysmon önceden kurulu olmalı |
| Defender 1116/1117 | Algılama kayıtları | Yok |
| Canlı örnekleme | Süreç, TCP uç noktası, yüklenen modül | Uygulama açık olmalı |

Toplayıcı komut satırlarını, kullanıcı adını ve bilgisayar adını kaydetmez. Paket yakalamaz, şifre çözmez, lisans korumasına dokunmaz.

## Yerel yapay zekâ

İsteğe bağlıdır; Ollama ve indirilmiş bir model gerekir. Panel yalnızca `localhost` ve `127.0.0.1` adreslerine bağlanabilir.
Model metni her zaman `[TAHMİN]` etiketi taşır; var olmayan bulgu kodları ve kaynaksız ifadeler uyarı olarak gösterilir.
`file://` ile açılan panel engellenirse `panel` klasöründe `py -m http.server 8080` çalıştırıp `http://localhost:8080` adresini açın.

## Testler

```bash
PE_SAMPLES=/yol/ornek.exe node --test tests/*.test.js
pwsh -NoProfile -File tests/collector.test.ps1
```

Durum raporu: [docs/DURUM-RAPORU.md](docs/DURUM-RAPORU.md)
