# Panther CLI

Panter Stealth, Windows için yerel ağ trafiğini işleyen açık kaynaklı bir masaüstü uygulamasıdır. Electron arayüzü, Go ile yazılmış yerel çekirdekle iletişim kurar.

## Windows x64 kurulumu

[GitHub Releases](https://github.com/enesworks/Panther-CLI/releases/latest) sayfasından **Setup** ile kurabilir veya **Portable** dosyasını doğrudan açabilirsiniz. WinDivert sürücüsünü kullanmak için Windows yönetici izni gerekir.

## Kaynaktan derleme

Windows 10 veya 11 x64, Go 1.22 veya üzeri ve Node.js 22.12 veya üzeri (npm ile birlikte) gerekir. PowerShell'de proje kökünden çalıştırın.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

Derleme komutu, Go testlerini çalıştırır, kilitli npm bağımlılıklarını kurar ve WinDivert 2.2.2 arşivini indirip SHA-256 ile doğrular. Kurulum ve taşınabilir EXE dosyaları `ui/release/` dizinine yazılır.

## Yerel API oturumu

Electron her başlatmada 32 rastgele baytı çekirdeğin standart girişine ham olarak yazar. Çekirdek `-port=0` ile yalnızca `127.0.0.1` üzerinde boş bir port açar ve port numarasını standart çıkışa tek satır olarak yazar. Tüm API çağrıları `Authorization: Bearer <anahtar>` başlığını gerektirir. Anahtar bu 32 baytın küçük harfli onaltılık gösterimidir. Anahtarı günlük dosyalarına veya komut satırına yazmayın.

Çekirdeği ayrı başlatan istemciler de bu protokolü uygulamalıdır. Eski arayüz ve yeni çekirdek birlikte çalışmaz.

## Lisans

Proje [MIT](LICENSE) lisanslıdır. Dağıtım ayrı lisans bildirimiyle birlikte [WinDivert 2.2.2](https://github.com/basil00/WinDivert/tree/v2.2.2) sürücüsünü ve DLL'ini içerir. Bunlar WinDivert'in [lisans koşullarına](https://reqrypt.org/windivert-doc.html#license) tabidir.
