# 667 Shield Windows: çerez ve şifre koruması + uygulama penceresi

Durum: onaylandı (2026-12-27), mevcut özelliklerle birleştirme şartıyla. "(karar: Claude)" işaretli maddeler kullanıcıya ait değil, öneridir.

## Amaç

Saldırgan kurbana ulaşıp "oyunumu dene" der ya da modlu Minecraft dosyası yollar. Dosya
açılınca Chrome/Firefox çerezleri, kayıtlı şifreler ve Discord token'ı çalınır.

**Asıl amaç: tarayıcı çerezlerini ve şifrelerini korumak.** Discord token'ı ikinci sırada.
667 Shield antivirüs değildir; RAT'lara karşı korumadır.

## Hedefler

1. Tarayıcı dışı bir program çerez/şifre dosyasına dokununca anında yakalanır ve durdurulur.
2. Şüpheli oyun/mod, bu dosyalara hiç erişemeyeceği şekilde açılabilir.
3. Kendi ikonu ve penceresi olan, teknik bilgi istemeyen küçük bir Windows uygulaması.

## Kapsam dışı

- Genel virüs taraması, imza listesi büyütme.
- Ekran/tuş izleme, açılış ve genel bağlantı takibi (sonraki iş olabilir).
- Mac'te yeni özellik. Mevcut Mac davranışı bozulmaz.

## Başarısızlık sayılacaklar

- Tarayıcının kendisini dondurmak ya da tarayıcı verisini bozmak/silmek.
- Çalışmayan korumayı "korunuyorsun" diye göstermek.
- RAT'ın korumayı sessizce kapatabilmesi.

## Yaklaşımlar

| Yol | Artı | Eksi |
|---|---|---|
| Güvenli Aç (ayrı Windows hesabı) | Okumayı baştan engeller | Kullanıcının seçmesi gerekir; bazı oyunlar açılmaz |
| Anında yakala (Windows denetim kaydı) | Kendiliğinden çalışır | Okuma olduktan sonra haber gelir |
| Açmadan tara | Kolay | Gizlenmiş RAT'ı kaçırır |

Seçim: ilk ikisi birlikte (karar: Claude; kullanıcı yalnızca asıl amacı belirtti).

Elenenler: imzalı çekirdek sürücüsü okumayı gerçekten engeller ama Microsoft imza süreci
ister. Tarayıcı kapalıyken dosyaları kilitlemek, tarayıcı açılışıyla çakışıp veri bozabilir;
ancak ayrı bir denemeyle güvenli olduğu kanıtlanırsa eklenir.

## Tasarım

### 1. Çerez ve şifre bekçisi

- Kurulu bütün tarayıcılar ve **bütün profiller**. Chromium: `Local State`, `Cookies`,
  `Login Data`, `Web Data`. Gecko: `cookies.sqlite`, `logins.json`, `key4.db`. Bunların
  `-wal`/`-journal` dosyaları dahil. Ek olarak Discord'un (stable, PTB, Canary)
  `Local State` ve `Local Storage\leveldb` dosyaları.
- Dosya okuma denetimi (SACL) açılır, Security günlüğündeki 4663 olayları canlı dinlenir.
  SACL klasörden miras verilir, çünkü tarayıcılar bazı dosyaları yenisiyle değiştirir.
- Başlangıçta öz test: bekçi bir gizli dosyayı kendisi açar ve olayını bekler. Gelmezse
  2 saniyelik yoklamaya düşer ve pencere bunu sarı durumla açıkça söyler.
- Güven, isimle değil Authenticode imzası ve kurulum yoluyla verilir. `java`, `python`,
  `node` gibi çalıştırıcılar imzalı olsa da güvenilmez: mod RAT'ı `javaw.exe` içinde çalışır.
- Yakalanınca: süreç ve alt süreçleri dondurulur, internetleri kesilir, bildirim çıkar.
  Seçenekler: **Sonlandır**, **Güven ve devam ettir**.
- Okuma gerçekleşmişse bunu saklamaz: "Çerezlerin okunmuş olabilir" der ve oturumları
  kapatıp şifre değiştirme adımlarını gösterir.
- Tarayıcının yabancı bir programca uzaktan hata ayıklama bayrağıyla başlatılması da yakalanır.

### 2. Güvenli Aç

- Kısıtlı yerel hesap (`667oyun`), kurulumda rastgele şifreyle oluşturulur.
- Seçilen `.exe`/`.jar` bu hesabın klasörüne kopyalanıp orada çalıştırılır. Ayrı hesap asıl
  kullanıcının profilini okuyamaz. İlk açılıştan önce bu erişim gerçekten denenir; dosya
  okunabiliyorsa Güvenli Aç çalışmayı reddeder.
- İndirilenler klasörüne yeni `.exe`, `.msi`, `.jar`, `.bat`, `.scr` ya da arşiv gelince
  bildirim çıkar: **Güvenli Aç / Sil / Güven**. Sil, Geri Dönüşüm Kutusu'na taşır.
- Minecraft'ta launcher'ın tamamı bu hesapta açılır; tek bir modu ayırmak mümkün değildir.

### 3. Uygulama

- Ayrı `667 Shield.exe`: WebView2 penceresi ve sistem tepsisi ikonu. Koruma ayrı süreçte
  çalışır, pencere kapanınca durmaz (karar: Claude).
- Ana ekran: tek büyük durum, korunan tarayıcılar, son olaylar, Güvenli Aç düğmesi, panik.
  Mevcut panelin teknik ayarları "Gelişmiş" altına iner. Dil Türkçe.
- Kurulum bir kez yönetici izni ister; koruma yetkili arka plan görevi olarak başlar.
- Mevcut panel anahtarı sayfanın içinde olduğundan aynı kullanıcıdaki bir RAT onu alabilir.
  Bu yüzden korumayı kapatmak, bir programa güvenmek ve dondurulanı çözmek her seferinde
  Windows yönetici onayı (UAC) ister.
- Program dosyaları yalnızca yöneticinin yazabildiği `Program Files` altındadır.

### 4. Mevcut özelliklerle birleştirme (kullanıcı isteği)

Hiçbir mevcut özellik kaldırılmaz; hepsi aynı uygulamada ve aynı olay günlüğünde yer alır.

- Browser Shield: yeni bekçi bunun Windows motoru olur, ikinci bir bekçi yazılmaz.
- Ana ekranda: süreç bekçisi, pano koruması, panik düğmesi.
- Güvenli Aç bildiriminde: dosya inceleyici sonucu (webhook, C2 adresi, entropi) bilgi olarak.
- "Gelişmiş" altında: derin tarama, webhook silme, C2/exfil engeli, DNS sıfırlama, aldatma
  katmanı, dondur/çöz, DPI aşma, sağ tık menüsü.
- Varsayılanlar korunur: sistemi değiştiren özellikler kullanıcı açana kadar kapalıdır.
- CLI komutları ve Mac/Linux davranışı aynı kalır.

## Bilinen sınırlar (uygulamada da yazılacak)

- Bekçi okumayı engellemez, hemen ardından yakalar. Çok hızlı bir RAT veriyi göndermiş olabilir.
- Tarayıcı sürecinin içine kod sokan RAT, tarayıcı gibi görünür ve kaçabilir.
- RAT'a yönetici izni verilirse koruma aşılabilir.
- Güvenli Aç dosyaları korur; ekranı görmeyi engellediği iddia edilmez. Bu hesapta girilen
  oyun hesabı korunmaz.

## Sıra

1. Bekçi (bütün profiller, Discord, canlı olay, imza kontrolü, müdahale).
2. Pencere ve kurulum.
3. Güvenli Aç ve indirme bildirimi.

## Doğrulama

- Birim testleri ve Windows CI. CI'da zararsız bir test programı sahte bir profil dosyasını
  okur; yakalandığı ve dondurulduğu, sahte tarayıcının ise etkilenmediği denetlenir.
- CI'da `667oyun` hesabının asıl profili okuyamadığı denetlenir.
- Gerçek Windows bilgisayarda Chrome, Firefox, Discord, Minecraft ve birkaç oyunla deneme.
  Bu yapılmadan "gerçek kullanımda çalışıyor" denmez. Gerçek RAT ile deneme yapılmaz.
