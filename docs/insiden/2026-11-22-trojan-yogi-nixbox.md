# Laporan Insiden & Reverse Engineering: Trojan.Yogi (`image_2026-11-01_11-39-51.png.exe`)

**Tanggal Insiden:** 22 November 2026, 22:43:51 WITA (`2026-11-22T14:43:51Z`)  
**Host Terdampak:** `nixbox` (Agent ID `009`, Linux x86_64, `soar-agent` Rust)  
**Klasifikasi Ancaman:** `trojan.yogi/gencirc` (Malware Windows nyata, **bukan** simulasi atau EICAR)  
**Status Akhir:** Terdeteksi real-time, dikarantina otomatis dalam ~60 detik (`chmod 0000`), tidak tereksekusi di host (`nixbox` tanpa Wine/Mono).

---

## 1. Ringkasan Eksekutif & Timeline Respons SOAR

Pada 22 November 2026 pukul `22:43:51 WITA`, sebuah executable Windows bernama `image_2026-11-01_11-39-51.png.exe` (`24.377.496` byte) mendarat di direktori unduhan Telegram Desktop pada workstation `nixbox`. Pipeline SOAR mendeteksi anomali ekstensi ganda secara real-time, memvalidasi hash via Threat Intelligence (VirusTotal `16/71`), mengirim ringkasan AI ke Telegram, dan mengeksekusi karantina otomatis pada host.

| Waktu (WITA) | Komponen | Aktivitas Teramati |
|---|---|---|
| `22:43:51.948` | Endpoint (`nixbox`) | File `image_2026-11-01_11-39-51.png.exe` ditulis ke `/home/ravi/Downloads/Telegram Desktop/` (`inode 21621574`, mode `0644`). |
| `22:43:52.402` | `soar-agent` (Rust) | Event filesystem masuk ke sensor phishing; memicu rule `100003` level 8 (`T1036.007` Deceptive double extension). |
| `22:43:52.459` | `soar-agent` -> `n8n` | Agent menghitung SHA-256 dan mengirim payload ke webhook n8n (`POST 200 OK` pada `22:43:52.771`, latensi ~369 ms). |
| `22:43:55.551` | `n8n` Exec `#53839` | Policy `auto-high` mengantrekan perintah karantina (`cmd_226acfa8087a`, actor `n8n-auto-ar`) di `fleet-monitor` dan mencatat `audit_logs` (`id=28`). |
| `22:44:03.431` | `n8n` Exec `#53839` | Seluruh 25 node selesai (`success: true`): VT (`16/71`), MalwareBazaar & MISP lookup, AI Generate, Telegram alert, dan pencatatan ke `events.db` (`id=2a31220857f94669a8c5812bd7268c11`). |
| `22:44:52.356` | `fleet-monitor` -> Agent | Perintah `cmd_226acfa8087a` diambil oleh `soar-agent` pada siklus poll heartbeat berikutnya. |
| `22:44:52.736` | `soar-agent` (Rust) | File dipindahkan ke `/home/ravi/.soar-quarantine/image_2026-11-01_11-39-51.png.exe.1795358692.quarantined` (`chmod 0000`), dicatat ke `manifest.json`. |

### Verifikasi Keamanan Host (`nixbox`)

1. Binary berformat **Win32 PE32 (`.exe`)**, sedangkan `nixbox` berjalan di Linux.
2. Pemeriksaan environment menunjukkan `wine`, `wine64`, dan `mono` tidak terpasang, serta tidak ada proses terkait yang berjalan.
3. Pemindaian di `/home/ravi/Downloads/Telegram Desktop/` setelah karantina tidak menemukan executable atau script berbahaya lain (`.exe`, `.scr`, `.bat`, `.vbs`, `.ps1`, `.lnk`).

---

## 2. Threat Intelligence (VirusTotal, MalwareBazaar, MISP)

- **SHA-256:** `60a6237462a6a2896e3937e1d225ec1dd636afd34b0ca3374d94b077744d9333`
- **SHA-1:** `dd4cdbf7404bb4ac1a4bf9987f48a41c06a2cbcd`
- **MD5:** `385642e09279b81ae509e5b9d23aaf62`
- **Imphash:** `f143608672a2762a66b73d329cbd821a`
- **Nama Sebelumnya di VT:** `image_2026-10-20_11-39-51.exe`
- **First Submission (VT):** `2026-11-03 13:56:42 WITA` (`1793685402`)
- **Rasio Deteksi:** `16 / 71` (`malicious: 16`, `undetected: 55`, `type-unsupported: 4`)
- **Threat Label:** `trojan.yogi/gencirc`
- **MalwareBazaar / MISP Lokal:** Belum tercatat (`hash_not_found` / `0` match).

### Engine AV yang Mendeteksi (16/71)

| Engine | Verdict |
|---|---|
| BitDefender, Emsisoft, GData, MicroWorld-eScan, ALYac, VIPRE | `Gen:Variant.Yogi.114767` |
| Arcabit | `Trojan.Yogi.D1C04F` |
| CTX | `exe.unknown.yogi` |
| Tencent | `Malware.Win32.Gencirc.10c4db5a` |
| F-Secure | `Trojan.TR/W32.Malware` |
| Avira | `TR/W32.Malware` |
| AVG, Avast | `Win32:Malware-gen` |
| Elastic | `malicious (high confidence)` |
| Cynet | `Malicious (score: 99)` |
| Trapmine | `suspicious.low.ml.score` |

### Perilaku Sandbox (Sigma Analysis di VirusTotal)

1. **Executable Drop ke AppData (`Sysmon EventID 29`, Medium):** mengekstrak binary sementara (`is-4IRM88KMK6.tmp`, `is-2LKGFZME58.tmp`) serta host loader `Xx5vGQSK3.exe` ke direktori `%LOCALAPPDATA%\assembly\dl3\5hRecy\sTTvb\F4sy\`.
2. **Menambahkan Pengecualian Windows Defender (`EventID 4104`, Medium, `T1562.001`):**
   ```powershell
   Add-MpPreference -ExclusionPath 'C:\Users\<user>\AppData\Local\assembly\dl3\5hRecy\sTTvb\F4sy\'
   ```
3. **Privilege Escalation via UAC Bypass (`EventID 1`, High, `T1548.002`):** `Xx5vGQSK3.exe` meluncurkan `C:\Windows\System32\ComputerDefaults.exe` (pola UACMe #59) dan berhasil naik ke `IntegrityLevel: High`.

---

## 3. Hasil Static Reverse Engineering (4 Layer)

Analisis statis dilakukan pada salinan read-only (`0400`) di environment terisolasi tanpa eksekusi, membongkar stream LZMA1 dan LZMA2 di dalam installer.

```text
[Layer 1] image_2026-11-01_11-39-51.png.exe (Inno Setup 6.6.1 Dropper + IFPS PascalScript)
    |
    +--> drops ke %LOCALAPPDATA%\assembly\dl3\5hRecy\sTTvb\F4sy\
    |      |-- [Layer 2] Xx5vGQSK3.exe  (Trojanized NetEase nshm_updater.exe, IAT -> D2oCrKBp.Ul4)
    |      |-- [Layer 3] D2oCrKBp.Ul4   (x64 Loader DLL terobfuskasi, section .pEf)
    |      '-- [Layer 4] 3IC82T.Xto     (PNG 139x180 + 11,55 MB payload terenkripsi di chunk IDAT)
    |
    '--> [Run] mengeksekusi Xx5vGQSK3.exe
           '--> Windows Loader memuat Import Table -> memicu D2oCrKBp.Ul4!DllMain lebih dulu
                  '--> D2oCrKBp.Ul4 mendekripsi 3IC82T.Xto di memori -> Payload Final
```

### Layer 1: Dropper Inno Setup (`Ger4.exe`)
- **Format & Compiler:** PE32 GUI x86 (Embarcadero Delphi 11.x / Turbo Linker), compile timestamp `2026-10-19 18:20:18 WITA`, EntryPoint `0x314208`.
- **Struktur Overlay:** Mulai offset `0x391c00` hingga `0x173a78f` (`20.634.776` byte) berisi 3 stream terkompresi **Inno Setup LZMA2** (`zlb\x1a`, `dict_size = 8 MiB`), diikuti blok `Inno Setup Setup Data (6.6.1)` di `0x173a78f` (`20.745` byte).
- **Metadata Dekompresi `SetupHeader` (`45.532` byte):**
  - `AppName`: `Ger4.exe`, `AppVersion`: `87.34.1.0`, `AppId`: `{{d75efdd4-5cff-4e7b-9ed9-114e210e2fa9}}`
  - `DefaultDirName`: `{localappdata}\assembly\dl3\5hRecy\sTTvb` (menyamar sebagai folder cache assembly `.NET`).
  - **Compiled PascalScript (`IFPS`):** memuat `InitializeSetup`, `InitializeWizard`, `ShouldSkipPage`, `CurPageChanged` serta referensi ke `WizardForm`, `NextButton.OnClick`, `BorderStyle`, dan `Visible` untuk otomasi instalasi diam-diam.
  - **`[Run]` Entry:** langsung mengeksekusi `{app}\F4sy\Xx5vGQSK3.exe`.

### Layer 2: Host Binary yang Dimodifikasi (`Xx5vGQSK3.exe`)
- **Identitas Decoy:** PE32+ GUI x86-64 (`4.320.424` byte). Masih menyisakan path PDB `E:\Branches\l36_windows_vfat\nshm\trunk\program\bin\release\nshm_updater.pdb` (updater game NetEase yang membawa `UniSDK`, `libcurl`, `OpenSSL`, dan `zlib/unzip`).
- **Modifikasi Binary:**
  - Section `.text` berentropi **`8.000`** (kode di EntryPoint `0x140236aa0` sudah terenkripsi/terbungkus).
  - **Import Table (`0x3d0d6c`) ditulis ulang** agar hanya bergantung pada `D2oCrKBp.Ul4` menggunakan ratusan nama export acak (contoh: `OGhJFtnmlQgGMbaWquKluvfGPK`, `QIQRZqiCiqeLb`, `huSOxtVeFck`).
  - Tabel TLS callback (`0x1402e7b30`) bernilai `0` (tidak ada TLS callback aktif). Dengan konfigurasi ini, saat Windows PE Loader menjalankan `Xx5vGQSK3.exe`, loader terlebih dahulu memuat `D2oCrKBp.Ul4` dan mengeksekusi **`DllMain` milik `D2oCrKBp.Ul4`** sebelum EntryPoint `Xx5vGQSK3.exe` dijalankan.

### Layer 3: Crypter / Loader DLL (`D2oCrKBp.Ul4`)
- **Metadata Palsu:** PE32+ DLL x86-64 (`7.547.904` byte), timestamp dipalsukan ke `2008-03-19 18:40:42`, dengan `VS_VERSION_INFO` generik (`CompanyName: Fabrikam Labs`, `ProductName: Northwind Client`, `InternalName: VBoxSDL`, `OriginalFilename: CfFIopjVJIee.sys`).
- **Teknik Evasion & Obfuskasi:**
  - **Minimal IAT:** Hanya mengimpor `KERNEL32.dll!LocalAlloc` dan `LocalFree`. API Windows lain diselesaikan secara dinamis di runtime (PEB walking / API hashing).
  - **Section Kustom `.pEf`:** Ukuran `1.861.632` byte, entropi `7.569`, flag `IMAGE_SCN_MEM_NOT_PAGED | EXECUTE | CODE`. Section `.rsrc` (`148.992` byte) berentropi **`7.994`** dengan 7 entri `RT_ICON` yang berpotensi menyimpan konfigurasi/stub terenkripsi.
  - **Disassembly `DllMain` (`0x180002060`) dan `.pEf` (`0x18053c000`):** Mengandung *control-flow obfuscation* dan mutasi instruksi (`pushf`/`popf`, `movabs r15`, `btc`/`bswap`/`xadd`, opaque predicate `jno +0`, serta percabangan handler ke `.pEf`), ciri protektor virtualisasi/mutasi x64.
  - **Export Table:** `1.268` export (`0x4f4`), dengan `224` (`0xe0`) export bernama acak untuk memenuhi referensi IAT dari `Xx5vGQSK3.exe`.

### Layer 4: Steganografi Chunk `IDAT` PNG (`3IC82T.Xto`)
- **Karakteristik:** File berukuran `11.623.594` byte (~11,62 MB) dengan header PNG valid untuk gambar berdimensi **`139 x 180`** RGB.
- **Struktur Chunk (`1.414` chunk total):**
  - `Chunk[0]`: `IHDR` (`13` byte)
  - `Chunk[1]`: `IDAT` (`58.240` byte) yang didekompresi `zlib` secara sempurna (`eof=True`) menjadi tepat `75.240` byte raster (`139 * 180 * 3 + 180` filter byte).
  - **`Chunk[2] .. Chunk[1412]` (`1.411` chunk `IDAT` tambahan sebelum `IEND`):** terdiri dari 1 chunk pembuka `129` byte, `1.409` chunk masing-masing `8.192` byte, dan 1 chunk penutup `5.708` byte. Total payload tersembunyi = **`11.548.365` byte** (~11,55 MB) dengan entropi **`~7.98`** (terenkripsi).
- Image viewer standar merender `3IC82T.Xto` sebagai gambar PNG normal dan mengabaikan stream setelah `eof=True`, sementara `D2oCrKBp.Ul4` mengekstrak dan mendekripsi `1.411` chunk `IDAT` lanjutan tersebut ke memori.

---

## 4. Daftar IoC (Indicators of Compromise)

| Komponen | Path / Target (Windows) | Ukuran (byte) | SHA-256 |
|---|---|---|---|
| Dropper | `image_2026-11-01_11-39-51.png.exe` | `24.377.496` | `60a6237462a6a2896e3937e1d225ec1dd636afd34b0ca3374d94b077744d9333` |
| PNG Payload | `%LOCALAPPDATA%\assembly\dl3\5hRecy\sTTvb\F4sy\3IC82T.Xto` | `11.623.594` | `b41af2db38f920d3e3f1f1c3c0f1b1d17d26cc33fae81f0f1013824d070da1f1` |
| Loader DLL | `%LOCALAPPDATA%\assembly\dl3\5hRecy\sTTvb\F4sy\D2oCrKBp.Ul4` | `7.547.904` | `28fc74c47ca49728c8b57c0fae2f71e0488722c5f746c47c1e867a9a95202d10` |
| Decoy Host | `%LOCALAPPDATA%\assembly\dl3\5hRecy\sTTvb\F4sy\Xx5vGQSK3.exe` | `4.320.424` | `9b989400d8a3f18b4f3016cd821f18d73a201527d74308d5e6c635d3cfcf5f1d` |

---

## 5. Catatan Evaluasi Teknis SOAR dari Insiden Ini

Insiden ini sekaligus memvalidasi operasi penuh SOAR pada sampel malware liar nyata, dengan 3 catatan operasional dari log:

1. **Fallback Active Response ke Fleet Quarantine:** Node `Trigger Active Response` ke Wazuh Manager mengembalikan `code 1701: Agent does not exist` untuk agent `009` (karena `nixbox` memakai `soar-agent` Rust, bukan Wazuh agent), namun fallback `Fleet Quarantine` langsung mengambil alih dan mengeksekusi karantina via `soar-agent`.
2. **Status `commands` di `events.db`:** Baris `cmd_226acfa8087a` masih berstatus `delivered` (`completed_at: ""`) di `events.db`, walaupun di log `journalctl` milik `soar-agent` karantina sudah selesai dijalankan (`perintah dashboard OK action=quarantine`). Perlu verifikasi alur acknowledgement perintah `quarantine` dari `soar-agent` ke `fleet-monitor`.
3. **Kolom `ai` dan `verdict` di `events.db`:** Pada baris event `2a31220857f94669a8c5812bd7268c11`, analisis AI sukses dikirim ke Telegram, tetapi field `ai` dan `verdict` pada tabel `events` tersimpan kosong (`""`).
