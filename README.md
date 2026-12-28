# Orbital Runner

Wersja 0.2 sprawdza pierwszą część procesu AOT. GitHub Actions tłumaczy własny przykład x86-64 do C, uruchamia test na macOS i kompiluje go do ARM64 dla iOS. W aplikacji jest test dodawania z przepełnieniem i XOR. Nie zawiera gry ani obsługi Windows. Nie wymaga JIT.

## Lokalna analiza AOT

W PowerShell w katalogu repozytorium uruchom poniższe polecenia. Użyj osobnego katalogu projektu dla każdej wersji gry, aby nie mieszać wyników. Podaj własną ścieżkę instalacji Steam.

```powershell
python -m pip install --target .tools -r aot/local.txt
$env:PYTHONPATH = '.tools'
python aot/survey.py 'D:\SteamLibrary\steamapps\common\ASTRONEER'
python aot/batch.py
.\.tools\ziglang\zig.exe cc -target aarch64-ios -O2 -ffreestanding -fno-stack-protector -c .local/native.c -o .local/ios.o
python aot/compare.py
```

Pliki .local zawierają fragmenty kodu lokalnej instalacji. Pozostaw je poza repozytorium. Publiczny workflow nie korzysta z tych danych.

Skaner szuka wpisów tabeli wyjątków i celów bezpośrednich wywołań. Liniowe dekodowanie może objąć dane, pominąć kod lub wskazać fragmenty funkcji. Analizujemy do 96 bajtów od każdego kandydata. Translator przyjmuje wybrane operacje całkowitoliczbowe i odczyty z ograniczonego bufora. Odrzuca nieobsługiwane instrukcje. Test porównuje 16 rejestrów ogólnego przeznaczenia przed RET w dwóch emulatorach na komputerze. Nie porównuje flag, efektów RET ani zachowania całego programu. Przypadki poza buforem są pomijane. Do pełnego AOT brakuje m.in. skoków i wywołań, SIMD, zapisu pamięci, wyjątków, ładowania modułów i implementacji API Windows.

## Budowanie

W GitHub Actions wybierz Orbital Runner IPA → Run workflow → main. Po udanym przebiegu pobierz artefakt OrbitalRunner-iOS i rozpakuj ZIP. IPA ma podpis ad hoc na potrzeby pakowania. Do instalacji potrzebny jest podpis zapewniony przez obsługiwany instalator. Do lokalnego budowania na macOS potrzebny jest również fixture.c wygenerowany w kroku translate.

## Test

Test GPU działa bez plików gry. Opcjonalnie wskaż w aplikacji folder ASTRONEER zawierający Astro i Engine. Aplikacja otwiera folder tylko do odczytu. Oczekuje 64-bitowego nagłówka PE, sprawdza rozmiar głównego PAK względem kompilacji 27271880 i szuka biblioteki Steamworks v151. Zgodność rozmiaru nie potwierdza pełnej integralności. Test Metal nie sprawdza translacji DirectX ani JIT.

## Wymagania kolejnego etapu

Plik Astro/Binaries/Win64/Astro-Win64-Shipping.exe to AMD64. Bezpośrednio importuje m.in. DXGI, D3D11, D3DCompiler_43, XAudio/XAPOFX, XInput i VC Runtime 140. Importy opóźnione obejmują Steam API, PhysX, Media Foundation i D3D12. Wymagają weryfikacji podczas rzeczywistego startu. Potrzebne są translacja x86-64 na ARM64, obsługa Win32 i mapowanie Direct3D na Metal.

