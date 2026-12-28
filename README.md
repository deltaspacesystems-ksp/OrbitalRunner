# Orbital Runner

Wersja 0.4 zawiera testy statycznej rekompilacji x86-64 do ARM64. GitHub Actions przekształca własne przykłady do C na Linuksie, uruchamia testy na macOS, kompiluje je dla iOS i sprawdza kod NEON. IPA nie zawiera gry ani środowiska Windows. Testy w aplikacji działają bez JIT i interpretera.

## Wywołania między funkcjami i środowisko Win64

Wywołania i skoki przez rejestr lub pamięć mają osobną listę dozwolonych celów dla każdej instrukcji. Parametr regions przekazuje znane obszary kodu, a targets mapuje adres instrukcji na adresy wejściowe. Translator kompiluje te ścieżki z wyprzedzeniem. Brak celu na liście zatrzymuje wykonanie. Nie ma jeszcze automatycznej rekonstrukcji wszystkich tablic metod wirtualnych gry.

W pliku aot/runtime.h działają ograniczone warianty 14 kolejnych funkcji. Są dostępne przy runtime=True i dołączeniu nagłówka po guest.h. Razem z wcześniejszymi siedmioma funkcjami dają 21 obsługiwanych importów.

- GetProcessHeap, HeapAlloc i HeapFree korzystają z jednej sterty. VirtualAlloc przyjmuje automatyczny adres, jednoczesną rezerwację i zatwierdzenie oraz prawa odczytu i zapisu. VirtualFree zwalnia cały przydział. Oba alokatory współdzielą 32 KiB i 64 wpisy. Bufor sprawdza granice całej przestrzeni, bez ochrony poszczególnych stron po zwolnieniu.
- CreateThread uruchamia natywny wątek pthread z jednym zarejestrowanym punktem wejścia AOT. Limit wynosi cztery utworzenia na instancję i 4 KiB stosu gościa na wątek. Obsługiwane są GetCurrentThreadId, oczekiwanie na zakończenie przez WaitForSingleObject i niealertowalny WaitForSingleObjectEx oraz zamykanie uchwytu przez CloseHandle. Test uruchamia dwóch pracowników i sprawdza wyniki po synchronizacji.
- TlsAlloc, TlsFree, TlsSetValue i TlsGetValue obsługują 16 indeksów. Test sprawdza odrębne wartości w wątkach i ponowne wykorzystanie indeksu.

Te limity dotyczą środowiska testowego. Uruchomienie całej gry wymaga m.in. kompletnego ładowania modułów, większej przestrzeni adresowej, synchronizacji zdarzeń i sekcji krytycznych oraz obsługi grafiki.

## Zakres translatora

- Funkcja compile_body w aot/blocks.py rozpoznaje osiągalne instrukcje w pojedynczym obszarze i generuje etykiety C. Obsługuje m.in. skoki bezpośrednie, porównania, pętle, wewnętrzne CALL i RET. Rejestry flag obejmują ZF, SF, CF i OF. Limit kroków zatrzymuje zapętlenia. Nieznany cel lub nieobsługiwana instrukcja przerywa tłumaczenie danego obszaru.
- Wybrane działania SSE, AVX i AVX2 na wektorach 32-bitowych liczb całkowitych i float korzystają z wektorów Clang. Wektory 256-bitowe są dzielone na dwie połówki. Obsługiwane są też wybrane wyrównane i niewyrównane transfery między pamięcią a rejestrami. Nie ma pełnej emulacji MXCSR ani gwarancji zgodności wyjątkowych wartości zmiennoprzecinkowych.
- Guest w aot/guest.h zawiera bufor pamięci, stos i rejestry. Statyczne wywołania przez rozpoznane pozycje IAT korzystają z lokalnych implementacji GetLastError, SetLastError, memcpy, memmove, memset, memcmp i strlen. Pozostałe funkcje Win64 opisano powyżej.
- Testy lokalne korzystają z emulatorów tylko na komputerze. Artefakt IPA zawiera skompilowane przykłady z aot/fixtures.py.

## Lokalna analiza AOT

W PowerShell w katalogu repozytorium uruchom poniższe polecenia. Użyj osobnego katalogu projektu dla każdej wersji gry, aby nie mieszać wyników. Podaj własną ścieżkę instalacji Steam.

```powershell
python -m pip install --target .tools -r aot/local.txt
$env:PYTHONPATH = '.tools'
$exe = 'D:\SteamLibrary\steamapps\common\ASTRONEER\Astro\Binaries\Win64\Astro-Win64-Shipping.exe'
python aot/links.py $exe
python aot/indirect.py $exe
foreach ($name in 'linked','indirect') {
    .\.tools\ziglang\zig.exe cc -target aarch64-ios -O1 -g0 -fno-vectorize -fno-slp-vectorize -ffreestanding -fno-stack-protector -c ".local/$name.c" -o ".local/$name.o"
    python aot/compare_regions.py "--$name"
}

python aot/regions.py 'D:\SteamLibrary\steamapps\common\ASTRONEER\Astro\Binaries\Win64\Astro-Win64-Shipping.exe'
.\.tools\ziglang\zig.exe cc -target aarch64-ios -O1 -g0 -ffp-contract=off -ffreestanding -fno-stack-protector -fno-vectorize -fno-slp-vectorize -w -c .local/blocks.c -o .local/blocks.o
python aot/compare_regions.py

# Oddzielna analiza prostych fragmentów z wersji 0.2
python aot/survey.py 'D:\SteamLibrary\steamapps\common\ASTRONEER'
python aot/batch.py
.\.tools\ziglang\zig.exe cc -target aarch64-ios -O2 -ffreestanding -fno-stack-protector -c .local/native.c -o .local/ios.o
python aot/compare.py
```

Pliki .local zawierają fragmenty kodu lokalnej instalacji. Pozostaw je poza repozytorium. Publiczny workflow nie korzysta z tych danych.

Test linked sprawdza bezpośrednio powiązane zakresy EXE bez importów. Test indirect izoluje do 256 różnych kodowań instrukcji CALL i JMP z EXE. Podstawia kontrolowany adres i własną funkcję zwracającą 42. Wynik potwierdza zachowanie tych instrukcji dla zadanych danych. Nie potwierdza, że udało się ustalić ich faktyczne cele podczas gry.

Skrypt regions.py wybiera z tabeli wyjątków EXE zakresy o długości do 512 bajtów. Wpisy mogą reprezentować fragmenty funkcji. compare_regions.py zakłada adres bazowy 0x140000000 i układ bieżącej wersji gry. Każdy porównywany fragment dostaje jeden deterministyczny zestaw danych. Sprawdzane są rejestry ogólne, cztery flagi, pamięć oraz rejestry wektorowe dla kodu SIMD. Test pomija importy. Kod powrotu 0 z translatora oznacza przerwanie próby, a nie poprawny wynik. Nie używaj tych statystyk do oceny procentu gotowości gry.

Starszy skaner z 0.2 szuka wpisów tabeli wyjątków i celów bezpośrednich wywołań. Liniowe dekodowanie może objąć dane, pominąć kod lub wskazać fragmenty funkcji. Analizujemy do 96 bajtów od każdego kandydata. Translator przyjmuje wybrane operacje całkowitoliczbowe i odczyty z ograniczonego bufora. Odrzuca nieobsługiwane instrukcje. Test porównuje 16 rejestrów ogólnego przeznaczenia przed RET w dwóch emulatorach na komputerze. Nie porównuje flag, efektów RET ani zachowania całego programu. Przypadki poza buforem są pomijane. 

## Budowanie

W GitHub Actions wybierz Orbital Runner IPA → Run workflow → main. Po udanym przebiegu pobierz artefakt OrbitalRunner-iOS i rozpakuj ZIP. IPA ma podpis ad hoc na potrzeby pakowania. Do instalacji potrzebny jest podpis zapewniony przez obsługiwany instalator. Do lokalnego budowania na macOS potrzebny jest również fixture.c wygenerowany w kroku translate.

## Test

Test GPU działa bez plików gry. Opcjonalnie wskaż w aplikacji folder ASTRONEER zawierający Astro i Engine. Aplikacja otwiera folder tylko do odczytu. Oczekuje 64-bitowego nagłówka PE, sprawdza rozmiar głównego PAK względem kompilacji 27271880 i szuka biblioteki Steamworks v151. Zgodność rozmiaru nie potwierdza pełnej integralności. Test Metal nie sprawdza translacji DirectX ani JIT.

## Wymagania kolejnego etapu

Plik Astro/Binaries/Win64/Astro-Win64-Shipping.exe to AMD64. Bezpośrednio importuje m.in. DXGI, D3D11, D3DCompiler_43, XAudio/XAPOFX, XInput i VC Runtime 140. Importy opóźnione obejmują Steam API, PhysX, Media Foundation i D3D12. Wymagają weryfikacji podczas rzeczywistego startu. Potrzebne są translacja x86-64 na ARM64, obsługa Win32 i mapowanie Direct3D na Metal.

