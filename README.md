# Orbital Runner

Orbital Runner 0.8.5 zawiera launcher Steam i testy rekompilacji x86-64 do ARM64. **Aplikacja nie uruchamia jeszcze Astroneera.** IPA zawiera wyłącznie własne przykłady testowe, bez plików gry i bez ich translacji. Przykłady nie używają JIT ani interpretera.

## Co sprawdza aplikacja

- Logowanie QR, sprawdzanie wersji i instalacja z serwerów Steam korzystają z [SwiftSteam z projektu Madeira](https://github.com/willfaust/Madeira/tree/206f98e7051f018801b2ee6bc741b2e9c410301a/app/Madeira/SwiftSteam). Skrypt steam-build.sh pobiera wskazaną wersję i zmienia nazwę usługi przechowującej tokeny w pęku kluczy. Kod klienta jest dostępny na licencji GPL-3.0-or-later. Pliki licencji i informacje o autorach są dołączone do IPA. Testy CI nie używają konta Steam.
- Test klawiatury korzysta z funkcji HardwareKeyMap.vk z [HardwareInput.swift](https://github.com/willfaust/Madeira/blob/206f98e7051f018801b2ee6bc741b2e9c410301a/app/Madeira/HardwareInput.swift#L188-L290) na tej samej licencji. Skrypt pobiera tylko tę metodę z przypiętej wersji. Warstwa USER32 obsługuje jedno okno testowe i kolejkę 64 komunikatów. Test sprawdza parę naciśnięcie i zwolnienie klawisza.
- Test grafiki wykonuje własne wywołania w ograniczonym modelu D3D11 z ustalonym układem wierzchołków i własnymi shaderami Metal. Sprawdza kolory wyrenderowanej klatki, instancje, zmianę bufora stałych float4 między wywołaniami oraz rysowanie z indeksami i bez nich. Nie wczytuje shaderów gry.
- Test WinSock przesyła datagram między dwoma lokalnymi gniazdami UDP. Nie otwiera sesji multiplayer ani połączenia ze Steamworks.
- OrbitalRunner.ipa jest wariantem bez rozszerzenia. OrbitalRunner-Live.ipa zawiera rozszerzenie WidgetKit do prezentacji postępu pobierania na ekranie blokady i w Dynamic Island. Obsługa wymaga podpisania także rozszerzenia oraz uruchomienia w środowisku obsługującym Live Activities. Wskaźnik nie gwarantuje pobierania w tle.

## Wywołania między funkcjami i środowisko Win64

Wywołania i skoki przez rejestr lub pamięć mają osobną listę dozwolonych celów dla każdej instrukcji. Parametr regions przekazuje znane obszary kodu, a targets mapuje adres instrukcji na adresy wejściowe. Translator kompiluje te ścieżki z wyprzedzeniem. Brak celu na liście zatrzymuje wykonanie. Nie ma jeszcze automatycznej rekonstrukcji wszystkich tablic metod wirtualnych gry.

W pliku aot/runtime.h działają ograniczone warianty 14 kolejnych funkcji. Są dostępne przy runtime=True i dołączeniu nagłówka po guest.h. Razem z wcześniejszymi siedmioma funkcjami dają 21 obsługiwanych importów.

- GetProcessHeap, HeapAlloc i HeapFree korzystają z jednej sterty. VirtualAlloc przyjmuje automatyczny adres, jednoczesną rezerwację i zatwierdzenie oraz prawa odczytu i zapisu. VirtualFree zwalnia cały przydział. Oba alokatory współdzielą 32 KiB i 64 wpisy. Bufor sprawdza granice całej przestrzeni, bez ochrony poszczególnych stron po zwolnieniu.
- CreateThread uruchamia natywny wątek pthread z jednym zarejestrowanym punktem wejścia AOT. Limit wynosi cztery utworzenia na instancję i 4 KiB stosu gościa na wątek. Obsługiwane są GetCurrentThreadId, oczekiwanie na zakończenie przez WaitForSingleObject i niealertowalny WaitForSingleObjectEx oraz zamykanie uchwytu przez CloseHandle. Test uruchamia dwóch pracowników i sprawdza wyniki po synchronizacji.
- TlsAlloc, TlsFree, TlsSetValue i TlsGetValue obsługują 16 indeksów. Test sprawdza odrębne wartości w wątkach i ponowne wykorzystanie indeksu.

Te limity dotyczą środowiska testowego. Uruchomienie całej gry wymaga m.in. kompletnego ładowania modułów, większej przestrzeni adresowej, synchronizacji zdarzeń i sekcji krytycznych oraz obsługi grafiki.

## Zakres translatora

- Funkcja compile_body w aot/blocks.py rozpoznaje osiągalne instrukcje w przekazanych obszarach i generuje etykiety C. Obsługuje m.in. skoki bezpośrednie, porównania, pętle, wewnętrzne CALL i RET. Rejestry flag obejmują ZF, SF, CF i OF. Limit kroków zatrzymuje zapętlenia. Nieznany cel lub nieobsługiwana instrukcja przerywa tłumaczenie danego obszaru.
- Wybrane działania SSE, AVX i AVX2 na wektorach 32-bitowych liczb całkowitych i float korzystają z wektorów Clang. Wektory 256-bitowe są dzielone na dwie połówki. Obsługiwane są też wybrane wyrównane i niewyrównane transfery między pamięcią a rejestrami. Nie ma pełnej emulacji MXCSR ani gwarancji zgodności wyjątkowych wartości zmiennoprzecinkowych.
- Guest w aot/guest.h zawiera bufor pamięci, stos i rejestry. Statyczne wywołania przez rozpoznane pozycje IAT korzystają z lokalnych implementacji GetLastError, SetLastError, memcpy, memmove, memset, memcmp i strlen. Pozostałe funkcje Win64 opisano powyżej.
- Testy lokalne korzystają z emulatorów tylko na komputerze. Artefakt IPA zawiera skompilowane przykłady z aot/fixtures.py.

## Powtarzalny cykl na Windows

Zainstaluj lokalne zależności w katalogu projektu. Wskaż legalnie zainstalowany EXE lub DLL. Poniższe polecenia porównują wyniki bez uruchamiania gry na Windows.

```powershell
python -m pip install --target .tools -r aot/local.txt
$env:PYTHONPATH = '.tools'
$exe = 'D:\SteamLibrary\steamapps\common\ASTRONEER\Astro\Binaries\Win64\Astro-Win64-Shipping.exe'
python aot/cycle.py $exe pierwszy --sample 128
# Po zmianie translatora wybierz nową nazwę profilu.
python aot/cycle.py $exe drugi --prior pierwszy --sample 128
python aot/cycle.py $exe regresja --replay pierwszy drugi
```

Skrypt wybiera z tabeli wyjątków wpisy do 512 bajtów w sekcji .text. Z każdego adresu śledzi osiągalne bezpośrednie skoki i wywołania w tej sekcji. Domyślny limit to 256 różnych instrukcji na analizowany punkt startowy. Rozpoznanie domkniętego grafu oznacza, że translator wygenerował kod C z co najmniej jedną osiągalną instrukcją powrotu. Nie gwarantuje to poprawnego wykonania ani zakończenia pętli. Wpisy tabeli mogą opisywać nakładające się fragmenty programu. Ich liczba nie określa procentu gotowości gry.

Pierwsza próbka pochodzi z grafów wychodzących poza pierwotny zakres. Kolejne próbki z --prior obejmują tylko nowo przyjęte punkty. Poprzedni profil musi odpowiadać temu samemu obrazowi PE. Opcja --replay ponownie generuje i kompiluje wybrane wcześniej próbki. Pliki .local zawierają dane prywatne gry i nie trafiają do Git. Wynik results.json podaje liczbę różnych przypadków porównanych na co najmniej jednym z czterech zestawów danych oraz liczbę przypadków bez ukończonego porównania.

### Moduły AOT i cele pośrednie

Tryb modułowy kompiluje osobne funkcje dla adresów wejściowych. CALL i JMP przez rejestr lub wskaźnik mogą wybrać dowolne skompilowane wejście tego modułu. To szerszy zbiór niż w testach z listą celów dla pojedynczej instrukcji. Dispatcher sprawdza adres przed zmianą stosu. RET sprawdza adres powrotu względem osobnego stosu 256 kontynuacji. Nieznany cel, zmieniony powrót lub wyczerpanie budżetu zatrzymują próbę.

Skan obejmuje wpisy tabeli wyjątków w .text i wykryte bezpośrednie cele, do 1024 instrukcji na jednostkę. Pole lowered oznacza wygenerowanie C. directDependenciesMet wymaga również dostępności wszystkich wykrytych zależności bezpośrednich. Nadal mogą brakować dynamicznych celów. Tryb modułowy odrzuca nierozwiązane importy. Skan nie obejmuje punktu wejścia poza .text.

Poniższy przykład używa lokalnego LLVM z ld64.lld oraz Zig. Archiwum obejmuje cały zbiór directDependenciesMet, a test po linkowaniu sprawdza tylko próbkę. Budowa może wymagać kilku GB miejsca. Każdy nowy przebieg wymaga świeżych nazw katalogów. Wszystkie dane pochodne pozostają w .local.

```powershell
$env:AOT_LD64 = 'C:\Program Files\LLVM\bin\ld64.lld.exe'
python aot/module_scan.py $exe przeglad --census
python aot/module_scan.py $exe modulA --batch 128 --verify
python aot/virtual_cases.py $exe modulA wirtualneA --viable-only
python aot/archive_aot.py $exe modulA archiwumA --clang 'C:\Program Files\LLVM\bin\clang.exe'
python aot/check_archive.py archiwumA modulA --linker $env:AOT_LD64
python aot/check_archive.py archiwumA wirtualneA --linker $env:AOT_LD64
```

Test virtual_cases łączy wybrane fragmenty kodu z syntetycznymi obiektami i wskaźnikami w .rdata. Sprawdza osiągnięcie oczekiwanego celu w emulatorze x86-64 oraz zgodność stanu z ARM64. Dobór obiektów i metod nie odtwarza rzeczywistej sesji gry.

### Inicjalizacja bibliotek

Skaner rozpoznaje importy zwykłe i opóźnione. Dla statycznych wywołań przez IAT moduł korzysta z ograniczonej listy implementacji Win32 i CRT. Funkcje zegara, procesu, wątków, TLS i sterty wymagają podłączonego środowiska hosta. Próba bez wymaganej usługi kończy się błędem. Porównanie pojedynczych fragmentów pomija próby, które wywołały import, i raportuje je jako imports excluded. Osobne testy usług w launcherze używają własnych danych.

Audyt startu śledzi wykryte zależności w .text i zgłasza pierwszą przeszkodę w każdej jednostce. Obsługuje tablice konstruktorów podane przez parę instrukcji LEA względem RIP. Wykryte adresy są kandydatami do kompilacji. Audyt nie potwierdza faktycznego wykonania ścieżki.

```powershell
$env:AOT_LD64 = 'C:\Program Files\LLVM\bin\ld64.lld.exe'
$env:AOT_CLANG = 'C:\Program Files\LLVM\bin\clang.exe'
python aot/module_smoke.py
python aot/startup_audit.py $exe $dll
python aot/check_constructors.py $dll testCRT1
```

W ostatniej komendzie wskaż plik PhysX3Common_x64.dll jako $dll. Test wymaga jednej niepustej tablicy _initterm z samodzielnymi funkcjami. Uruchamia je w dwóch emulatorach z prywatną kopią .data. Sprawdza kolejność wywołań ARM64 oraz wszystkie bajty końcowej .data względem x86-64. Nie uruchamia DllMain ani procesu gry. Testy _initterm_e, w tym zatrzymanie po błędzie, korzystają z własnych przykładów.

### Testy uruchamiania DLL w emulatorze ARM64

Wersja 0.8.4 wprowadza test własnego modułu DLL w aplikacji. Prywatne testy bibliotek z instalacji Steam wykonuje się osobno na Windows. W poniższym przykładzie $physDir wskazuje folder z bibliotekami PhysX3 Win64, a $tbb wskazuje plik tbb12.dll.

```powershell
$env:AOT_LD64 = 'C:\Program Files\LLVM\bin\ld64.lld.exe'
$env:AOT_CLANG = 'C:\Program Files\LLVM\bin\clang.exe'
python aot/dll_probe.py $tbb tbb_start
$mods = @('PxFoundation_x64.dll','PhysX3Common_x64.dll','PhysX3Cooking_x64.dll',
          'PhysX3_x64.dll','PxPvdSDK_x64.dll','NvCloth_x64.dll','ApexFramework_x64.dll',
          'APEX_Clothing_x64.dll','APEX_Legacy_x64.dll')
$deps = foreach ($name in $mods) { '--dependency'; Join-Path $physDir $name }
python aot/dll_census.py $tbb @deps zestaw_pokrycie
python aot/dll_probe.py $tbb @deps zestaw_start
```

Podaj zależności w kolejności ładowania. Skrypt dll_census.py mierzy statyczne pokrycie sekcji .text w całym zestawie, uwzględniając odwołania przez tablice importów do wcześniejszych modułów. Plik coverage.json podaje dla każdej biblioteki liczbę przeanalizowanych jednostek, brakujące importy i powody zatrzymania translacji. Licznik missingImports obejmuje pierwszą napotkaną przeszkodę w danej jednostce.

Skrypt dll_probe.py wykonuje osobny test. Narzędzie przenosi obrazy DLL na oddzielne adresy gościa, wiąże znane eksporty i kompiluje osiągalne jednostki. W emulatorze wywołuje punkty wejścia w trybie dołączania procesu, a następnie odłączania w odwrotnej kolejności. Kontroluje kolejność inicjalizatorów, wskaźnik stosu i rejestry zachowywane według ABI Win64. Nieznana funkcja zatrzymuje próbę po wejściu na nieobsługiwaną ścieżkę.

Zegary, identyfikatory procesu i ścieżki są danymi testowymi. Każdy moduł ma własne środowisko CRT i pamięć wątku. Próba nie odtwarza całego procesu Windows, inicjalizacji wielowątkowej ani wywołań zwrotnych z katalogu TLS. Wspólny test nie mierzy poprawności symulacji fizyki. Kod pochodny pozostaje w katalogu .local.

### Autorskie testy instrukcji

Na Windows x64 z AVX można zweryfikować 30 operacji zamiany kolejności elementów SSE także na fizycznym procesorze. Unicorn 2.1.4 w tym środowisku zmieniał nieużywaną górną połowę YMM w wybranych operacjach legacy SSE. Opcja --native-sse działa tylko z autorskimi testami isa_cases.py i sprawdza dolne 128 bitów również względem emulatora. Nie wykonuje natywnie żadnych instrukcji z gry.

W testach rzeczywistych plików PE znana rozbieżność SSE pozostaje nierozstrzygnięta. Dotyczy wyłącznie ścieżek z kodowaniem legacy, w których dolne 128 bitów jest zgodne, a górna połowa ARM64 zachowała stan wejściowy dla rejestru używanego przez instrukcję mieszania. Pozostałe różnice przerywają test. Pole clean liczy przypadki z co najmniej jednym pełnym porównaniem i bez takiej rozbieżności. Pole inconclusiveSSE obejmuje każdy przypadek, w którym ją odnotowano. Pole notReached liczy przypadki, w których żadna z prób nie dotarła do porównania.

```powershell
python aot/isa_cases.py
.\.tools\ziglang\zig.exe cc -target aarch64-ios -O1 -g0 -ffp-contract=off -ffreestanding -fno-stack-protector -fno-vectorize -fno-slp-vectorize -c .local/isa/blocks.c -o .local/isa/blocks.o
python aot/compare_regions.py --profile isa --pattern aligned --native-sse --linker 'C:\Program Files\LLVM\bin\ld64.lld.exe'
```

## Wcześniejsze narzędzia analizy AOT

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

Test GPU działa bez plików gry. Opcjonalnie wskaż w aplikacji folder ASTRONEER zawierający Astro i Engine. Aplikacja otwiera folder tylko do odczytu. Oczekuje 64-bitowego nagłówka PE, odczytuje sekcję punktu wejścia i rozmiar głównego PAK i szuka biblioteki Steamworks v151. Zgodność rozmiaru nie potwierdza pełnej integralności. Test Metal sprawdza ścieżkę własnego przykładu.

## Wymagania kolejnego etapu

Plik Astro/Binaries/Win64/Astro-Win64-Shipping.exe to AMD64. Bezpośrednio importuje m.in. DXGI, D3D11, D3DCompiler_43, XAudio/XAPOFX, XInput i VC Runtime 140. Importy opóźnione obejmują Steam API, PhysX, Media Foundation i D3D12. Wymagają weryfikacji podczas rzeczywistego startu. Potrzebne są translacja x86-64 na ARM64, obsługa Win32 i mapowanie Direct3D na Metal.


### Pomiar pokrycia AOT

Opcja --census zapisuje profile.json w lokalnym katalogu bez eksportowania obrazu PE i kodu C. Pole attempted liczy odkryte punkty wejścia w sekcji .text, lowered liczy jednostki przyjęte przez translator, a directDependenciesMet wymaga również kompletu bezpośrednich zależności. Wywołania pośrednie wymagają osobnych testów. Start i zamknięcie DLL sprawdzają tylko ścieżki wykonywane w tym scenariuszu.

Test modułu przekazuje DispatchMessageW i SendMessageW do procedury okna przez tablicę skompilowanych adresów AOT. Adres spoza tablicy zatrzymuje wykonanie. Testy poleceniem python aot/bit_cases.py porównują przesunięcia, wyszukiwanie bitów i operacje SIMD w czterech zestawach danych. Wymagają konfiguracji AOT_LD64. Zestaw isa_cases.py z opcją --native-sse na etapie porównania dodatkowo sprawdza górne połowy YMM dla PUNPCKLDQ i PUNPCKHDQ.
