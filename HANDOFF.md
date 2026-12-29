# OrbitalRunner: przekazanie dla Claude Code

Pracujesz w `D:\OrbitalRunner-Private\OrbitalRunner`. Użytkownik (delta) uruchamia Cię sam. Planowanie toczy się w osobnym projekcie Claude, którego nie widzisz, a kod, testy i skany robisz tutaj. Po każdym etapie zaktualizuj ten plik. Pisz do użytkownika po polsku.

## Cel

Lokalny start własnej kopii Steam Astroneera na iPhone 15 przez pełne tłumaczenie z wyprzedzeniem (AOT) x86-64 → ARM64, bez JIT, interpretera i streamingu. Gra jeszcze się nie uruchamia.

## Zasady

- Nie uruchamiaj gry i nie obchodź zabezpieczeń `.bind`. Punkt wejścia EXE leży poza `.text`.
- Pliki gry i wszystko, co z nich powstało (profile, bloki C, archiwa), zostaje na tym komputerze.
- Publiczne repo `deltaspacesystems-ksp/OrbitalRunner` i GitHub Actions służą tylko narzędziom i własnym testom. Zapytaj użytkownika przed commitem i pushem.
- Nie zaliczaj atrap jako obsłużonych funkcji. Nieobsługiwane wejście ma zwrócić 0 i zatrzymać moduł, a nie udawać sukces.
- Na C: jest tylko ok. 1 GB wolnego. Ustaw TEMP, TMP i cache Ziga na D: (niżej).
- `N:\AOTastroneer` to oryginał ze starymi wynikami w `.local`. Tylko czytaj.
- Gra: `D:\SteamLibrary\steamapps\common\ASTRONEER`, tylko do odczytu.

## Stan z 2026-12-29 (scan088)

| Skan | Przyjęte jednostki | Z kompletem bezpośrednich zależności |
|---|---|---|
| final085 | 278307 / 294952 | 68372 |
| scan086b | 289828 / 295533 | 75239 |
| scan087a | 292117 / 295801 | 78004 |
| scan087b | 292157 / 295809 | 78026 |
| scan088 | 292159 / 295809 | 240385 |

Odrzuconych jest 3650, w tym 2592 przez niepodłączone importy (634 nazwy). Profile są w `.local/<nazwa>/profile.json`. Te liczby nie są procentem gotowości gry. Wywołania pośrednie, grafika, dźwięk, pliki i pozostałe DLL wymagają osobnej pracy.

Skok w scan088 to efekt `RtlVirtualUnwind`: wołają go 3 jednostki (raporty błędów CRT), ale zależało od nich pośrednio ponad 160 tys. Bezpośrednie zależności nie oznaczają, że te jednostki działają w grze.

Skany do scan087b liczono z iced-x86 1.21 pod Linuksem. Dla 1976 własnych przypadków kod C był identyczny jak z 1.22. scan088 zrobiono na Windows z 1.22.

### Git

Praca do scan088 włącznie jest zacommitowana i wypchnięta na `main`. Zacznij od `git status` i niczego nie cofaj.

## Gdzie co jest

- `aot/blocks.py`: kompilator bloków i tabele importów (`CRT_EXTRA`, `SRW`, `DIRECT`, `MUTEX`, `FORMAT`, `HOST_*`). Kolejność w `HOST_SERVICES` wyznacza numery usług, więc dopisuj na końcu.
- `aot/guest.h`, `guest_services.h`, `guest_imports.h`: funkcje bez zależności od systemu.
- `aot/runtime.h`: funkcje korzystające z hosta (wątki, pamięć, libm). Sprawdza je `runtime_checks.c`.
- `aot/loader.h`: przygotowanie obrazu, TLS, argv, linia poleceń.
- `aot/packed.py`, `lanes.py`, `integer.py`: instrukcje.

## Testy na Windows

```powershell
cd D:\OrbitalRunner-Private\OrbitalRunner
$env:PYTHONPATH='.tools'
$env:AOT_LD64='C:\Program Files\LLVM\bin\ld64.lld.exe'
New-Item -ItemType Directory -Force .local\tmp,.local\zig-cache | Out-Null
$env:TEMP=$env:TMP=(Resolve-Path .local\tmp).Path
$env:ZIG_GLOBAL_CACHE_DIR=$env:ZIG_LOCAL_CACHE_DIR=(Resolve-Path .local\zig-cache).Path
python aot/module_smoke.py
python aot/import_cases.py
python aot/import_more_cases.py
python aot/native_cases.py
python aot/extended_cases.py
python aot/bit_cases.py
python aot/unwind_cases.py
python aot/unwind_cases.py C:/Windows/System32/ucrtbase.dll
python aot/unwind_cases.py C:/Windows/System32/kernelbase.dll
python aot/unwind_cases.py D:/SteamLibrary/steamapps/common/ASTRONEER/Astro/Binaries/Win64/Astro-Win64-Shipping.exe
```

Ostatnie wyniki, wszędzie 0 różnic:

| Skrypt | Wzorzec | Wynik | Gdzie |
|---|---|---|---|
| import_cases | ucrtbase, vcruntime140, kernel32 | 17234 | Windows 11 i Linux |
| import_more_cases | ucrtbase, kernel32 | 12823 | Windows 11 i Linux |
| native_cases | prawdziwy CPU | 60096 porównań | Windows 11 i Linux |
| extended_cases | emulator x86 | 472 zgodne, 19 oczekiwanych odrzuceń | Windows 11 i Linux |
| bit_cases | emulator x86 | 362 zgodne, 33 oczekiwane odrzucenia | Linux |
| bit_cases | emulator x86 | 358 zgodnych, 4 nierozstrzygnięte, 33 oczekiwane odrzucenia | Windows 11 |
| unwind_cases | ntdll | 20000 przypadków syntetycznych i 6400 wyszukań | Windows 11 |
| unwind_cases PLIK | ntdll | po 5000 pozycji i 2800 wyszukań w ucrtbase, kernelbase i EXE gry | Windows 11 |

Wszystkie testy powtórzono na Windows 11 po trzeciej grupie importów i ponownie po dodaniu `RtlVirtualUnwind`. 4 nierozstrzygnięte przypadki to `PUNPCK`: windowsowy Unicorn zeruje górną połowę YMM, a skrypt liczy je osobno i nie zalicza.

`unwind_cases.py` działa tylko na Windows. Plik podany w argumencie jest tylko czytany. Około 6% przypadków syntetycznych i pojedyncze w plikach to losowe stosy, na których samo `ntdll` zgłasza błąd dostępu. Tłumaczenie wtedy odmawia. Różne skrypty (i różne pliki w `unwind_cases.py`) można uruchamiać równolegle. Nie uruchamiaj równolegle dwóch kopii tego samego skryptu, bo piszą do tego samego folderu w `.local`.

`runtime_checks.c`, `loader_checks.c` i `check.c` wymagają pthread, więc działają w Linuksie lub macOS. Po ostatnich zmianach tylko skompilowano je Zigiem dla Linuksa i macOS (bez `check.c` i linkowania), nie uruchomiono. WSL leży w `D:\wsl`, poza folderem projektu, więc go nie użyto. Uruchamia je zadanie `translate` w GitHub Actions, a ręcznie:

```bash
python3 aot/fixtures.py > fixture.c
clang -O1 -w -ffp-contract=off -pthread -fsanitize=address,undefined -fno-sanitize-recover=all -include App/AOT.h fixture.c aot/check.c -lm -o check && ./check
```

## Skan pokrycia

Użyj nowego folderu cache i nowej nazwy po każdej zmianie translatora.

```powershell
$exe='D:\SteamLibrary\steamapps\common\ASTRONEER\Astro\Binaries\Win64\Astro-Win64-Shipping.exe'
python aot/scan_parts.py $exe .local/cache089 3600
python aot/scan_parts.py $exe .local/cache089 --profile scan089
python aot/block_rank.py $exe .local/cache089
```

Powtarzaj pierwsze polecenie, aż wypisze `complete`. Na Windows na 4 procesach skan trwał ok. 5 minut, a profil i ranking razem niecałą minutę. Pełny ranking scan088: `.local/scan088-rank.txt`. W razie problemów działa wolniejsze, jednoprocesowe `python aot/module_scan.py $exe scan088 --census`.

## Następne kroki, w tej kolejności

1. **Grupa startowa**, każda pozycja wstrzymuje ok. 34–37 tys. jednostek i działa dopiero razem: `GetModuleHandleExW`, `SetCurrentDirectoryW`, `SHGetKnownFolderPath`, `VerSetConditionMask`, `_Cnd_init_in_situ`, `_wtof`, `iswxdigit`, `_tzset`, `__timezone`, `__tzname`, `log`, `GetUserNameW`, `GetLogicalProcessorInformationEx`, `wcstod`. Foldery wymagają najpierw decyzji, jak wygląda system plików gościa. Zapytaj o nią użytkownika.
2. **Wyjątki C++**: `_Throw_C_error` (37693, największa pojedyncza blokada), `_CxxThrowException`, `_Xlength_error`. Odwijanie jednej ramki już jest. Brakuje szukania i wywoływania procedur obsługi oraz przeniesienia sterowania w `run_module`, który trzyma własny stos powrotów.
3. **Pojedyncze jednostki**: 5 ponad limitem 16384 instrukcji (wstrzymują 31896 jednostek), brakujące instrukcje (`SUBPD`, `BLENDVPS`, `INSERTPS`, `PMADDWD`, skok `JP`) i PhysX.
4. **Poprawki wydruku tekstu**: tryby 0 i 1 z tabeli niżej.

Zablokowanych jest teraz 55424 jednostek (było 217783). Usunięcie 10 największych blokad daje tylko 53718, a 20 już 16367, bo grupa startowa i wyjątki działają dopiero razem. Usunięcie 40 daje 8937. Na 17.–21. miejscu są `TranslateMessage`, `_CxxThrowException`, `SUBPD`, `_Xlength_error` i `CoCreateGuid` (po ok. 2–3 tys.). Po każdej partii pojawiają się nowe blokady, więc powtarzaj `block_rank.py`.

## Znane ograniczenia dodanych funkcji

- **vsprintf i vswprintf**: bez liczb zmiennoprzecinkowych i `%n`. Ucięcie działa tylko w trybie standardowym (`options & 2`). Zmierzone wyniki UCRT, gdy tekst się nie mieści:

  | `options & 3` | Bufor 0 | Bufor za mały | Tekst równy buforowi |
  |---|---|---|---|
  | 0 | -1 | -2 | nie wydzielono |
  | 1 | -1 | -1 | długość tekstu |

  Zawartości bufora po ucięciu nie zmierzono, podobnie trybów 3 i 7.
- **strtol i pokrewne, atoi**: przepełnienie zatrzymuje moduł, bo `errno` nie jest podłączone.
- **isw\***: tylko ASCII. Tekst zakłada locale C.
- **abort, _invoke_watson, _invalid_parameter_noinfo_noreturn, TerminateProcess**: ustawiają `Guest.exited` i `Guest.terminated` i zatrzymują moduł. Aplikacja jeszcze tych pól nie odczytuje.
- **SetUnhandledExceptionFilter**: zapisuje filtr, ale nikt go nie wywołuje. `UnhandledExceptionFilter` zatrzymuje moduł, jeśli filtr jest ustawiony.
- **RtlVirtualUnwind**: tylko obraz główny i UNWIND_INFO w wersji 1. Gra nie ma innych. Wersja 2, niepuste `ContextPointers` i pusty wskaźnik funkcji zatrzymują moduł. Wyniki ntdll z Windows 11, których nie ma w dokumentacji: w epilogu funkcji z rejestrem ramki `EstablisherFrame` to adres miejsca z adresem powrotu, a funkcja bez kodów w całym łańcuchu nie jest sprawdzana pod kątem epilogu. Wywołania przez skok (`JMP` do importu) nie sprawdzono osobno.
- **RtlCaptureContext**: flagi PF i AF są zerowe.
- **logf, powf i podobne**: używają libm hosta, więc ostatnie bity mogą różnić się od UCRT.
- **Locale**: gość jest zawsze użytkownikiem en-US, strona kodowa 1252. `GetLocaleInfoEx` zna tylko trzy pola.
- **GetSystemInfo, K32GetProcessMemoryInfo, GlobalMemoryStatusEx, Sleep, zmienne warunkowe**: sprawdzone tylko w Linuksie i skompilowane dla macOS, nie uruchomione na iOS.
- **Bez porównania z Windows** (tylko wpisane oczekiwania): wcscpy, realloc, getenv, OutputDebugStringW, muteksy MSVCP, RtlCaptureContext, trzecia grupa poza RtlLookupFunctionEntry.

Trzecia grupa: RtlLookupFunctionEntry, UnhandledExceptionFilter, GetSystemInfo, TerminateProcess, K32GetProcessMemoryInfo, GetCommandLineW, GetACP, GetUserDefaultLocaleName, GetLocaleInfoEx, GetUserPreferredUILanguages, CoTaskMemAlloc, CoTaskMemFree.

Starsze wersje tego pliku: `.local/HANDOFF-2026-12-29.md`, `.local/HANDOFF-2026-12-29-scan087b.md`. Historia narzędzi: `README.md`.
